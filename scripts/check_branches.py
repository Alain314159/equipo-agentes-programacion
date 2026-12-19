#!/usr/bin/env python3
"""Comprueba conflictos entre ramas paralelas sin tocar el working tree.

Usa `git merge-tree --write-tree` (merge real en memoria/objetos, sin
checkout): cada rama contra la base y cada par de ramas entre si. Casi la
mitad de los conflictos textuales entre PRs de agentes ocurren sin solape
de archivos, asi que conviene saberlo antes de integrar, no durante.

Uso: check_branches.py --repo <ruta> --base <rama> <rama> [<rama>...]
     [--no-pairs] [--no-base] [--json]
Salida: siempre JSON por stdout (tambien ante errores), con puerta de
integracion en "gate": {all_clean, ok, checked, conflicts, errors,
tree_oids: {"<a>..<b>": <OID del arbol fusionado o null>}}. Cada check
lleva ademas kind (base|pair), los OID de commit de a/b y tree_oid, el
arbol resultante de la fusion simulada (en conflicto, el arbol con los
marcadores; sirve para inspeccionar con `git ls-tree <tree_oid>`).
Codigo de salida: 0 todo limpio, 1 hay conflictos, 2 error (repo no
valido, refs inexistentes o fallo de git). Una ref inexistente nunca se
cuenta como limpia ni como conflicto: va en missing_refs, gate.ok=false
y los checks que si se pueden hacer se hacen igualmente.
"""
import argparse
import itertools
import json
import os
import re
import subprocess
import sys

_OID_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def _git(repo, *argv):
    return subprocess.run(["git", "-C", repo, *argv],
                          capture_output=True, text=True)


def resolve_ref(repo, ref):
    """OID de commit de una ref (rama, tag, SHA, HEAD~1...) o None."""
    r = _git(repo, "rev-parse", "--verify", "--quiet",
             "--end-of-options", f"{ref}^{{commit}}")
    oid = r.stdout.strip()
    return oid if r.returncode == 0 and _OID_RE.match(oid) else None


def merge_tree(repo, a, b, a_oid, b_oid, kind):
    """Simula merge de b en a (por OID, inmune a nombres de ref raros).

    Devuelve dict con clean, tree_oid (arbol fusionado, tambien en
    conflicto) y conflicted_files; ante fallo de git, error y
    tree_oid=None. Ojo: merge-tree sale 1 tanto en conflicto como con
    refs inexistentes, por eso las refs se resuelven antes."""
    check = {"a": a, "b": b, "kind": kind, "a_oid": a_oid, "b_oid": b_oid,
             "clean": False, "tree_oid": None, "conflicted_files": []}
    r = _git(repo, "merge-tree", "--write-tree", "--name-only",
             a_oid, b_oid)
    lines = r.stdout.splitlines()
    if lines and _OID_RE.match(lines[0].strip()):
        check["tree_oid"] = lines[0].strip()
    if r.returncode == 0:
        check["clean"] = True
        return check
    if r.returncode == 1 and check["tree_oid"]:
        # Formato --name-only: OID, archivos en conflicto (uno por
        # linea), linea vacia, mensajes informativos. Solo la primera
        # seccion son archivos; los mensajes no se cuelan como tales.
        files = []
        for ln in lines[1:]:
            if not ln.strip():
                break
            files.append(ln.strip())
        check["conflicted_files"] = files
        return check
    check["error"] = (r.stderr.strip() or r.stdout.strip()
                      or f"git merge-tree salio {r.returncode}")[:300]
    return check


def check_branches(repo, base, branches, pairs=True, against_base=True):
    """Informe completo; no lanza por refs/repo malos, los reporta."""
    branches = list(dict.fromkeys(branches))  # dedupe, orden estable
    report = {"repo": repo, "base": base, "branches": branches,
              "checks": [], "missing_refs": [], "all_clean": False}
    if not os.path.isdir(repo):
        report["error"] = f"repo no existe o no es un directorio: {repo}"
        return report, 2
    probe = _git(repo, "rev-parse", "--git-dir")
    if probe.returncode != 0:
        report["error"] = (f"no es un repositorio git: {repo}: "
                           f"{probe.stderr.strip()[:200]}")
        return report, 2

    oids = {}
    for ref in [base, *branches]:
        if ref not in oids:
            oids[ref] = resolve_ref(repo, ref)
            if oids[ref] is None:
                report["missing_refs"].append(ref)
    report["ref_oids"] = oids

    todo = []
    if against_base:
        todo += [(base, br, "base") for br in branches]
    if pairs:
        todo += [(x, y, "pair")
                 for x, y in itertools.combinations(branches, 2)]
    for a, b, kind in todo:
        if oids.get(a) is None or oids.get(b) is None:
            continue  # ya consta en missing_refs; no se inventa un check
        report["checks"].append(
            merge_tree(repo, a, b, oids[a], oids[b], kind))

    conflicts = [c for c in report["checks"]
                 if not c["clean"] and "error" not in c]
    errors = [c for c in report["checks"] if "error" in c]
    # all_clean exige: sin conflictos, sin errores, sin refs ausentes y
    # al menos un check hecho (vacio nunca es "limpio").
    all_clean = bool(report["checks"]) and not conflicts and not errors \
        and not report["missing_refs"]
    report["all_clean"] = all_clean
    report["gate"] = {
        "all_clean": all_clean,
        "ok": all_clean,
        "checked": len(report["checks"]),
        "conflicts": len(conflicts),
        "errors": len(errors) + len(report["missing_refs"]),
        "tree_oids": {f"{c['a']}..{c['b']}": c["tree_oid"]
                      for c in report["checks"]},
    }
    if report["missing_refs"] or errors or not report["checks"]:
        return report, 2
    return report, 1 if conflicts else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--base", default="main")
    p.add_argument("--no-pairs", action="store_true",
                   help="solo contra la base, sin pares entre ramas")
    p.add_argument("--no-base", action="store_true",
                   help="solo pares entre ramas, sin contra la base")
    p.add_argument("--json", action="store_true",
                   help="aceptado por compatibilidad: la salida es "
                        "siempre JSON")
    p.add_argument("branches", nargs="+")
    a = p.parse_args(argv)
    if a.no_pairs and a.no_base:
        print(json.dumps(
            {"error": "--no-pairs y --no-base a la vez: nada que "
                      "comprobar", "all_clean": False,
             "gate": {"all_clean": False, "ok": False, "checked": 0,
                      "conflicts": 0, "errors": 1, "tree_oids": {}}},
            ensure_ascii=False, indent=1))
        return 2
    report, code = check_branches(a.repo, a.base, a.branches,
                                  pairs=not a.no_pairs,
                                  against_base=not a.no_base)
    if "gate" not in report:  # repo invalido: puerta cerrada igualmente
        report["gate"] = {"all_clean": False, "ok": False, "checked": 0,
                          "conflicts": 0, "errors": 1, "tree_oids": {}}
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return code


if __name__ == "__main__":
    sys.exit(main())
