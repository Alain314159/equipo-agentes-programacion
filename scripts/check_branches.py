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
valido, refs inexistentes, fallo de git o error de uso: tambien los de
argparse salen en JSON por stdout). Una ref inexistente nunca se
cuenta como limpia ni como conflicto: va en missing_refs, gate.ok=false
y los checks que si se pueden hacer se hacen igualmente.
La puerta es solo TEXTUAL (gate.scope="textual", gate.semantic=false):
merge-tree limpio no garantiza compatibilidad semantica ni de API
(p. ej. una rama cambia la aridad de una funcion y otra anade llamadas
viejas: fusiona limpio y rompe al ejecutar). La rama base repetida en
la lista se deduplica y un check de un commit contra si mismo es
trivial: no cuenta como limpio ni entra en tree_oids.
Deadline global DEADLINE_SECONDS (o --deadline): el timeout por
invocacion no acotaba el total (528 checks x 60 s = 8,8 h); al
agotarse, puerta cerrada rc=2 con los checks pendientes declarados,
nunca un gate colgado ni un limpio parcial. Tope de ramas: con
pares el coste es O(n^2) merges, asi que mas de
MAX_BRANCHES_PAIRS ramas con pares (o MAX_BRANCHES sin pares) es
error rc=2 con la puerta cerrada, nunca truncamiento silencioso.
tree_oid es EFIMERO (objeto suelto sin ref: un gc --prune lo borra);
quien necesite inspeccionarlo despues debe anclarlo de inmediato.
En conflictos directorio/fichero git puede reportar un nombre
sintetico "<ruta>~<oid>" que no existe en ninguna rama.
Los nombres de archivo no-UTF8 se transportan con surrogateescape y
core.quotePath=false (sin octales para acentos); en el JSON los
surrogates salen escapados (\\udcXX) y json.loads los recupera.
"""
import argparse
import itertools
import json
import os
import re
import subprocess
import sys
import time
from types import SimpleNamespace

_OID_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
GIT_TIMEOUT = 60            # segundos por invocacion de git
DEADLINE_SECONDS = 600.0    # techo global de la comprobacion
MAX_BRANCHES_PAIRS = 32     # pares = O(n^2) merges: 32 -> 496 pares
MAX_BRANCHES = 500          # sin pares el coste es lineal


def _git_env():
    """Entorno saneado: ningun GIT_* heredado puede redirigir la
    comprobacion a otro repo (GIT_DIR/GIT_WORK_TREE/... hacian que
    `git -C A` comprobara B con gate ok y repo=A en el JSON), ni
    inyectar config (GIT_CONFIG_*). Sin prompt de credenciales."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git(repo, *argv, timeout=None):
    """git en bytes, decodificado con surrogateescape.

    text=True (UTF-8 estricto) tumbaba el proceso con un nombre de
    archivo no-UTF8 en conflicto. quotePath=false evita octales.
    stdin=DEVNULL (un prompt/fetch perezoso no se come el stdin del
    llamante) y timeout acotado: un git colgado es error de check
    con JSON y puerta cerrada, no un gate colgado sin salida.
    """
    try:
        r = subprocess.run(
            ["git", "-c", "core.quotePath=false",
             "-c", "core.fsmonitor=false", "-C", repo, *argv],
            capture_output=True, stdin=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT if timeout is None else timeout,
            env=_git_env())
    except subprocess.TimeoutExpired:
        return SimpleNamespace(
            returncode=124, stdout="",
            stderr=f"git {' '.join(argv[:1])} supero el timeout "
                   f"de {GIT_TIMEOUT if timeout is None else timeout:g} s")
    except OSError as exc:  # git ausente/no ejecutable
        return SimpleNamespace(returncode=127, stdout="",
                               stderr=f"no se pudo ejecutar git: {exc}")
    r.stdout = r.stdout.decode("utf-8", errors="surrogateescape")
    r.stderr = r.stderr.decode("utf-8", errors="surrogateescape")
    return r


def _unquote_git_path(line):
    """Deshace el citado C de git ("a\\nb", "\\303\\251", "\\377").

    Con quotePath=false los acentos salen crudos, pero git sigue
    citando nombres con comillas, barra invertida o caracteres de
    control; los octales son bytes crudos (posiblemente no-UTF8).
    """
    if len(line) < 2 or line[0] != '"' or line[-1] != '"':
        return line
    body = line[1:-1]
    out = bytearray()
    i = 0
    escapes = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9,
               "v": 11, "\\": 92, '"': 34}
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in "01234567":
                j = i + 1
                while j < len(body) and j < i + 4 and body[j] in "01234567":
                    j += 1
                out.append(int(body[i + 1:j], 8) & 0xFF)
                i = j
                continue
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
        out.extend(ch.encode("utf-8", errors="surrogateescape"))
        i += 1
    return out.decode("utf-8", errors="surrogateescape")


def _gate(checked=0, conflicts=0, errors=1, tree_oids=None, ok=False):
    return {"all_clean": ok, "ok": ok, "checked": checked,
            "conflicts": conflicts, "errors": errors,
            "tree_oids": tree_oids or {},
            "scope": "textual", "semantic": False,
            "tree_oids_ephemeral": True,
            "note": "solo fusion textual (merge-tree); limpio no "
                    "garantiza compatibilidad semantica ni de API"}


def _emit_json(obj):
    """JSON siempre, tambien con surrogates: ensure_ascii los escapa
    como \\udcXX (JSON valido) y json.loads los recupera exactos."""
    sys.stdout.write(json.dumps(obj, ensure_ascii=True, indent=1) + "\n")


def resolve_ref(repo, ref, timeout=None):
    """OID de commit de una ref (rama, tag, SHA, HEAD~1...) o None."""
    r = _git(repo, "rev-parse", "--verify", "--quiet",
             "--end-of-options", f"{ref}^{{commit}}", timeout=timeout)
    oid = r.stdout.strip()
    return oid if r.returncode == 0 and _OID_RE.match(oid) else None


def merge_tree(repo, a, b, a_oid, b_oid, kind, timeout=None):
    """Simula merge de b en a (por OID, inmune a nombres de ref raros).

    Devuelve dict con clean, tree_oid (arbol fusionado, tambien en
    conflicto) y conflicted_files; ante fallo de git, error y
    tree_oid=None. Ojo: merge-tree sale 1 tanto en conflicto como con
    refs inexistentes, por eso las refs se resuelven antes."""
    check = {"a": a, "b": b, "kind": kind, "a_oid": a_oid, "b_oid": b_oid,
             "clean": False, "tree_oid": None, "conflicted_files": []}
    r = _git(repo, "merge-tree", "--write-tree", "--name-only",
             a_oid, b_oid, timeout=timeout)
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
            if not ln:
                break
            files.append(_unquote_git_path(ln))
        check["conflicted_files"] = files
        return check
    check["error"] = (r.stderr.strip() or r.stdout.strip()
                      or f"git merge-tree salio {r.returncode}")[:300]
    return check


def check_branches(repo, base, branches, pairs=True, against_base=True,
                   deadline=None):
    """Informe completo; no lanza por refs/repo malos, los reporta.
    deadline: segundos de techo global (defecto DEADLINE_SECONDS);
    cada git recibe min(GIT_TIMEOUT, restante) y al agotarse se
    para con puerta cerrada y pending_checks declarado."""
    end = time.monotonic() + (DEADLINE_SECONDS if deadline is None
                              else deadline)

    def restante():
        return end - time.monotonic()
    # Dedupe con orden estable y fuera la base de la lista de ramas:
    # base contra si misma es trivial y, combinada con pares, duplicaba
    # claves en tree_oids (checked=3, tree_oids=2) y daba all_clean
    # sin comprobar nada real.
    branches = [b for b in dict.fromkeys(branches) if b != base]
    report = {"repo": repo, "base": base, "branches": branches,
              "checks": [], "missing_refs": [], "skipped_trivial": [],
              "all_clean": False}
    cap = MAX_BRANCHES_PAIRS if pairs else MAX_BRANCHES
    if len(branches) > cap:
        report["error"] = (
            f"demasiadas ramas: {len(branches)} > limite {cap}"
            + (" con pares (coste O(n^2) de merges); usa --no-pairs "
               "o parte la lista" if pairs else ""))
        return report, 2
    if not os.path.isdir(repo):
        report["error"] = f"repo no existe o no es un directorio: {repo}"
        return report, 2
    if restante() <= 0:
        report["error"] = "deadline global agotado antes de comprobar"
        report["deadline_exceeded"] = True
        return report, 2
    probe = _git(repo, "rev-parse", "--git-dir",
                 timeout=min(GIT_TIMEOUT, restante()))
    if probe.returncode != 0:
        if restante() <= 0:
            report["error"] = "deadline global agotado en el probe"
            report["deadline_exceeded"] = True
        else:
            report["error"] = (f"no es un repositorio git: {repo}: "
                               f"{probe.stderr.strip()[:200]}")
        return report, 2

    oids = {}
    deadline_hit = False
    for ref in [base, *branches]:
        if ref not in oids:
            if restante() <= 0:
                deadline_hit = True
                oids[ref] = None
                continue
            oids[ref] = resolve_ref(
                repo, ref, timeout=min(GIT_TIMEOUT, restante()))
            if oids[ref] is None and restante() > 0:
                report["missing_refs"].append(ref)
            elif oids[ref] is None:
                deadline_hit = True
    report["ref_oids"] = oids

    todo = []
    if against_base:
        todo += [(base, br, "base") for br in branches]
    if pairs:
        todo += [(x, y, "pair")
                 for x, y in itertools.combinations(branches, 2)]
    seen_pairs = set()
    pending = 0
    for a, b, kind in todo:
        if restante() <= 0:
            deadline_hit = True
            pending += 1
            continue
        if (a, b) in seen_pairs:
            continue  # misma fusion ya pedida: una clave, un check
        seen_pairs.add((a, b))
        if oids.get(a) is None or oids.get(b) is None:
            continue  # ya consta en missing_refs; no se inventa un check
        if oids[a] == oids[b]:
            # Mismo commit (otra ref a la base, dos ramas identicas):
            # fusion trivial, no prueba nada; no cuenta como limpio.
            report["skipped_trivial"].append(
                {"a": a, "b": b, "kind": kind, "oid": oids[a]})
            continue
        report["checks"].append(
            merge_tree(repo, a, b, oids[a], oids[b], kind,
                       timeout=min(GIT_TIMEOUT, restante())))

    if deadline_hit:
        report["deadline_exceeded"] = True
        report["pending_checks"] = pending
        report["error"] = ("deadline global agotado: comprobacion "
                           "parcial, puerta cerrada")
    conflicts = [c for c in report["checks"]
                 if not c["clean"] and "error" not in c]
    errors = [c for c in report["checks"] if "error" in c]
    # all_clean exige: sin conflictos, sin errores, sin refs ausentes y
    # al menos un check hecho (vacio nunca es "limpio").
    all_clean = bool(report["checks"]) and not conflicts and not errors \
        and not report["missing_refs"] and not deadline_hit
    report["all_clean"] = all_clean
    gate_errors = len(errors) + len(report["missing_refs"]) \
        + (1 if deadline_hit else 0)
    if not report["checks"] and not gate_errors:
        gate_errors = 1  # nada comprobado (solo triviales): no es ok
    report["gate"] = _gate(
        checked=len(report["checks"]), conflicts=len(conflicts),
        errors=gate_errors,
        tree_oids={f"{c['a']}..{c['b']}": c["tree_oid"]
                   for c in report["checks"]},
        ok=all_clean)
    if report["missing_refs"] or errors or not report["checks"] \
            or deadline_hit:
        return report, 2
    return report, 1 if conflicts else 0


class _JsonArgumentParser(argparse.ArgumentParser):
    """Errores de uso en JSON por stdout, como el resto de la salida:
    sin ramas o sin --repo antes salia texto de argparse con rc=2 y
    quien parseaba JSON se rompia."""

    def error(self, message):
        _emit_json({"error": f"error de uso: {message}",
                    "all_clean": False, "checks": [],
                    "missing_refs": [], "gate": _gate(errors=1)})
        raise SystemExit(2)


def main(argv=None):
    p = _JsonArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--base", default="main")
    p.add_argument("--no-pairs", action="store_true",
                   help="solo contra la base, sin pares entre ramas")
    p.add_argument("--no-base", action="store_true",
                   help="solo pares entre ramas, sin contra la base")
    p.add_argument("--deadline", type=float, default=None,
                   help="techo global en segundos "
                        f"(defecto {DEADLINE_SECONDS:g})")
    p.add_argument("--json", action="store_true",
                   help="aceptado por compatibilidad: la salida es "
                        "siempre JSON")
    p.add_argument("branches", nargs="+")
    a = p.parse_args(argv)
    if a.deadline is not None and not (0 < a.deadline <= 86400):
        _emit_json({"error": "error de uso: --deadline debe estar en "
                             "(0, 86400] segundos",
                    "all_clean": False, "checks": [],
                    "missing_refs": [], "gate": _gate(errors=1)})
        return 2
    if a.no_pairs and a.no_base:
        _emit_json({"error": "--no-pairs y --no-base a la vez: nada que "
                             "comprobar", "all_clean": False,
                    "checks": [], "missing_refs": [],
                    "gate": _gate(errors=1)})
        return 2
    try:
        report, code = check_branches(a.repo, a.base, a.branches,
                                      pairs=not a.no_pairs,
                                      against_base=not a.no_base,
                                      deadline=a.deadline)
    except Exception as exc:  # JSON siempre, tambien ante lo inesperado
        _emit_json({"error": f"error inesperado: {exc!r}",
                    "all_clean": False, "checks": [],
                    "missing_refs": [], "gate": _gate(errors=1)})
        return 2
    if "gate" not in report:  # repo invalido: puerta cerrada igualmente
        report["gate"] = _gate(errors=1)
    _emit_json(report)
    return code

if __name__ == "__main__":
    sys.exit(main())
