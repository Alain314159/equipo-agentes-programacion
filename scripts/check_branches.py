#!/usr/bin/env python3
"""Comprueba conflictos entre ramas paralelas sin tocar el working tree.

Usa `git merge-tree --write-tree` (merge real en memoria/objetos, sin
checkout): cada rama contra la base y cada par de ramas entre si. Casi la
mitad de los conflictos textuales entre PRs de agentes ocurren sin solape
de archivos, asi que conviene saberlo antes de integrar, no durante.

Uso: check_branches.py --repo <ruta> --base <rama> <rama> [<rama>...]
Salida JSON. Codigo 0 si todo limpio, 1 si hay conflictos, 2 si error.
"""
import argparse
import itertools
import json
import subprocess
import sys


def merge_tree(repo, a, b):
    """Simula merge de b en a. Devuelve dict con clean/conflicted_files."""
    r = subprocess.run(
        ["git", "-C", repo, "merge-tree", "--write-tree", "--name-only", a, b],
        capture_output=True, text=True)
    if r.returncode == 0:
        return {"a": a, "b": b, "clean": True, "conflicted_files": []}
    if r.returncode == 1:
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        # Formato: OID del arbol, luego archivos en conflicto, linea vacia,
        # luego mensajes. Con --name-only los archivos van tras el OID.
        files = []
        for ln in lines[1:]:
            if ln.startswith(("CONFLICT", "Auto-merging", "warning")):
                break
            files.append(ln)
        return {"a": a, "b": b, "clean": False, "conflicted_files": files}
    return {"a": a, "b": b, "clean": False, "error": r.stderr.strip()[:300],
            "conflicted_files": []}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--base", default="main")
    p.add_argument("branches", nargs="+")
    a = p.parse_args()
    checks = [merge_tree(a.repo, a.base, br) for br in a.branches]
    checks += [merge_tree(a.repo, x, y)
               for x, y in itertools.combinations(a.branches, 2)]
    conflicts = [c for c in checks if not c["clean"]]
    print(json.dumps({"base": a.base, "branches": a.branches,
                      "checks": checks, "all_clean": not conflicts},
                     ensure_ascii=False, indent=1))
    return 1 if conflicts else 0


if __name__ == "__main__":
    sys.exit(main())
