#!/usr/bin/env python3
"""CI en local, igual que .github/workflows/test.yml (634/679).

Uso:
  python3 ci_local.py                 # lint + suite entera
  python3 ci_local.py --lint-only     # solo ruff (version fijada)
  python3 ci_local.py --tests-only    # solo suite, con timings
  python3 ci_local.py --shard 0/2     # mitad de la suite (CI)
  python3 ci_local.py --list-shard 0/2

Antes la suite local verde no incluia lint y main se puso rojo en
CI con 7 errores F401/F541/F841 (634): este script corre compileall
+ ruff + unittest, lo mismo que el workflow, y el workflow lo llama
a el (una sola definicion de los pasos). Ruff se usa del PATH si es
la version fijada; si no, se instala en un venv local cacheado
(~/.cache/enjambre-ci-venv), nunca en el Python del sistema.

679: la suite se reparte por archivo entre shards con pesos CPU
medidos (v08) y se imprimen timings por archivo; el smoke de docs
(test_auditoria_docs, bloques README) corre en una sola pata de la
matriz (--docs-python), no en las cuatro.

801: pesos del perfil R4 v08 (los de R3 dejaban shards medidos de
49,6 vs 135,1 s CPU: auditoria_board ya no pesa 137 sino ~25) y
CPU de hijos por rusage con presupuesto por archivo: si un archivo
supera 4x su peso + 30 s, la deriva se nombra y CI sale rojo para
actualizar PESOS, en vez de desequilibrar los shards en silencio.
"""
import argparse
import os
import re
import resource
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
RUFF_VERSION = "0.17.8"
# Pesos por archivo para repartir shards: segundos wall medidos
# en CI (run 50700018617, pata 3.12: docs 19,1 s, restore_serve
# 18,7 s, auditoria_board 16,6 s; 781: los pesos v08 daban 30,1 s
# contra 78,0 s entre shards). El resto pesa PESO_DEFAULT
# (~1-2 s medidos). Recalibrar con los timings de la suite cuando
# un archivo crezca; test_fix4_f12 exige cargas dentro del 25 %.
PESO_DEFAULT = 2
PESO_DEFECTO = PESO_DEFAULT
PESOS = {
    "test_auditoria_docs.py": 19,
    "test_board_restore_serve.py": 19,
    "test_auditoria_board.py": 17,
    "test_fix3_e07_mcp_aux.py": 11,
    "test_auditoria_mcp.py": 8,
    "test_board_mcp.py": 8,
    "test_board.py": 6,
    "test_escaner_bloque_comun.py": 4,
    "test_fix2_d06_pr.py": 4,
    "test_fix4_f08.py": 4,
    # r3 804: sintetica 60k (build ~10 s CPU medido).
    "test_residual_r3.py": 10,
}
# Pesos CPU de hijos (perfil R4 v08, 801) solo para el
# presupuesto anti-deriva: la CPU suma subprocesos y no es el
# wall que equilibra shards (mcp: 34 s CPU, ~8 s wall en CI).
PESOS_CPU = {
    "test_auditoria_mcp.py": 34,
    "test_board_mcp.py": 29,
    "test_auditoria_board.py": 25,
    "test_auditoria_docs.py": 16,
    "test_fix3_e07_mcp_aux.py": 11,
    "test_escaner_bloque_comun.py": 7,
    "test_board_restore_serve.py": 6,
    "test_board.py": 6,
    "test_fix2_d06_pr.py": 6,
    "test_fix4_f08.py": 4,
    "test_residual_r3.py": 11,
}


def peso(name):
    return PESOS.get(name, PESO_DEFECTO)


def presupuesto_cpu(name):
    """Techo CPU por archivo (801): 4x el peso + 30 s de margen
    para runners mas lentos; una regresion de orden de magnitud
    (o pesos caducos como los 137 de R3) lo supera."""
    return PESOS_CPU.get(name, peso(name)) * 4 + 30


def _cpu_hijos():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


DOCS_FILE = "test_auditoria_docs.py"


def test_files():
    tests = os.path.join(ROOT, "tests")
    return sorted(f for f in os.listdir(tests)
                  if f.startswith("test_") and f.endswith(".py"))


def shard_files(index, total):
    """Reparto greedy por peso: archivos pesados primero, cada uno
    al shard con menos peso acumulado. Determinista."""
    shards = [[] for _ in range(total)]
    loads = [0] * total
    for name in sorted(test_files(),
                       key=lambda f: (-peso(f), f)):
        i = min(range(total), key=lambda k: loads[k])
        shards[i].append(name)
        loads[i] += peso(name)
    return sorted(shards[index])


def _ruff_ok(path):
    try:
        out = subprocess.run([path, "--version"], capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    # 781: version exacta, no subcadena: "ruff 0.17.80" y
    # "ruff 10.17.8" contienen "0.17.8" y pasaban como fijada.
    m = re.match(r"ruff (\d+\.\d+\.\d+)(?:\s|$)", out.stdout)
    return out.returncode == 0 and m is not None and \
        m.group(1) == RUFF_VERSION


def find_ruff(no_install=False):
    found = shutil.which("ruff")
    if found and _ruff_ok(found):
        return found
    venv = os.path.join(os.path.expanduser("~"), ".cache",
                        "enjambre-ci-venv")
    ruff = os.path.join(venv, "bin", "ruff")
    if os.path.exists(ruff) and _ruff_ok(ruff):
        return ruff
    if no_install:
        return None
    print(f"instalando ruff=={RUFF_VERSION} en venv local {venv}")
    subprocess.run([sys.executable, "-m", "venv", venv],
                   check=True, timeout=300)
    pip = os.path.join(venv, "bin", "pip")
    subprocess.run([pip, "-q", "install", f"ruff=={RUFF_VERSION}"],
                   check=True, timeout=600)
    return ruff if _ruff_ok(ruff) else None


def run_step(argv, timeout=1800):
    print("+", " ".join(argv), flush=True)
    return subprocess.run(argv, cwd=ROOT, timeout=timeout).returncode


def lint(no_install=False):
    ruff = find_ruff(no_install=no_install)
    if not ruff:
        print(f"ruff=={RUFF_VERSION} no disponible y --no-install; "
              "lint NO ejecutado (CI si lo corre)", file=sys.stderr)
        return 1
    return run_step([ruff, "check", "scripts", "tests", "ci_local.py"])


def tests(shard=None, python_version=None, docs_python=None):
    rc = run_step([sys.executable, "-m", "compileall", "-q",
                   "scripts", "tests"])
    if rc:
        return rc
    files = shard_files(*shard) if shard else test_files()
    if docs_python and python_version and \
            python_version != docs_python and DOCS_FILE in files:
        print(f"smoke docs solo en Python {docs_python}; "
              f"esta pata ({python_version}) lo salta por diseno")
        files = [f for f in files if f != DOCS_FILE]
    timings = []
    failures = []
    for name in files:
        module = "tests." + name[:-3]
        cpu0 = _cpu_hijos()
        wall0 = time.time()
        rc = run_step([sys.executable, "-m", "unittest", module],
                      timeout=1800)
        cpu = _cpu_hijos() - cpu0
        timings.append((name, cpu, time.time() - wall0, rc))
        if rc:
            failures.append(name)
        if cpu > presupuesto_cpu(name):
            print(f"PRESUPUESTO CPU superado: {name} {cpu:.1f}s CPU "
                  f"> {presupuesto_cpu(name)}s (peso {peso(name)}): "
                  "actualiza PESOS con el perfil medido (801)",
                  file=sys.stderr)
            failures.append(name + " (presupuesto CPU)")
    print("\n== timings por archivo (CPU de hijos, rusage; "
          "wall entre parentesis) ==")
    for name, cpu, wall, rc in sorted(timings, key=lambda t: -t[1]):
        print(f"{cpu:8.1f}s CPU ({wall:6.1f}s wall)  "
              f"{'OK ' if rc == 0 else 'FAIL'}  {name}")
    print(f"total CPU hijos {sum(t[1] for t in timings):.1f}s, "
          f"total wall {sum(t[2] for t in timings):.1f}s, "
          f"{len(files)} archivos, fallos: {failures or 'ninguno'}")
    return 1 if failures else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lint-only", action="store_true")
    ap.add_argument("--tests-only", action="store_true")
    ap.add_argument("--no-install", action="store_true",
                    help="no instalar ruff si falta (falla el lint)")
    ap.add_argument("--shard", default=None, help="i/n, p. ej. 0/2")
    ap.add_argument("--list-shard", default=None, help="i/n")
    ap.add_argument("--python-version", default=None)
    ap.add_argument("--docs-python", default=None)
    a = ap.parse_args(argv)

    def parse_shard(text):
        i, n = text.split("/")
        i, n = int(i), int(n)
        if not 0 <= i < n:
            ap.error(f"shard invalido: {text}")
        return i, n

    if a.list_shard:
        print("\n".join(shard_files(*parse_shard(a.list_shard))))
        return 0
    shard = parse_shard(a.shard) if a.shard else None
    rc = 0
    if not a.tests_only:
        rc = lint(no_install=a.no_install) or rc
    if not a.lint_only:
        rc = tests(shard=shard, python_version=a.python_version,
                   docs_python=a.docs_python) or rc
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
