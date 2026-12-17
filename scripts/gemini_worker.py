#!/usr/bin/env python3
"""Trabajador Gemini para el equipo de agentes.

Usa el conector existente (sin claves aqui: la credencial vive en el
conector). Gemini es un segundo par de ojos barato, NO un agente del
equipo: no edita codigo, no cierra tareas, no decide. Toda su salida
se marca como no verificada (suspected) y un agente Muse la comprueba
antes de usarla.

Modos:
  review --diff-file F      segunda opinion de revision sobre un diff
  ask --prompt-file F       pregunta libre con el prompt del archivo
  board-task --db DB --task ID [--agent gemini]
                            lee el contexto de la tarea en la pizarra,
                            pregunta a Gemini y publica un discovery
                            suspected con su respuesta resumida
  project-map --repo RUTA [--out ARCHIVO] [--budget N]
                            primer mapa del proyecto: mapa sintactico
                            (repo_map.py) + arbol + archivos clave ->
                            Gemini devuelve el mapa en markdown

Limites: timeout por llamada, entrada truncada, reintento unico ante
429/503 (free tier con rate limits).
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import time

GEMINI = os.path.expanduser(
    "~/workspace/custom-connectors/custom.gemini/bin/gemini.py")
BOARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "board.py")
MAX_INPUT = 100_000      # caracteres; el contexto de Gemini es grande,
                         # pero no mandamos el repo entero por defecto
MAX_PUBLISH = 1_500      # resumen que entra en la pizarra


def call_gemini(prompt, timeout=120, model=None):
    """Devuelve (texto, segundos). Reintenta una vez ante 429/503."""
    prompt = prompt[:MAX_INPUT]
    cmd = [sys.executable, GEMINI, "-"]
    if model:
        cmd += ["--model", model]
    for attempt in (1, 2):
        start = time.time()
        try:
            r = subprocess.run(cmd, input=prompt, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise SystemExit(f"Gemini: timeout de {timeout}s")
        elapsed = time.time() - start
        if r.returncode == 0:
            return r.stdout.strip(), elapsed
        err = (r.stderr or r.stdout or "").strip()[-300:]
        if attempt == 1 and ("429" in err or "503" in err):
            time.sleep(20)  # free tier: esperar, no martillar
            continue
        raise SystemExit(f"Gemini fallo (rc={r.returncode}): {err}")


def board(db, *args):
    r = subprocess.run([sys.executable, BOARD, "--db", db, *args],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"board.py {args[0]} fallo: {r.stderr}{r.stdout}")
    return r.stdout


def cmd_review(a):
    diff = open(a.diff_file, encoding="utf-8", errors="replace").read()
    prompt = (
        "Eres un revisor de codigo. Revisa este diff y responde SOLO con "
        "hallazgos en este formato, uno por linea:\n"
        "[critico|importante|menor] archivo:linea - problema - por que\n"
        "Si no hay hallazgos, responde exactamente: SIN HALLAZGOS\n"
        "No inventes lineas que no esten en el diff.\n\n" + diff)
    text, secs = call_gemini(prompt, a.timeout, a.model)
    print(json.dumps({"verificado": False, "fuente": "gemini",
                      "segundos": round(secs, 1), "hallazgos": text},
                     ensure_ascii=False, indent=1))


def cmd_ask(a):
    prompt = open(a.prompt_file, encoding="utf-8", errors="replace").read()
    text, secs = call_gemini(prompt, a.timeout, a.model)
    print(json.dumps({"verificado": False, "fuente": "gemini",
                      "segundos": round(secs, 1), "respuesta": text},
                     ensure_ascii=False, indent=1))


def cmd_board_task(a):
    # Asegurar agente gemini en la pizarra (idempotente si ya existe).
    try:
        board(a.db, "agent", a.agent, "--role", "segundo-revisor",
              "--topics", "contrato")
    except SystemExit:
        pass
    context = board(a.db, "context", a.agent, "--task", a.task)
    prompt = (
        "Eres un segundo par de ojos en un equipo de programacion. Lee el "
        "contexto de esta tarea y responde con: 1) riesgos que veas, "
        "2) casos borde no cubiertos, 3) una sugerencia concreta. "
        "Se breve y no inventes datos que no esten en el contexto.\n\n"
        + context)
    text, secs = call_gemini(prompt, a.timeout, a.model)
    summary = ("[Gemini, NO verificado] " + " ".join(text.split()))[:MAX_PUBLISH]
    out = board(a.db, "publish", a.agent, "discovery", summary,
                "--severity", "info", "--confidence", "suspected",
                "--topics", "contrato",
                "--evidence", f"gemini_worker board-task {a.task}")
    print(json.dumps({"verificado": False, "segundos": round(secs, 1),
                      "publicado": json.loads(out),
                      "respuesta_completa": text},
                     ensure_ascii=False, indent=1))


SKIP_DIRS = {".git", ".hg", ".svn", "build", "node_modules", ".gradle",
             "target", "dist", "out", "__pycache__", ".venv", "venv",
             ".idea", ".next", "vendor", ".cxx", "captures"}
KEY_NAMES = {"readme.md", "readme.txt", "readme", "build.gradle",
             "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
             "package.json", "pyproject.toml", "cargo.toml", "go.mod",
             "pom.xml", "androidmanifest.xml", "libs.versions.toml",
             "requirements.txt", "dockerfile", "makefile"}


def repo_tree(root, max_chars=6000, max_depth=3):
    lines = []
    used = 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.startswith("."))
        if depth >= max_depth:
            dirnames[:] = []
        if rel != ".":
            line = "  " * (depth - 1) + os.path.basename(dirpath) + "/"
            lines.append(line)
            used += len(line) + 1
            if used > max_chars:
                break
        if depth < max_depth:
            for fn in sorted(filenames)[:40]:
                line = "  " * depth + fn
                lines.append(line)
                used += len(line) + 1
                if used > max_chars:
                    break
        if used > max_chars:
            lines.append("... (arbol recortado)")
            break
    return "\n".join(lines)[:max_chars]


def key_files(root, max_chars=24000):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS and not d.startswith(".")]
        if depth >= 3:
            dirnames[:] = []
        for fn in filenames:
            if fn.lower() in KEY_NAMES or fn.lower().startswith("readme"):
                found.append(os.path.join(dirpath, fn))
    # Raiz primero, luego por profundidad: lo estructural manda.
    found.sort(key=lambda p: (os.path.relpath(p, root).count(os.sep), p))
    parts, used = [], 0
    per_file = max(1500, max_chars // max(len(found), 1))
    for path in found[:14]:
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        chunk = text[:per_file]
        rel = os.path.relpath(path, root)
        part = f"### `{rel}`\n```\n{chunk}\n```\n"
        if used + len(part) > max_chars:
            break
        parts.append(part)
        used += len(part)
    return "\n".join(parts)


def syntactic_map(root, budget):
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "repo_map.py")
    r = subprocess.run([sys.executable, script, root,
                        "--budget", str(budget)],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise SystemExit(f"repo_map.py fallo: {r.stderr.strip()}")
    return r.stdout


def cmd_project_map(a):
    root = os.path.abspath(os.path.expanduser(a.repo))
    if not os.path.isdir(root):
        raise SystemExit(f"no es un directorio: {root}")
    budget = max(4000, min(a.budget, 60000))
    smap = syntactic_map(root, budget)
    tree = repo_tree(root)
    keys = key_files(root)
    prompt = (
        "Eres el cartografo inicial de un equipo de programacion. Con el "
        "mapa sintactico, el arbol de directorios y los archivos clave de "
        "abajo, escribe el PRIMER MAPA del proyecto en markdown, en "
        "espanol, con estas secciones exactas:\n"
        "# Mapa del proyecto: <nombre>\n"
        "## Que es\n## Modulos y responsabilidades\n"
        "## Puntos de entrada\n## Flujos principales\n"
        "## Donde tocar para cambios tipicos\n## Riesgos y zonas fragiles\n"
        "Cita rutas reales de los datos; no inventes archivos ni "
        "comportamiento que no se deduzca de ellos. Si algo es inferencia, "
        "marcalo con (inferido). Se concreto y breve: es orientacion para "
        "exploradores que luego verificaran contra el codigo.\n\n"
        f"## Arbol de directorios\n```\n{tree}\n```\n\n"
        f"## Archivos clave\n{keys}\n\n"
        f"## Mapa sintactico (simbolos por importancia)\n{smap}")
    text, secs = call_gemini(prompt, a.timeout, a.model)
    fecha = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    doc = (f"> Generado por Gemini, NO verificado — {fecha}. "
           f"Repo: `{root}`. Los exploradores deben verificarlo contra "
           f"el codigo antes de usarlo.\n\n{text}\n")
    if a.out:
        out = os.path.abspath(os.path.expanduser(a.out))
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(doc)
        print(json.dumps({"verificado": False, "fuente": "gemini",
                          "segundos": round(secs, 1), "out": out,
                          "bytes": len(doc.encode("utf-8")),
                          "caracteres": len(doc)},
                         ensure_ascii=False, indent=1))
    else:
        sys.stdout.write(doc)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--model", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("review"); r.add_argument("--diff-file", required=True)
    r.set_defaults(fn=cmd_review)
    k = sub.add_parser("ask"); k.add_argument("--prompt-file", required=True)
    k.set_defaults(fn=cmd_ask)
    b = sub.add_parser("board-task")
    b.add_argument("--db", required=True)
    b.add_argument("--task", required=True)
    b.add_argument("--agent", default="gemini")
    b.set_defaults(fn=cmd_board_task)
    m = sub.add_parser("project-map")
    m.add_argument("--repo", required=True)
    m.add_argument("--out", default=None)
    m.add_argument("--budget", type=int, default=30000,
                   help="presupuesto del mapa sintactico (defecto 30000)")
    m.set_defaults(fn=cmd_project_map)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
