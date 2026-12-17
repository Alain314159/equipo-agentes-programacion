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

Limites: timeout por llamada, entrada truncada, reintento unico ante
429/503 (free tier con rate limits).
"""
import argparse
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
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
