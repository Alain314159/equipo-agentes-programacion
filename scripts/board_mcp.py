#!/usr/bin/env python3
"""Adaptador MCP (stdio, JSON-RPC) de la pizarra del equipo.

Sin dependencias: implementa initialize, ping, tools/list y tools/call
delegando en board.py (mismo directorio) como subproceso.

Uso: board_mcp.py --db <ruta-board.db>
Transporte: mensajes JSON-RPC 2.0 delimitados por salto de linea en
stdin/stdout (transporte stdio de MCP). Los logs van a stderr.
"""
import argparse
import json
import os
import subprocess
import sys

BOARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "board.py")
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "board_publish",
        "description": "Publica un evento en la pizarra (discovery, decision, "
                       "blocker, question, interface-change, test-result, "
                       "delivery, note) y lo entrega al instante a los "
                       "agentes suscritos.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "author": {"type": "string"},
                "type": {"type": "string"},
                "summary": {"type": "string"},
                "severity": {"type": "string",
                             "enum": ["info", "important", "critical"]},
                "confidence": {"type": "string",
                               "enum": ["suspected", "verified"]},
                "detail": {"type": "string"},
                "evidence": {"type": "string"},
                "topics": {"type": "string",
                           "description": "temas separados por comas"},
                "files": {"type": "string",
                          "description": "patrones de archivo, comas"},
                "task": {"type": "string"},
                "to": {"type": "string",
                       "description": "destinatarios, comas"},
                "namespace": {"type": "string"},
                "supersedes": {"type": "integer"},
                "expect_version": {"type": "integer"},
            },
            "required": ["author", "type", "summary"],
        },
    },
    {
        "name": "board_inbox",
        "description": "Avisos sin confirmar de un agente.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent": {"type": "string"},
                "digest": {"type": "boolean"},
            },
            "required": ["agent"],
        },
    },
    {
        "name": "board_context",
        "description": "Paquete de contexto minimo para un agente "
                       "(objetivo, tarea, decisiones, buzon).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent": {"type": "string"},
                "task": {"type": "string"},
                "delta": {"type": "boolean"},
                "namespace": {"type": "string"},
            },
            "required": ["agent"],
        },
    },
    {
        "name": "board_next_actions",
        "description": "Proximas acciones deterministas segun el estado de "
                       "la pizarra (revisiones, caducadas, preguntas, "
                       "bloqueos, acks viejos).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "board_snapshot",
        "description": "Estado completo de la pizarra (tareas, decisiones, "
                       "eventos recientes, reservas).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "json": {"type": "boolean"},
                "full": {"type": "boolean"},
            },
        },
    },
]


def run_board(db, argv):
    r = subprocess.run([sys.executable, BOARD, "--db", db, *argv],
                       capture_output=True, text=True, timeout=60)
    text = (r.stdout or "").strip()
    if r.returncode != 0:
        err = (r.stderr or "").strip() or text or f"exit {r.returncode}"
        return {"content": [{"type": "text", "text": err}], "isError": True}
    return {"content": [{"type": "text", "text": text}], "isError": False}


def opt(argv, args, key, flag):
    v = args.get(key)
    if v is not None and v != "":
        argv += [flag, str(v)]


def call_tool(db, name, args):
    args = args or {}
    if name == "board_publish":
        argv = ["publish", str(args["author"]), str(args["type"]),
                str(args["summary"])]
        for key, flag in [("severity", "--severity"),
                          ("confidence", "--confidence"),
                          ("detail", "--detail"),
                          ("evidence", "--evidence"),
                          ("topics", "--topics"), ("files", "--files"),
                          ("task", "--task"), ("to", "--to"),
                          ("namespace", "--namespace"),
                          ("supersedes", "--supersedes"),
                          ("expect_version", "--expect-version")]:
            opt(argv, args, key, flag)
    elif name == "board_inbox":
        argv = ["inbox", str(args["agent"])]
        if args.get("digest"):
            argv.append("--digest")
    elif name == "board_context":
        argv = ["context", str(args["agent"])]
        opt(argv, args, "task", "--task")
        opt(argv, args, "namespace", "--namespace")
        if args.get("delta"):
            argv.append("--delta")
    elif name == "board_next_actions":
        argv = ["next-actions"]
    elif name == "board_snapshot":
        argv = ["snapshot"]
        if args.get("json"):
            argv.append("--json")
        if args.get("full"):
            argv.append("--full")
    else:
        return None
    return run_board(db, argv)


def handle(db, msg):
    method = msg.get("method", "")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion",
                                          PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "equipo-programacion-board",
                           "version": "1.0.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = call_tool(db, params.get("name", ""),
                           params.get("arguments"))
        if result is None:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602,
                              "message": f"tool desconocida: "
                                         f"{params.get('name')}"}}
    elif method.startswith("notifications/"):
        return None
    else:
        if mid is None:
            return None
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601,
                          "message": f"metodo no soportado: {method}"}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True, help="ruta de board.db")
    a = ap.parse_args()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": str(e)}}
            print(json.dumps(resp, ensure_ascii=False), flush=True)
            continue
        try:
            resp = handle(a.db, msg)
        except Exception as e:  # no tumbar el servidor por una peticion
            resp = {"jsonrpc": "2.0", "id": msg.get("id"),
                    "error": {"code": -32603, "message": str(e)}}
        if resp is not None:
            print(json.dumps(resp, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
