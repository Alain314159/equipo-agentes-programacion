#!/usr/bin/env python3
"""Busqueda en memoria markdown con SQLite FTS5/BM25 (solo stdlib).

Indexa archivos .md (por bloques, con ruta y linea aproximada) en una
cache SQLite y responde consultas ordenadas por relevancia BM25, con
snippets. Sin servidor, sin modelo, sin coste: determinista y auditable.

Uso:
  memory_search.py "consulta" [rutas...] [--limit N] [--json]
                   [--cache RUTA | --no-cache]

Sin rutas busca en ~/MEMORY.md y ~/memory/topics.
La cache se invalida por archivo (mtime+tamano): solo se reindexa lo
que cambio. Con --no-cache se indexa en memoria en cada ejecucion.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time

DEFAULT_PATHS = ["~/MEMORY.md", "~/memory/topics"]
DEFAULT_CACHE = "~/.cache/equipo-programacion/memory-fts.db"
MAX_BLOCK_CHARS = 4000

SCHEMA = """
CREATE TABLE IF NOT EXISTS files(
  path TEXT PRIMARY KEY, mtime_ns INTEGER NOT NULL,
  size INTEGER NOT NULL, sha TEXT NOT NULL);
CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5(
  content, heading, path UNINDEXED, line UNINDEXED,
  tokenize='unicode61 remove_diacritics 2');
"""


def collect_files(paths):
    """Expande rutas a lista ordenada de archivos .md existentes."""
    found = []
    for raw in paths:
        p = os.path.abspath(os.path.expanduser(raw))
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs.sort()
                for name in sorted(names):
                    if name.endswith(".md"):
                        found.append(os.path.join(root, name))
        elif os.path.isfile(p):
            found.append(p)
        else:
            print(f"aviso: ruta no existe: {raw}", file=sys.stderr)
    return sorted(set(found))


def blocks(text):
    """Parte el markdown en bloques (parrafos/listas) con linea inicial.

    Devuelve (linea, encabezado_vigente, texto). Bloques muy largos se
    parten por lineas para que el snippet y la linea sean utiles.
    """
    out = []
    heading = ""
    buf = []
    start = 1

    def flush():
        if not buf:
            return
        joined = "\n".join(buf).strip()
        if joined:
            # Parte bloques enormes en trozos con su linea aproximada.
            lines = joined.split("\n")
            cur, cur_start = [], start
            size = 0
            for i, ln in enumerate(lines):
                if size + len(ln) > MAX_BLOCK_CHARS and cur:
                    out.append((cur_start, heading, "\n".join(cur)))
                    cur, cur_start, size = [], start + i, 0
                cur.append(ln)
                size += len(ln) + 1
            if cur:
                out.append((cur_start, heading, "\n".join(cur)))
        buf.clear()

    for i, line in enumerate(text.split("\n"), start=1):
        if line.startswith("#"):
            flush()
            heading = line.lstrip("#").strip()
            start = i
            buf.append(line)
        elif not line.strip():
            flush()
            start = i + 1
        else:
            if not buf:
                start = i
            buf.append(line)
    flush()
    return out


def index_files(db, files):
    """Reindexa solo archivos nuevos o cambiados; poda los borrados
    dentro del conjunto pedido. Devuelve (reindexados, bloques)."""
    db.executescript(SCHEMA)
    known = {r[0]: (r[1], r[2], r[3])
             for r in db.execute("SELECT path, mtime_ns, size, sha FROM files")}
    reindexed = 0
    total_blocks = 0
    with db:
        for path in files:
            st = os.stat(path)
            prev = known.get(path)
            if prev and prev[0] == st.st_mtime_ns and prev[1] == st.st_size:
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if prev and prev[2] == sha:
                db.execute("UPDATE files SET mtime_ns=?, size=? WHERE path=?",
                           (st.st_mtime_ns, st.st_size, path))
                continue
            db.execute("DELETE FROM chunks WHERE path=?", (path,))
            rows = [(content, heading, path, line)
                    for line, heading, content in blocks(text)]
            db.executemany(
                "INSERT INTO chunks(content, heading, path, line) "
                "VALUES (?,?,?,?)", rows)
            total_blocks += len(rows)
            db.execute(
                "INSERT INTO files(path, mtime_ns, size, sha) VALUES (?,?,?,?) "
                "ON CONFLICT(path) DO UPDATE SET mtime_ns=excluded.mtime_ns, "
                "size=excluded.size, sha=excluded.sha",
                (path, st.st_mtime_ns, st.st_size, sha))
            reindexed += 1
    return reindexed, total_blocks


def fts_query(raw):
    """Convierte texto libre en consulta FTS5 segura.

    Terminos con prefijo (busca* encuentra buscar/buscando), unidos con
    OR para recall: BM25 ordena, quien coincide con mas terminos y en
    el encabezado sube. Una consulta entre comillas se trata como frase.
    """
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1].replace('"', '""')
        return f'"{inner}"'
    terms = re.findall(r"[\wáéíóúüñÁÉÍÓÚÜÑ]+", raw, flags=re.UNICODE)
    if not terms:
        return None
    # Palabras vacias fuera (salvo que la consulta sea solo eso): con OR
    # un "de" coincidiria en medio corpus y ensuciaria el ranking.
    stop = {"de", "la", "el", "en", "y", "a", "los", "las", "un", "una",
            "con", "por", "para", "que", "del", "se", "su", "al", "lo",
            "the", "of", "and", "in", "to"}
    useful = [t for t in terms if t.lower() not in stop]
    terms = useful or terms
    return " OR ".join(f'"{t}"*' for t in terms)


def search(db, raw_query, files, limit):
    q = fts_query(raw_query)
    if q is None:
        return []
    marks = ",".join("?" * len(files))
    # bm25 con peso extra al encabezado (segunda columna).
    rows = db.execute(
        f"""SELECT path, line, heading, content,
                   snippet(chunks, 0, '[', ']', '…', 24) AS snip,
                   bm25(chunks, 1.0, 3.0) AS score
            FROM chunks
            WHERE chunks MATCH ? AND path IN ({marks})
            ORDER BY score LIMIT ?""",
        (q, *files, limit)).fetchall()
    terms = [t.lower() for t in
             re.findall(r"[\wáéíóúüñÁÉÍÓÚÜÑ]+", raw_query, flags=re.UNICODE)]
    out = []
    for r in rows:
        # Linea exacta dentro del bloque: primera que contiene un termino.
        line = r[1]
        for i, ln in enumerate(r[3].split("\n")):
            low = ln.lower()
            if any(t in low for t in terms):
                line = r[1] + i
                break
        out.append({"path": r[0], "line": line, "heading": r[2],
                    "snippet": " ".join(r[4].split()),
                    "score": round(r[5], 3)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("consulta")
    ap.add_argument("rutas", nargs="*", default=DEFAULT_PATHS)
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--cache", default=DEFAULT_CACHE)
    ap.add_argument("--no-cache", action="store_true",
                    help="indexa en memoria, sin tocar disco")
    a = ap.parse_args(argv)

    t0 = time.perf_counter()
    files = collect_files(a.rutas or DEFAULT_PATHS)
    if not files:
        print("sin archivos .md en las rutas dadas", file=sys.stderr)
        return 2
    if a.no_cache:
        db = sqlite3.connect(":memory:")
    else:
        cache = os.path.abspath(os.path.expanduser(a.cache))
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        db = sqlite3.connect(cache)
    try:
        reindexed, _ = index_files(db, files)
        t_index = time.perf_counter()
        results = search(db, a.consulta, files, a.limit)
        t_search = time.perf_counter()
    finally:
        db.close()

    stats = {"archivos": len(files), "reindexados": reindexed,
             "index_ms": round((t_index - t0) * 1000, 1),
             "search_ms": round((t_search - t_index) * 1000, 1)}
    if a.json:
        print(json.dumps({"resultados": results, "stats": stats},
                         ensure_ascii=False, indent=1))
    else:
        home = os.path.expanduser("~")
        for r in results:
            path = r["path"].replace(home, "~", 1)
            head = f" — {r['heading']}" if r["heading"] else ""
            print(f"{path}:{r['line']}{head}")
            print(f"  {r['snippet']}")
        if not results:
            print("sin resultados")
        print(f"-- {len(results)} resultados, {stats['archivos']} archivos "
              f"({stats['reindexados']} reindexados), "
              f"index {stats['index_ms']} ms, busqueda {stats['search_ms']} ms",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
