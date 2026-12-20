#!/usr/bin/env python3
"""Busqueda en memoria markdown con SQLite FTS5/BM25 (solo stdlib).

Indexa archivos .md (por bloques, con ruta y linea aproximada) en una
cache SQLite y responde consultas ordenadas por relevancia BM25, con
snippets. Sin servidor, sin modelo, sin coste: determinista y auditable.

Uso:
  memory_search.py "consulta" [rutas...] [--limit N] [--json]
                   [--cache RUTA | --no-cache]

Sin rutas busca en ~/MEMORY.md y ~/memory/topics.
La cache se invalida por archivo (mtime+tamano+ctime+inode; si algo
difiere se verifica el sha256 de los bytes antes de reindexar): una
edicion con el mismo tamano y el mtime restaurado se detecta por el
ctime. Los archivos borrados (o fuera del conjunto pedido dentro de
las raices pedidas) se podan de la cache. Al recorrer directorios se
saltan .git/.hg/.svn/vendor/node_modules (tambien via un alias symlink
a ellos) y los symlinks solo se siguen si su destino queda dentro de
la raiz pedida; solo archivos regulares y de tamano acotado. Un nombre
no codificable en UTF-8 se salta con aviso sin tumbar la busqueda.
--limit se acota a [1, 100].
Con --no-cache se indexa en memoria en cada ejecucion.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time

DEFAULT_PATHS = ["~/MEMORY.md", "~/memory/topics"]
DEFAULT_CACHE = "~/.cache/equipo-programacion/memory-fts.db"
MAX_BLOCK_CHARS = 4000
MAX_FILE_BYTES = 8_000_000
MAX_LIMIT = 100
MAX_QUERY_TERMS = 32
SKIP_DIRS = {".git", ".hg", ".svn", "vendor", "node_modules"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS files(
  path TEXT PRIMARY KEY, mtime_ns INTEGER NOT NULL,
  size INTEGER NOT NULL, sha TEXT NOT NULL,
  ctime_ns INTEGER, ino INTEGER, dev INTEGER);
CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5(
  content, heading, path UNINDEXED, line UNINDEXED,
  tokenize='unicode61 remove_diacritics 2');
"""


def _within(path_real, root_real):
    return os.path.commonpath([path_real, root_real]) == root_real


def _rel_has_skip(path_real, root_real):
    """True si el destino real, relativo a la raiz, atraviesa un
    SKIP_DIRS: un alias symlink a .git/vendor no lo salta por llamarse
    distinto. Si la raiz pedida es ese directorio, el relativo no lo
    contiene y se respeta."""
    if not _within(path_real, root_real):
        return False
    rel = os.path.relpath(path_real, root_real)
    return any(part in SKIP_DIRS for part in rel.split(os.sep))


def _utf8_ok(path):
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _warn_non_utf8(path):
    shown = path.encode("utf-8", "backslashreplace").decode("ascii")
    print(f"aviso: nombre no codificable en UTF-8, se salta: {shown}",
          file=sys.stderr)


def _regular_size_ok(path):
    try:
        st = os.stat(path)  # sigue symlink ya validado como contenido
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if st.st_size > MAX_FILE_BYTES:
        print(f"aviso: archivo demasiado grande, se salta: {path}",
              file=sys.stderr)
        return False
    return True


def collect_files(paths):
    """Expande rutas a lista ordenada de archivos .md existentes.

    Directorios: se saltan SKIP_DIRS (.git, vendor, ...) anidados,
    tambien alcanzados via alias symlink (se mira el destino real
    relativo a la raiz, no solo el nombre de la entrada); un symlink
    (archivo o directorio) solo se sigue si su destino real queda
    dentro de la raiz pedida, y cada directorio real se visita una
    vez (sin ciclos). Solo archivos regulares acotados (un FIFO .md
    no cuelga). Una ruta pedida explicitamente se respeta aunque sea
    un symlink o viva dentro de .git: el usuario la nombro. Un nombre
    no codificable en UTF-8 se salta con aviso: la cache TEXT no puede
    guardarlo y no debe tumbar el resto del corpus. Duplicados por
    (dev, ino) se indexan una sola vez.
    """
    found = []
    seen_inodes = set()

    def add(path):
        try:
            st = os.stat(path)
        except OSError:
            return
        key = (st.st_dev, st.st_ino)
        if key in seen_inodes:
            return
        if not _utf8_ok(path):
            # Sin marcar el inode: un alias con nombre limpio del mismo
            # archivo aun puede indexarlo.
            _warn_non_utf8(path)
            return
        if not _regular_size_ok(path):
            return
        seen_inodes.add(key)
        found.append(path)

    for raw in paths:
        p = os.path.abspath(os.path.expanduser(raw))
        if os.path.isdir(p):
            root_real = os.path.realpath(p)
            visited_dirs = set()
            stack = [p]
            while stack:
                current = stack.pop()
                try:
                    cst = os.stat(current)
                except OSError:
                    continue
                dkey = (cst.st_dev, cst.st_ino)
                if dkey in visited_dirs:
                    continue
                visited_dirs.add(dkey)
                try:
                    with os.scandir(current) as it:
                        entries = sorted(it, key=lambda e: e.name)
                except OSError:
                    continue
                subdirs = []
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=True):
                            real = os.path.realpath(entry.path)
                            if entry.name in SKIP_DIRS \
                                    or _rel_has_skip(real, root_real):
                                # .git/vendor/... anidados: fuera, tambien
                                # via alias symlink a ellos. Si la raiz
                                # pedida es ella misma ese directorio, el
                                # relativo de sus hijos no lo contiene y
                                # se recorren.
                                continue
                            if not _within(real, root_real):
                                continue  # symlink de directorio que escapa
                            subdirs.append(entry.path)
                        elif entry.name.endswith(".md"):
                            real = os.path.realpath(entry.path)
                            if _rel_has_skip(real, root_real):
                                continue  # alias a un archivo en .git/...
                            if entry.is_symlink() \
                                    and not _within(real, root_real):
                                continue  # symlink que escapa la raiz
                            add(entry.path)
                    except OSError:
                        continue
                stack.extend(reversed(subdirs))
        elif os.path.isfile(p):
            add(p)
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


def _ensure_schema(db):
    db.executescript(SCHEMA)
    cols = {r[1] for r in db.execute("PRAGMA table_info(files)")}
    for col in ("ctime_ns", "ino", "dev"):  # caches de versiones viejas
        if col not in cols:
            db.execute(f"ALTER TABLE files ADD COLUMN {col} INTEGER")


def _read_bounded(path):
    """Bytes del archivo si es regular y <= MAX_FILE_BYTES; si no, None.
    O_NONBLOCK+fstat: un FIFO no cuelga; lectura acotada aunque crezca."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        chunks, remaining = [], MAX_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        return data if len(data) <= MAX_FILE_BYTES else None
    except OSError:
        return None
    finally:
        os.close(fd)


def index_files(db, files, roots=None, stats=None):
    """Reindexa solo archivos nuevos o cambiados; poda los borrados.

    Cambio = difiere mtime, tamano, ctime o inode (el ctime no se puede
    restaurar con utime, asi que una edicion del mismo tamano con el
    mtime restaurado se detecta); ante cualquier diferencia se verifica
    el sha256 de los bytes y solo se reindexa si el contenido cambio.
    Poda: entradas cuyo archivo ya no existe, y entradas bajo las
    raices pedidas que ya no estan en el conjunto (borradas, renombradas
    o ahora excluidas); entradas de otros corpus que siguen existiendo
    se conservan. Devuelve (reindexados, bloques).
    """
    _ensure_schema(db)
    known = {r[0]: r[1:] for r in db.execute(
        "SELECT path, mtime_ns, size, sha, ctime_ns, ino, dev FROM files")}
    wanted = set(files)
    root_reals = []
    root_abs = []
    explicit_files = set()
    for raw in roots or []:
        rp = os.path.abspath(os.path.expanduser(raw))
        if os.path.isdir(rp):
            root_reals.append(os.path.realpath(rp))
            root_abs.append(rp)
        else:
            explicit_files.add(rp)
    reindexed = 0
    total_blocks = 0
    pruned = 0
    with db:
        for path in sorted(known):
            if path in wanted:
                continue
            under_root = any(_within(os.path.realpath(path), rr)
                             for rr in root_reals) \
                or any(_within(path, ra) for ra in root_abs) \
                or path in explicit_files
            if under_root or not os.path.lexists(path):
                db.execute("DELETE FROM chunks WHERE path=?", (path,))
                db.execute("DELETE FROM files WHERE path=?", (path,))
                pruned += 1
        for path in files:
            if not _utf8_ok(path):
                # La cache TEXT no guarda surrogates: saltar con aviso
                # en vez de tumbar toda la busqueda con UnicodeEncodeError.
                _warn_non_utf8(path)
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue  # borrado entre collect e index: se podara
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
                continue
            # Contencion y SKIP_DIRS re-verificados al indexar sobre el
            # destino real (symlink cambiado entre collect e index, o
            # alias a .git/vendor, no entra; una raiz pedida que sea
            # ese directorio si lo legitima).
            if root_reals and path not in explicit_files:
                real = os.path.realpath(path)
                if not any(_within(real, rr)
                           and not _rel_has_skip(real, rr)
                           for rr in root_reals):
                    continue
            prev = known.get(path)
            if prev and prev[0] == st.st_mtime_ns and prev[1] == st.st_size \
                    and prev[3] == st.st_ctime_ns and prev[4] == st.st_ino \
                    and prev[5] == st.st_dev:
                continue  # nada cambio: ni leer
            data = _read_bounded(path)
            if data is None:
                continue
            sha = hashlib.sha256(data).hexdigest()
            if prev and prev[2] == sha:
                db.execute(
                    "UPDATE files SET mtime_ns=?, size=?, ctime_ns=?, "
                    "ino=?, dev=? WHERE path=?",
                    (st.st_mtime_ns, st.st_size, st.st_ctime_ns,
                     st.st_ino, st.st_dev, path))
                continue
            text = data.decode("utf-8", errors="replace")
            db.execute("DELETE FROM chunks WHERE path=?", (path,))
            rows = [(content, heading, path, line)
                    for line, heading, content in blocks(text)]
            db.executemany(
                "INSERT INTO chunks(content, heading, path, line) "
                "VALUES (?,?,?,?)", rows)
            total_blocks += len(rows)
            db.execute(
                "INSERT INTO files(path, mtime_ns, size, sha, ctime_ns, "
                "ino, dev) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(path) DO UPDATE SET "
                "mtime_ns=excluded.mtime_ns, size=excluded.size, "
                "sha=excluded.sha, ctime_ns=excluded.ctime_ns, "
                "ino=excluded.ino, dev=excluded.dev",
                (path, st.st_mtime_ns, st.st_size, sha,
                 st.st_ctime_ns, st.st_ino, st.st_dev))
            reindexed += 1
    if stats is not None:
        stats.update({"pruned": pruned})
    return reindexed, total_blocks

def fts_query(raw):
    """Convierte texto libre en consulta FTS5 segura.

    Terminos con prefijo (busca* encuentra buscar/buscando), unidos con
    OR para recall: BM25 ordena, quien coincide con mas terminos y en
    el encabezado sube. Una consulta entre comillas se trata como frase.
    """
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1][:500].replace('"', '""')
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
    terms = (useful or terms)[:MAX_QUERY_TERMS]
    return " OR ".join(f'"{t}"*' for t in terms)


def clamp_limit(limit):
    """Limite siempre acotado: LIMIT -1 en SQLite es ilimitado."""
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 10
    return max(1, min(limit, MAX_LIMIT))


def search(db, raw_query, files, limit):
    # Un path con surrogates no se puede ligar en SQLite; collect/index
    # ya lo saltaron con aviso, aqui solo se evita el crash directo.
    files = [f for f in files if _utf8_ok(f)]
    limit = clamp_limit(limit)
    q = fts_query(raw_query)
    if q is None or not files:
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
    ap.add_argument("--limit", type=int, default=10,
                    help=f"maximo de resultados, acotado a "
                         f"[1, {MAX_LIMIT}]")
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
        idx_stats = {}
        reindexed, _ = index_files(db, files,
                                   roots=a.rutas or DEFAULT_PATHS,
                                   stats=idx_stats)
        t_index = time.perf_counter()
        results = search(db, a.consulta, files, a.limit)
        t_search = time.perf_counter()
    finally:
        db.close()

    stats = {"archivos": len(files), "reindexados": reindexed,
             "podados": idx_stats.get("pruned", 0),
             "limite": clamp_limit(a.limit),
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
