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
La cache es desechable: si esta corrupta/incompatible se aparta
(.bad-<ts>) y se reconstruye; si no se puede abrir/escribir se cae
a :memory: con aviso, nunca traceback por la cache. WAL +
busy_timeout para busquedas paralelas; directorio 0700 y archivo
0600 (guarda el corpus en claro). Corpus vacio tambien poda.
Trabajo acotado (como repo_map): MAX_FILES/MAX_ENTRIES/
MAX_TOTAL_BYTES y deadline de indexado; al agotarse la busqueda es
parcial y se declara (aviso + stats), nunca truncamiento silencioso
ni poda de la cache con un conjunto incompleto.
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
import unicodedata

DEFAULT_PATHS = ["~/MEMORY.md", "~/memory/topics"]
DEFAULT_CACHE = "~/.cache/equipo-programacion/memory-fts.db"
MAX_BLOCK_CHARS = 4000
MAX_FILE_BYTES = 8_000_000
MAX_LIMIT = 100
MAX_QUERY_TERMS = 32
SKIP_DIRS = {".git", ".hg", ".svn", "vendor", "node_modules"}
BUSY_TIMEOUT_MS = 30000
MAX_FILES = 10_000
MAX_ENTRIES = 100_000       # entradas de directorio visitadas
MAX_TOTAL_BYTES = 128_000_000
DEADLINE_SECONDS = 120.0    # techo de reloj para collect+index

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


def collect_files(paths, stats=None, deadline=None):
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
    reasons = set()
    total_bytes = [0]
    entries = [0]
    if deadline is None:
        deadline = time.monotonic() + DEADLINE_SECONDS

    def add(path):
        if len(found) >= MAX_FILES:
            reasons.add("max_files")
            return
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
        if total_bytes[0] + st.st_size > MAX_TOTAL_BYTES:
            reasons.add("max_total_bytes")
            return
        total_bytes[0] += st.st_size
        seen_inodes.add(key)
        found.append(path)

    for raw in paths:
        if reasons or time.monotonic() > deadline:
            if time.monotonic() > deadline:
                reasons.add("deadline")
            break
        p = os.path.abspath(os.path.expanduser(raw))
        if os.path.isdir(p):
            root_real = os.path.realpath(p)
            visited_dirs = set()
            stack = [p]
            while stack and not reasons:
                if time.monotonic() > deadline:
                    reasons.add("deadline")
                    break
                current = stack.pop()
                try:
                    cst = os.stat(current)
                except OSError:
                    continue
                dkey = (cst.st_dev, cst.st_ino)
                if dkey in visited_dirs:
                    continue
                visited_dirs.add(dkey)
                subdirs = []
                try:
                    it = os.scandir(current)
                except OSError:
                    continue
                # Perezoso con presupuesto (sorted(scandir) materializaba
                # el directorio entero: 3000 .md sin techo ni aviso).
                # El subconjunto acotado puede no ser el alfabetico; el
                # resultado final si va ordenado y el corte se declara.
                with it:
                    for entry in it:
                        if reasons:
                            break
                        entries[0] += 1
                        if entries[0] > MAX_ENTRIES:
                            reasons.add("max_entries")
                            break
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
    if stats is not None:
        stats.update({"truncated": bool(reasons),
                      "truncation_reasons": sorted(reasons),
                      "entries": entries[0],
                      "total_bytes": total_bytes[0]})
    return sorted(set(found))

def blocks(text):
    """Parte el markdown en bloques (parrafos/listas) con linea inicial.

    Devuelve (linea, encabezado_vigente, texto). Bloques muy largos se
    parten por lineas y una linea unica enorme tambien por caracteres
    (linea constante), para acotar de verdad MAX_BLOCK_CHARS. Un `#`
    dentro de un fence ``` / ~~~ no es encabezado (el cierre exige
    mismo caracter y longitud >= la apertura), y un encabezado
    exige espacio tras los # (o fin de linea), con hasta 3 espacios
    de indentacion.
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
            lines = joined.split("\n")
            cur, cur_start = [], start
            size = 0
            for i, ln in enumerate(lines):
                if len(ln) > MAX_BLOCK_CHARS:
                    if cur:
                        out.append((cur_start, heading, "\n".join(cur)))
                        cur, size = [], 0
                    for j in range(0, len(ln), MAX_BLOCK_CHARS):
                        out.append((start + i, heading,
                                    ln[j:j + MAX_BLOCK_CHARS]))
                    cur_start = start + i + 1
                    continue
                if size + len(ln) > MAX_BLOCK_CHARS and cur:
                    out.append((cur_start, heading, "\n".join(cur)))
                    cur, cur_start, size = [], start + i, 0
                cur.append(ln)
                size += len(ln) + 1
            if cur:
                out.append((cur_start, heading, "\n".join(cur)))
        buf.clear()

    fence = None  # (caracter, longitud) del fence abierto
    for i, line in enumerate(text.split("\n"), start=1):
        m = re.match(r" {0,3}(`{3,}|~{3,})(.*)$", line)
        es_fence = False
        if m:
            marca, resto = m.group(1), m.group(2)
            if fence is None:
                # Apertura: en backticks el info no puede llevar
                # backticks (CommonMark); en ~~~ si.
                if marca[0] == "~" or "`" not in resto:
                    fence = (marca[0], len(marca))
                    es_fence = True
            elif marca[0] == fence[0] and len(marca) >= fence[1] \
                    and not resto.strip():
                # Cierre: mismo caracter y longitud >= apertura
                # (un fence de 4 no se cierra con 3: antes el
                # heading tras el ``` interior salia como real).
                fence = None
                es_fence = True
        if es_fence:
            if not buf:
                start = i
            buf.append(line)
        elif fence is None and re.match(r" {0,3}#{1,6}(\s|$)", line):
            flush()
            heading = line.strip().lstrip("#").strip()
            start = i
            buf.append(line)
        elif not line.strip() and fence is None:
            flush()
            start = i + 1
        else:
            if not buf:
                start = i
            buf.append(line)
    flush()
    return out


_FILES_COLS = {"path", "mtime_ns", "size", "sha",
               "ctime_ns", "ino", "dev"}
_CHUNKS_COLS = {"content", "heading", "path", "line"}


def _schema_state(db):
    """'ok' | 'missing' | 'bad'. Lanza DatabaseError si el archivo
    no es una base SQLite (cache corrupta)."""
    tables = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
    if "files" not in tables and "chunks" not in tables:
        return "missing"
    fcols = {r[1] for r in db.execute("PRAGMA table_info(files)")}
    ccols = {r[1] for r in db.execute("PRAGMA table_info(chunks)")}
    # caches viejas sin ctime/ino/dev se migran, no se descartan
    if {"path", "mtime_ns", "size", "sha"} <= fcols \
            and _CHUNKS_COLS <= ccols:
        return "ok"
    return "bad"


def _ensure_schema(db):
    state = _schema_state(db)
    if state == "ok":
        cols = {r[1] for r in db.execute("PRAGMA table_info(files)")}
        for col in ("ctime_ns", "ino", "dev"):
            if col not in cols:
                db.execute(f"ALTER TABLE files ADD COLUMN {col} INTEGER")
        return  # sin DDL en cada corrida: no pelea por el lock
    if state == "bad":
        # Esquema ajeno/incompatible: la cache es desechable, se
        # reconstruye en vez de tumbar la busqueda para siempre.
        db.execute("DROP TABLE IF EXISTS chunks")
        db.execute("DROP TABLE IF EXISTS files")
    db.executescript(SCHEMA)


def _harden_cache_files(cache):
    """0600 solo sobre archivos regulares. Si la cache pedida era un
    directorio (fallback a memoria), chmod 0600 le quitaba el +x y
    el corpus de dentro dejaba de existir para un usuario no-root
    (rojo CI en GitHub; en local como root no se veia)."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        path = cache + suffix
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                os.chmod(path, 0o600)
        except OSError:
            pass


def _connect_cache(cache):
    """Abre la cache validando; ante corrupcion la aparta y
    reconstruye una vez; ante cualquier fallo de apertura cae a
    :memory: con aviso. Nunca lanza por la cache."""
    if not cache or os.path.isdir(cache):
        print(f"aviso: cache no usable ({cache!r}), se usa memoria",
              file=sys.stderr)
        return sqlite3.connect(":memory:")
    parent = os.path.dirname(cache)
    try:
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)
        # Pre-crear 0600: guarda el corpus completo en claro.
        fd = os.open(cache, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        os.chmod(cache, 0o600)
    except OSError as exc:
        print(f"aviso: no se pudo crear la cache ({exc}), "
              "se usa memoria", file=sys.stderr)
        return sqlite3.connect(":memory:")
    for attempt in (1, 2):
        db = None
        try:
            db = sqlite3.connect(cache, timeout=BUSY_TIMEOUT_MS / 1000)
            db.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT_MS)}")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            row = db.execute("PRAGMA quick_check(1)").fetchone()
            if row and row[0] != "ok":
                raise sqlite3.DatabaseError(f"quick_check: {row[0]}")
            _ensure_schema(db)
            db.commit()
            _harden_cache_files(cache)
            return db
        except (sqlite3.Error, OSError) as exc:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    pass
            if "locked" in str(exc) or "busy" in str(exc):
                # Lock ajeno NO es corrupcion: no apartar la cache
                # de otro proceso; caer a memoria esta corrida.
                print(f"aviso: cache ocupada ({exc}), se usa memoria",
                      file=sys.stderr)
                return sqlite3.connect(":memory:")
            if attempt == 2:
                print(f"aviso: cache no usable ({exc}), se usa memoria",
                      file=sys.stderr)
                return sqlite3.connect(":memory:")
            stamp = time.strftime("%Y%m%d%H%M%S")
            moved = False
            for suffix in ("", "-wal", "-shm", "-journal"):
                try:
                    os.rename(cache + suffix,
                              f"{cache}.bad-{stamp}{suffix}")
                    moved = True
                except OSError:
                    pass
            print(f"aviso: cache corrupta/incompatible ({exc}); "
                  + ("apartada y reconstruida" if moved
                     else "se reconstruye"), file=sys.stderr)
            try:
                fd = os.open(cache, os.O_CREAT | os.O_RDWR, 0o600)
                os.close(fd)
                os.chmod(cache, 0o600)
            except OSError:
                return sqlite3.connect(":memory:")
    return sqlite3.connect(":memory:")


def _read_bounded(path, expected=None, root_reals=None):
    """Bytes si es regular, <= MAX_FILE_BYTES y es EL archivo validado.

    TOCTOU: se compara (dev,ino) del fd abierto con `expected` (el
    stat ya validado por contencion en index_files); si un symlink
    se swapeo entre el chequeo y la apertura, el ino difiere y se
    salta. Ademas, si hay raices, el destino real del fd
    (/proc/self/fd) debe seguir dentro de alguna raiz sin SKIP_DIRS.
    O_NONBLOCK+fstat: un FIFO no cuelga; lectura acotada.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        if expected is not None and (st.st_dev, st.st_ino) != expected:
            return None
        if root_reals:
            try:
                real = os.path.realpath(f"/proc/self/fd/{fd}")
            except OSError:
                real = None
            if real and os.path.exists(real) and not any(
                    _within(real, rr) and not _rel_has_skip(real, rr)
                    for rr in root_reals):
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


def index_files(db, files, roots=None, stats=None, prune=True,
                deadline=None):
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
    deadline_hit = False
    if deadline is None:
        deadline = time.monotonic() + DEADLINE_SECONDS
    with db:
        for path in sorted(known) if prune else []:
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
            if time.monotonic() > deadline:
                deadline_hit = True
                break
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
            data = _read_bounded(
                path, expected=(st.st_dev, st.st_ino),
                root_reals=root_reals if path not in explicit_files
                else None)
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
        stats.update({"pruned": pruned,
                      "deadline_exceeded": deadline_hit})
    return reindexed, total_blocks

def _fold(text):
    """NFKD sin marcas combinantes + casefold (búsqueda->busqueda)."""
    return "".join(c for c in unicodedata.normalize("NFKD", text)
                   if unicodedata.category(c) != "Mn").casefold()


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
    # bm25 con peso extra al encabezado (segunda columna). Con
    # muchos archivos, tabla temporal: IN (?,...) revienta el limite
    # de variables SQL (~999) con corpus grandes.
    if len(files) > 500:
        db.execute("DROP TABLE IF EXISTS temp._wanted_paths")
        db.execute("CREATE TEMP TABLE _wanted_paths(path TEXT PRIMARY KEY)")
        db.executemany("INSERT OR IGNORE INTO _wanted_paths VALUES (?)",
                       [(f,) for f in files])
        rows = db.execute(
            """SELECT path, line, heading, content,
                      snippet(chunks, 0, '[', ']', '…', 24) AS snip,
                      bm25(chunks, 1.0, 3.0) AS score
               FROM chunks
               WHERE chunks MATCH ?
                 AND path IN (SELECT path FROM _wanted_paths)
               ORDER BY score LIMIT ?""",
            (q, limit)).fetchall()
    else:
        marks = ",".join("?" * len(files))
        rows = db.execute(
            f"""SELECT path, line, heading, content,
                       snippet(chunks, 0, '[', ']', '…', 24) AS snip,
                       bm25(chunks, 1.0, 3.0) AS score
                FROM chunks
                WHERE chunks MATCH ? AND path IN ({marks})
                ORDER BY score LIMIT ?""",
            (q, *files, limit)).fetchall()
    terms = [_fold(t) for t in
             re.findall(r"[\wáéíóúüñÁÉÍÓÚÜÑ]+", raw_query, flags=re.UNICODE)]
    out = []
    for r in rows:
        # Linea exacta: primera que contiene un termino, plegando
        # diacriticos en AMBOS lados (FTS usa remove_diacritics: la
        # consulta "busqueda" casa "búsqueda" y la linea debe ser la
        # de "búsqueda", no el inicio del bloque).
        line = r[1]
        for i, ln in enumerate(r[3].split("\n")):
            low = _fold(ln)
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
    rutas = a.rutas or DEFAULT_PATHS
    deadline = time.monotonic() + DEADLINE_SECONDS
    collect_stats = {}
    files = collect_files(rutas, stats=collect_stats, deadline=deadline)
    parcial = collect_stats.get("truncated", False)
    if parcial:
        print("aviso: corpus parcial ("
              + ", ".join(collect_stats["truncation_reasons"])
              + "); resultados incompletos", file=sys.stderr)
    cache = None if a.no_cache else os.path.abspath(
        os.path.expanduser(a.cache)) if a.cache else ""
    if not files:
        # Corpus vacio TAMBIEN poda: si no, el contenido borrado
        # quedaba retenido en la cache para siempre.
        if cache is not None:
            db = _connect_cache(cache)
            try:
                # Con collect parcial el conjunto no es fiable:
                # no podar (borraria cache valida).
                index_files(db, [], roots=rutas,
                            prune=not parcial, deadline=deadline)
            except (sqlite3.Error, OSError) as exc:
                print(f"aviso: no se pudo podar la cache ({exc})",
                      file=sys.stderr)
            finally:
                db.close()
                if cache:
                    _harden_cache_files(cache)
        print("sin archivos .md en las rutas dadas", file=sys.stderr)
        return 2
    db = sqlite3.connect(":memory:") if cache is None \
        else _connect_cache(cache)
    try:
        try:
            idx_stats = {}
            reindexed, _ = index_files(db, files, roots=rutas,
                                       stats=idx_stats,
                                       prune=not parcial,
                                       deadline=deadline)
            t_index = time.perf_counter()
            results = search(db, a.consulta, files, a.limit)
        except (sqlite3.Error, OSError) as exc:
            # Lock persistente u otro fallo de cache tras WAL/busy:
            # reintentar en memoria, nunca traceback por la cache.
            if cache is None:
                raise
            print(f"aviso: fallo de cache ({exc}), se usa memoria",
                  file=sys.stderr)
            db.close()
            db = sqlite3.connect(":memory:")
            idx_stats = {}
            reindexed, _ = index_files(db, files, roots=rutas,
                                       stats=idx_stats,
                                       prune=not parcial,
                                       deadline=deadline)
            t_index = time.perf_counter()
            results = search(db, a.consulta, files, a.limit)
        t_search = time.perf_counter()
    finally:
        db.close()
        if cache:
            _harden_cache_files(cache)

    razones = list(collect_stats.get("truncation_reasons", []))
    if idx_stats.get("deadline_exceeded"):
        razones.append("deadline")
    stats = {"archivos": len(files), "reindexados": reindexed,
             "podados": idx_stats.get("pruned", 0),
             "parcial": bool(razones),
             "truncation_reasons": razones,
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
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Paginar con head no es un error: salida limpia.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        sys.exit(0)
