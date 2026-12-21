#!/usr/bin/env python3
"""Mapa de repositorio para agentes exploradores (solo biblioteca estandar).

Recorre archivos de codigo, extrae simbolos (clases/funciones) con regex
por lenguaje, cuenta referencias entre archivos y ordena con un PageRank
simple: un archivo es importante si muchos archivos importantes usan sus
simbolos. Salida markdown con presupuesto de caracteres, para dar contexto
inicial barato (orienta, no prueba: la precision viene de leer el codigo).

Uso: repo_map.py <ruta> [--budget N] [--max-files N]
                  [--max-total-bytes N]

Seguridad/presupuesto de trabajo (no solo de salida): solo archivos
regulares contenidos en la raiz (sin symlinks ni hardlinks --un
hardlink dentro puede apuntar fuera y realpath no lo ve (808)--,
FIFO ni dispositivos),
lectura acotada por archivo y en total, numero de archivos/entradas
acotado y PageRank con tope de propietarios por simbolo y de aristas.
Si el presupuesto se agota el mapa es parcial y se avisa en la salida.
"""
import argparse
import bisect
import os
import re
import stat
import sys
import time
from collections import defaultdict

SKIP_DIRS = {
    ".git", ".hg", ".svn", "build", "node_modules", ".gradle", "target",
    "dist", "out", "__pycache__", ".venv", "venv", ".idea", ".next",
    "vendor", "Pods", "DerivedData", ".cxx", "captures",
}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 5_000
MAX_TOTAL_BYTES = 32_000_000
MAX_ENTRIES = 50_000          # entradas de directorio visitadas
MAX_DEPTH = 64
MAX_SYMBOLS_PER_FILE = 1_000
MAX_IDENTS_PER_FILE = 20_000
MAX_OWNERS_PER_SYMBOL = 32    # mas propietarios = nombre generico, se salta
MAX_EDGES = 100_000
WORK_SECONDS = 30.0           # techo de reloj para collect+pagerank

# Extension -> lista de regex con un grupo: el nombre del simbolo.
GENERIC_TYPE = r"(?:class|interface|object|enum|struct|trait|protocol|record)\s+([^\W\d]\w*)"
PATTERNS = {
    ".py": [r"^\s*(?:async\s+)?def\s+([^\W\d]\w*)", r"^\s*class\s+([^\W\d]\w*)"],
    # Modificadores ACOTADOS {0,4}: el * sin cota era superlineal
    # ("data "*3900+"!" tardaba 4,5 s y el deadline no entra en finditer).
    ".kt": [r"\b(?:(?:data|sealed|abstract|open|inner|value)\s+){0,4}"
            r"(?:class|interface|object)\s+([^\W\d]\w*)",
            r"\benum\s+class\s+([^\W\d]\w*)",
            r"\bfun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?([^\W\d]\w*)\s*\("],
    ".kts": [r"\bfun\s+([^\W\d]\w*)\s*\("],
    ".java": [GENERIC_TYPE, r"^\s*(?:(?:public|private|protected|static|final|abstract|"
                            r"synchronized)\s+){0,8}[\w<>\[\].]+\s+([^\W\d]\w*)\s*\("],
    ".js": [r"\bclass\s+([^\W\d]\w*)", r"\bfunction\s+([^\W\d]\w*)",
            r"\b(?:const|let|var)\s+([^\W\d]\w*)\s*=\s*(?:async\s*)?\("],
    ".ts": [r"\b(?:class|interface|enum|type)\s+([^\W\d]\w*)",
            r"\bfunction\s+([^\W\d]\w*)",
            r"\b(?:const|let|var)\s+([^\W\d]\w*)\s*=\s*(?:async\s*)?\("],
    ".go": [r"^func\s+(?:\([^)]*\)\s*)?([^\W\d]\w*)", r"^type\s+([^\W\d]\w*)"],
    ".rs": [r"\b(?:struct|enum|trait)\s+([^\W\d]\w*)", r"\bfn\s+([^\W\d]\w*)",
            r"\bimpl(?:<[^>]+>)?\s+([^\W\d]\w*)"],
    ".rb": [r"^\s*(?:class|module)\s+([^\W\d]\w*)", r"^\s*def\s+(?:self\.)?([^\W\d]\w*)"],
    ".php": [r"\b(?:class|interface|trait|enum)\s+([^\W\d]\w*)",
             r"\bfunction\s+([^\W\d]\w*)"],
    ".swift": [r"\b(?:class|struct|enum|protocol|actor)\s+([^\W\d]\w*)",
               r"\bfunc\s+([^\W\d]\w*)"],
    ".scala": [r"\b(?:class|object|trait)\s+([^\W\d]\w*)", r"\bdef\s+([^\W\d]\w*)"],
    ".cs": [GENERIC_TYPE, r"\b(?:void|int|string|bool|var|Task|async)\s+([^\W\d]\w*)\s*\("],
    ".c": [r"^(?:(?:static|inline)\s+){0,4}[\w*]+\s+([^\W\d]\w*)\s*\([^;]*\)\s*\{"],
    ".cpp": [GENERIC_TYPE, r"^[\w:*&<>\s]+\b([^\W\d]\w*)::([^\W\d]\w*)\s*\("],
    ".sh": [r"^([^\W\d]\w*)\s*\(\)\s*\{"],
}
PATTERNS[".tsx"] = PATTERNS[".ts"]
PATTERNS[".jsx"] = PATTERNS[".js"]
PATTERNS[".mjs"] = PATTERNS[".js"]
PATTERNS[".h"] = PATTERNS[".c"]
PATTERNS[".hpp"] = PATTERNS[".cpp"]
PATTERNS[".cc"] = PATTERNS[".cpp"]
COMPILED = {ext: [re.compile(p, re.M) for p in pats] for ext, pats in PATTERNS.items()}
# Misma definicion Unicode que los simbolos y desde 2 chars
# totales: "Io"/"ñandu" extraibles deben ser referenciables.
IDENT = re.compile(r"[^\W\d]\w+")
# Nombres demasiado comunes para contar como referencia util.
STOP = {"get", "set", "add", "remove", "value", "name", "type", "data",
        "list", "map", "string", "int", "boolean", "object", "result",
        "error", "state", "item", "items", "index", "size", "count",
        "for", "to", "in", "is", "as", "if", "else", "when", "return",
        "class", "fun", "val", "var", "def", "function", "new", "this"}
_HASH_EXTS = {".py", ".rb", ".sh"}
_PHP_EXTS = {".php"}


_SINGLE_STRING_EXTS = {".py", ".rb", ".sh", ".js", ".ts", ".tsx",
                       ".jsx", ".mjs", ".php", ".scala"}
_TOKEN_RES = {
    "hash": re.compile(r"#|'|\""),
    "c": re.compile(r"/\*|//|'|\"|`"),
    "all": re.compile(r"/\*|//|#|'|\"|`"),
}


def _string_end(text, i, ext):
    """Fin (exclusivo) del literal que abre en text[i], o None si la
    comilla no abre string (p. ej. lifetime de Rust 'a, apostrofo).

    Triple comilla solo .py; backtick multilinea (template JS / raw
    Go, sin escapes en .go); comilla simple en familia C es char
    literal corto ('x', '\\n') o no es literal; en .sh la simple no
    tiene escapes. Un string sin cerrar en la linea termina en el
    salto: nunca se traga el resto del archivo."""
    q = text[i]
    n = len(text)
    if ext == ".py" and text.startswith(q * 3, i):
        end = text.find(q * 3, i + 3)
        return n if end == -1 else end + 3
    if q == "'" and ext not in _SINGLE_STRING_EXTS:
        # char literal: 'x' o '\\x' (familia C/Rust/Swift...)
        j = i + 1
        if j < n and text[j] == "\\":
            j += 2
        elif j < n and text[j] not in "\n'":
            j += 1
        else:
            return None
        return j + 1 if j < n and text[j] == "'" else None
    escapes = not (q == "`" and ext == ".go") \
        and not (q == "'" and ext == ".sh")
    j = i + 1
    while j < n:
        c = text[j]
        if escapes and c == "\\":
            j += 2
            continue
        if c == q:
            return j + 1
        if c == "\n" and q != "`":
            return j  # sin cerrar: el string acaba en la linea
        j += 1
    return n


def strip_comments(text, ext=None):
    """Quita comentarios conservando saltos de linea (lineas estables).

    Por familia de lenguaje: .py/.rb/.sh solo `#` (un "/*" o un `//`
    de division en Python NO es comentario y antes borraba codigo
    real hasta EOF); familia C solo `//` y `/* */` (un `#include` no
    es comentario); .php admite ambos. ext=None conserva el modo
    historico (todos) para llamantes sin extension.
    Conoce strings: un marcador dentro de un literal ("https://...",
    x="#") no abre comentario y el codigo tras el literal se conserva
    (antes la clase tras la URL se perdia). El contenido del literal
    se conserva tal cual. O(n): tokens con regex lineal, cierres con
    find. Un bloque sin cerrar se descarta hasta EOF."""
    ext = (ext or "").lower()
    family = ("hash" if ext in _HASH_EXTS else
              "all" if ext in _PHP_EXTS or not ext else "c")
    rx = _TOKEN_RES[family]
    out = []
    pos = 0
    for m in rx.finditer(text):
        if m.start() < pos:
            continue  # dentro de un comentario/string ya saltado
        tok = m.group()
        if tok in ("'", '"', "`"):
            end = _string_end(text, m.start(), ext)
            if end is not None:
                # el literal se copia al volcar el siguiente tramo:
                # basta con saltar su interior en el escaneo
                out.append(text[pos:end])
                pos = end
            continue
        out.append(text[pos:m.start()])
        if tok == "/*":
            end = text.find("*/", m.end())
            if end == -1:
                out.append("\n" * text.count("\n", m.start()))
                pos = len(text)
                break
            out.append("\n" * text.count("\n", m.start(), end + 2))
            pos = end + 2
        else:  # // o # hasta fin de linea (el salto se conserva)
            end = text.find("\n", m.end())
            pos = len(text) if end == -1 else end
    out.append(text[pos:])
    return "".join(out)

TEST_DIRS = {"test", "tests", "androidTest", "__tests__", "testdata"}


def _read_regular_contained(path, root_real, limit):
    """Bytes de `path` si es archivo regular contenido en la raiz.

    Sin symlinks (lstat + O_NOFOLLOW: un enlace, aunque apunte dentro,
    no es un archivo regular; y el que escapa no se lee), sin FIFO ni
    dispositivos (O_NONBLOCK + fstat S_ISREG: abrir un FIFO no cuelga),
    lectura acotada a `limit` bytes aunque el tamano mienta (p. ej.
    /proc o un archivo que crece entre stat y read). None si no vale.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit \
            or st.st_nlink > 1:
        # 808: nlink>1 puede ser un hardlink a fuera de la raiz;
        # no hay forma de saber donde vive el otro enlace.
        return None
    real = os.path.realpath(path)
    if os.path.commonpath([real, root_real]) != root_real:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > limit \
                or fst.st_nlink > 1:
            return None
        chunks, remaining = [], limit + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        return data if len(data) <= limit else None
    except OSError:
        return None
    finally:
        os.close(fd)


def collect(root, include_tests=False, max_files=MAX_FILES,
            max_total_bytes=MAX_TOTAL_BYTES, max_entries=MAX_ENTRIES,
            deadline=None, stats=None):
    """Devuelve {ruta_rel: (simbolos[(nombre, linea)], identificadores:set)}.

    Presupuesto de trabajo real: max_files, max_total_bytes leidos,
    max_entries visitadas y deadline (time.monotonic) acotan el coste
    aunque el arbol sea hostil; scandir se itera perezosamente (nunca
    se materializa un directorio entero antes de contar) y al
    agotarse el mapa es parcial. stats lleva truncated=True y
    truncation_reasons con TODAS las causas (entradas, deadline,
    archivos, bytes, profundidad, archivo grande, simbolos, idents,
    linea recortada): ningun corte es silencioso. Si un directorio
    excede el presupuesto se ordena solo el subconjunto acotado ya
    materializado (no es el alfabeticamente primero: es el precio de
    un presupuesto real) y no se re-encolan sus subdirectorios.
    """
    root_real = os.path.realpath(root)
    if deadline is None:
        deadline = time.monotonic() + WORK_SECONDS
    files = {}
    total_bytes = 0
    entries = 0
    reasons = set()
    stop = False
    stack = [(root_real, "", 0)]
    while stack and not stop:
        if len(files) >= max_files:
            reasons.add("max_files"); break
        if total_bytes >= max_total_bytes:
            reasons.add("max_total_bytes"); break
        if time.monotonic() > deadline:
            reasons.add("deadline"); break
        dirpath, prefix, depth = stack.pop()
        dentries = []
        dir_truncated = False
        try:
            with os.scandir(dirpath) as it:
                for entry in it:  # perezoso: contar ANTES de acumular
                    entries += 1
                    if entries > max_entries:
                        reasons.add("max_entries")
                        dir_truncated = True
                        break
                    if time.monotonic() > deadline:
                        reasons.add("deadline")
                        dir_truncated = True
                        break
                    dentries.append(entry)
        except OSError:
            continue
        dentries.sort(key=lambda e: e.name)
        subdirs = []
        for entry in dentries:
            if stop:
                break
            name = entry.name
            rel = os.path.join(prefix, name) if prefix else name
            try:
                if entry.is_dir(follow_symlinks=False):
                    if name in SKIP_DIRS or name.startswith(".") \
                            or (not include_tests and name in TEST_DIRS):
                        continue
                    if depth >= MAX_DEPTH:
                        reasons.add("max_depth")
                        continue
                    subdirs.append((entry.path, rel, depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in COMPILED:
                continue
            if len(files) >= max_files:
                reasons.add("max_files"); stop = True; break
            limit = min(MAX_FILE_BYTES, max_total_bytes - total_bytes)
            if limit <= 0:
                reasons.add("max_total_bytes"); stop = True; break
            try:
                if entry.stat(follow_symlinks=False).st_size > limit:
                    reasons.add("file_too_large"
                                if limit >= MAX_FILE_BYTES
                                else "max_total_bytes")
                    continue
            except OSError:
                continue
            data = _read_regular_contained(entry.path, root_real, limit)
            if data is None:
                continue
            total_bytes += len(data)
            code = strip_comments(
                data.decode("utf-8-sig", errors="ignore"), ext)
            raw_lines = code.split("\n")
            if any(len(ln) > 20_000 for ln in raw_lines):
                reasons.add("line_truncated")
            sym_code = "\n".join(ln[:20_000] for ln in raw_lines)
            line_starts = [0] + [m.end() for m in re.finditer("\n", sym_code)]
            symbols, seen = [], set()
            for rx in COMPILED[ext]:
                if time.monotonic() > deadline:
                    reasons.add("deadline"); stop = True; break
                for m in rx.finditer(sym_code):
                    sym = m.group(m.lastindex)
                    if sym in STOP or sym in seen:
                        continue
                    seen.add(sym)
                    symbols.append((sym, bisect.bisect_right(
                        line_starts, m.start())))
                    if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                        reasons.add("max_symbols_per_file")
                        break
                if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                    break
            symbols.sort(key=lambda s: s[1])
            idents = set()
            for i, m in enumerate(IDENT.finditer(code)):
                if i % 5000 == 4999 and time.monotonic() > deadline:
                    reasons.add("deadline"); stop = True; break
                idents.add(m.group())
                if len(idents) >= MAX_IDENTS_PER_FILE:
                    reasons.add("max_idents_per_file")
                    break
            files[rel] = (symbols, idents)
        if dir_truncated:
            # Presupuesto agotado en este directorio: no re-encolar
            # subdirs ni seguir con la pila (antes se escaneaba mas).
            break
        stack.extend(reversed(subdirs))
    if stats is not None:
        stats.update({"truncated": bool(reasons), "entries": entries,
                      "bytes_read": total_bytes, "files": len(files),
                      "truncation_reasons": sorted(reasons)})
    return files


def pagerank(files, damping=0.85, iterations=50, deadline=None,
             stats=None):
    """Arista A->B si A usa simbolos definidos en B. Devuelve {ruta: score}.

    Sin explosion de aristas: un simbolo definido en mas de
    MAX_OWNERS_PER_SYMBOL archivos es generico y se salta entero (antes
    un nombre comun en 600 archivos creaba ~360k aristas x50 vueltas),
    y el total de aristas tiene tope MAX_EDGES con recorrido ordenado
    (determinista). Las vueltas paran al converger.
    """
    owner = {}
    for rel in sorted(files):
        for name, _ in files[rel][0]:
            owner.setdefault(name, set()).add(rel)
    owner = {name: dests for name, dests in owner.items()
             if len(dests) <= MAX_OWNERS_PER_SYMBOL}
    edges = defaultdict(dict)  # origen -> {destino: peso}
    edge_count = 0
    pr_reasons = set()
    for rel in sorted(files):
        if edge_count >= MAX_EDGES:
            pr_reasons.add("max_edges"); break
        if deadline is not None and time.monotonic() > deadline:
            pr_reasons.add("deadline"); break
        for name in sorted(files[rel][1]):
            owners = owner.get(name)
            if not owners:
                continue
            # IDF simple: un simbolo definido en muchos archivos aporta
            # poco; uno unico aporta 1.
            w = 1.0 / len(owners)
            for dest in sorted(owners):
                if dest == rel:
                    continue
                if dest not in edges[rel]:
                    if edge_count >= MAX_EDGES:
                        pr_reasons.add("max_edges")
                        break
                    edge_count += 1
                edges[rel][dest] = edges[rel].get(dest, 0) + w
    n = len(files)
    if not n:
        if stats is not None and pr_reasons:
            stats["truncated"] = True
            stats["truncation_reasons"] = sorted(
                set(stats.get("truncation_reasons", [])) | pr_reasons)
        return {}
    totals = {src: sum(dests.values()) for src, dests in edges.items()}
    rank = {rel: 1.0 / n for rel in files}
    for _ in range(iterations):
        if deadline is not None and time.monotonic() > deadline:
            pr_reasons.add("deadline")
            break
        new = {rel: (1 - damping) / n for rel in files}
        dangling = sum(rank[rel] for rel in files if rel not in edges)
        share = damping * dangling / n
        for rel in files:
            new[rel] += share
        for src, dests in edges.items():
            total = totals[src]
            if not total:
                continue
            for dest, w in dests.items():
                new[dest] += damping * rank[src] * w / total
        delta = max(abs(new[r] - rank[r]) for r in files)
        rank = new
        if delta < 1e-9:
            break
    if stats is not None and pr_reasons:
        stats["truncated"] = True
        stats["truncation_reasons"] = sorted(
            set(stats.get("truncation_reasons", [])) | pr_reasons)
    return rank

_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f`]")


def _sanitize(text):
    """Lo que viene del filesystem no puede inyectar lineas falsas
    de mapa ni secuencias ANSI: controles (incl. \n y ESC) y
    backticks se sustituyen."""
    return _UNSAFE.sub("�", str(text))


def render(root, files, rank, budget, truncated=False):
    if budget <= 0:
        return ""
    ordered = sorted(files, key=lambda r: -rank.get(r, 0))
    # "parcial" al PRINCIPIO de la cabecera y espacio del aviso
    # reservado antes de las lineas: el aviso nunca se pierde por
    # presupuesto (antes render(budget=120, truncated=True) lo omitia).
    tail = ("(mapa parcial: presupuesto de trabajo agotado, "
            "no se recorrio todo el arbol)\n") if truncated else ""
    omitted_tail_room = 48
    header = (f"# Mapa {'parcial ' if truncated else ''}de repo: "
              f"{_sanitize(os.path.basename(os.path.abspath(root)))} "
              f"({len(files)} archivos de codigo, ordenados por "
              f"importancia)\n")
    lines = [header]
    used = len(header)
    line_budget = max(used, budget - len(tail) - omitted_tail_room)
    shown = 0
    for rel in ordered:
        symbols = files[rel][0]
        if not symbols:
            continue
        names = ", ".join(f"{_sanitize(name)}:{line}"
                          for name, line in symbols[:12])
        if len(symbols) > 12:
            names += f", +{len(symbols) - 12} mas"
        line = f"- `{_sanitize(rel)}` — {names}\n"
        if used + len(line) > line_budget:
            room = line_budget - used
            if room > 40:
                lines.append(line[:room - 2] + "…\n")
                shown += 1
            break
        lines.append(line)
        used += len(line)
        shown += 1
    omitted = sum(1 for r in ordered if files[r][0]) - shown
    tails = []
    if omitted > 0:
        tails.append(f"({omitted} archivos mas omitidos por presupuesto)\n")
    if tail:
        tails.append(tail)
    for t_ in tails:
        if used + len(t_) <= budget:
            lines.append(t_)
            used += len(t_)
    return "".join(lines)[:budget]


def _positive_int(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("debe ser >= 0")
    return value


def main(argv=None):
    ap = argparse.ArgumentParser(description="Mapa de repo para exploradores")
    ap.add_argument("path")
    ap.add_argument("--budget", type=_positive_int, default=6000,
                    help="presupuesto maximo de caracteres de salida "
                         "(defecto 6000)")
    ap.add_argument("--max-files", type=_positive_int, default=MAX_FILES,
                    help=f"maximo de archivos a leer (defecto {MAX_FILES})")
    ap.add_argument("--max-total-bytes", type=_positive_int,
                    default=MAX_TOTAL_BYTES,
                    help="maximo de bytes totales a leer "
                         f"(defecto {MAX_TOTAL_BYTES})")
    ap.add_argument("--include-tests", action="store_true",
                    help="incluir directorios de tests (excluidos por defecto)")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.path):
        print(f"no es un directorio: {a.path}", file=sys.stderr)
        return 2
    stats = {}
    deadline = time.monotonic() + WORK_SECONDS
    files = collect(a.path, include_tests=a.include_tests,
                    max_files=a.max_files,
                    max_total_bytes=a.max_total_bytes,
                    deadline=deadline, stats=stats)
    rank = pagerank(files, deadline=deadline, stats=stats)
    out = render(a.path, files, rank, a.budget,
                 truncated=stats.get("truncated", False))
    # Nombres con bytes no-UTF8 (surrogates) no deben tumbar la salida.
    sys.stdout.buffer.write(out.encode("utf-8", errors="surrogateescape"))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
