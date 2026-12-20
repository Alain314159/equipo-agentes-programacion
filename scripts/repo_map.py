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
regulares contenidos en la raiz (sin symlinks, FIFO ni dispositivos),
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
GENERIC_TYPE = r"(?:class|interface|object|enum|struct|trait|protocol|record)\s+([A-Za-z_]\w*)"
PATTERNS = {
    ".py": [r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)", r"^\s*class\s+([A-Za-z_]\w*)"],
    ".kt": [r"\b(?:data\s+|sealed\s+|abstract\s+|open\s+|inner\s+|value\s+)*"
            r"(?:class|interface|object)\s+([A-Za-z_]\w*)",
            r"\benum\s+class\s+([A-Za-z_]\w*)",
            r"\bfun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?([A-Za-z_]\w*)\s*\("],
    ".kts": [r"\bfun\s+([A-Za-z_]\w*)\s*\("],
    ".java": [GENERIC_TYPE, r"^\s*(?:public|private|protected|static|final|abstract|"
                            r"synchronized|\s)+[\w<>\[\].]+\s+([A-Za-z_]\w*)\s*\("],
    ".js": [r"\bclass\s+([A-Za-z_]\w*)", r"\bfunction\s+([A-Za-z_]\w*)",
            r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\("],
    ".ts": [r"\b(?:class|interface|enum|type)\s+([A-Za-z_]\w*)",
            r"\bfunction\s+([A-Za-z_]\w*)",
            r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\("],
    ".go": [r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", r"^type\s+([A-Za-z_]\w*)"],
    ".rs": [r"\b(?:struct|enum|trait)\s+([A-Za-z_]\w*)", r"\bfn\s+([A-Za-z_]\w*)",
            r"\bimpl(?:<[^>]+>)?\s+([A-Za-z_]\w*)"],
    ".rb": [r"^\s*(?:class|module)\s+([A-Za-z_]\w*)", r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*)"],
    ".php": [r"\b(?:class|interface|trait|enum)\s+([A-Za-z_]\w*)",
             r"\bfunction\s+([A-Za-z_]\w*)"],
    ".swift": [r"\b(?:class|struct|enum|protocol|actor)\s+([A-Za-z_]\w*)",
               r"\bfunc\s+([A-Za-z_]\w*)"],
    ".scala": [r"\b(?:class|object|trait)\s+([A-Za-z_]\w*)", r"\bdef\s+([A-Za-z_]\w*)"],
    ".cs": [GENERIC_TYPE, r"\b(?:void|int|string|bool|var|Task|async)\s+([A-Za-z_]\w*)\s*\("],
    ".c": [r"^(?:static\s+|inline\s+)*[\w*]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{"],
    ".cpp": [GENERIC_TYPE, r"^[\w:*&<>\s]+\b([A-Za-z_]\w*)::([A-Za-z_]\w*)\s*\("],
    ".sh": [r"^([A-Za-z_]\w*)\s*\(\)\s*\{"],
}
PATTERNS[".tsx"] = PATTERNS[".ts"]
PATTERNS[".jsx"] = PATTERNS[".js"]
PATTERNS[".mjs"] = PATTERNS[".js"]
PATTERNS[".h"] = PATTERNS[".c"]
PATTERNS[".hpp"] = PATTERNS[".cpp"]
PATTERNS[".cc"] = PATTERNS[".cpp"]
COMPILED = {ext: [re.compile(p, re.M) for p in pats] for ext, pats in PATTERNS.items()}
IDENT = re.compile(r"[A-Za-z_]\w{2,}")
# Nombres demasiado comunes para contar como referencia util.
STOP = {"get", "set", "add", "remove", "value", "name", "type", "data",
        "list", "map", "string", "int", "boolean", "object", "result",
        "error", "state", "item", "items", "index", "size", "count",
        "for", "to", "in", "is", "as", "if", "else", "when", "return",
        "class", "fun", "val", "var", "def", "function", "new", "this"}
_COMMENT_START = re.compile(r"/\*|//|#")


def strip_comments(text):
    """Quita comentarios conservando saltos de linea (lineas estables).

    O(n): los inicios de comentario se localizan con una regex lineal
    en C y cada bloque se salta con find. La antigua /\\*.*?\\*/ era
    cuadratica con un /* sin cerrar repetido (cada intento reescaneaba
    hasta el final). Un bloque sin cerrar se descarta hasta EOF.
    """
    out = []
    pos = 0
    for m in _COMMENT_START.finditer(text):
        if m.start() < pos:
            continue  # dentro de un comentario ya saltado
        out.append(text[pos:m.start()])
        if m.group() == "/*":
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
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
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
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > limit:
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
    aunque el arbol sea hostil; al agotarse, mapa parcial determinista
    (recorrido ordenado) y stats["truncated"]=True si se pide stats.
    """
    root_real = os.path.realpath(root)
    if deadline is None:
        deadline = time.monotonic() + WORK_SECONDS
    files = {}
    total_bytes = 0
    entries = 0
    truncated = False
    # Pila DFS ordenada: (directorio_abs, prefijo_rel, profundidad).
    stack = [(root_real, "", 0)]
    while stack:
        if len(files) >= max_files or total_bytes >= max_total_bytes:
            truncated = True
            break
        dirpath, prefix, depth = stack.pop()
        try:
            with os.scandir(dirpath) as it:
                dentries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs = []
        for entry in dentries:
            entries += 1
            if entries > max_entries or time.monotonic() > deadline:
                truncated = True
                stack.clear()
                break
            name = entry.name
            rel = os.path.join(prefix, name) if prefix else name
            try:
                if entry.is_dir(follow_symlinks=False):
                    if (depth < MAX_DEPTH and name not in SKIP_DIRS
                            and not name.startswith(".")
                            and (include_tests or name not in TEST_DIRS)):
                        subdirs.append((entry.path, rel, depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue  # symlink, FIFO, socket, dispositivo: fuera
            except OSError:
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in COMPILED:
                continue
            if len(files) >= max_files:
                truncated = True
                break
            limit = min(MAX_FILE_BYTES, max_total_bytes - total_bytes)
            if limit <= 0:
                truncated = True
                break
            try:
                if entry.stat(follow_symlinks=False).st_size > limit:
                    # Mayor que el presupuesto restante (pero legible en
                    # otro caso): mapa parcial, se sigue con los demas.
                    if limit < MAX_FILE_BYTES:
                        truncated = True
                    continue
            except OSError:
                continue
            data = _read_regular_contained(entry.path, root_real, limit)
            if data is None:
                continue
            total_bytes += len(data)
            code = strip_comments(data.decode("utf-8", errors="ignore"))
            # Regex de simbolos sobre lineas acotadas (una linea de
            # 1 MB puede hacer backtracking cuadratico en algun patron;
            # los saltos se conservan, las lineas siguen siendo exactas).
            sym_code = "\n".join(ln[:20_000] for ln in code.split("\n"))
            line_starts = [0] + [m.end() for m in re.finditer("\n", sym_code)]
            symbols, seen = [], set()
            for rx in COMPILED[ext]:
                for m in rx.finditer(sym_code):
                    sym = m.group(m.lastindex)
                    if sym in STOP or sym in seen:
                        continue
                    seen.add(sym)
                    symbols.append((sym, bisect.bisect_right(line_starts, m.start())))
                    if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                        break
                if len(symbols) >= MAX_SYMBOLS_PER_FILE:
                    break
            symbols.sort(key=lambda s: s[1])
            idents = set()
            for m in IDENT.finditer(code):
                idents.add(m.group())
                if len(idents) >= MAX_IDENTS_PER_FILE:
                    break
            files[rel] = (symbols, idents)
        # Invertido para que el DFS visite en orden alfabetico.
        stack.extend(reversed(subdirs))
    if stats is not None:
        stats.update({"truncated": truncated, "entries": entries,
                      "bytes_read": total_bytes, "files": len(files)})
    return files

def pagerank(files, damping=0.85, iterations=50, deadline=None):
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
    for rel in sorted(files):
        if edge_count >= MAX_EDGES or (deadline is not None
                                       and time.monotonic() > deadline):
            break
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
                        break
                    edge_count += 1
                edges[rel][dest] = edges[rel].get(dest, 0) + w
    n = len(files)
    if not n:
        return {}
    totals = {src: sum(dests.values()) for src, dests in edges.items()}
    rank = {rel: 1.0 / n for rel in files}
    for _ in range(iterations):
        if deadline is not None and time.monotonic() > deadline:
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
    return rank

def render(root, files, rank, budget, truncated=False):
    ordered = sorted(files, key=lambda r: -rank.get(r, 0))
    header = (f"# Mapa de repo: {os.path.basename(os.path.abspath(root))} "
              f"({len(files)} archivos de codigo, ordenados por importancia)\n")
    lines = [header]
    used = len(header)
    shown = 0
    for rel in ordered:
        symbols = files[rel][0]
        if not symbols:
            continue
        names = ", ".join(f"{name}:{line}" for name, line in symbols[:12])
        if len(symbols) > 12:
            names += f", +{len(symbols) - 12} mas"
        line = f"- `{rel}` — {names}\n"
        if used + len(line) > budget:
            # Intentar una version recortada del ultimo archivo.
            room = budget - used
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
    if truncated:
        tails.append("(mapa parcial: presupuesto de trabajo agotado, "
                     "no se recorrio todo el arbol)\n")
    for tail in tails:
        if used + len(tail) <= budget:
            lines.append(tail)
            used += len(tail)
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
    rank = pagerank(files, deadline=deadline)
    out = render(a.path, files, rank, a.budget,
                 truncated=stats.get("truncated", False))
    # Nombres con bytes no-UTF8 (surrogates) no deben tumbar la salida.
    sys.stdout.buffer.write(out.encode("utf-8", errors="surrogateescape"))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
