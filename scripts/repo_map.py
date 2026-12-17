#!/usr/bin/env python3
"""Mapa de repositorio para agentes exploradores (solo biblioteca estandar).

Recorre archivos de codigo, extrae simbolos (clases/funciones) con regex
por lenguaje, cuenta referencias entre archivos y ordena con un PageRank
simple: un archivo es importante si muchos archivos importantes usan sus
simbolos. Salida markdown con presupuesto de caracteres, para dar contexto
inicial barato (orienta, no prueba: la precision viene de leer el codigo).

Uso: repo_map.py <ruta> [--budget N]
"""
import argparse
import os
import re
import sys
from collections import defaultdict

SKIP_DIRS = {
    ".git", ".hg", ".svn", "build", "node_modules", ".gradle", "target",
    "dist", "out", "__pycache__", ".venv", "venv", ".idea", ".next",
    "vendor", "Pods", "DerivedData", ".cxx", "captures",
}
MAX_FILE_BYTES = 1_000_000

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
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
LINE_COMMENT = re.compile(r"(?m)(?://|#).*$")


def strip_comments(text):
    """Quita comentarios conservando saltos de linea (lineas estables)."""
    text = BLOCK_COMMENT.sub(lambda m: "\n" * m.group().count("\n"), text)
    return LINE_COMMENT.sub("", text)


TEST_DIRS = {"test", "tests", "androidTest", "__tests__", "testdata"}


def collect(root, include_tests=False):
    """Devuelve {ruta_rel: (simbolos[(nombre, linea)], identificadores:set)}."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS
                       and not d.startswith(".")
                       and (include_tests or d not in TEST_DIRS)]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in COMPILED:
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            code = strip_comments(text)
            line_starts = [0] + [m.end() for m in re.finditer("\n", code)]
            import bisect
            symbols = []
            seen = set()
            for rx in COMPILED[ext]:
                for m in rx.finditer(code):
                    name = m.group(m.lastindex)
                    if name in STOP or name in seen:
                        continue
                    seen.add(name)
                    symbols.append((name, bisect.bisect_right(line_starts, m.start())))
            symbols.sort(key=lambda s: s[1])
            rel = os.path.relpath(path, root)
            files[rel] = (symbols, set(IDENT.findall(code)))
    return files


def pagerank(files, damping=0.85, iterations=50):
    """Arista A->B si A usa simbolos definidos en B. Devuelve {ruta: score}."""
    owner = {}
    for rel, (symbols, _) in files.items():
        for name, _ in symbols:
            owner.setdefault(name, set()).add(rel)
    edges = defaultdict(dict)  # origen -> {destino: peso}
    for rel, (_, idents) in files.items():
        for name in idents:
            owners = owner.get(name, ())
            # IDF simple: un simbolo definido en muchos archivos (nombres
            # genericos) aporta poco; uno unico aporta 1.
            w = 1.0 / len(owners) if owners else 0
            for dest in owners:
                if dest != rel:
                    edges[rel][dest] = edges[rel].get(dest, 0) + w
    n = len(files)
    if not n:
        return {}
    rank = {rel: 1.0 / n for rel in files}
    for _ in range(iterations):
        new = {rel: (1 - damping) / n for rel in files}
        dangling = sum(rank[rel] for rel in files if rel not in edges)
        for rel in files:
            new[rel] += damping * dangling / n
        for src, dests in edges.items():
            total = sum(dests.values())
            for dest, w in dests.items():
                new[dest] += damping * rank[src] * w / total
        if max(abs(new[r] - rank[r]) for r in files) < 1e-9:
            rank = new
            break
        rank = new
    return rank


def render(root, files, rank, budget):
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
    if omitted > 0:
        tail = f"({omitted} archivos mas omitidos por presupuesto)\n"
        if used + len(tail) <= budget:
            lines.append(tail)
    return "".join(lines)[:budget]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Mapa de repo para exploradores")
    ap.add_argument("path")
    ap.add_argument("--budget", type=int, default=6000,
                    help="presupuesto maximo de caracteres (defecto 6000)")
    ap.add_argument("--include-tests", action="store_true",
                    help="incluir directorios de tests (excluidos por defecto)")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.path):
        print(f"no es un directorio: {a.path}", file=sys.stderr)
        return 2
    files = collect(a.path, include_tests=a.include_tests)
    rank = pagerank(files)
    sys.stdout.write(render(a.path, files, rank, max(a.budget, 0)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
