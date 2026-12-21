#!/usr/bin/env python3
"""Dedup sugerido de findings (F3, informe a06): huella
file_canon+symbol+mechanism+identificadores+tokens con stdlib
(Jaccard + TF-IDF), bandas J>=0.30 sugerir y 0.15-0.30 cola de
revision. NUNCA fusiona: solo puntua pares candidatos; la fusion
la decide el coordinador en board.py (dedup/undedup). Sin red, sin
modelos, determinista: la misma entrada da la misma huella.

Medido en a06 sobre 657 findings reales: fusionar por linea
perderia ~83% de pares distintos; J>=0.30 dio 18/19 mismo/parcial.
La linea es bloqueo, nunca criterio.
"""
import ast
import collections
import functools
import math
import os
import re
import unicodedata

BANDA_SUGERIR = 0.30
BANDA_COLA = 0.15
# Cola extra (a06 3.2): ahi vivian 4 de los 8 duplicados declarados.
COLA_IDS_MIN = 2
COLA_J_MIN_CON_IDS = 0.08

MECHANISMS = {"bypass", "falta-validacion", "redos", "toctou",
              "fp-bloquea", "sobra", "falta", "docs", "coste",
              "inyeccion", "secreto", "carrera", "limite",
              "identidad", "perdida", "otro"}

# Derivacion de mechanism por tokens del summary (lista corta y
# versionada; el autor puede fijarlo con meta.mechanism).
_MECHANISM_TOKENS = [
    ("redos", {"redos", "backtracking"}),
    ("toctou", {"toctou"}),
    ("inyeccion", {"inyeccion", "injection", "sqli", "xss"}),
    ("secreto", {"secreto", "secret", "credencial", "token"}),
    ("bypass", {"bypass", "evasion", "evade", "salta", "esquiva"}),
    ("carrera", {"carrera", "race", "concurrencia", "concurrente"}),
    ("coste", {"coste", "costo", "cost", "usage", "precio"}),
    ("docs", {"docs", "documentacion", "readme", "skill"}),
    ("limite", {"cota", "limite", "techo", "cap", "timeout"}),
    ("identidad", {"identidad", "alias", "suplantacion", "auth"}),
    ("perdida", {"perdida", "pierde", "borra", "sobrescribe"}),
    ("falta-validacion",
     {"validacion", "valida", "acepta", "permite", "sin"}),
    ("fp-bloquea", {"falso", "positivo", "bloquea", "rechaza"}),
    ("sobra", {"sobra", "muerto", "duplicado", "redundante"}),
    ("falta", {"falta", "missing", "ausente", "no"}),
]

_STOP = set("""
el la los las un una unos unas de del al a ante bajo cabe con contra
desde durante en entre hacia hasta mediante para por segun sin sobre
tras y e o u ni que es son se su sus lo le les me te nos mi tu este
esta estos estas ese esa eso como mas pero si no ya muy tambien solo
cuando donde quien cual cuales hay ser estar tiene tienen puede pueden
the a an and or of to in on for with without by from at is are be not
no yes if then than this that it its as into over under per via
""".split())

# Etiquetas de severidad/ronda/zona que los agentes anteponen:
# no son causa, fuera de los tokens.
_TAGS = {"alta", "media", "baja", "critica", "importante", "info",
         "critical", "important", "finding", "hallazgo"}
_SYN = {"duplicate": "duplicado", "missing": "falta",
        "without": "sin", "fails": "falla", "fail": "falla",
        "error": "fallo", "bug": "fallo", "check": "comprobacion",
        "fix": "arreglo", "leak": "fuga", "leaks": "fuga"}


def _fold(text):
    t = unicodedata.normalize("NFKD", str(text or ""))
    t = "".join(c for c in t if not unicodedata.combining(c))
    return t.lower()


def _stem(tok):
    for suf in ("ciones", "cion", "mente", "ando", "iendo",
                "ados", "adas", "ado", "ada", "es", "s"):
        if len(tok) > len(suf) + 3 and tok.endswith(suf):
            return tok[:-len(suf)]
    return tok


@functools.lru_cache(maxsize=16384)
def tokens(text):
    """Tokens de causa: sin acentos/stopwords/etiquetas, con
    sinonimos ES/EN minimos y stemming ligero. Los identificadores
    snake_case aportan el entero y sus partes."""
    out = set()
    for raw in re.findall(r"[a-z0-9_]+", _fold(text)):
        if raw.isdigit() or re.fullmatch(r"[rfz]\d+", raw):
            continue
        parts = [raw] + raw.split("_") if "_" in raw else [raw]
        for p in parts:
            p = _SYN.get(p, p)
            if len(p) < 3 or p in _STOP or p in _TAGS or p.isdigit():
                continue
            out.add(_stem(p))
    return frozenset(out)


@functools.lru_cache(maxsize=16384)
def identifiers(text):
    """Identificadores snake_case/CamelCase/con digito del texto
    original (antes de plegar): la senal semantica del summary."""
    out = set()
    for raw in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", str(text or "")):
        if re.fullmatch(r"[A-Za-z]{1,2}\d+", raw):
            continue  # etiquetas de ronda/agente (r2, v05, z31)
        if "_" in raw or re.search(r"[a-z][A-Z]", raw) \
                or re.search(r"[A-Za-z]\d", raw):
            out.add(raw.lower())
    return frozenset(out)


def parse_location(loc):
    """(file, line, end, anchor): anchor = :1 o rango, ancla de
    familia y no linea real (a06 1.1: 91 pares espurios)."""
    t = str(loc or "").strip()
    m = re.match(r"^(.*?)\s*:\s*(\d+)(?:\s*[-:]\s*(\d+))?$", t)
    if m and m.group(1).strip() and "://" not in t:
        line = int(m.group(2))
        end = int(m.group(3)) if m.group(3) else line
        return (_norm_file(m.group(1)), line, end,
                line == 1 or end != line)
    return (_norm_file(t), None, None, True)


def _norm_file(p):
    p = unicodedata.normalize("NFC", str(p or "")).strip()
    p = p.replace("\\", "/").casefold()
    parts = [s for s in p.split("/") if s not in ("", ".")]
    return "/".join(parts)


def file_canon(path, known_files):
    """Canoniza prefijos contra los ficheros conocidos del corpus:
    board.py -> scripts/board.py si el basename es unico; sufijo
    unico tambien. Ambiguo o desconocido: se queda como esta."""
    p = _norm_file(path)
    if not p:
        return p
    base = p.rsplit("/", 1)[-1]
    # Basename pelado (board.py) con un unico conocido con ruta
    # (scripts/board.py): canoniza aunque el pelado tambien este
    # en el corpus (es el mismo fichero escrito corto, a06 1.1).
    if "/" not in p:
        con_ruta = [k for k in known_files
                    if "/" in k and k.rsplit("/", 1)[-1] == base]
        if len(con_ruta) == 1:
            return con_ruta[0]
    if p in known_files:
        return p
    by_base = [k for k in known_files
               if k.rsplit("/", 1)[-1] == base]
    if len(by_base) == 1:
        return by_base[0]
    by_suffix = [k for k in known_files if k.endswith("/" + p)]
    if len(by_suffix) == 1:
        return by_suffix[0]
    return p


_SYMBOL_CACHE = {}


def symbol_at(repo_root, file_canon_, line):
    """Funcion/clase que contiene la linea (AST, solo .py). None
    si no hay repo, no es .py o la linea cae fuera de todo def."""
    if not repo_root or not line or not file_canon_.endswith(".py"):
        return None
    path = os.path.join(repo_root, file_canon_)
    if path not in _SYMBOL_CACHE:
        spans = []
        try:
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    spans.append((node.lineno,
                                  node.end_lineno or node.lineno,
                                  node.name))
        except (OSError, SyntaxError, ValueError):
            spans = []
        _SYMBOL_CACHE[path] = spans
    best = None
    for start, end, name in _SYMBOL_CACHE[path]:
        if start <= line <= end and (best is None
                                     or end - start < best[0]):
            best = (end - start, name)
    return best[1] if best else None


def mechanism_of(summary, meta, toks=None):
    declared = str((meta or {}).get("mechanism") or "").strip().lower()
    if declared in MECHANISMS:
        return declared
    if toks is None:
        toks = tokens(summary)
    for mech, keys in _MECHANISM_TOKENS:
        if toks & keys:
            return mech
    return "otro"


def huella(finding, known_files=(), repo_root=None,
           use_cached=False):
    """Huella v1 de un finding dict {seq,author,summary,meta,
    status,severity}. Serializable (meta._board.dedup).
    use_cached: reutiliza la huella guardada al publicar (aviso
    publish sin retokenizar todo el run en cada proceso CLI; el
    lote dedup-candidates recalcula siempre)."""
    meta = finding.get("meta") or {}
    if not isinstance(meta, dict):
        meta = {}
    if use_cached and not repo_root:
        cached = (meta.get("_board") or {}).get("dedup")
        if isinstance(cached, dict) and cached.get("tokens") \
                is not None and "file_canon" in cached:
            return cached
    file_, line, end, anchor = parse_location(meta.get("location"))
    canon = file_canon(file_, set(known_files))
    summary = finding.get("summary") or ""
    ids = identifiers(summary) | identifiers(meta.get("fix"))
    symbol = meta.get("symbol") or symbol_at(repo_root, canon, line)
    if not symbol and ids:
        # Identificador principal: el primero del summary.
        for raw in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", summary):
            if raw.lower() in ids:
                symbol = raw.lower()
                break
    toks = tokens(summary)
    mech = mechanism_of(summary, meta, toks)
    return {
        "file_canon": canon, "line": line, "end": end,
        "anchor": anchor, "symbol": symbol, "mechanism": mech,
        "ids": sorted(ids), "tokens": sorted(toks),
        "fix_tokens": sorted(tokens(meta.get("fix"))),
        "family": f"{canon}:{symbol or ''}:{mech}",
    }


def jaccard(a, b):
    a, b = set(a), set(b)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _tfidf_vectors(huellas):
    df = collections.Counter()
    for h in huellas:
        df.update(set(h["tokens"]))
    n = max(len(huellas), 1)
    idf = {t: math.log((n + 1) / (c + 1)) + 1.0
           for t, c in df.items()}
    vecs = []
    for h in huellas:
        v = {t: idf[t] for t in set(h["tokens"])}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        vecs.append({t: x / norm for t, x in v.items()})
    return vecs, df


def _cosine(va, vb):
    if len(va) > len(vb):
        va, vb = vb, va
    return sum(x * vb.get(t, 0.0) for t, x in va.items())


def band(j, shared_rare_ids, same_symbol_mech, same_author_line,
         proximity=False, same_line=False):
    """Banda del par o None. Sugerir solo por J>=0.30; la cola
    (0.15-0.30) exige proximidad (mismo file_canon, id raro o
    mismo symbol): sin ella la cola real eran 629 pares de ruido
    entre archivos. Vias extra de a06 con J>=0.08: >=2 ids raros,
    mismo symbol+mechanism, o misma linea no-ancla de otro autor
    (317->206). Mismo autor+misma linea+J bajo son variantes
    deliberadas: ni cola."""
    if j >= BANDA_SUGERIR:
        return "sugerir"
    if j >= BANDA_COLA and proximity:
        return "cola"
    if same_author_line or j < COLA_J_MIN_CON_IDS:
        return None
    if shared_rare_ids >= COLA_IDS_MIN or same_symbol_mech \
            or same_line:
        return "cola"
    return None


def _completeness(finding):
    meta = finding.get("meta") or {}
    return sum(len(str(meta.get(k) or ""))
               for k in ("scenario", "evidence", "fix", "check")) \
        + len(finding.get("summary") or "")


def _canonical_suggestion(fa, fb):
    """Verificado primero, despues el mas completo, despues el
    seq menor. Solo sugerencia: decide el coordinador."""
    def key(f):
        return (f.get("status") == "verified", _completeness(f),
                -(f.get("seq") or 0))
    return (fa if key(fa) >= key(fb) else fb).get("seq")


def candidates(findings, repo_root=None):
    """Pares candidatos en lote. Bloqueo por indice invertido de
    tokens/ids (df acotado) + mismo file_canon cercano + mismo
    symbol; puntuacion Jaccard/TF-IDF. Devuelve lista ordenada
    por score con banda; nunca fusiona nada."""
    findings = [f for f in findings if f.get("seq") is not None]
    known = {parse_location((f.get("meta") or {}).get("location"))[0]
             for f in findings}
    known.discard("")
    hs = [huella(f, known, repo_root) for f in findings]
    vecs, df = _tfidf_vectors(hs)
    id_df = collections.Counter()
    for h in hs:
        id_df.update(set(h["ids"]))
    n = len(findings)
    df_cap = max(20, n // 10)
    index = collections.defaultdict(list)
    for i, h in enumerate(hs):
        for t in set(h["tokens"]):
            if df[t] <= df_cap:
                index[("tok", t)].append(i)
        for ident in h["ids"]:
            index[("id", ident)].append(i)
        if h["symbol"]:
            index[("sym", h["symbol"])].append(i)
        if h["file_canon"]:
            index[("file", h["file_canon"])].append(i)
    pairs = set()
    for members in index.values():
        if len(members) > 400:
            continue
        for x in range(len(members)):
            for y in range(x + 1, len(members)):
                pairs.add((members[x], members[y]))
    out = []
    for i, j in pairs:
        ha, hb = hs[i], hs[j]
        fa, fb = findings[i], findings[j]
        jac = jaccard(ha["tokens"], hb["tokens"])
        shared_ids = sorted(set(ha["ids"]) & set(hb["ids"]))
        same_symbol = bool(ha["symbol"]) and ha["symbol"] == hb["symbol"]
        same_file = bool(ha["file_canon"]) \
            and ha["file_canon"] == hb["file_canon"]
        same_author_line = (
            fa.get("author") and fa.get("author") == fb.get("author")
            and same_file and ha["line"] is not None
            and ha["line"] == hb["line"])
        rare_ids = [i for i in shared_ids if id_df[i] <= 20]
        same_line = (same_file and ha["line"] is not None
                     and ha["line"] == hb["line"]
                     and not ha["anchor"] and not hb["anchor"]
                     and fa.get("author") != fb.get("author"))
        b = band(jac, len(rare_ids),
                 same_symbol and ha["mechanism"] == hb["mechanism"],
                 same_author_line,
                 proximity=same_file or bool(rare_ids)
                 or same_symbol,
                 same_line=same_line)
        if b is None:
            continue
        score = (0.55 * jac + 0.20 * jaccard(ha["ids"], hb["ids"])
                 + 0.15 * jaccard(ha["fix_tokens"], hb["fix_tokens"])
                 + 0.10 * (1.0 if same_symbol else 0.0))
        out.append({
            "a": fa["seq"], "b": fb["seq"], "band": b,
            "jaccard": round(jac, 4),
            "tfidf": round(_cosine(vecs[i], vecs[j]), 4),
            "score": round(score, 4),
            "shared_ids": shared_ids,
            "same_file": same_file, "same_symbol": same_symbol,
            "mechanism": [ha["mechanism"], hb["mechanism"]],
            "family": [ha["family"], hb["family"]],
            "suggested_canonical": _canonical_suggestion(fa, fb),
            "summaries": [fa.get("summary") or "",
                          fb.get("summary") or ""],
        })
    out.sort(key=lambda c: (-c["score"], c["a"], c["b"]))
    return out


def candidates_for(new, existing, repo_root=None):
    """Candidatos de UN finding nuevo contra los existentes (aviso
    al publicar): misma puntuacion/bandas que candidates() sin
    pagar los pares entre existentes."""
    existing = [f for f in existing if f.get("seq") is not None]
    known = {parse_location((f.get("meta") or {}).get("location"))[0]
             for f in existing + [new]}
    known.discard("")
    hs = [huella(f, known, repo_root, use_cached=True)
          for f in existing]
    hn = huella(new, known, repo_root)
    vecs, _df = _tfidf_vectors(hs + [hn])
    id_df = collections.Counter()
    for h in hs + [hn]:
        id_df.update(set(h["ids"]))
    out = []
    for i, (f, h) in enumerate(zip(existing, hs)):
        jac = jaccard(hn["tokens"], h["tokens"])
        shared_ids = sorted(set(hn["ids"]) & set(h["ids"]))
        rare_ids = [x for x in shared_ids if id_df[x] <= 20]
        same_symbol = bool(hn["symbol"]) and hn["symbol"] == h["symbol"]
        same_file = bool(hn["file_canon"]) \
            and hn["file_canon"] == h["file_canon"]
        same_author_line = (
            new.get("author") and new.get("author") == f.get("author")
            and same_file and hn["line"] is not None
            and hn["line"] == h["line"])
        same_line = (same_file and hn["line"] is not None
                     and hn["line"] == h["line"]
                     and not hn["anchor"] and not h["anchor"]
                     and new.get("author") != f.get("author"))
        b = band(jac, len(rare_ids),
                 same_symbol and hn["mechanism"] == h["mechanism"],
                 same_author_line,
                 proximity=same_file or bool(rare_ids)
                 or same_symbol,
                 same_line=same_line)
        if b is None:
            continue
        score = (0.55 * jac + 0.20 * jaccard(hn["ids"], h["ids"])
                 + 0.15 * jaccard(hn["fix_tokens"], h["fix_tokens"])
                 + 0.10 * (1.0 if same_symbol else 0.0))
        out.append({
            "seq": f["seq"], "band": b, "jaccard": round(jac, 4),
            "tfidf": round(_cosine(vecs[-1], vecs[i]), 4),
            "score": round(score, 4), "shared_ids": shared_ids,
            "same_file": same_file, "same_symbol": same_symbol,
        })
    out.sort(key=lambda c: (-c["score"], c["seq"]))
    return out, hn
