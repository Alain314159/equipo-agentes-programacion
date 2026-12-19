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
  visual-review --image F [--image F2] --prompt-file F
                            revision visual de capturas UI (imagen
                            base64 inline via conector)
  board-task --db DB --task ID [--agent gemini]
                            lee el contexto de la tarea en la pizarra,
                            pregunta a Gemini y publica un discovery
                            suspected con su respuesta resumida
  edge-cases --contract-file F
                            casos borde del contrato con EARS propuesto
  ci-classify --log-file F  clasificacion de fallo CI con linea culpable
  issue-triage --map-file F --issues-file F
                            tipo/modulo/duplicado probable por issue
  project-map --repo RUTA [--out ARCHIVO] [--budget N] [--verify]
                            primer mapa del proyecto: mapa sintactico
                            (repo_map.py) + arbol + archivos clave +
                            puntos de entrada reales -> Gemini devuelve
                            el mapa con [hecho]/[inferencia]; las rutas
                            citadas se verifican contra el repo y con
                            --verify Gemini corrige lo no sustentado

Limites: timeout por llamada, entrada truncada, reintento unico ante
429/503 (free tier con rate limits).

PRIVACIDAD (puerta real, hallazgo #20): TODOS los modos envian codigo
o datos de proyecto a Google, asi que todos exigen --public explicito
(antes o despues del modo). Antes de enviar, el prompt se escanea en
busca de secretos/PII (claves API, tokens, passwords, claves
privadas, emails/telefonos en contexto sensible) y un hallazgo
bloquea sin imprimir el valor. En project-map/-team, si el repo es
GitHub identificable y hay gh, la visibilidad se verifica con
gh repo view: privado bloquea siempre; no verificable bloquea salvo
--allow-unverified explicito. Las imagenes de visual-review no se
pueden escanear: las cubre la atestacion --public, revisalas antes.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

GEMINI = os.path.expanduser(
    "~/workspace/custom-connectors/custom.gemini/bin/gemini.py")
GEMINI2 = os.path.expanduser(
    "~/workspace/custom-connectors/custom.gemini2/bin/gemini.py")
BOARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "board.py")
MAX_INPUT = 100_000      # caracteres; el contexto de Gemini es grande,
                         # pero no mandamos el repo entero por defecto
MAX_PUBLISH = 1_500      # resumen que entra en la pizarra

# --- Puerta de privacidad (hallazgos #20/#28) -------------------------
# El material sale a un tercero (Google/Z.ai). Reglas: --public
# explicito, escaneo de secretos/PII ANTES de enviar y, si el repo
# GitHub es identificable y hay gh, verificacion real de visibilidad
# (la atestacion --public sola no basta cuando se puede comprobar).
# Los hallazgos del escaneo NUNCA incluyen el valor: solo tipo/linea.


class PrivacyBlocked(Exception):
    """Bloqueo de privacidad: nada salio a ningun modelo."""


_SECRET_PATTERNS = [
    ("clave-privada", re.compile(
        r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----.*?"
        r"-----END (?:[A-Z ]+ )?PRIVATE KEY-----", re.S)),
    ("clave-privada", re.compile(
        r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("token-github", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("token-gitlab", re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}\b")),
    ("clave-api", re.compile(
        r"\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}\b")),
    ("clave-api-google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("clave-aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("token-slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{5,}\b")),
    ("bearer", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})")),
    ("autorizacion", re.compile(
        r"(?i)\bauthorization\s*:\s*(?:bearer|token|basic)\s+"
        r"([A-Za-z0-9._~+/=-]{12,})")),
    ("credencial-url", re.compile(
        r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:([^\s/@]{3,})@")),
]
_ASSIGN_RE = re.compile(
    r"(?i)\b[\w-]*(api[_-]?key|apikey|api[_-]?secret|"
    r"client[_-]?secret|secret[_-]?key|secret|access[_-]?key|"
    r"access[_-]?token|auth[_-]?token|refresh[_-]?token|token|"
    r"password|passwd|pwd|contrasena|private[_-]?key)"
    r"\b[\"']?\s*[:=]\s*"
    r"(?:\"([^\"]{6,})\"|'([^']{6,})'|([A-Za-z0-9._~+/=-]{12,}))")
_PLACEHOLDER = ("example", "placeholder", "changeme", "your-", "your_",
                "xxxx", "fake", "dummy", "sample", "redacted",
                "insert", "replace", "${", "{{", "<", "***", "todo",
                "bearer")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<![\w.])\+?\d(?:[\s().-]*\d){8,14}(?![\w.])")
_PERSON_WORDS = ("cliente", "customer", "usuario", "user", "paciente",
                 "patient", "alumno", "dni", "pasaporte", "passport",
                 "credencial", "contrase", "password", "privad",
                 "personal")
_PHONE_LABELS = ("telefono", "teléfono", "phone", "movil", "móvil",
                 "celular", "whatsapp")


def _is_placeholder(value):
    low = value.lower()
    return (any(p in low for p in _PLACEHOLDER)
            or len(set(value)) <= 2)


def _scan_spans(text):
    """[(inicio, fin, tipo, linea)] sin solapes; nunca el valor."""
    spans = []
    for kind, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            # Bearer/credencial-url: el secreto es el grupo 1.
            start, end = m.span(1) if m.groups() else m.span()
            spans.append((start, end, kind))
    for m in _ASSIGN_RE.finditer(text):
        value = next(g for g in m.groups()[1:] if g is not None)
        if _is_placeholder(value):
            continue
        if m.group(4) is not None and not (
                any(c.isdigit() for c in value)
                and any(c.isalpha() for c in value)):
            continue  # identificador de codigo, no literal secreto
        start, end = m.span(m.lastindex)
        spans.append((start, end, "secreto-asignado"))
    for lineno, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        offset = None  # se calcula solo si hay PII en la linea
        person = any(w in low for w in _PERSON_WORDS)
        if person:
            for m in _EMAIL_RE.finditer(line):
                if "@example." in m.group(0) or \
                        m.group(0).endswith(("@example.com",
                                              "@test.com")):
                    continue
                if offset is None:
                    offset = sum(len(x) + 1
                                 for x in text.splitlines()[:lineno - 1])
                spans.append((offset + m.start(), offset + m.end(),
                              "email-sensible"))
        if person or any(w in low for w in _PHONE_LABELS):
            for m in _PHONE_RE.finditer(line):
                digits = sum(c.isdigit() for c in m.group(0))
                if not 9 <= digits <= 15:
                    continue
                if offset is None:
                    offset = sum(len(x) + 1
                                 for x in text.splitlines()[:lineno - 1])
                spans.append((offset + m.start(), offset + m.end(),
                              "telefono-sensible"))
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    kept, last_end = [], -1
    for start, end, kind in spans:
        if start < last_end:
            continue
        line = text.count("\n", 0, start) + 1
        kept.append((start, end, kind, line))
        last_end = end
    return kept


def scan_secrets(text):
    """[{'tipo','linea'}] de posibles secretos/PII. Sin valores."""
    return [{"tipo": kind, "linea": line}
            for _s, _e, kind, line in _scan_spans(text or "")]


def redact_secrets(text):
    """(texto redactado, hallazgos). El secreto no sale ni se imprime."""
    spans = _scan_spans(text or "")
    out, prev = [], 0
    for start, end, kind, _line in spans:
        out.append(text[prev:start])
        out.append(f"[REDACTADO:{kind}]")
        prev = end
    out.append(text[prev:])
    findings = [{"tipo": k, "linea": ln} for _s, _e, k, ln in spans]
    return "".join(out), findings


def _privacy_message(findings, origen):
    detalle = ", ".join(f"{f['tipo']} (linea {f['linea']})"
                        for f in findings[:10])
    extra = (f" y {len(findings) - 10} mas"
             if len(findings) > 10 else "")
    return (f"privacidad: bloqueado antes de enviar ({origen}): "
            f"{len(findings)} posible(s) secreto/PII: {detalle}{extra}. "
            "Retira o redacta el valor y reintenta; el valor no se "
            "imprime ni ha salido a ningun modelo.")


_GITHUB_REMOTE_RE = re.compile(
    r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def parse_github_remote(url):
    """'owner/repo' si la URL remota es de GitHub; si no, None."""
    m = _GITHUB_REMOTE_RE.search((url or "").strip())
    if not m:
        return None
    return f"{m.group(1)}/{m.group(2)}"


def _git_remote_urls(repo):
    try:
        r = subprocess.run(["git", "-C", repo, "remote"],
                           capture_output=True, text=True, timeout=30)
        names = r.stdout.split()
    except (OSError, subprocess.TimeoutExpired):
        return []
    names.sort(key=lambda n: n != "origin")  # origin primero
    urls = []
    for name in names:
        try:
            r = subprocess.run(["git", "-C", repo, "remote", "get-url",
                                name], capture_output=True, text=True,
                               timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and r.stdout.strip():
            urls.append(r.stdout.strip())
    return urls


def verify_visibility(repo, allow_unverified=False, runner=None,
                      which=None, remotes=None):
    """Verifica que el repo sea publico cuando se puede comprobar.

    - GitHub identificable + gh + PUBLICO: verificado.
    - PRIVADO/INTERNO segun gh: bloquea siempre; --allow-unverified
      NO lo autoriza (solo cubre lo no verificable).
    - GitHub identificable + gh pero la comprobacion falla: bloquea
      salvo --allow-unverified explicito.
    - Sin remoto GitHub o sin gh: no se puede comprobar; manda la
      atestacion --public y el estado lo dice (no finge verificado).
    Devuelve dict de estado o lanza PrivacyBlocked. Nada ha salido
    a ningun modelo cuando bloquea.
    """
    runner = runner or subprocess.run
    which = which or shutil.which
    urls = remotes if remotes is not None else _git_remote_urls(repo)
    slug = next((s for s in map(parse_github_remote, urls) if s), None)
    if not slug:
        return {"estado": "atestada-sin-verificar", "repo_github": None,
                "detalle": "sin remoto GitHub identificable; manda la "
                           "atestacion --public"}
    if not which("gh"):
        return {"estado": "atestada-sin-verificar", "repo_github": slug,
                "detalle": "gh no disponible; manda la atestacion "
                           "--public"}
    data = None
    try:
        r = runner(["gh", "repo", "view", slug, "--json",
                    "visibility,isPrivate"], capture_output=True,
                   text=True, timeout=30)
        if r.returncode == 0:
            data = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        data = None
    if isinstance(data, dict) and data.get("visibility"):
        vis = str(data["visibility"]).upper()
        if vis == "PUBLIC" and not data.get("isPrivate"):
            return {"estado": "verificada-publica", "repo_github": slug,
                    "detalle": "gh repo view: PUBLIC"}
        raise PrivacyBlocked(
            f"privacidad: {slug} es {vis} segun gh repo view; "
            "bloqueado aunque se pase --public o --allow-unverified. "
            "Nada ha salido a ningun modelo.")
    if allow_unverified:
        return {"estado": "permitida-sin-verificar",
                "repo_github": slug,
                "detalle": "gh no pudo verificar la visibilidad y se "
                           "paso --allow-unverified explicito"}
    raise PrivacyBlocked(
        f"privacidad: no se pudo verificar la visibilidad de {slug} "
        "con gh repo view; bloqueado. Reintenta con gh funcionando o "
        "pasa --allow-unverified explicito si aceptas enviar sin "
        "verificar. Nada ha salido a ningun modelo.")


def require_public(public, mode=""):
    """Sin --public explicito no sale nada, en ningun modo."""
    if not public:
        raise PrivacyBlocked(
            "privacidad: falta --public explicito"
            + (f" para el modo {mode}" if mode else "")
            + "; el material saldria a Google. Solo codigo/datos de "
              "proyectos publicos. Nada ha salido.")



def call_gemini(prompt, timeout=120, model=None, images=None,
                connector=None, public=False):
    """Devuelve (texto, segundos). Reintenta una vez ante 429/503.

    connector="gemini2" usa la segunda clave si el conector existe;
    tambien via env GEMINI_WORKER_CONNECTOR. Alternar claves reparte
    la cuota gratuita entre proyectos.
    """
    # Puerta de privacidad en el unico punto de salida: ningun modo
    # (presente o futuro) puede saltarsela llamando aqui directamente.
    require_public(public)
    findings = scan_secrets(prompt)
    if findings:
        raise PrivacyBlocked(_privacy_message(findings, "prompt"))
    prompt = prompt[:MAX_INPUT]
    connector = connector or os.environ.get("GEMINI_WORKER_CONNECTOR")
    script = GEMINI2 if connector == "gemini2" and \
        os.path.exists(GEMINI2) else GEMINI
    cmd = [sys.executable, script, "-"]
    if model:
        cmd += ["--model", model]
    for img in images or []:
        cmd += ["--image", os.path.expanduser(img)]
    for attempt in (1, 2, 3):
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
        if script == GEMINI2:
            # Segunda clave invalida o sin cuota: caer a la primera.
            script = GEMINI
            cmd[1] = script
            continue
        if attempt < 3 and ("429" in err or "503" in err):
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
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
    print(json.dumps({"verificado": False, "fuente": "gemini",
                      "segundos": round(secs, 1), "hallazgos": text},
                     ensure_ascii=False, indent=1))


def cmd_ask(a):
    prompt = open(a.prompt_file, encoding="utf-8", errors="replace").read()
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
    print(json.dumps({"verificado": False, "fuente": "gemini",
                      "segundos": round(secs, 1), "respuesta": text},
                     ensure_ascii=False, indent=1))


def cmd_visual_review(a):
    extra = ""
    if a.prompt_file:
        extra = open(a.prompt_file, encoding="utf-8",
                     errors="replace").read()
    prompt = (
        "Eres un revisor visual de interfaces. Mira la captura y "
        "responde SOLO con hallazgos, uno por linea, formato:\n"
        "[critico|importante|menor] zona - problema - por que\n"
        "Busca: texto cortado o solapado, contraste bajo, elementos "
        "desalineados, iconos erroneos, estados vacios sin explicar. "
        "Si no hay hallazgos, responde exactamente: SIN HALLAZGOS\n"
        "No inventes elementos que no se vean.\n\n" + extra)
    text, secs = call_gemini(prompt, a.timeout, a.model, images=a.image,
                        public=a.public)
    print(json.dumps({"verificado": False, "fuente": "gemini",
                      "segundos": round(secs, 1), "imagenes": a.image,
                      "hallazgos": text}, ensure_ascii=False, indent=1))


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
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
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


ENTRY_NAMES = {"main.py", "__main__.py", "main.kt", "main.java", "main.go",
               "main.rs", "main.c", "main.cpp", "index.js", "index.ts",
               "index.html", "app.py", "app.js", "app.ts", "manage.py",
               "wsgi.py", "asgi.py", "server.js", "server.py"}


def repo_index(root):
    """(rutas relativas, {basename: [rutas]}) sin dirs de build."""
    rels, by_base = set(), {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            rels.add(rel)
            by_base.setdefault(fn, []).append(rel)
    return rels, by_base


def detect_entry_points(root, rels, by_base):
    """Puntos de entrada reales, como hechos para el prompt."""
    facts = []
    # Android: activity con MAIN/LAUNCHER en cada AndroidManifest.xml
    for rel in sorted(r for r in rels
                      if os.path.basename(r) == "AndroidManifest.xml"):
        try:
            xml = open(os.path.join(root, rel), encoding="utf-8",
                       errors="replace").read()
        except OSError:
            continue
        pkg = re.search(r'package="([\w.]+)"', xml)
        for m in re.finditer(
                r"<activity[^>]*android:name=\"([^\"]+)\"[^>]*>(.*?)"
                r"</activity>", xml, re.S):
            name, body = m.group(1), m.group(2)
            if "android.intent.action.MAIN" not in body:
                continue
            simple = name.rsplit(".", 1)[-1]
            files = by_base.get(simple + ".kt") or by_base.get(simple + ".java")
            where = f" -> `{files[0]}`" if files else ""
            facts.append(f"Android activity principal (MAIN/LAUNCHER) "
                         f"`{name}` declarada en `{rel}`{where}")
    # package.json: main/bin
    if "package.json" in rels:
        try:
            pkg = json.load(open(os.path.join(root, "package.json"),
                                 encoding="utf-8", errors="replace"))
            for key in ("main", "bin"):
                val = pkg.get(key)
                if isinstance(val, str):
                    facts.append(f"package.json \"{key}\": `{val}`")
                elif isinstance(val, dict):
                    for k, v in val.items():
                        facts.append(f"package.json bin {k}: `{v}`")
        except (OSError, ValueError):
            pass
    # Archivos main/index/app convencionales (poco profundos primero)
    cands = sorted((r for r in rels
                    if os.path.basename(r).lower() in ENTRY_NAMES),
                   key=lambda r: (r.count(os.sep), r))
    for rel in cands[:8]:
        facts.append(f"Archivo de entrada convencional: `{rel}`")
    return facts


PATH_EXT = (r"kt|java|py|js|ts|tsx|jsx|go|rs|c|cpp|h|xml|json|toml|"
            r"gradle|kts|md|txt|html|css|sh|yml|yaml")


def extract_cited_paths(text):
    """Rutas/archivos citados: entre backticks o con / y extension."""
    found = []
    for raw in re.findall(r"`([^`\n]+)`", text):
        found.append(raw.strip())
    for raw in re.findall(
            r"(?<![\w/.-])((?:[\w.-]+/)+[\w.-]+\.(?:" + PATH_EXT + r"))"
            r"(?![\w/.-])", text):
        found.append(raw)
    out = []
    for c in found:
        c = c.strip().strip(".,;:()[]<>\"\'")
        c = re.sub(r":\d+(-\d+)?$", "", c)      # quita :linea
        if not c or " " in c or c.startswith(("http", "#", "@")):
            continue
        if "/" not in c and not re.search(r"\.(" + PATH_EXT + r")$", c):
            continue
        if c not in out:
            out.append(c)
    return out


def verify_cited(text, root, rels, by_base):
    ok, only_base, missing = [], [], []
    for c in extract_cited_paths(text):
        if c == root or c.startswith(root + "/"):
            continue  # la cabecera cita el propio repo
        rel = c.lstrip("./")
        if rel in rels or os.path.exists(os.path.join(root, rel)) or \
                any(r.startswith(rel.rstrip("/") + "/") or
                    ("/" + rel.rstrip("/") + "/") in r for r in rels):
            ok.append(c)  # archivo o directorio (aunque sea parcial)
        elif "/" not in c and c in by_base:
            only_base.append(f"{c} (existe como {by_base[c][0]})")
        elif os.path.basename(rel) in by_base and "/" in rel:
            # ruta parcial: algun archivo real termina en ella
            suffix = "/" + rel
            hits = [r for r in rels if r.endswith(suffix)]
            if hits:
                ok.append(c)
            else:
                missing.append(c)
        else:
            missing.append(c)
    return ok, only_base, missing


def verification_section(ok, only_base, missing):
    lines = ["", "## Verificacion automatica de rutas citadas", "",
             f"Citadas y existentes: {len(ok)}; existentes solo por "
             f"nombre: {len(only_base)}; NO encontradas: {len(missing)}."]
    if missing:
        lines.append("")
        lines.append("No encontradas (tratar como error del mapa hasta "
                     "comprobarlas):")
        lines += [f"- `{m}`" for m in missing]
    if only_base:
        lines.append("")
        lines.append("Solo por nombre (ruta no citada completa):")
        lines += [f"- `{m}`" for m in only_base]
    return "\n".join(lines) + "\n"


def cmd_project_map(a):
    root = os.path.abspath(os.path.expanduser(a.repo))
    if not os.path.isdir(root):
        raise SystemExit(f"no es un directorio: {root}")
    visibilidad = verify_visibility(root, a.allow_unverified)
    if visibilidad["estado"] != "verificada-publica":
        print(f"aviso privacidad: visibilidad {visibilidad['estado']} "
              f"({visibilidad['detalle']})", file=sys.stderr)
    budget = max(4000, min(a.budget, 60000))
    smap = syntactic_map(root, budget)
    tree = repo_tree(root)
    keys = key_files(root)
    rels, by_base = repo_index(root)
    entries = detect_entry_points(root, rels, by_base)
    entries_txt = "\n".join(f"- [hecho] {e}" for e in entries) or \
        "- (ninguno detectado automaticamente)"
    # Inventario cerrado: solo rutas que aparecen en el material y
    # existen en el repo. Gemini no puede citar fuera de esta lista.
    inventory = []
    for c in extract_cited_paths(entries_txt + "\n" + keys + "\n" + smap):
        rel = c.lstrip("./")
        if rel in rels and rel not in inventory:
            inventory.append(rel)
    inventory_txt = "\n".join(f"- `{r}`" for r in inventory[:400])
    prompt = (
        "Eres el cartografo inicial de un equipo de programacion. "
        "Proceso interno SILENCIOSO y breve: no lo escribas, no ""deliberes en la salida; entrega solo el mapa final. Sigue ""este proceso en orden antes de escribir:\n"
                "FASE 1 INVENTARIO: tu universo es el INVENTARIO CERRADO de "
        "abajo. PROHIBIDO citar cualquier ruta o archivo que no este "
        "en ese inventario, aunque creas que existe. Si algo no esta "
        "en el material, escribe [no consta], no lo supongas.\n"
        "FASE 2 BORRADOR CON EVIDENCIA: cada afirmacion del mapa es "
        "un punto de lista con este formato exacto: "
        "'- [hecho] afirmacion — evidencia: `ruta/del/inventario`' o "
        "'- [inferencia] afirmacion — evidencia: ninguna directa'. "
        "Sin ruta del inventario no puede ser [hecho].\n"
        "FASE 3 AUTOAUDITORIA: relee tu borrador punto por punto. "
        "Toda afirmacion [hecho] sin evidencia del inventario: "
        "borrala o bajala a [inferencia]. Toda ruta fuera del "
        "inventario: borrala. Los riesgos son [inferencia] salvo "
        "evidencia citada. Anota en la seccion Autoauditoria cuantas "
        "afirmaciones bajaste o borraste y por que, en una linea "
        "cada una; si ninguna, escribe 'sin correcciones'.\n"
        "FASE 4 CHECKLIST DE COMPLETITUD: comprueba y marca cada "
        "item 'cubierto' o 'no consta': actividad/entrada principal, "
        "modulos, puntos de entrada (todos los detectados abajo, "
        "sin omitir ninguno), flujos principales, donde tocar, "
        "riesgos. Si un item es 'no consta', dilo en su seccion con "
        "[no consta] en vez de rellenarlo.\n"
        "FORMATO DE SALIDA FIJO (markdown, espanol, nada fuera de "
        "estas secciones):\n"
        "# Mapa del proyecto: <nombre>\n"
        "## Que es\n## Modulos y responsabilidades\n"
        "## Puntos de entrada\n## Flujos principales\n"
        "## Donde tocar para cambios tipicos\n"
        "## Riesgos y zonas fragiles\n## Autoauditoria\n"
        "## Checklist de completitud\n"
        "LIMITES DE SALIDA: maximo 3 puntos por seccion, una frase "
        "por punto, maximo 4500 caracteres. Cada punto empieza "
        "exactamente con la etiqueta entre corchetes y termina con "
        "la evidencia citada o ninguna directa. Sin parrafos "
        "sueltos. OBLIGATORIO terminar con Autoauditoria y "
        "Checklist aunque recortes Riesgos.\n\n"
        f"## Inventario cerrado (unicas rutas citables)\n"
        f"{inventory_txt}\n\n"
        f"## Puntos de entrada detectados (hechos)\n{entries_txt}\n\n"
        f"## Arbol de directorios\n```\n{tree}\n```\n\n"
        f"## Archivos clave\n{keys}\n\n"
        f"## Mapa sintactico (simbolos por importancia)\n{smap}")
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
    ok, only_base, missing = verify_cited(text, root, rels, by_base)
    if a.verify:
        fix_prompt = (
            "Corrige este mapa de proyecto. Cambia SOLO lo no sustentado: "
            "elimina o corrige las rutas NO encontradas listadas, baja a "
            "[inferencia] toda afirmacion sin ruta citada, y asegura que "
            "todos los puntos de entrada detectados aparecen. Mantén "
            "estructura, marcas [hecho]/[inferencia]/[no consta], "
            "bien. Devuelve el mapa completo corregido, nada mas.\n\n"
            f"Puntos de entrada detectados (hechos):\n{entries_txt}\n\n"
            "Rutas citadas NO encontradas en el repo: "
            + (", ".join(missing) if missing else "ninguna")
            + "\n\n## Mapa a corregir\n" + text)
        text2, secs2 = call_gemini(fix_prompt, a.timeout, a.model, public=a.public)
        secs += secs2
        # Guarda: una correccion que encoge el mapa a la mitad o pierde
        # secciones es una respuesta truncada, no una correccion.
        if len(text2) >= 0.5 * len(text) and "## Que es" in text2 \
                and "## Riesgos" in text2:
            text = text2
        else:
            text += ("\n\n> Nota: la segunda pasada --verify devolvio "
                     "un mapa truncado y se descarto; queda el mapa "
                     "original con su verificacion de rutas.\n")
        ok, only_base, missing = verify_cited(text, root, rels, by_base)
    fecha = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    doc = (f"> Generado por Gemini, NO verificado — {fecha}. "
           f"Repo: `{root}`. Visibilidad: {visibilidad['estado']}. "
           f"[hecho] = deducido de los datos con ruta; "
           f"[inferencia] = interpretacion a comprobar. Los exploradores "
           f"deben verificarlo contra el codigo antes de usarlo.\n\n"
           f"{text}\n" + verification_section(ok, only_base, missing))
    if a.out:
        out = os.path.abspath(os.path.expanduser(a.out))
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(doc)
        print(json.dumps({"verificado": False, "fuente": "gemini",
                          "segundos": round(secs, 1), "out": out,
                          "bytes": len(doc.encode("utf-8")),
                          "puntos_entrada": entries,
                          "rutas_ok": len(ok),
                          "rutas_solo_nombre": len(only_base),
                          "rutas_no_encontradas": missing,
                          "visibilidad": visibilidad,
                          "segunda_pasada": bool(a.verify)},
                         ensure_ascii=False, indent=1))
    else:
        sys.stdout.write(doc)

def cmd_project_map_team(a):
    """3 llamadas Gemini orquestadas: mapeador, revisor, corrector.

    Alterna claves (gemini / gemini2 / gemini) para repartir cuota.
    El revisor contrasta el mapa contra el material y lista errores;
    el corrector aplica solo esos errores. Sin tokens Muse.
    """
    import tempfile
    root = os.path.abspath(os.path.expanduser(a.repo))
    if not os.path.isdir(root):
        raise SystemExit(f"no es un directorio: {root}")
    visibilidad = verify_visibility(root, a.allow_unverified)
    if visibilidad["estado"] != "verificada-publica":
        print(f"aviso privacidad: visibilidad {visibilidad['estado']} "
              f"({visibilidad['detalle']})", file=sys.stderr)
    budget = max(4000, min(a.budget, 60000))
    times = {}
    # 1) Mapeador (clave 1): reutiliza project-map en subproceso.
    with tempfile.NamedTemporaryFile(
            "w", suffix=".md", delete=False) as tf:
        tmp_map = tf.name
    env = dict(os.environ, GEMINI_WORKER_CONNECTOR="gemini")
    t0 = time.time()
    r = subprocess.run(
        [sys.executable, os.path.abspath(__file__),
         "--timeout", str(a.timeout), "--public"]
        + (["--allow-unverified"] if a.allow_unverified else [])
        + ["project-map", "--repo", root,
           "--out", tmp_map, "--budget", str(budget)],
        capture_output=True, text=True, timeout=a.timeout * 3, env=env)
    times["mapeador"] = round(time.time() - t0, 1)
    if r.returncode != 0:
        raise SystemExit(f"mapeador fallo: {r.stderr.strip()[-300:]}")
    mapa = open(tmp_map, encoding="utf-8").read()
    # Material para el revisor (mismo que vio el mapeador).
    smap = syntactic_map(root, budget)
    tree, keys = repo_tree(root), key_files(root)
    rels, by_base = repo_index(root)
    entries = detect_entry_points(root, rels, by_base)
    entries_txt = "\n".join(f"- [hecho] {e}" for e in entries)
    inventory = []
    for c in extract_cited_paths(entries_txt + "\n" + keys + "\n" + smap):
        rel = c.lstrip("./")
        if rel in rels and rel not in inventory:
            inventory.append(rel)
    inventory_txt = "\n".join(f"- `{x}`" for x in inventory[:400])
    # 2) Revisor (clave 2): solo errores, contra el material.
    review_prompt = (
        "Eres el revisor de un mapa de proyecto. Contrasta el mapa "
        "contra el material: caza rutas inventadas o fuera del "
        "inventario, afirmaciones [hecho] sin evidencia o con "
        "evidencia que no sustenta, puntos de entrada detectados "
        "omitidos o sin nombrar (incluida la actividad principal "
        "por su nombre), checklist que diga cubierto sin estarlo, "
        "y riesgos marcados [hecho]. Proceso silencioso. Salida "
        "SOLO en este formato, una linea por error:\n"
        "- [error] <afirmacion del mapa> — <motivo> — evidencia: "
        "<ruta del material o 'ninguna'>\n"
        "Si no hay errores responde exactamente: SIN ERRORES\n\n"
        f"## Inventario cerrado\n{inventory_txt}\n\n"
        f"## Puntos de entrada detectados (hechos)\n{entries_txt}\n\n"
        f"## Arbol\n```\n{tree}\n```\n\n## Archivos clave\n{keys}\n\n"
        f"## Mapa sintetico\n{smap}\n\n## Mapa a revisar\n{mapa}")
    review, secs = call_gemini(review_prompt, a.timeout, a.model,
                               connector="gemini2", public=a.public)
    times["revisor"] = round(secs, 1)
    errores = [ln.strip() for ln in review.splitlines()
               if ln.strip().startswith("- [error]")]
    text = mapa
    # Quitar cabecera y verificacion del mapeador; se regeneran.
    body = re.sub(r"^> Generado por Gemini.*?\n\n", "", mapa, flags=re.S)
    body = body.split("\n## Verificacion automatica")[0].strip()
    if errores:
        # 3) Corrector (clave 1): aplica solo los errores listados.
        fix_prompt = (
            "Eres el corrector de un mapa de proyecto. Aplica SOLO "
            "los errores listados por el revisor: corrige, baja a "
            "[inferencia] o borra lo señalado, nombra la actividad "
            "principal si falta. Mantén formato fijo, etiquetas "
            "[hecho]/[inferencia]/[no consta], evidencia por punto, "
            "Autoauditoria y Checklist. Devuelve el mapa completo "
            "corregido, nada mas. Maximo 4500 caracteres.\n\n"
            f"Puntos de entrada detectados (hechos):\n{entries_txt}\n\n"
            "## Errores del revisor\n" + "\n".join(errores) +
            "\n\n## Mapa a corregir\n" + body)
        fixed, secs = call_gemini(fix_prompt, a.timeout, a.model,
                                  connector="gemini", public=a.public)
        times["corrector"] = round(secs, 1)
        if len(fixed) >= 0.5 * len(body) and "## Que es" in fixed \
                and "## Checklist" in fixed:
            body = fixed
        else:
            body += ("\n\n> Nota: el corrector devolvio un mapa "
                     "truncado y se descarto.\n")
    else:
        times["corrector"] = 0
    ok, only_base, missing = verify_cited(body, root, rels, by_base)
    fecha = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    doc = (f"> Generado por equipo Gemini (mapeador+revisor+corrector), "
           f"NO verificado — {fecha}. Repo: `{root}`.\n\n{body}\n\n"
           f"## Revision del equipo Gemini\n"
           + ("\n".join(errores) if errores else "SIN ERRORES")
           + "\n" + verification_section(ok, only_base, missing))
    if a.out:
        out = os.path.abspath(os.path.expanduser(a.out))
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(doc)
        print(json.dumps({"verificado": False, "fuente": "gemini-team",
                          "tiempos": times, "out": out,
                          "bytes": len(doc.encode("utf-8")),
                          "visibilidad": visibilidad,
                          "errores_cazados": errores,
                          "rutas_ok": len(ok),
                          "rutas_no_encontradas": missing},
                         ensure_ascii=False, indent=1))
    else:
        sys.stdout.write(doc)


SELF_AUDIT = (
    "Proceso interno obligatorio en UNA respuesta: 1) trabaja SOLO "
    "con el material dado, prohibido inventar datos, rutas, numeros "
    "o lineas que no esten en el; lo que no conste se escribe "
    "[no consta]. 2) borrador en el formato fijo. 3) AUTOAUDITORIA: "
    "relee cada punto, borra o baja a [inferencia] lo que no tenga "
    "evidencia citada del material, y anota correcciones en la "
    "seccion Autoauditoria (o 'sin correcciones'). 4) entrega SOLO "
    "el formato fijo, en espanol, sin texto fuera de las secciones.\n")


def _read(path):
    return open(path, encoding="utf-8", errors="replace").read()


def _emit(mode, text, secs):
    print(json.dumps({"verificado": False, "fuente": "gemini",
                      "modo": mode, "segundos": round(secs, 1),
                      "resultado": text}, ensure_ascii=False, indent=1))


def cmd_edge_cases(a):
    contract = _read(a.contract_file)
    prompt = (
        "Eres el generador de casos borde de un equipo de "
        "programacion, ANTES de implementar. " + SELF_AUDIT +
        "Busca casos borde en: entradas invalidas/vacias/enormes, "
        "estados intermedios, concurrencia, datos viejos o corruptos, "
        "permisos, red/disco llenos, duplicados, orden y limites. "
        "Cada caso debe derivarse del contrato; si el contrato ya lo "
        "cubre, no lo repitas.\n"
        "FORMATO FIJO:\n"
        "## Casos borde\n"
        "- [critico|importante|menor] caso — evidencia: cita breve "
        "del contrato o [inferencia]\n"
        "## Requisitos EARS propuestos\n"
        "- REQ-ECn: WHEN/WHILE/IF <condicion>, THE SYSTEM SHALL "
        "<respuesta> — test: <como se comprueba>\n"
        "## Autoauditoria\n"
        "Maximo 10 casos, ordenados por gravedad. Un EARS por caso "
        "critico/importante.\n\n## Contrato\n" + contract)
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
    _emit("edge-cases", text, secs)


def cmd_ci_classify(a):
    log = _read(a.log_file)
    # El fallo suele estar al final: quedarse con la cola del log.
    if len(log) > 60000:
        log = "...(log recortado, cola)\n" + log[-60000:]
    prompt = (
        "Eres el clasificador de fallos de CI de un equipo de "
        "programacion. " + SELF_AUDIT +
        "Clasifica SOLO con evidencia del log: cita la linea exacta "
        "culpable entre comillas. Si hay varios fallos, el primero "
        "que rompe el job manda; el resto son consecuencia.\n"
        "FORMATO FIJO:\n"
        "## Clasificacion\n"
        "- tipo: compilacion|test|lint|infraestructura|flaky|"
        "configuracion [hecho|inferencia]\n"
        "- job/paso: <nombre o [no consta]>\n"
        "- linea culpable: \"<cita exacta del log>\"\n"
        "- causa probable: una frase\n"
        "- siguiente paso: una accion concreta de comprobacion\n"
        "## Autoauditoria\n\n## Log\n" + log)
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
    _emit("ci-classify", text, secs)


def cmd_issue_triage(a):
    pmap = _read(a.map_file)
    issues = _read(a.issues_file)
    prompt = (
        "Eres el triador de issues de un equipo de programacion. "
        + SELF_AUDIT +
        "Usa el mapa del proyecto para asignar modulo; si el mapa no "
        "lo sustenta, modulo [no consta]. Duplicado probable solo "
        "si otro issue de la lista trata lo mismo: cita su numero. "
        "No decidas prioridades ni cierres: solo etiquetas "
        "propuestas.\n"
        "PROHIBIDO emitir numeros de issue que no esten en la lista; "
        "cuenta las lineas de issues y emite exactamente ese numero "
        "de lineas. FORMATO FIJO, una linea por issue, mismo orden:\n"
        "## Triaje\n"
        "- #N [bug|feature|mejora|pregunta] modulo: <ruta o nombre "
        "del mapa, o [no consta]> duplicado-de: <#M o ninguno> "
        "necesita-dispositivo: si|no|no-consta — evidencia: cita "
        "breve del titulo/mapa\n"
        "## Autoauditoria\n\n## Mapa del proyecto\n" + pmap +
        "\n\n## Issues\n" + issues)
    text, secs = call_gemini(prompt, a.timeout, a.model, public=a.public)
    _emit("issue-triage", text, secs)


def _add_privacy_args(parser, suppress=False):
    kw = {"action": "store_true"}
    if suppress:  # no pisar el valor global si no se repite tras el modo
        kw["default"] = argparse.SUPPRESS
    parser.add_argument(
        "--public", help="atestacion explicita: solo codigo/datos de "
        "proyecto publico (obligatorio en todos los modos)", **kw)
    parser.add_argument(
        "--allow-unverified", help="solo project-map/-team: enviar "
        "aunque gh no pueda verificar la visibilidad; NUNCA autoriza "
        "un repo privado confirmado", **kw)


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--model", default=None)
    _add_privacy_args(p)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("review"); r.add_argument("--diff-file", required=True)
    r.set_defaults(fn=cmd_review)
    k = sub.add_parser("ask"); k.add_argument("--prompt-file", required=True)
    k.set_defaults(fn=cmd_ask)
    v = sub.add_parser("visual-review")
    v.add_argument("--image", action="append", required=True)
    v.add_argument("--prompt-file", default=None)
    v.set_defaults(fn=cmd_visual_review)
    b = sub.add_parser("board-task")
    b.add_argument("--db", required=True)
    b.add_argument("--task", required=True)
    b.add_argument("--agent", default="gemini")
    b.set_defaults(fn=cmd_board_task)
    e = sub.add_parser("edge-cases")
    e.add_argument("--contract-file", required=True)
    e.set_defaults(fn=cmd_edge_cases)
    c = sub.add_parser("ci-classify")
    c.add_argument("--log-file", required=True)
    c.set_defaults(fn=cmd_ci_classify)
    t = sub.add_parser("issue-triage")
    t.add_argument("--map-file", required=True)
    t.add_argument("--issues-file", required=True)
    t.set_defaults(fn=cmd_issue_triage)
    m = sub.add_parser("project-map")
    m.add_argument("--repo", required=True)
    m.add_argument("--out", default=None)
    m.add_argument("--budget", type=int, default=30000,
                   help="presupuesto del mapa sintactico (defecto 30000)")
    m.add_argument("--verify", action="store_true",
                   help="segunda pasada: Gemini corrige lo no sustentado")
    m.set_defaults(fn=cmd_project_map)
    mt = sub.add_parser("project-map-team")
    mt.add_argument("--repo", required=True)
    mt.add_argument("--out", default=None)
    mt.add_argument("--budget", type=int, default=30000)
    mt.set_defaults(fn=cmd_project_map_team)
    for sub_parser in (r, k, v, b, e, c, t, m, mt):
        _add_privacy_args(sub_parser, suppress=True)
    return p


def main():
    a = build_parser().parse_args()
    try:
        require_public(a.public, a.cmd)
        a.fn(a)
    except PrivacyBlocked as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
