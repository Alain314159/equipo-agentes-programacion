#!/usr/bin/env python3
"""Revision pre-PR gratuita: replica local del segundo revisor (Greptile).

Paquete de contexto determinista (diff + unidad envolvente de cada
hunk + llamadores a 1 salto de los simbolos tocados + checklist de
bordes) y dos revisores gratuitos independientes (Gemini y GLM) que
devuelven hallazgos JSON falsables. Despues: deduplicacion y
refutacion cruzada (cada modelo intenta refutar los hallazgos del
otro). Solo sobreviven confirmados/inciertos.

PRIVACIDAD (puerta real, hallazgos #20/#28): el codigo sale a
Google/Z.ai. Solo repos PUBLICOS: exige --public y, si el repo es
GitHub identificable y hay gh, verifica la visibilidad con
gh repo view (la atestacion sola no basta cuando se puede
comprobar): privado bloquea siempre; no verificable bloquea salvo
--allow-unverified explicito (que nunca autoriza un privado
confirmado). Sin remoto GitHub o sin gh manda la atestacion y la
salida lo dice (visibilidad.estado), sin fingir verificado. El
paquete se escanea antes de enviar: secretos/PII se redactan
([REDACTADO:tipo], con tipo/linea en la salida, nunca el valor) y
lo redactado es exactamente lo que ven los revisores y --dry-run.

Uso:
  pr_review.py --repo RUTA --base REF --head REF --public [--out F]
               [--dry-run] [--reviewers gemini,glm] [--no-refute]
               [--timeout 180] [--budget 90000]
               [--allow-unverified] [--ci-evidence TEXTO_O_ARCHIVO]

--ci-evidence aporta evidencia de CI (texto o archivo con la salida/
estado). Sin ella la salida lo refleja (ci.estado=sin-evidencia,
verde=false): una revision limpia sin CI NO cuenta como verde. Con
evidencia en rojo tampoco. verde=true exige revision limpia y
parseable + evidencia CI verde aportada.

Salida: JSON con hallazgos (file,line,severity,title,scenario,
evidence,fix,check,confidence,sources,verdict), conteos, tiempos,
visibilidad, redacciones y estado CI.
Exit 0 sin P1/P2 confirmados/inciertos y sin degradacion; 2 si hay
P1/P2; 3 degradado (salida de un revisor/refutador no parseable,
cuota/modelo debil o evidencia CI en rojo), nunca 0 en esos casos;
1 error o bloqueo de privacidad.
"""
import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import time

GEMINI = os.path.expanduser(
    "~/workspace/custom-connectors/custom.gemini/bin/gemini.py")
GLM = os.path.expanduser(
    "~/workspace/custom-connectors/custom.glm/bin/glm.py")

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


CHECKLIST = """CHECKLIST DE BORDES OBLIGATORIO (revisa cada punto contra el diff):
1. Recreacion de actividad / muerte de proceso / rotacion / cambio de
   tema o idioma mientras un selector, dialogo o flujo externo esta
   abierto: ¿el estado pendiente sobrevive (rememberSaveable, archivo,
   ViewModel) o vive solo en remember/callback temporal y se pierde?
2. Ventana baja, landscape, pantalla dividida y fuente grande
   (fontScale): ¿todo lo accionable sigue alcanzable y visible?
   ¿alturas fijas en dp que la etiqueta escalada puede exprimir?
   ¿dialogos sin scroll con botones fuera de pantalla?
3. Caminos alternos que saltan la logica nueva: shuffle, regenerar,
   cache, busqueda, export, atajos, otra pantalla que lee la misma
   fuente sin aplicar el filtro/regla que el diff introduce.
4. Estado ya mostrado: si el dato cambia tras mostrarse (toggle,
   exclusion, edicion), ¿la UI/lista ya visible se actualiza o queda
   vieja hasta recargar? ¿regenerar con conjunto vacio limpia lo viejo?
5. Entradas vacias/incompletas/invalidas: campo en blanco, hex corto,
   nulo, lista vacia, cero, duplicados: ¿se acepta en silencio un
   valor anterior o por defecto incorrecto?
6. Valores centinela de plataforma/datos reales: "<unknown>",
   "unknown", -1, 0, cadena vacia, fechas epoch: ¿el filtro cubre
   todas las formas que la fuente realmente produce?
7. Tipos y formatos: MIME real vs comodin, extension vs contenido,
   codificacion, unidades (dp/sp/px, s/ms), redondeos.
8. Tests del diff: ¿afirman el comportamiento (scroll llega, filtro
   excluye, persiste) o solo que renderiza/no explota? ¿cubren la
   fuente de datos nueva o solo el helper puro?
9. Concurrencia y orden: callbacks tardios, doble toque, emisiones
   iniciales que pisan estado guardado, escrituras fuera de orden.
10. Errores y permisos: denegado, sin red/disco, archivo ausente:
    ¿falla cerrado y avisa, o deja documento/estado vacio en silencio?
"""

DECL_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public\s+|private\s+|internal\s+|"
    r"protected\s+|suspend\s+|inline\s+|override\s+|abstract\s+|open\s+|"
    r"final\s+|data\s+|sealed\s+|enum\s+|value\s+)*"
    r"(fun|class|object|interface|val|var|def|function)\s+"
    r"(?:<[^>]+>\s*)?([A-Za-z_][\w]*)")
SYMBOL_RE = re.compile(
    r"\b(?:fun|class|object|interface|val|var|def|function)\s+"
    r"(?:<[^>]+>\s*)?([A-Za-z_][\w]{2,})")


def git(repo, *args, timeout=120):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True,
                       text=True, timeout=timeout)
    if r.returncode != 0:
        raise SystemExit(f"git {' '.join(args[:3])} fallo: "
                         f"{(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout


def changed_files(repo, base, head):
    out = git(repo, "diff", "--name-status", f"{base}...{head}")
    files = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            files.append(parts[-1])
    return files


def added_lines(repo, base, head):
    """{archivo: [lineas anadidas en head]} desde el diff unificado."""
    diff = git(repo, "diff", "-U0", f"{base}...{head}")
    result, cur, new_line = {}, None, None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            cur = line[6:]
            result.setdefault(cur, [])
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            new_line = int(m.group(1)) if m else None
        elif cur is not None and new_line is not None:
            if line.startswith("+") and not line.startswith("+++"):
                result[cur].append(new_line)
                new_line += 1
            elif line.startswith("-") and not line.startswith("---"):
                pass
            elif not line.startswith("\\"):
                new_line += 1
    return {k: v for k, v in result.items() if v}


def file_at(repo, head, path):
    r = subprocess.run(["git", "-C", repo, "show", f"{head}:{path}"],
                       capture_output=True, text=True, timeout=60)
    return r.stdout if r.returncode == 0 else ""


def brace_span(lines, start):
    """Fin (exclusivo) del bloque que abre en/desde start, por llaves."""
    depth, opened = 0, False
    for i in range(start, min(len(lines), start + 400)):
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', lines[i])
        code = code.split("//")[0]
        depth += code.count("{") - code.count("}")
        if "{" in code:
            opened = True
        if opened and depth <= 0:
            return i + 1
    return min(len(lines), start + 120)


def enclosing_units(text, changed, max_units=4, max_lines=110):
    """Unidad envolvente (funcion/clase) de cada linea cambiada."""
    lines = text.splitlines()
    decls = []
    for i, line in enumerate(lines):
        m = DECL_RE.match(line)
        if m:
            # Anotaciones justo encima pertenecen a la unidad.
            start = i
            while start > 0 and lines[start - 1].strip().startswith("@"):
                start -= 1
            decls.append((start, m.group(2), m.group(1)))
    spans = []
    for line_no in changed:
        idx = line_no - 1
        cand = [d for d in decls if d[0] <= idx]
        # La unidad es la funcion/clase envolvente, no un val interior.
        big = [d for d in cand if d[2] in
               ("fun", "class", "object", "interface", "def", "function")]
        cand = big or cand
        chosen = None
        for d in reversed(cand):
            end_try = brace_span(lines, d[0])
            if end_try > idx:
                chosen = (d[0], end_try, d[1])
                break
        if chosen:
            start, end, name = chosen
        elif cand:
            start, end, name = max(0, idx - 25), min(len(lines),
                                                     idx + 40), "?"
        else:
            start, end, name = max(0, idx - 25), min(len(lines),
                                                     idx + 40), "?"
        if end - start > max_lines:  # recortar alrededor del cambio
            start = max(start, idx - 60)
            end = min(end, idx + 100)
        if (start, end) not in [(s, e) for s, e, _ in spans]:
            spans.append((start, end, name))
        if len(spans) >= max_units:
            break
    out = []
    for start, end, name in spans:
        body = "\n".join(f"{i + 1}: {lines[i]}"
                         for i in range(start, end))
        out.append(f"--- unidad `{name}` lineas {start + 1}-{end}\n{body}")
    return "\n".join(out)


def callers(repo, head, symbols, changed, max_per=4, max_symbols=10):
    """Llamadores a 1 salto: git grep del simbolo en head."""
    parts = []
    for sym in list(symbols)[:max_symbols]:
        r = subprocess.run(
            ["git", "-C", repo, "grep", "-n", "-w", "-I", sym, head,
             "--", "*.kt", "*.java", "*.py", "*.ts", "*.tsx", "*.js"],
            capture_output=True, text=True, timeout=60)
        hits = []
        for line in r.stdout.splitlines():
            m = re.match(r"^[^:]+:([^:]+):(\d+):(.*)$", line)
            if not m:
                continue
            path, num, code = m.group(1), int(m.group(2)), m.group(3)
            if DECL_RE.match(code) and sym in code:
                continue  # la propia definicion
            hits.append(f"{path}:{num}: {code.strip()[:160]}")
            if len(hits) >= max_per:
                break
        if hits:
            parts.append(f"### `{sym}`\n" + "\n".join(hits))
    return "\n".join(parts)


def build_package(repo, base, head, budget):
    diff = git(repo, "diff", f"{base}...{head}")
    files = changed_files(repo, base, head)
    added = added_lines(repo, base, head)
    symbols = []
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            for sym in SYMBOL_RE.findall(line):
                if sym not in symbols:
                    symbols.append(sym)
    units = []
    for path in files:
        if path in added and re.search(r"\.(kt|java|py|ts|tsx|js)$", path):
            text = file_at(repo, head, path)
            if text:
                units.append(f"## {path}\n" +
                             enclosing_units(text, added[path]))
    head_pkg = (f"# Paquete de revision pre-PR\nbase={base} head={head}\n"
                f"archivos: {', '.join(files)}\n\n## {CHECKLIST}\n"
                f"## Diff\n```diff\n{diff}\n```\n\n")
    # Diff y checklist nunca se recortan; el contexto comparte el resto.
    room = max(4000, budget - len(head_pkg) - len(CHECKLIST) - 200)
    units_txt = "\n\n".join(units)
    callers_txt = callers(repo, head, symbols, files) or "(sin llamadores)"
    units_txt = units_txt[: int(room * 0.72)]
    callers_txt = callers_txt[: room - len(units_txt)]
    pkg = (head_pkg
           + "## Unidades envolventes (codigo en head, con numeros)\n"
           + units_txt
           + "\n\n## Llamadores a 1 salto\n" + callers_txt)
    return pkg, files


REVIEW_PROMPT = """Eres un revisor de codigo independiente, de otra familia que el autor. Revisa el cambio del paquete. Tu trabajo es cazar errores reales que el autor no vio, no elogiar ni repetir el diff.

Reglas duras:
- Solo hallazgos FALSABLES: archivo y linea del paquete, escenario concreto paso a paso que falla, evidencia citada del codigo, arreglo propuesto y como se comprobaria.
- Nada de estilo, nombres, preferencias ni "podria mejorar". Si no hay escenario de fallo concreto, no es hallazgo.
- No inventes lineas, simbolos ni comportamiento fuera del paquete. Si el paquete no basta para afirmar, baja la confianza o no lo reportes.
- Aplica el checklist de bordes punto por punto y revisa CADA archivo cambiado contra el; la mayoria de errores reales viven ahi, no en el camino feliz. Un cambio no trivial casi siempre tiene al menos un borde: si devuelves cero hallazgos, que sea tras comprobar los 10 puntos en cada archivo.
- Maximo 8 hallazgos, ordenados por gravedad. P1 = rompe funcion/datos o deja al usuario sin salida; P2 = fallo real en borde plausible o test que no prueba lo que dice; P3 = menor.
- Autoauditoria silenciosa: antes de responder, intenta refutar cada hallazgo con el codigo del paquete; borra el que no sobreviva.

Responde SOLO JSON valido, sin markdown, con esta forma exacta:
{"findings":[{"file":"ruta","line":123,"severity":"P1|P2|P3","title":"corto","scenario":"pasos concretos que fallan","evidence":"cita o hecho del codigo","fix":"arreglo","check":"como se comprueba","confidence":0.0}]}
Sin hallazgos: {"findings":[]}

"""

REFUTE_PROMPT = """Eres un verificador adversarial. Te dan hallazgos de otro revisor y el paquete de codigo. Tu trabajo es REFUTAR cada hallazgo si el codigo lo desmiente: busca la guarda, el camino alterno correcto, el estado que si se actualiza, el test que si cubre. Solo sobrevive lo que no puedas refutar con evidencia del paquete.

Veredictos: "rejected" = el codigo desmiente el escenario (cita la linea que lo rompe); "confirmed" = el escenario se sigue del codigo tal cual; "uncertain" = el paquete no basta para decidir.
No inventes codigo fuera del paquete. Desestimar exige camino roto probado, no duda.

Responde SOLO JSON valido, sin markdown:
{"verdicts":[{"index":0,"verdict":"confirmed|uncertain|rejected","reason":"una frase con evidencia"}]}

"""


MODELS = {GEMINI: ["gemini-3-flash-preview", "gemini-2.5-flash"],
          GLM: ["glm-4.5-flash", "glm-4.7-flash"]}


def call_model(script, prompt, timeout):
    start = time.time()
    models = MODELS.get(script, [None])
    for attempt in range(1, len(models) + 1):
        model = models[attempt - 1]
        cmd = [sys.executable, script, "-"]
        if model:
            cmd += ["--model", model]
        try:
            r = subprocess.run(cmd, input=prompt, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, time.time() - start, f"timeout {timeout}s", True
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip(), time.time() - start, None, attempt > 1
        err = (r.stderr or r.stdout or "").strip()[-300:]
        if attempt < len(models) and ("429" in err or "503" in err or "TimeoutError" in err or "timed out" in err):
            time.sleep(5)
            continue
        return None, time.time() - start, err, True
    return None, time.time() - start, "sin respuesta", True


def parse_json(text):
    if not text:
        return None
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    try:
        return json.loads(text)
    except ValueError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except ValueError:
                return None
    return None


def parse_findings(text):
    """Lista de hallazgos o None si la salida no es parseable.

    JSON valido pero sin lista 'findings' tambien es no parseable:
    un revisor que no responde en el formato no es un revisor limpio.
    """
    data = parse_json(text)
    if not isinstance(data, dict) or \
            not isinstance(data.get("findings"), list):
        return None
    return data["findings"]


def parse_verdicts(text):
    """Lista de veredictos o None si la salida no es parseable."""
    data = parse_json(text)
    if not isinstance(data, dict) or \
            not isinstance(data.get("verdicts"), list):
        return None
    return data["verdicts"]


def norm_tokens(s):
    return set(re.findall(r"[a-z0-9]+", (s or "").lower())) - {
        "the", "a", "de", "la", "el", "en", "y", "que", "no", "se",
        "un", "una", "con", "por", "para", "al", "del", "los", "las"}


def dedup(findings):
    out = []
    for f in findings:
        merged = False
        for g in out:
            if f["file"] != g["file"]:
                continue
            near = abs(int(f.get("line") or 0) -
                       int(g.get("line") or 0)) <= 20
            a = norm_tokens(f.get("title") + " " + f.get("scenario", ""))
            b = norm_tokens(g.get("title") + " " + g.get("scenario", ""))
            overlap = len(a & b) / max(1, min(len(a), len(b)))
            if near and overlap >= 0.35:
                g["sources"] = sorted(set(g["sources"]) | set(f["sources"]))
                if f["severity"] < g["severity"]:
                    g["severity"] = f["severity"]
                g["confidence"] = max(g["confidence"], f["confidence"])
                merged = True
                break
        if not merged:
            out.append(dict(f))
    return out


def valid_finding(f, files):
    if not isinstance(f, dict):
        return None
    try:
        line = int(f.get("line"))
        conf = float(f.get("confidence", 0.5))
    except (TypeError, ValueError):
        return None
    if f.get("severity") not in ("P1", "P2", "P3"):
        return None
    if not f.get("file") or not f.get("title") or not f.get("scenario"):
        return None
    # Archivo debe existir en el paquete (cambiado o citado en contexto).
    base = os.path.basename(str(f["file"]))
    if not any(str(f["file"]) == x or base == os.path.basename(x)
               for x in files):
        return None
    return {"file": str(f["file"]), "line": line,
            "severity": f["severity"], "title": str(f["title"])[:200],
            "scenario": str(f["scenario"])[:1200],
            "evidence": str(f.get("evidence", ""))[:600],
            "fix": str(f.get("fix", ""))[:600],
            "check": str(f.get("check", ""))[:400],
            "confidence": max(0.0, min(1.0, conf))}


FOCUS_PROMPT = """Segunda pasada focalizada del mismo revisor. Ignora el camino feliz y la UI: caza SOLO estas clases, usando los llamadores a 1 salto del paquete:
A. Caminos alternos que saltan la regla nueva (shuffle, regenerar, cache, busqueda, otra pantalla): enumera cada entrada a la funcion/dato cambiado y comprueba si todas aplican el filtro/regla.
B. Regenerar/recalcular con conjunto vacio o tras excluir todo: ¿lo viejo mostrado/guardado se limpia?
C. Valores centinela reales de la fuente (MediaStore "<unknown>"/"unknown", -1, vacio): ¿el filtro cubre todas las formas o solo la constante nueva?
D. Tipos/formatos: MIME comodin vs real, extension que no coincide con contenido, unidades.
E. Tests: ¿afirman el comportamiento nuevo (scroll llega al ultimo, fuente de datos, exclusion) o solo render/helper? Falta de test de la fuente de datos = P2.
Mismas reglas: falsable, archivo:linea del paquete, escenario concreto, sin estilo. Maximo 6 hallazgos. SOLO JSON {"findings":[...]} con los mismos campos.

"""


def review_one(name, script, pkg, files, timeout):
    prompts = [REVIEW_PROMPT]
    if name == "gemini":
        prompts += [FOCUS_PROMPT, REVIEW_PROMPT]  # 3 muestras: la varianza del modelo se vuelve cobertura
    findings, total_secs, last_err, any_ok = [], 0.0, None, False
    any_degraded, parse_failures = False, 0
    for i, prompt in enumerate(prompts):
        if i and name == "gemini":
            time.sleep(45)  # cuota RPM/TPM del tier gratuito
        text, secs, err, degraded = call_model(script, prompt + pkg, timeout)
        any_degraded = any_degraded or degraded
        total_secs += secs
        last_err = err or last_err
        parsed = parse_findings(text)
        if parsed is None:
            # Salida no parseable (o llamada caida): degradado, nunca
            # cuenta como revision limpia aunque otra muestra parsee.
            parse_failures += 1
            any_degraded = True
            continue
        any_ok = True
        for f in parsed:
            v = valid_finding(f, files)
            if v:
                v["sources"] = [name]
                findings.append(v)
    return (name, findings, round(total_secs, 1), last_err, any_ok,
            any_degraded, parse_failures)


def refute(findings, pkg, timeout):
    """Refutacion cruzada: Gemini refuta lo de GLM y viceversa."""
    groups = {"gemini": [], "glm": []}
    for i, f in enumerate(findings):
        # Si lo vieron ambos, refuta GLM (Gemini ya lo avalo en revision).
        refuter = "glm" if "gemini" in f["sources"] else "gemini"
        groups[refuter].append(i)
    scripts = {"gemini": GEMINI, "glm": GLM}
    info = {}
    for name, idxs in groups.items():
        if not idxs:
            continue
        payload = json.dumps(
            [{"index": i, **{k: findings[i][k] for k in
                             ("file", "line", "severity", "title",
                              "scenario", "evidence")}}
             for i in idxs], ensure_ascii=False)
        text, secs, err, _deg = call_model(
            scripts[name],
            REFUTE_PROMPT + "## Hallazgos\n" + payload +
            "\n\n## Paquete\n" + pkg, timeout)
        parsed = parse_verdicts(text)
        if parsed is None:  # refutador caido: el otro modelo, adversarial
            other = "gemini" if name == "glm" else "glm"
            text, secs2, err, _deg = call_model(
                scripts[other],
                REFUTE_PROMPT + "## Hallazgos\n" + payload +
                "\n\n## Paquete\n" + pkg, timeout)
            secs += secs2
            parsed = parse_verdicts(text)
            if parsed is not None:
                name = other + " (fallback)"
        info[name] = {"segundos": round(secs, 1), "error": err,
                      "parse_ok": parsed is not None}
        verdicts = {}
        if parsed is not None:
            for v in parsed:
                if isinstance(v, dict) and v.get("verdict") in (
                        "confirmed", "uncertain", "rejected"):
                    verdicts[v.get("index")] = v
        for i in idxs:
            v = verdicts.get(i)
            findings[i]["verdict"] = v["verdict"] if v else "uncertain"
            findings[i]["verdict_reason"] = (
                str(v.get("reason", ""))[:400] if v
                else "refutador sin veredicto valido")
            findings[i]["refuter"] = name
    return info



_CI_VERDE = re.compile(
    r"(?i)\b(success|successful|passed|passing|green|verde)\b|✓|✔")
_CI_ROJO = re.compile(
    r"(?i)\b(failure|failed|failing|en rojo)\b|✗|✘")
_CI_CERO_FALLOS = re.compile(
    r"(?i)\b0\s+(failed|failures|errors|fallos)\b|no failures")


def ci_evidence_status(value):
    """Estado de la evidencia CI aportada con --ci-evidence.

    Sin evidencia NO es verde (cuenta_como_verde=False). Con texto o
    archivo se busca marca verde/roja; sin conclusion tampoco cuenta.
    El detalle nunca incluye un secreto (se redacta si lo hubiera).
    """
    if not value or not str(value).strip():
        return {"proporcionada": False, "estado": "sin-evidencia",
                "cuenta_como_verde": False, "detalle": None}
    value = str(value).strip()
    path = os.path.expanduser(value)
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                body = fh.read(20000)
        except OSError:
            body = ""
        detalle = f"archivo {path}"
    else:
        body, detalle = value, redact_secrets(value[:200])[0]
    limpio = _CI_CERO_FALLOS.sub("", body)
    if _CI_ROJO.search(limpio):
        estado, verde = "roja-aportada", False
    elif _CI_VERDE.search(limpio):
        estado, verde = "verde-aportada", True
    else:
        estado, verde = "aportada-sin-conclusion", False
    return {"proporcionada": True, "estado": estado,
            "cuenta_como_verde": verde, "detalle": detalle}


def decide_exit(blocking, degraded, ci):
    """2 bloqueantes; 3 degradado/CI roja; 0 solo limpio y parseable.

    La falta de evidencia CI no cambia el exit de la revision, pero
    verde=false en la salida: no cuenta como verde global.
    """
    if blocking:
        return 2
    if degraded or ci.get("estado") == "roja-aportada":
        return 3
    return 0


def es_verde(blocking, degraded, ci):
    """Verde global: revision limpia parseable + CI verde aportada."""
    return not blocking and not degraded and \
        bool(ci.get("cuenta_como_verde"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--head", default="HEAD")
    p.add_argument("--public", action="store_true",
                   help="atestacion: repo publico (obligatorio; se "
                        "verifica con gh cuando se puede)")
    p.add_argument("--allow-unverified", action="store_true",
                   help="enviar aunque gh no pueda verificar la "
                        "visibilidad; NUNCA autoriza un repo privado "
                        "confirmado")
    p.add_argument("--ci-evidence", default=None,
                   help="evidencia CI: texto o archivo con su estado; "
                        "sin ella la salida marca sin-evidencia y "
                        "verde=false")
    p.add_argument("--reviewers", default="gemini,glm")
    p.add_argument("--no-refute", action="store_true")
    p.add_argument("--dry-run", action="store_true",
                   help="solo construye e imprime el paquete "
                        "(redactado, tal como saldria)")
    p.add_argument("--budget", type=int, default=30000)
    p.add_argument("--timeout", type=int, default=240)
    p.add_argument("--out", default=None)
    a = p.parse_args()
    if not a.public and not a.dry_run:
        print("ERROR privacidad: negado: el codigo sale a Gemini/GLM; "
              "solo repos publicos (--public)", file=sys.stderr)
        sys.exit(1)
    repo = os.path.abspath(os.path.expanduser(a.repo))
    if a.dry_run:
        visibilidad = {"estado": "dry-run-local", "repo_github": None,
                       "detalle": "nada sale; no se verifica"}
    else:
        try:
            visibilidad = verify_visibility(repo, a.allow_unverified)
        except PrivacyBlocked as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            sys.exit(1)
        if visibilidad["estado"] != "verificada-publica":
            print(f"aviso privacidad: visibilidad "
                  f"{visibilidad['estado']} ({visibilidad['detalle']})",
                  file=sys.stderr)
    pkg, files = build_package(repo, a.base, a.head, a.budget)
    # Escaneo antes de enviar: lo que ven los revisores (y dry-run)
    # ya va redactado; la salida lista tipo/linea, nunca el valor.
    pkg, redacciones = redact_secrets(pkg)
    if redacciones:
        print(f"aviso privacidad: {len(redacciones)} posible(s) "
              "secreto/PII redactado(s) del paquete: "
              + ", ".join(f"{r['tipo']} (linea {r['linea']})"
                          for r in redacciones[:10]),
              file=sys.stderr)
    if a.dry_run:
        print(pkg)
        return
    names = [n.strip() for n in a.reviewers.split(",") if n.strip()]
    scripts = {"gemini": GEMINI, "glm": GLM}
    unknown = [n for n in names if n not in scripts]
    if unknown or not names:
        raise SystemExit(f"revisores desconocidos o vacios: {unknown}")
    raw, meta = [], {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(names)) as ex:
        futs = [ex.submit(review_one, n, scripts[n], pkg, files, a.timeout)
                for n in names]
        for fut in concurrent.futures.as_completed(futs):
            (name, findings, secs, err, ok, degraded,
             parse_failures) = fut.result()
            meta[name] = {"hallazgos": len(findings), "segundos": secs,
                          "error": err, "parse_ok": ok,
                          "parse_fallos": parse_failures,
                          "degradado": degraded}
            raw += findings
    findings = dedup(raw)
    refute_info = {}
    if findings and not a.no_refute and len(names) > 1:
        refute_info = refute(findings, pkg, a.timeout)
    else:
        for f in findings:
            f["verdict"] = "uncertain"
            f["verdict_reason"] = "sin refutacion"
    findings.sort(key=lambda f: (f["severity"], -f["confidence"]))
    kept = [f for f in findings if f["verdict"] != "rejected"]
    blocking = [f for f in kept if f["severity"] in ("P1", "P2")]
    # Degradado: modelo debil/caido, salida no parseable de revisor o
    # refutador. Nunca es "limpio": exit 3.
    degraded = (any(v.get("degradado") or v.get("parse_fallos")
                    for v in meta.values())
                or any(not v.get("parse_ok")
                       for v in refute_info.values()))
    ci = ci_evidence_status(a.ci_evidence)
    verde = es_verde(len(blocking), degraded, ci)
    motivos = []
    if blocking:
        motivos.append(f"{len(blocking)} hallazgo(s) P1/P2")
    if degraded:
        motivos.append("revision degradada o no parseable")
    if not ci["proporcionada"]:
        motivos.append("sin evidencia CI (--ci-evidence)")
    elif not ci["cuenta_como_verde"]:
        motivos.append(f"evidencia CI {ci['estado']}")
    result = {"verificado": False, "base": a.base, "head": a.head,
              "archivos": files, "paquete_chars": len(pkg),
              "visibilidad": visibilidad,
              "redacciones_privacidad": redacciones,
              "revisores": meta, "refutacion": refute_info,
              "crudos": len(raw), "tras_dedup": len(findings),
              "rechazados": len(findings) - len(kept),
              "hallazgos": kept, "bloqueantes": len(blocking),
              "degradado": degraded, "ci": ci, "verde": verde,
              "verificacion_completa": verde,
              "motivos_no_verde": motivos}
    text = json.dumps(result, ensure_ascii=False, indent=1)
    if a.out:
        with open(os.path.expanduser(a.out), "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    sys.exit(decide_exit(len(blocking), degraded, ci))


if __name__ == "__main__":
    main()
