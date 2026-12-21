#!/usr/bin/env python3
"""Lanzador Enjambre: plan validado -> pizarra montada -> briefs -> verify.
Secuencia reproducible en código; juicio en agentes.

Perfiles: biblioteca versionada en el repo (manifiesto.json + perfiles/ +
skills/ junto a scripts/; las skills referenciadas viajan como snapshot
versionado en skills/<nombre>/SKILL.md y equipo-programacion resuelve a la
SKILL.md de la raíz, salvo override en raíz declarada); `perfiles_dir`
del plan es un override compatible. Skills por nombre lógico (raíces en
orden: skills_dir del plan, ENJAMBRE_SKILLS_DIR, skills/ del repo, padre
del repo, ~/workspace/custom-skills) o ruta contenida, tras symlinks, en
perfiles_dir/raíces (sin excepción por llamarse SKILL.md). Raíces
declaradas y perfiles_dir relativos resuelven contra el directorio del
archivo del plan (por API dict, contra la raíz del repo), nunca el CWD;
raíz declarada inexistente es error, sin fallback silencioso.
Permisos: manifiesto v2 los exige por perfil (sin permisos, error de
esquema); v1 legado sin permisos en seguridad aplica solo-lectura por
defecto (write=[]) y fuera de seguridad conserva el comportamiento legado,
en ambos casos con aviso en brief y registro, nunca en silencio. Agente
sin perfil en seguridad sin `permisos` en el plan recibe el mismo defecto
solo-lectura (write=[]) con aviso. `validate` aplica la matriz de
capacidades por kind a todo kind con files (write/docs/integration/
deploy/campaign/phase0 escriben en su zona, que debe caber en
permisos.write; test/integration/deploy exigen exec; deploy/campaign
exigen red; read/audit/review/scope/research leen su zona y no escriben
en ella) y el plan solo puede estrechar los permisos (contencion de
patrones glob real, por NFA: estrechar nunca amplia). fs y write son
coherentes: solo-lectura/lab solo escriben en lab/** e informe/**.
Claves desconocidas de plan/agente/tarea/manifiesto se rechazan (un typo
no desactiva una puerta). Topes duros (leccion Capy 2): `limites`
{max_agentes, max_coste_usd, max_tiempo_s} del plan, todo-o-nada, se
comprueba en codigo en validate y otra vez en launch antes de
despachar (agentes reales, suma de coste_estimado_usd de las tareas,
tiempo_estimado_s por trabajo; ausente/mal tipado = rechazo, nunca
limite infinito). F1 suma en el MISMO bloque los topes contables
imponibles sin medidor (max_agentes_intento con follow-ups,
max_concurrencia, max_rondas, max_minutos_pared_agente/run,
max_bytes_arranque_agente/total): un plan puede traer solo
contables, sin USD ficticio; el legado Capy2 sigue todo-o-nada si
viene alguna de sus claves. Sin topes en el plan manda el defecto
seguro por nivel de board.py, registrado activo en la pizarra al
launch y impuesto en la reserva atomica de claim/reserva-intento;
ampliar solo con approval limites:<campo>:<valor> registrada.
presupuesto_bytes es el mismo tope que
limites.max_bytes_arranque_agente: si vienen los dos deben coincidir. Presupuesto de arranque: `presupuesto_bytes`
del plan (por agente, brief+skills+todo lo que el brief manda leer:
SKILL.md, detail del modo, detail/pizarra.md y detail/verificacion.md,
y detail/brief.md al coordinador de equipo; tokens ~bytes/4) es
puerta en validate y en launch sobre el MISMO estimado canonico
(brief con ruta de db canonica larga y token de longitud real: la
ruta real de la db no mueve la frontera validate-ok/launch-err y el
estimado cubre el brief real salvo db de >201 caracteres, cuyo
exceso suma launch, seq 599/560/740; detail/brief.md se cuenta a
todo el equipo, no solo al coordinador, seq 740).
Skills exactas por tarea (fase g09): el manifiesto puede declarar
`tareas` por perfil (tipo -> skills) y la tarea del plan declara
`tipo`; el brief del agente carga base del perfil + solo las skills
de los tipos de SUS tareas (union), nunca el catalogo entero ni las
de tipos que no tiene. Tipo no declarado en el perfil = error de
validate (perfil equivocado para esa tarea, no silencio). Sin
`tipo`, comportamiento anterior (solo base).
Sin presupuesto en el plan, el defecto solo avisa en brief/registro:
81920. Re-medido al integrar g07+g09 (indice de patrones en la
lectura de seguridad + skills exactas por tarea): el arranque mas
caro (auditor-superficie-privilegiada con tipo oraculos) es
78.224 B, bajo el defecto con margen; g07 lo habia subido a 83968
antes del recorte de perfiles de g09 y vuelve a 81920, el mismo
tope que limites.max_bytes_arranque_agente por defecto. El brief manda leer esa
lectura con rutas absolutas, ensena inbox --digest/ack-all y el
ejemplo JSON de meta test-result, cita las zonas con shlex.quote,
define B como funcion bash con rutas citadas y $B ejecutable literal
(seq 598/735: B="..." se partia y ejecutaba $(...) con rutas
especiales), la clave de
coste lleva sha256(lease_token) y nunca el lease en claro (seq 564)
y solo da el bloque de cierre (close) al coordinador. La tarea integration del
coordinador no exige exec (coordina, no ejecuta en lab; la contencion
de escritura si aplica). validate espeja las puertas de la pizarra
que launch chocaria (title placeholder, patron con llaves/clase
invalida) usando las funciones de board.py, no una copia.
Limite honesto: la pizarra no puede impedir una escritura en el sistema
de archivos de un proceso con shell y el mismo uid; la puerta es
validate+registro. Frontera OS opcional y gratuita donde exista
bubblewrap: `comando_solo_lectura()` y el CLI `exec` (cableado en el
brief de agentes solo-lectura/lab, seq 597) envuelven un comando con
lectura acotada (sistema minimo /usr + ficheros de /etc declarados +
zona/lectura declarada en solo-lectura, con chequeo de ancestro
tambien en lectura: /home, /tmp, ~/workspace y el padre de la zona
se rechazan, seq 733; home y el resto de / no existen dentro, asi
que sockets Unix de fuera y secretos del home son inalcanzables,
seq 596), pid/ipc/uts propios, capabilities fuera, /tmp privado
acotado (--size) y rlimits de fichero/memoria (seq 741; el lab no
tiene cuota total), entorno limpio (--clearenv con allowlist PATH/
HOME/TMPDIR/LANG/TERM/PYTHONDONTWRITEBYTECODE + env_extra/heredar
declarados sin secretos ni override ni carga de codigo, seq 746),
--new-session, fds heredados >2 cerrados por un shim antes de exec,
escaneo ruidoso fail-closed (seq 736) y hardlinks/sockets
preplantados en los escribibles y hardlinks en lectura rechazados
al envolver (seq 602/737). El CLI exec valida todo antes de crear
nada (seq 734). Escribibles por allowlist de raiz (seq 594/733):
contenidos en `raiz_permitida` validada (nunca /, home, sistema,
sensibles del home, repo ni dentro del repo, dotdirs, /tmp a secas
ni ancestros: la raiz no legitima fuera del lab/zona) o, sin raiz,
en el cwd-zona valido o bajo el tmpdir del sistema; /etc, /usr,
/var, ~/.ssh, ~/.config y /dev se rechazan siempre. Sin red salvo
red=True: si --unshare-net no funciona aqui es fail-closed
(SystemExit) salvo que el operador declare
permitir_red_sin_aislar=True, que avisa de que red y sockets
abstractos NO quedan aislados. Residuales declarados (seq 760):
un socket dentro de la zona/lectura declarada sigue alcanzable,
la zona legible incluye su .git sin escanear, stdin/stdout/stderr
heredados van tal cual, TOCTOU entre generar y ejecutar el comando,
y los flags del CLI exec los elige quien invoca (frontera impuesta
solo si el padre fija el comando). Devuelve lista para subprocess
sin shell.
Sin bwrap, SystemExit claro: se declara, no se simula.
"""
import argparse, contextlib, copy, difflib, errno, hashlib, importlib.util, io, json, math, os, re, secrets, shlex, shutil, stat, subprocess, sys, tempfile, unicodedata
from decimal import Decimal
from functools import lru_cache

AQUI = os.path.dirname(os.path.realpath(__file__))
BOARD = os.path.join(AQUI, "board.py")
PERFILES_DEFECTO = os.path.dirname(AQUI)  # raíz del repo: manifiesto+perfiles/
MODOS = {"arreglar", "crear", "auditar", "refactorizar", "optimizar",
         "investigar", "desplegar", "seguridad", "datos", "campana"}
# 415/566: la etiqueta de SKILL.md es datos/ML; el modo canonico es
# datos. El alias se acepta en plan y en tarea, nunca se persiste.
MODOS_ALIAS = {"datos/ML": "datos", "datos-ml": "datos"}


def _mode_canonico(mode):
    return MODOS_ALIAS.get(mode, mode)
NIVELES = {"expres", "estandar", "profundo"}
KIND_ALIAS = {"fix": "write", "edit": "write", "implement": "write",
              "implementation": "write", "code": "write", "verify": "review"}
KINDS = {"write", "read", "audit", "review", "phase0", "scope", "research",
         "test", "integration", "deploy", "campaign", "docs"}
NOMBRE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SKILL_LOGICA_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
FS_ORDEN = {"solo-lectura": 0, "lab": 1, "escritura": 2}
EXEC_ORDEN = {"no": 0, "lab": 1, "si": 2}
BOARD_ORDEN = {"lectura": 0, "publish": 1, "verdict": 2, "coordinar": 3}
# Techo de escritura por fs: solo-lectura/lab escriben solo en lab/informe.
FS_TECHO_WRITE = {"solo-lectura": ["lab/**", "informe/**"],
                  "lab": ["lab/**", "informe/**"]}
# Matriz kind -> capacidades. Todo kind con files pasa por permisos:
# los que escriben, su zona debe caber en permisos.write; los de lectura
# leen su zona (files fuera de write es alcance de lectura legitimo) y
# el brief lo dice asi. test lee su zona pero ejecuta.
KINDS_ESCRIBEN = {"write", "docs", "integration", "deploy", "campaign",
                  "phase0"}
KINDS_LEEN = {"read", "audit", "review", "scope", "research", "test"}
KINDS_EXEC = {"test": "lab", "integration": "lab", "deploy": "si"}
KINDS_RED = {"deploy", "campaign"}
CLAVES_PLAN = {"objective", "mode", "level", "acceptance", "agents",
               "tasks", "coordinator", "perfiles_dir", "skills_dir",
               "presupuesto_bytes", "limites"}
CLAVES_AGENTE = {"name", "role", "perfil", "skills", "permisos",
                 "sin_perfil_motivo"}
CLAVES_TAREA = {"id", "agent", "kind", "title", "files", "depends",
                "reviews", "dentro", "fuera", "contrato", "evidencia",
                "parada", "meta", "coste_estimado_usd",
                "tiempo_estimado_s", "tipo", "mode"}
# Topes duros del plan (leccion Capy 2: limite por codigo antes de
# despachar, no por prompt). `limites` es todo-o-nada: si viene,
# exige los tres topes y cada tarea declara coste/tiempo estimados;
# un tope ausente o mal tipado no es "sin limite", es error.
CLAVES_LIMITES_LEGADO = {"max_agentes", "max_coste_usd",
                         "max_tiempo_s"}
# Espejo de board.LIMITES_CAMPOS (test lo ata: una sola lista).
CLAVES_LIMITES_CONTABLES = {
    "max_agentes_intento", "max_concurrencia", "max_rondas",
    "max_minutos_pared_agente", "max_minutos_pared_run",
    "max_bytes_arranque_agente", "max_bytes_arranque_total"}
CLAVES_LIMITES = CLAVES_LIMITES_LEGADO | CLAVES_LIMITES_CONTABLES
# Aviso de arranque por agente (seq 560/601): re-medido al
# integrar las fases g01-g10, el arranque mas caro (superficie
# privilegiada + tipo oraculos, con indice de patrones g07 y
# skills por tarea g09) es 78.224 B. 81920 (80 KiB) lo cubre con
# margen y coincide con el defecto de
# limites.max_bytes_arranque_agente (board.LIMITES_DEFECTO).
PRESUPUESTO_DEFECTO_BYTES = 81920


def kind_canonico(kind):
    if not isinstance(kind, str):
        return None
    k = kind.strip().lower()
    k = KIND_ALIAS.get(k, k)
    return k if k in KINDS else None


def norm_zona(zona):
    """Normaliza una zona: ./src//x.py, SRC/X.PY y src/ comparan igual."""
    z = zona.strip().replace("\\", "/")
    absoluta = z.startswith("/")
    partes = []
    for seg in z.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if partes and partes[-1] != "..":
                partes.pop()
            elif not absoluta:
                partes.append(seg)
        else:
            partes.append(seg)
    return ("/" if absoluta else "") + "/".join(partes).casefold()


# --- Glob por NFA (sin regex: sin backtracking/ReDoS con **/ repetidos).
# Gramatica unica: * y ? y [clase] dentro de un segmento, ** cruza
# segmentos, **/ es (.*/)? y /** final es (/.*)?. Misma gramatica que la
# pizarra para clases []. Contencion e interseccion de patrones son
# exactas (producto de NFA sobre celdas del alfabeto), no aproximaciones
# por base literal: lab/* no contiene lab/x/* y lab/** no contiene
# lab*/* (directorio hermano).

# 708: clases POSIX [[:alpha:]], misma tabla que board.py
# (mantener en sincro): ASCII + letras Latin-1, upper/lower
# casan ambas cajas porque las zonas comparan en casefold.
_POSIX_CLASSES = {
    "alnum": ((48, 57), (65, 90), (97, 122), (192, 214),
              (216, 246), (248, 255)),
    "alpha": ((65, 90), (97, 122), (192, 214), (216, 246),
              (248, 255)),
    "ascii": ((0, 127),),
    "blank": ((9, 9), (32, 32)),
    "cntrl": ((0, 31), (127, 127)),
    "digit": ((48, 57),),
    "graph": ((33, 126), (161, 255)),
    "lower": ((65, 90), (97, 122), (192, 214), (216, 246),
              (248, 255)),
    "print": ((32, 126), (161, 255)),
    "punct": ((33, 47), (58, 64), (91, 96), (123, 126),
              (161, 191), (215, 215), (247, 247)),
    "space": ((9, 13), (32, 32)),
    "upper": ((65, 90), (97, 122), (192, 214), (216, 246),
              (248, 255)),
    "word": ((48, 57), (65, 90), (95, 95), (97, 122),
             (192, 214), (216, 246), (248, 255)),
    "xdigit": ((48, 57), (65, 70), (97, 102)),
}
_POSIX_RE = re.compile(r"\[:([a-z]+):\]")


def _parse_clase(patron, i):
    """(token, siguiente_i) si patron[i:] es [clase] valida; si no, None."""
    j = i + 1
    neg = j < len(patron) and patron[j] in "!^"
    if neg:
        j += 1
    if j < len(patron) and patron[j] == "]":
        j += 1
    while j < len(patron) and patron[j] != "]":
        m = _POSIX_RE.match(patron, j)
        if m:  # 708: el ']' de [:alpha:] no cierra la clase
            j = m.end()
            continue
        j += 1
    if j >= len(patron) or j == i + 1:
        return None
    cuerpo = patron[i + 1 + (1 if neg else 0):j]
    chars, rangos, k = set(), [], 0
    while k < len(cuerpo):
        m = _POSIX_RE.match(cuerpo, k)
        if m:
            if m.group(1) not in _POSIX_CLASSES:
                # Desconocida: clase vacia que no casa nada (ni
                # negada: un permiso no se concede por typo); la
                # pizarra la rechaza al registrar el patron.
                return ("clase", frozenset(), (), False), j + 1
            rangos.extend((chr(lo), chr(hi)) for lo, hi
                          in _POSIX_CLASSES[m.group(1)])
            k = m.end()
        elif k + 2 < len(cuerpo) and cuerpo[k + 1] == "-":
            rangos.append((cuerpo[k], cuerpo[k + 2])); k += 3
        else:
            chars.add(cuerpo[k]); k += 1
    return ("clase", frozenset(chars), tuple(rangos), neg), j + 1


@lru_cache(maxsize=1024)
def _tokens_glob(patron):
    toks, i, n = [], 0, len(patron)
    while i < n:
        if patron.startswith("**/", i) and (i == 0 or patron[i - 1] == "/"):
            toks.append(("globstar_slash",)); i += 3
        elif patron.startswith("/**", i) and i + 3 == n:
            toks.append(("slash_globstar",)); i += 3
        elif patron.startswith("**", i):
            toks.append(("any_star",)); i += 2
        elif patron[i] == "*":
            toks.append(("seg_star",)); i += 1
        elif patron[i] == "?":
            toks.append(("seg_any",)); i += 1
        elif patron[i] == "[":
            parsed = _parse_clase(patron, i)
            if parsed:
                toks.append(parsed[0]); i = parsed[1]
            else:
                toks.append(("lit", "[")); i += 1
        else:
            toks.append(("lit", patron[i])); i += 1
    return tuple(toks)


def _es_glob(patron):
    return any(t[0] != "lit" for t in _tokens_glob(patron))


def _nfa(patron, variante):
    """Tokens del lenguaje de patron segun variante: 'exacta' (lo que el
    patron casa), 'limite' (permiso: exacta + barra final opcional; un
    limite literal es directorio: el y su subarbol) y 'zona' (zona de
    tarea: exacta + subarbol bajo lo casado; literal igual que limite).
    '*' y '**' a secas casan todo (legado de permisos.write)."""
    if patron in ("*", "**"):
        return (("any_star",),)
    toks = _tokens_glob(patron)
    if not _es_glob(patron):
        if variante == "exacta":
            return toks
        return toks + (("slash_globstar",),)
    if variante == "exacta":
        return toks
    if variante == "limite":
        return toks + (("opt_slash",),)
    return toks + (("slash_globstar",),)


def _cierre(toks, estados):
    salida, pila = set(estados), list(estados)
    while pila:
        i, fase = pila.pop()
        if fase or i >= len(toks):
            continue
        tipo = toks[i][0]
        if tipo in ("seg_star", "any_star", "opt_slash"):
            nuevos = [(i + 1, 0)]
        elif tipo == "globstar_slash":
            nuevos = [(i + 1, 0), (i, 1)]
        elif tipo == "slash_globstar":
            nuevos = [(i + 1, 0)]
        else:
            nuevos = []
        for e in nuevos:
            if e not in salida:
                salida.add(e); pila.append(e)
    return frozenset(salida)


def _acepta(toks, estados):
    if (len(toks), 0) in estados:
        return True
    # fase 2 (dentro de /**) acepta si lo que queda es opcional
    return any(fase == 2 and all(t[0] == "opt_slash" for t in toks[i + 1:])
               for i, fase in estados)


def _mueve(toks, estados, ch):
    salida = set()
    for i, fase in estados:
        if i >= len(toks):
            continue
        tok = toks[i]; tipo = tok[0]
        if fase == 1:  # dentro de **/ : (.*/)? 
            salida.add((i, 1))
            if ch == "/":
                salida.add((i + 1, 0))
        elif fase == 2:  # dentro de /** final: .* tras la barra
            salida.add((i, 2))
        elif tipo == "lit":
            if ch == tok[1]:
                salida.add((i + 1, 0))
        elif tipo == "seg_any":
            if ch != "/":
                salida.add((i + 1, 0))
        elif tipo == "clase":
            dentro = ch in tok[1] or any(a <= ch <= b for a, b in tok[2])
            if ch != "/" and dentro != tok[3]:
                salida.add((i + 1, 0))
        elif tipo == "seg_star":
            if ch != "/":
                salida.add((i, 0))
        elif tipo == "any_star":
            salida.add((i, 0))
        elif tipo == "opt_slash":
            if ch == "/":
                salida.add((i + 1, 0))
        elif tipo == "slash_globstar":
            if ch == "/":
                salida.add((i, 2))
        # globstar_slash en fase 0 solo entra por cierre a fase 1
    return _cierre(toks, salida) if salida else frozenset()


def _casa(ruta, toks):
    estados = _cierre(toks, {(0, 0)})
    for ch in ruta:
        estados = _mueve(toks, estados, ch)
        if not estados:
            return False
    return _acepta(toks, estados)


def coincide(ruta, patron):
    """ruta normalizada dentro del patron de permiso/zona."""
    if patron in ("**", "*"):
        return True
    if not _es_glob(patron):
        return ruta == patron or ruta.startswith(patron + "/")
    toks = _nfa(patron, "limite")
    return _casa(ruta, toks)


def _representantes(*lista_toks):
    """Un caracter por celda del alfabeto (literal exacto, barra,
    pertenencia a cada clase): el producto de NFA sobre estas celdas
    decide contencion/interseccion exactas sin enumerar Unicode."""
    literales, clases = set(), []
    for toks in lista_toks:
        for tok in toks:
            if tok[0] == "lit":
                literales.add(tok[1])
            elif tok[0] == "clase":
                clases.append(tok)
    candidatos = set(literales) | {"/", "a", "x", "0", ".", "_", "-", "~"}
    candidatos |= {chr(c) for c in range(33, 127)}
    for tok in clases:
        for ch in tok[1]:
            candidatos.add(ch)
        for a, b in tok[2]:
            for ch in (a, b):
                for d in (-1, 0, 1):
                    if 0x20 <= ord(ch) + d < 0x110000 and \
                            not 0xD800 <= ord(ch) + d <= 0xDFFF:
                        candidatos.add(chr(ord(ch) + d))
    reps, firmas = [], set()
    for ch in sorted(candidatos):
        firma = (ch in literales and ch or None, ch == "/",
                 tuple((ch in t[1] or any(a <= ch <= b for a, b in t[2]))
                       != t[3] for t in clases))
        if firma not in firmas:
            firmas.add(firma); reps.append(ch)
    return reps


def _producto(patron_a, var_a, patron_b, var_b, modo):
    if len(patron_a) > 512 or len(patron_b) > 512:
        return modo == "solapan"  # conservador: no contenido / si solapa
    toks_a, toks_b = _nfa(patron_a, var_a), _nfa(patron_b, var_b)
    reps = _representantes(toks_a, toks_b)
    ini = (_cierre(toks_a, {(0, 0)}), _cierre(toks_b, {(0, 0)}))
    vistos, pila = {ini}, [ini]
    while pila:
        ea, eb = pila.pop()
        if modo == "contenido" and _acepta(toks_a, ea) \
                and not _acepta(toks_b, eb):
            return False
        if modo == "solapan" and _acepta(toks_a, ea) \
                and _acepta(toks_b, eb):
            return True
        for ch in reps:
            na = _mueve(toks_a, ea, ch)
            if not na:
                continue
            nb = _mueve(toks_b, eb, ch)
            if modo == "contenido" and not nb:
                # A sigue casando algo que B ya no puede casar: solo es
                # contraejemplo si desde na se alcanza aceptacion.
                if _alcanza_aceptacion(toks_a, na, reps):
                    return False
                continue
            if not nb:
                continue
            par = (na, nb)
            if par not in vistos:
                vistos.add(par); pila.append(par)
    return modo == "contenido"


def _alcanza_aceptacion(toks, estados, reps):
    vistos, pila = {estados}, [estados]
    while pila:
        e = pila.pop()
        if _acepta(toks, e):
            return True
        for ch in reps:
            n = _mueve(toks, e, ch)
            if n and n not in vistos:
                vistos.add(n); pila.append(n)
    return False


def _prefijo_literal(patron):
    """Caracteres literales iniciales: todo lo casado empieza asi."""
    salida = []
    for tok in _tokens_glob(patron):
        if tok[0] != "lit":
            break
        salida.append(tok[1])
    return "".join(salida)


def _segmentos_literales(patron):
    """Segmentos iniciales sin glob: indice del solape (seq 517)."""
    salida = []
    for seg in patron.split("/"):
        if any(c in seg for c in "*?["):
            break
        salida.append(seg)
    return tuple(salida)


@lru_cache(maxsize=8192)
def zonas_solapan(a, b):
    """Interseccion glob-glob real de dos zonas de tarea. Prefiltro
    por prefijo literal: si los prefijos divergen, no hay interseccion
    y no se paga el producto NFA."""
    pa, pb = _prefijo_literal(a), _prefijo_literal(b)
    n = min(len(pa), len(pb))
    if pa[:n] != pb[:n]:
        return False
    # 517: glob en el 2o segmento (lab/*/z{i}/f{j}.py) compartia
    # prefijo lab y el producto NFA explotaba por pares. Sin ** el
    # numero de segmentos es fijo: segmento literal distinto en la
    # misma posicion, o literal que no casa el glob de su posicion,
    # descarta sin NFA.
    if "**" not in a and "**" not in b:
        sa, sb = a.split("/"), b.split("/")
        if len(sa) != len(sb):
            # Zona directorio literal prefijo de la otra: solapa.
            corta, larga = (sa, sb) if len(sa) < len(sb) else (sb, sa)
            if not any(c in s for s in corta for c in "*?[") \
                    and larga[:len(corta)] == corta:
                return True
            return _producto(a, "zona", b, "zona", "solapan")
        import fnmatch as _fn
        for x, y in zip(sa, sb):
            gx = any(c in x for c in "*?[")
            gy = any(c in y for c in "*?[")
            if not gx and not gy and x != y:
                return False
            if gx and not gy and not _fn.fnmatchcase(y, x):
                return False
            if gy and not gx and not _fn.fnmatchcase(x, y):
                return False
    return _producto(a, "zona", b, "zona", "solapan")


@lru_cache(maxsize=8192)
def _contenido_union(patron, limites):
    if not limites or len(patron) > 512 or \
            any(len(lim) > 512 for lim in limites):
        return False
    toks_a = _nfa(patron, "exacta")
    toks_bs = [_nfa(lim, "limite") for lim in limites]
    reps = _representantes(toks_a, *toks_bs)
    ini = (_cierre(toks_a, {(0, 0)}),
           tuple(_cierre(t, {(0, 0)}) for t in toks_bs))
    vistos, pila = {ini}, [ini]
    while pila:
        ea, ebs = pila.pop()
        if _acepta(toks_a, ea) and not any(
                _acepta(t, e) for t, e in zip(toks_bs, ebs)):
            return False
        for ch in reps:
            na = _mueve(toks_a, ea, ch)
            if not na:
                continue
            nbs = tuple(_mueve(t, e, ch) for t, e in zip(toks_bs, ebs))
            if not any(nbs):
                if _alcanza_aceptacion(toks_a, na, reps):
                    return False
                continue
            par = (na, nbs)
            if par not in vistos:
                vistos.add(par); pila.append(par)
    return True


def patron_contenido_union(patron, limites):
    """patron contenido en la UNION de limites (seq 524): lab/[ab]/x.py
    con write [lab/a/**, lab/b/**] no amplia nada aunque ningun limite
    solo lo contenga. Contencion contra un solo limite lo rechazaba."""
    return _contenido_union(patron, tuple(limites))


def _es_str(v):
    return isinstance(v, str)


def _lista_str(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _rompe_linea(s):
    """Caracteres que parten, reordenan u ocultan texto en la linea
    del brief, por categoria Unicode, no por lista (una lista de
    controles bidi dejo fuera U+061C ARABIC LETTER MARK, R5 seq 555,
    y la siguiente asignacion Unicode dejaria fuera otro): Cc
    (controles, incl. LF/CR/VT/FF/TAB, NEL U+0085 y C1, sin
    excepcion), Cf (formato: marcas y embeddings/overrides/aislados
    bidi, soft hyphen U+00AD, word joiner U+2060, BOM U+FEFF,
    invisibles U+2060-U+2064, tags), Zl/Zp (U+2028/U+2029). Sin
    excepciones Cf: ZWJ U+200D/ZWNJ U+200C tambien se rechazan
    (fail-closed; el brief es para agentes, ningun campo del plan
    necesita union de emoji ni ortografia persa/arabe, y un ZWJ
    suelto es invisible). Texto legitimo ES/EN (acentos, n, emoji
    simple) no es Cf/Cc/Zl/Zp y pasa. Todo texto libre del plan que
    se inyecta en brief/registro se rechaza con esto."""
    invisibles = {"\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5",
                  "\u180b", "\u180c", "\u180d", "\u3164", "\uffa0"}
    return any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "Cs")
               or c in invisibles for c in s)


def _meta_insegura(meta):
    """Claves que el lanzador persiste en la meta de la tarea: el plan
    no las suplanta. Y formato/separadores que sobreviven crudos a
    json.dumps en claves/valores: parten o reordenan la linea
    al renderizar el registro (un \n en meta va escapado en JSON y
    no rompe nada). Iterativo con guarda de ciclos/nodos: validate
    no crashea ni se cuelga con tipos raros por API dict."""
    # En meta, un Cc < U+0020 va escapado en JSON y no rompe nada;
    # el resto de _rompe_linea (Cf, Zl/Zp y Cc >= U+007F: DEL, NEL y
    # C1) sobrevive crudo a json.dumps(ensure_ascii=False).
    def _crudo_en_json(x):
        return any(unicodedata.category(c) in ("Cf", "Zl", "Zp", "Cs")
                   or (unicodedata.category(c) == "Cc" and ord(c) >= 0x7f)
                   for c in x)
    reservadas = {"agent", "owner", "kind", "kind_original", "reviews",
                  "perfil", "permisos", "permisos_origen",
                  "avisos_permisos", "limites", "coste_estimado_usd",
                  "tiempo_estimado_s", "tipo", "skills_tarea"}
    if reservadas & set(meta):
        return f"claves reservadas del lanzador {sorted(reservadas & set(meta))}"
    pila, vistos, n = [meta], set(), 0
    while pila:
        x = pila.pop(); n += 1
        if n > 10000:
            return "demasiado grande"
        if isinstance(x, str):
            if _crudo_en_json(x):
                return "formato/separador unicode en texto"
        elif isinstance(x, (dict, list, tuple)):
            if id(x) in vistos:
                continue
            vistos.add(id(x))
            pila += list(x.keys()) + list(x.values()) \
                if isinstance(x, dict) else list(x)
    return None


def _base_plan(plan_dir):
    """Base de rutas relativas declaradas: directorio del archivo del
    plan; por API dict (sin archivo), la raiz del repo. Nunca el CWD."""
    return os.path.realpath(plan_dir) if plan_dir else \
        os.path.realpath(PERFILES_DEFECTO)


def _abs_declarada(ruta, plan_dir):
    expandida = os.path.expanduser(ruta)
    if not os.path.isabs(expandida):
        expandida = os.path.join(_base_plan(plan_dir), expandida)
    return os.path.realpath(expandida)


def _raices_declaradas(p, plan_dir=None):
    """[(origen, declarada, resuelta)] de skills_dir + ENJAMBRE_SKILLS_DIR,
    en orden de override. Relativas contra el plan/repo, nunca CWD."""
    salida = []
    declaradas = p.get("skills_dir") if isinstance(p, dict) else None
    if _es_str(declaradas):
        declaradas = [declaradas]
    if isinstance(declaradas, list):
        for r in declaradas:
            if _es_str(r) and r.strip():
                salida.append(("skills_dir", r, _abs_declarada(r, plan_dir)))
    env = os.environ.get("ENJAMBRE_SKILLS_DIR", "")
    for r in env.split(os.pathsep):
        if r:
            salida.append(("ENJAMBRE_SKILLS_DIR", r,
                           _abs_declarada(r, plan_dir)))
    return salida


def errores_raices_declaradas(p, plan_dir=None):
    """Raiz declarada invalida/inexistente: error duro. Caer en silencio
    al snapshot del repo hacia el mismo plan resolver distinto segun CWD
    o entorno (seq 366). Las raices por defecto no se exigen: un clon
    limpio sin ~/workspace/custom-skills sigue validando."""
    errs = []
    declaradas = p.get("skills_dir") if isinstance(p, dict) else None
    if declaradas is not None:
        lista = [declaradas] if _es_str(declaradas) else declaradas
        if not isinstance(lista, list) or any(
                not _es_str(r) or not r.strip() for r in lista):
            errs.append("skills_dir debe ser texto no vacio o lista de "
                        "textos no vacios")
    for origen, declarada, resuelta in _raices_declaradas(p, plan_dir):
        if _rompe_linea(declarada):
            errs.append(f"{origen} de una linea (sin controles ni "
                        f"separadores unicode: la ruta entra en el "
                        f"brief): {declarada!r}")
        elif not os.path.isdir(resuelta):
            errs.append(
                f"{origen} declarado inexistente o no es directorio: "
                f"{declarada!r} (resuelto a {resuelta} contra el "
                "directorio del plan/repo, nunca el CWD; sin fallback "
                "silencioso al snapshot del repo)")
    return errs


def raices_skills(p, plan_dir=None):
    """Raíces deterministas para skills por nombre lógico, en orden."""
    raices = [resuelta for _, _, resuelta in
              _raices_declaradas(p, plan_dir)]
    # skills/ del repo (snapshot versionado) antes que el padre del repo y
    # que ~/workspace/custom-skills: un clon limpio valida sin definir nada.
    # skills_dir/ENJAMBRE_SKILLS_DIR declarados siguen mandando (override).
    raices += [os.path.join(PERFILES_DEFECTO, "skills"),
               os.path.dirname(PERFILES_DEFECTO),
               os.path.expanduser("~/workspace/custom-skills")]
    vistas, salida = set(), []
    for r in raices:
        real = os.path.realpath(os.path.expanduser(r))
        if real not in vistas:
            vistas.add(real); salida.append(real)
    return salida


def _contenido_en(ruta_real, base_real):
    if base_real == os.sep:
        return ruta_real.startswith(os.sep)
    return ruta_real == base_real or ruta_real.startswith(base_real + os.sep)


def resolver_skill(p, ref, base_perfiles, quien, plan_dir=None):
    """(ruta_absoluta, error). Nombre lógico o ruta contenida; nunca CWD.
    Contencion real tras symlinks en perfiles_dir/raices, tambien para un
    archivo llamado SKILL.md (seq 367: sin excepcion por el nombre)."""
    if not _es_str(ref) or not ref.strip() or _rompe_linea(ref):
        return None, f"{quien}: skill debe ser texto no vacio: {ref!r}"
    ref = ref.strip()
    raices = raices_skills(p, plan_dir)
    if "/" not in ref and "\\" not in ref and not ref.endswith(".md"):
        if not SKILL_LOGICA_RE.match(ref):
            return None, f"{quien}: nombre logico de skill invalido: {ref}"
        if ref == "equipo-programacion":
            # Override tambien para la propia skill si una raiz declarada
            # trae su copia; si no, la SKILL.md de la raiz del repo (no
            # se copia a skills/ ni depende de raices por defecto).
            for _, _, raiz in _raices_declaradas(p, plan_dir):
                cand = os.path.join(raiz, ref, "SKILL.md")
                if os.path.lexists(cand) and not os.path.isfile(cand):
                    return None, (f"{quien}: override declarado roto: "
                                  f"{cand} existe pero no es archivo "
                                  "(symlink colgante o directorio); no se "
                                  "cae en silencio a otra copia")
                if os.path.isfile(cand):
                    real = os.path.realpath(cand)
                    if not _contenido_en(real, raiz):
                        return None, (f"{quien}: skill fuera de raices "
                                      f"permitidas: {ref} (symlink sale de "
                                      f"la raiz declarada {raiz})")
                    return real, None
            propia = os.path.join(PERFILES_DEFECTO, "SKILL.md")
            if os.path.isfile(propia):
                return os.path.realpath(propia), None
        declaradas = {r for _, _, r in _raices_declaradas(p, plan_dir)}
        for raiz in raices:
            cand = os.path.join(raiz, ref, "SKILL.md")
            if raiz in declaradas and os.path.lexists(cand) \
                    and not os.path.isfile(cand):
                return None, (f"{quien}: override declarado roto: {cand} "
                              "existe pero no es archivo (symlink "
                              "colgante o directorio); no se cae en "
                              "silencio a otra copia de la skill")
            if os.path.isfile(cand):
                real = os.path.realpath(cand)
                if not _contenido_en(real, raiz):
                    return None, (f"{quien}: skill fuera de raices "
                                  f"permitidas: {ref} (symlink sale de la "
                                  f"raiz {raiz})")
                return real, None
        return None, (f"{quien}: skill inexistente {ref} "
                      f"(buscada en raices: {', '.join(raices)})")
    if not ref.casefold().endswith(".md"):
        return None, (f"{quien}: skill por ruta debe ser un .md "
                      f"(SKILL.md o extracto): {ref}")
    expandida = os.path.expanduser(ref)
    if os.path.isabs(expandida):
        candidatos = [expandida]
    else:
        candidatos = [os.path.join(base_perfiles, expandida)] + \
                     [os.path.join(r, expandida) for r in raices]
    bases = [os.path.realpath(base_perfiles)] + raices
    existentes = []
    for cand in candidatos:
        if os.path.isfile(cand):
            real = os.path.realpath(cand)
            if any(_contenido_en(real, b) for b in bases):
                return real, None
            existentes.append(real)
    if existentes:
        return None, (f"{quien}: skill fuera de raices permitidas: {ref} "
                      "(ruta absoluta, traversal o symlink fuera de "
                      "perfiles_dir/raices de skills; llamarse SKILL.md "
                      "no exime: declara skills_dir/perfiles_dir que la "
                      "contenga)")
    return None, f"{quien}: skill inexistente {ref}"


def _write_coherente(fs, write, quien, errs):
    techo = FS_TECHO_WRITE.get(fs)
    if techo and any(not patron_contenido_union(w, techo)
                     for w in write):
        errs.append(f"{quien}: permisos incoherentes: fs={fs} solo "
                    f"escribe en {techo} y write={write} lo supera")
        return False
    return True


def norm_permisos(raw, quien, errs):
    """Permisos completos o None si raw es None. Errores acumulados.
    fs explicito manda y write debe ser coherente con el; sin fs, se
    infiere de write (fuera de lab/informe => escritura) para no romper
    estrechamientos que solo declaran write."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        errs.append(f"{quien}: permisos debe ser objeto"); return None
    desconocidas = set(raw) - {"fs", "write", "exec", "red", "board"}
    if desconocidas:
        errs.append(f"{quien}: permisos claves desconocidas {sorted(desconocidas)}")
    ejec = raw.get("exec", "no")
    if ejec not in EXEC_ORDEN:
        errs.append(f"{quien}: permisos.exec invalido {ejec!r}"); ejec = "no"
    red = raw.get("red", False)
    if not isinstance(red, bool):
        errs.append(f"{quien}: permisos.red debe ser true/false"); red = False
    board_ = raw.get("board", "publish")
    if board_ not in BOARD_ORDEN:
        errs.append(f"{quien}: permisos.board invalido {board_!r}")
        board_ = "publish"
    if "write" in raw:
        write = raw["write"]
        if not _lista_str(write) or any(
                not w.strip() or "," in w or "\\" in w
                or _rompe_linea(w)
                or len(w) > 256 or w.count("*") > 8
                or len(w.split("/")) > 32 for w in write):
            errs.append(f"{quien}: permisos.write debe ser lista de rutas "
                        "(<=256, <=32 segmentos, <=8 '*', sin backslash: "
                        "en Linux no es separador, seq 764)")
            write = []
        write = [norm_zona(w) for w in write]
        if any(not w or w == ".." or w.startswith("../") or w.startswith("/")
               or w.startswith("~") for w in write):
            errs.append(f"{quien}: permisos.write rutas relativas a la "
                        f"zona del proyecto: {write}")
    else:
        write = None
    if "fs" in raw:
        fs = raw["fs"]
        if fs not in FS_ORDEN:
            errs.append(f"{quien}: permisos.fs invalido {fs!r}")
            fs = "solo-lectura"
        if write is None:
            write = {"solo-lectura": [], "lab": ["lab/**", "informe/**"],
                     "escritura": ["**"]}[fs]
        else:
            _write_coherente(fs, write, quien, errs)
    elif write is None:
        fs, write = "solo-lectura", []
    else:
        techo = FS_TECHO_WRITE["solo-lectura"]
        fs = "solo-lectura" if all(
            patron_contenido_union(w, techo) for w in write) \
            else "escritura"
    return {"fs": fs, "write": write, "exec": ejec, "red": red,
            "board": board_}


def _recortar_write(write, fs):
    """write recortado al techo de fs sin ampliar: patrones ya dentro,
    o el techo mismo si el patron original lo contenia (p. ej. **)."""
    techo = FS_TECHO_WRITE.get(fs)
    if not techo:
        return list(write)
    salida = [w for w in write
              if patron_contenido_union(w, techo)]
    for t in techo:
        if t not in salida and patron_contenido_union(t, write):
            salida.append(t)
    return salida


def estrechar(perfil_perm, plan_raw, quien, errs):
    """Permisos efectivos: el plan estrecha, nunca amplía. Bajar fs sin
    declarar write recorta write al techo del nuevo fs."""
    if plan_raw is None:
        return perfil_perm
    plan_perm = norm_permisos(plan_raw, quien, errs)
    if plan_perm is None:
        return perfil_perm
    if perfil_perm is None:
        return plan_perm
    efectivo = dict(perfil_perm)
    if isinstance(plan_raw, dict):
        if "fs" in plan_raw:
            if FS_ORDEN[plan_perm["fs"]] > FS_ORDEN[perfil_perm["fs"]]:
                errs.append(f"{quien}: permisos del plan amplia fs "
                            f"({perfil_perm['fs']} -> {plan_perm['fs']})")
            else:
                efectivo["fs"] = plan_perm["fs"]
                if "write" not in plan_raw:
                    efectivo["write"] = _recortar_write(
                        perfil_perm["write"], plan_perm["fs"])
        if "exec" in plan_raw:
            if EXEC_ORDEN[plan_perm["exec"]] > EXEC_ORDEN[perfil_perm["exec"]]:
                errs.append(f"{quien}: permisos del plan amplia exec "
                            f"({perfil_perm['exec']} -> {plan_perm['exec']})")
            else:
                efectivo["exec"] = plan_perm["exec"]
        if "red" in plan_raw:
            if plan_perm["red"] and not perfil_perm["red"]:
                errs.append(f"{quien}: permisos del plan amplia red")
            else:
                efectivo["red"] = plan_perm["red"]
        if "board" in plan_raw:
            if BOARD_ORDEN[plan_perm["board"]] > \
                    BOARD_ORDEN[perfil_perm["board"]]:
                errs.append(f"{quien}: permisos del plan amplia board "
                            f"({perfil_perm['board']} -> {plan_perm['board']})")
            else:
                efectivo["board"] = plan_perm["board"]
        if "write" in plan_raw:
            for patron in plan_perm["write"]:
                if not patron_contenido_union(
                        patron, perfil_perm["write"]):
                    errs.append(f"{quien}: permisos del plan amplia write: "
                                f"{patron} fuera de {perfil_perm['write']}")
            efectivo["write"] = plan_perm["write"]
    _write_coherente(efectivo["fs"], efectivo["write"], quien, errs)
    return efectivo


def _sin_duplicadas(pares):
    """object_pairs_hook: clave JSON duplicada = error, no 'gana el
    ultimo' en silencio (un merge accidental ampliaba permisos)."""
    salida = {}
    for k, v in pares:
        if k in salida:
            raise ValueError(f"clave JSON duplicada: {k!r}")
        salida[k] = v
    return salida


def cargar_manifiesto(base):
    """(manifiesto, errores de esquema). Nunca crash por tipos."""
    man = os.path.join(base, "manifiesto.json")
    if not os.path.isfile(man):
        return None, [f"sin manifiesto en {base} (define perfiles_dir en el plan)"]
    if not _contenido_en(os.path.realpath(man), os.path.realpath(base)):
        return None, [f"manifiesto fuera de perfiles_dir (symlink): {man}"]
    try:
        with open(man, encoding="utf-8") as fh:
            datos = json.load(fh, object_pairs_hook=_sin_duplicadas)
    except Exception as e:
        return None, [f"manifiesto de perfiles invalido en {man}: {e}"]
    errs = []
    if not isinstance(datos, dict):
        return None, [f"manifiesto debe ser objeto JSON: {man}"]
    desconocidas = set(datos) - {"version", "descripcion", "perfiles",
                                 "frentes"}
    if desconocidas:
        errs.append(f"manifiesto claves desconocidas {sorted(desconocidas)}")
    version = datos.get("version", 1)  # sin version: biblioteca v1 legada
    if version not in (1, 2) or isinstance(version, bool):
        errs.append(f"manifiesto version no soportada: {version!r} (validas: 1, 2)")
    perfiles = datos.get("perfiles")
    if not isinstance(perfiles, dict) or not perfiles:
        errs.append("manifiesto sin perfiles (objeto no vacio)")
        perfiles = {}
    for nombre, d in perfiles.items():
        quien = f"manifiesto perfil {nombre}"
        if not isinstance(d, dict):
            errs.append(f"{quien}: debe ser objeto"); continue
        desconocidas = set(d) - {"archivo", "descripcion", "frentes",
                                 "skills", "permisos", "tareas"}
        if desconocidas:
            errs.append(f"{quien}: claves desconocidas "
                        f"{sorted(desconocidas)}")
        if not _es_str(d.get("archivo")) or not d["archivo"].strip():
            errs.append(f"{quien}: archivo debe ser texto no vacio")
        if not _lista_str(d.get("skills")) or not d.get("skills"):
            errs.append(f"{quien}: skills debe ser lista no vacia de textos")
        if "frentes" in d and not _lista_str(d["frentes"]):
            errs.append(f"{quien}: frentes debe ser lista de textos")
        if "descripcion" in d and not _es_str(d["descripcion"]):
            errs.append(f"{quien}: descripcion debe ser texto")
        if "tareas" in d:
            tareas = d["tareas"]
            if not isinstance(tareas, dict) or not tareas:
                errs.append(f"{quien}: tareas debe ser objeto no vacio "
                            "tipo->[skills]")
            else:
                for tipo, refs_t in tareas.items():
                    if not _es_str(tipo) or \
                            not SKILL_LOGICA_RE.match(tipo):
                        errs.append(f"{quien}: tipo de tarea invalido "
                                    f"{tipo!r} (slug minusculas)")
                    if not _lista_str(refs_t) or not refs_t:
                        errs.append(f"{quien}: tareas.{tipo} debe ser "
                                    "lista no vacia de skills")
                    elif len(set(refs_t)) != len(refs_t):
                        errs.append(f"{quien}: tareas.{tipo} con skills "
                                    "duplicadas")
        if version == 2 and not isinstance(d.get("permisos"), dict):
            # v2 sin permisos desactivaba la puerta solo-lectura en
            # silencio: es error de esquema, en cualquier modo.
            errs.append(f"{quien}: manifiesto v2 exige permisos por perfil "
                        "(objeto; sin permisos no hay puerta solo-lectura)")
        elif "permisos" in d and d["permisos"] is not None:
            norm_permisos(d["permisos"], quien, errs)
    frentes = datos.get("frentes", {})
    if not isinstance(frentes, dict) or not all(
            _es_str(k) and _es_str(v) for k, v in frentes.items()):
        errs.append("manifiesto frentes debe ser objeto texto->perfil")
        frentes = {}
    for frente, nombre in frentes.items():
        if nombre not in perfiles:
            errs.append(f"manifiesto frente {frente}: perfil inexistente {nombre}")
        elif isinstance(perfiles[nombre], dict) and \
                frente not in (perfiles[nombre].get("frentes") or []):
            errs.append(f"manifiesto frente {frente}: no declarado en "
                        f"perfil {nombre}.frentes")
    for nombre, d in perfiles.items():
        if isinstance(d, dict):
            for frente in d.get("frentes") or []:
                if frentes.get(frente) != nombre:
                    errs.append(f"manifiesto perfil {nombre}: frente {frente} "
                                "sin correspondencia en frentes")
    return (datos if not errs else datos), errs


_HASH_CACHE = {}


def _sha256(ruta):
    try:
        st = os.stat(ruta)
        clave = (os.path.realpath(ruta), st.st_mtime_ns, st.st_size)
    except OSError:
        clave = None
    if clave and clave in _HASH_CACHE:
        return _HASH_CACHE[clave]
    with open(ruta, "rb") as fh:
        valor = hashlib.sha256(fh.read()).hexdigest()
    if clave:
        _HASH_CACHE[clave] = valor
    return valor


def perfil_info(p, a_, cache=None, plan_dir=None):
    """Resolución completa del agente: errores, texto, skills absolutas,
    permisos efectivos y hashes. Sin perfil ni skills: como antes."""
    quien = f"agente {a_.get('name') if isinstance(a_, dict) else '?'}"
    info = {"errs": [], "texto": "", "skills": [], "permisos": None,
            "perfil": None, "hashes": {}, "avisos": [],
            "manifiesto_version": None, "permisos_origen": None,
            "bytes_perfil": 0, "bytes_skills": 0,
            "tipos": [], "skills_tarea": {}}
    if not isinstance(a_, dict):
        info["errs"].append("agente debe ser objeto"); return info
    extra = a_.get("skills", [])
    if extra is None:
        extra = []
    if not _lista_str(extra):
        info["errs"].append(f"{quien}: skills debe ser lista de textos")
        extra = []
    perfil = a_.get("perfil")
    if perfil is not None and (not _es_str(perfil) or not perfil.strip()
                               or _rompe_linea(perfil)):
        info["errs"].append(f"{quien}: perfil texto no vacio de una "
                            f"linea, sin controles ni separadores "
                            f"unicode: {perfil!r}")
        perfil = None
    base = PERFILES_DEFECTO
    if isinstance(p, dict) and p.get("perfiles_dir") is not None:
        if _es_str(p["perfiles_dir"]) and p["perfiles_dir"].strip() \
                and not _rompe_linea(p["perfiles_dir"]):
            # relativo contra el directorio del plan/repo, nunca el CWD
            base = _abs_declarada(p["perfiles_dir"], plan_dir)
        else:
            info["errs"].append("perfiles_dir texto no vacio de una linea")
    base = os.path.abspath(base)
    refs = []
    if perfil:
        info["perfil"] = perfil
        if cache is not None and base in cache:
            manifiesto, errs_man = cache[base]
        else:
            manifiesto, errs_man = cargar_manifiesto(base)
            if cache is not None:
                cache[base] = (manifiesto, errs_man)
        info["errs"] += [f"{quien}: {e}" if not e.startswith("manifiesto")
                         else e for e in errs_man]
        perfiles = (manifiesto or {}).get("perfiles") or {}
        datos = perfiles.get(perfil) if isinstance(perfiles, dict) else None
        if manifiesto is not None and datos is None and not errs_man:
            info["errs"].append(
                f"{quien}: perfil inexistente {perfil} "
                f"(validos: {', '.join(sorted(perfiles))})")
        if isinstance(datos, dict):
            archivo = datos.get("archivo")
            if _es_str(archivo) and archivo.strip():
                if os.path.isabs(os.path.expanduser(archivo)):
                    info["errs"].append(
                        f"{quien}: archivo de perfil absoluto rechazado: "
                        f"{archivo} (relativo y contenido en perfiles_dir)")
                else:
                    ruta = os.path.realpath(os.path.join(base, archivo))
                    if not _contenido_en(ruta, os.path.realpath(base)):
                        info["errs"].append(
                            f"{quien}: archivo de perfil fuera de "
                            f"perfiles_dir: {archivo}")
                    elif not os.path.isfile(ruta):
                        info["errs"].append(
                            f"{quien}: archivo de perfil no encontrado {ruta}")
                    else:
                        with open(ruta, encoding="utf-8") as fh:
                            info["texto"] = fh.read().strip()
                        if not info["texto"]:
                            info["errs"].append(
                                f"{quien}: archivo de perfil vacio: {archivo}")
                        info["hashes"]["sha256_perfil"] = _sha256(ruta)
                        info["hashes"]["sha256_manifiesto"] = _sha256(
                            os.path.join(base, "manifiesto.json"))
            if _lista_str(datos.get("skills")):
                refs += datos["skills"]
            # Skills exactas por tarea (g09): solo los tipos de las
            # tareas de ESTE agente; tipo ajeno al perfil = error.
            tipos_agente = []
            if isinstance(p, dict) and isinstance(p.get("tasks"), list):
                for t in p["tasks"]:
                    if isinstance(t, dict) and \
                            t.get("agent") == a_.get("name") and \
                            _es_str(t.get("tipo")) and \
                            t["tipo"] not in tipos_agente:
                        tipos_agente.append(t["tipo"])
            tareas_man = datos.get("tareas") \
                if isinstance(datos.get("tareas"), dict) else {}
            for tipo in tipos_agente:
                refs_t = tareas_man.get(tipo)
                if not _lista_str(refs_t) or not refs_t:
                    info["errs"].append(
                        f"{quien}: tipo de tarea {tipo!r} no declarado "
                        f"en perfil {perfil} (validos: "
                        f"{', '.join(sorted(tareas_man)) or 'ninguno'}); "
                        "asigna el perfil de esa tarea o quita el tipo")
                else:
                    info["tipos"].append(tipo)
                    info["skills_tarea"][tipo] = list(refs_t)
                    refs += refs_t
            version = (manifiesto or {}).get("version", 1)
            info["manifiesto_version"] = version
            if isinstance(datos.get("permisos"), dict):
                info["permisos"] = norm_permisos(
                    datos["permisos"], quien, info["errs"])
                info["permisos_origen"] = "manifiesto"
            elif version != 2:
                # v1 legado sin permisos: nunca silencio. En seguridad se
                # aplica solo-lectura por defecto (write=[]: toda tarea
                # write se rechaza; el plan solo puede estrechar). Fuera
                # de seguridad se conserva el comportamiento legado (sin
                # puerta del manifiesto) para no romper bibliotecas v1,
                # pero el aviso queda en brief y registro de pizarra.
                if isinstance(p, dict) and p.get("mode") == "seguridad":
                    info["permisos"] = {"fs": "solo-lectura", "write": [],
                                        "exec": "no", "red": False,
                                        "board": "publish"}
                    info["permisos_origen"] = "defecto-seguridad-v1"
                    info["avisos"].append(
                        "perfil de manifiesto v1 sin permisos en modo "
                        "seguridad: solo-lectura por defecto aplicada "
                        "(write=[]); declara permisos en un manifiesto v2 "
                        "para otra puerta")
                else:
                    info["avisos"].append(
                        "perfil de manifiesto v1 sin permisos: sin puerta "
                        "solo-lectura del manifiesto (comportamiento "
                        "legado); en modo seguridad se aplicaria "
                        "solo-lectura por defecto (write=[])")
            # v2 sin permisos: ya es error de esquema en cargar_manifiesto
    refs += extra
    if refs:
        # override declarado roto: error, no snapshot en silencio
        info["errs"] += errores_raices_declaradas(p, plan_dir)
    for ref in refs:
        ruta, err = resolver_skill(p, ref, base, quien, plan_dir)
        if err:
            info["errs"].append(err)
        elif ruta not in info["skills"]:
            info["skills"].append(ruta)
    if perfil and not info["skills"] and not info["errs"]:
        info["errs"].append(f"{quien}: perfil {perfil} sin skills")
    info["permisos"] = estrechar(info["permisos"], a_.get("permisos"),
                                  quien, info["errs"])
    if info["permisos"] and not info["permisos_origen"]:
        info["permisos_origen"] = "plan"
    if not perfil and info["permisos"] is None and isinstance(p, dict) \
            and p.get("mode") == "seguridad":
        # Sin perfil en seguridad y sin permisos declarados: defecto
        # solo-lectura con aviso, como v1. Antes el motivo bastaba y no
        # habia puerta ninguna (write a cualquier zona validaba).
        info["permisos"] = {"fs": "solo-lectura", "write": [],
                            "exec": "no", "red": False, "board": "publish"}
        info["permisos_origen"] = "defecto-seguridad-sin-perfil"
        info["avisos"].append(
            "agente sin perfil en modo seguridad sin permisos "
            "declarados: solo-lectura por defecto aplicada (write=[], "
            "exec=no, red=false); declara permisos en el plan para "
            "otra puerta")
    if info["skills"]:
        info["hashes"]["sha256_skills"] = {s: _sha256(s)
                                           for s in info["skills"]}
    info["bytes_perfil"] = len(info["texto"].encode("utf-8"))
    info["bytes_skills"] = sum(os.path.getsize(s) for s in info["skills"]
                                if os.path.isfile(s))
    return info


def perfil_agente(p, a_, plan_dir=None):
    # (errores, texto_perfil, skills absolutas). Sin perfil ni skills
    # devuelve ([], "", []) y el plan se comporta como antes.
    info = perfil_info(p, a_, plan_dir=plan_dir)
    return info["errs"], info["texto"], info["skills"]


def _claves_desconocidas(obj, validas, quien, errs):
    for k in sorted(set(obj) - validas, key=str):
        cerca = difflib.get_close_matches(str(k), sorted(validas), n=1)
        errs.append(f"{quien}: clave desconocida {k!r}"
                    + (f" (¿quisiste decir {cerca[0]!r}?)" if cerca else "")
                    + "; un typo no debe desactivar una puerta en silencio")


def _entero_positivo(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _numero_no_negativo(v):
    # bool es subclase de int y NaN/inf vienen de JSON (NaN/Infinity
    # los acepta json.load): ninguno es un tope, todos se rechazan.
    return isinstance(v, (int, float)) and not isinstance(v, bool) \
        and math.isfinite(v) and v >= 0


def limites_contables(p):
    """Topes contables resueltos del plan (defecto seguro por
    nivel de board.py + lo que fije el bloque limites +
    presupuesto_bytes como bytes/agente). Una sola fuente:
    board._limites_resolver, no una copia."""
    lim = p.get("limites") if isinstance(p.get("limites"), dict) \
        else {}
    valores = {k: lim[k] for k in CLAVES_LIMITES_CONTABLES
               if k in lim}
    if "presupuesto_bytes" in p and \
            "max_bytes_arranque_agente" not in valores:
        valores["max_bytes_arranque_agente"] = \
            p["presupuesto_bytes"]
    return _board_modulo()._limites_resolver(
        p.get("level", "estandar"), valores)


def _errores_limites(p):
    """Topes duros Capy 2, comprobados en validate y otra vez en
    launch antes de tocar el FS (launch sin validate no despacha):
    max_agentes contra la lista real, suma de coste_estimado_usd de
    las tareas contra max_coste_usd y tiempo_estimado_s de cada
    tarea contra max_tiempo_s (por trabajo). Sin `limites` no hay
    topes (planes legados), pero coste/tiempo declarados en una
    tarea se tipan igual: un negativo/bool/string no pasa en
    silencio. Con `limites`, los tres topes y la estimacion de cada
    tarea son obligatorios: ausente = rechazo, no limite infinito."""
    errs = []
    tasks = p.get("tasks") if isinstance(p.get("tasks"), list) else []
    for t in tasks:
        if not isinstance(t, dict):
            continue
        tid = t.get("id")
        if "coste_estimado_usd" in t and not _numero_no_negativo(
                t["coste_estimado_usd"]):
            errs.append(f"{tid}: coste_estimado_usd debe ser numero "
                        f"finito >=0, no {t['coste_estimado_usd']!r}")
        if "tiempo_estimado_s" in t and not _entero_positivo(
                t["tiempo_estimado_s"]):
            errs.append(f"{tid}: tiempo_estimado_s debe ser entero "
                        f"positivo (segundos), no "
                        f"{t['tiempo_estimado_s']!r}")
    if "limites" not in p:
        return errs
    limites = p["limites"]
    if not isinstance(limites, dict):
        return errs + ["limites debe ser objeto de topes "
                       "(legado Capy2 y/o contables F1)"]
    _claves_desconocidas(limites, CLAVES_LIMITES, "limites", errs)
    if not limites:
        errs.append("limites vacio: ningun tope; quita el bloque "
                    "(defecto seguro por nivel) o fija topes")
    # Legado Capy2 todo-o-nada SOLO si viene alguna clave suya:
    # un plan solo-contable no necesita USD ficticio.
    if CLAVES_LIMITES_LEGADO & set(limites):
        for clave in sorted(CLAVES_LIMITES_LEGADO - set(limites)):
            errs.append(f"limites.{clave} ausente: el bloque "
                        "legado Capy2 es todo-o-nada (los tres "
                        "topes o ninguno; un tope ausente no es "
                        "limite infinito)")
    for clave in sorted(CLAVES_LIMITES_CONTABLES & set(limites)):
        if not _entero_positivo(limites[clave]):
            errs.append(f"limites.{clave} debe ser entero "
                        f"positivo, no {limites[clave]!r}")
    if "presupuesto_bytes" in p and \
            "max_bytes_arranque_agente" in limites and \
            p["presupuesto_bytes"] != \
            limites["max_bytes_arranque_agente"]:
        errs.append(
            "presupuesto_bytes y "
            "limites.max_bytes_arranque_agente difieren "
            f"({p['presupuesto_bytes']} != "
            f"{limites['max_bytes_arranque_agente']}): es el "
            "mismo tope, una sola fuente")
    try:
        contables = limites_contables(p)
    except SystemExit as e:
        errs.append(str(e))
        contables = None
    if contables:
        if contables["max_concurrencia"] > \
                contables["max_agentes_intento"]:
            errs.append(
                "limites.max_concurrencia mayor que "
                "max_agentes_intento: nunca se alcanzaria")
        agentes_plan = p.get("agents") \
            if isinstance(p.get("agents"), list) else []
        if len(agentes_plan) > contables["max_agentes_intento"]:
            errs.append(
                f"limites.max_agentes_intento="
                f"{contables['max_agentes_intento']} superado: el "
                f"plan ya despacha {len(agentes_plan)} agentes "
                "sin contar follow-ups")
    max_agentes = limites.get("max_agentes")
    if "max_agentes" in limites and not _entero_positivo(max_agentes):
        errs.append(f"limites.max_agentes debe ser entero positivo, "
                    f"no {max_agentes!r}")
        max_agentes = None
    max_coste = limites.get("max_coste_usd")
    if "max_coste_usd" in limites and not (
            _numero_no_negativo(max_coste) and max_coste > 0):
        errs.append(f"limites.max_coste_usd debe ser numero finito "
                    f">0, no {max_coste!r}")
        max_coste = None
    max_tiempo = limites.get("max_tiempo_s")
    if "max_tiempo_s" in limites and not _entero_positivo(max_tiempo):
        errs.append(f"limites.max_tiempo_s debe ser entero positivo "
                    f"(segundos por trabajo), no {max_tiempo!r}")
        max_tiempo = None
    agents = p.get("agents") if isinstance(p.get("agents"), list) else []
    if max_agentes is not None and len(agents) > max_agentes:
        errs.append(f"limites.max_agentes={max_agentes} superado: el "
                    f"plan despacha {len(agents)} agentes; recorta "
                    "el equipo o sube el tope en el plan")
    total_coste = Decimal(0)
    legado = bool(CLAVES_LIMITES_LEGADO & set(limites))
    for t in tasks:
        if not isinstance(t, dict):
            continue
        tid = t.get("id")
        if legado and "coste_estimado_usd" not in t:
            errs.append(f"{tid}: falta coste_estimado_usd (limites."
                        "max_coste_usd lo exige en cada tarea; sin "
                        "estimacion no hay tope que comprobar)")
        elif "coste_estimado_usd" in t and _numero_no_negativo(
                t["coste_estimado_usd"]):
            total_coste += Decimal(str(t["coste_estimado_usd"]))
        if legado and "tiempo_estimado_s" not in t:
            errs.append(f"{tid}: falta tiempo_estimado_s (limites."
                        "max_tiempo_s lo exige en cada tarea; sin "
                        "estimacion no hay tope que comprobar)")
        elif max_tiempo is not None and \
                "tiempo_estimado_s" in t and _entero_positivo(
                t["tiempo_estimado_s"]) \
                and t["tiempo_estimado_s"] > max_tiempo:
            errs.append(f"{tid}: tiempo_estimado_s="
                        f"{t['tiempo_estimado_s']} supera limites."
                        f"max_tiempo_s={max_tiempo} por trabajo; "
                        "parte la tarea o sube el tope en el plan")
    if max_coste is not None and total_coste > Decimal(str(max_coste)):
        errs.append(f"limites.max_coste_usd={max_coste} superado: la "
                    f"suma de coste_estimado_usd de las tareas es "
                    f"{total_coste}; recorta alcance o sube el tope "
                    "en el plan")
    return errs


def _objective_placeholder(objetivo):
    """Placeholder exacto o con sufijo de relleno (seq 764): 'TODO:
    definir...', 'TBD pendiente', 'placeholder de relleno'. Un
    objetivo real que empieza por 'Todo el equipo...' no es
    placeholder: 'todo'/'pendiente' solo cuentan con separador o
    si todo el texto es vocabulario de relleno."""
    plano = unicodedata.normalize("NFKD", objetivo).encode(
        "ascii", "ignore").decode().casefold()
    palabras = re.findall(r"[a-z0-9]+", plano)
    if not palabras:
        return True
    compacto = "".join(palabras)
    if compacto in ("todo", "tbd", "placeholder", "xxx", "xxxx",
                    "pendiente", "sinobjetivo"):
        return True
    if palabras[0] in ("tbd", "placeholder", "xxx", "xxxx"):
        return True
    if palabras[:2] == ["sin", "objetivo"]:
        return True
    if re.match(r"\s*(todo|pendiente)\s*[:\-–—]", plano):
        return True
    relleno = {"todo", "tbd", "placeholder", "pendiente", "sin",
               "objetivo", "definir", "por", "de", "completar",
               "rellenar", "escribir", "determinar", "relleno",
               "esto", "es", "un", "una", "el", "la", "explicativo"}
    return bool({"todo", "tbd", "placeholder", "pendiente"}
                & set(palabras)) and set(palabras) <= relleno


def _errores_permisos_tarea(t, kind, zonas, info, es_coordinador=False):
    """Matriz kind->capacidades contra permisos efectivos. Sin permisos
    (legado fuera de seguridad) no hay puerta, como antes."""
    if not info or not info.get("permisos") or kind is None:
        return []
    perm, errs, tid = info["permisos"], [], t.get("id")
    if kind in KINDS_ESCRIBEN:
        limites = perm["write"]
        for z in zonas:
            if not patron_contenido_union(z, limites):
                errs.append(
                    f"{tid}: {kind} fuera de permisos.write de "
                    f"{t.get('agent')}: {z} no esta contenido en "
                    f"{limites} (solo-lectura por codigo; la pizarra no "
                    "impide escribir en FS, esta puerta es "
                    "validate+registro)")
    # seq 486: la integration del coordinador es coordinar (deduplicar,
    # cerrar), no ejecutar en lab; ningun perfil coordinador tiene
    # exec y el plan real no validaba. Solo esa tarea queda exenta de
    # exec; la contencion de escritura de arriba sigue aplicando.
    if kind in KINDS_EXEC and not (es_coordinador
                                   and kind == "integration") \
            and EXEC_ORDEN[perm["exec"]] < EXEC_ORDEN[KINDS_EXEC[kind]]:
        errs.append(f"{tid}: kind {kind} exige permisos.exec>="
                    f"{KINDS_EXEC[kind]} y {t.get('agent')} tiene "
                    f"exec={perm['exec']}")
    if kind in KINDS_RED and not perm["red"]:
        errs.append(f"{tid}: kind {kind} exige permisos.red=true y "
                    f"{t.get('agent')} tiene red=false")
    return errs


def _rutas_lectura(mode, es_coordinador=False, equipo=True):
    """Todo lo que el brief manda leer (401 + seq 560): SKILL.md,
    detail del modo y los comunes que SKILL manda a un equipo
    (pizarra para publicar/ack/cerrar, verificacion para verificar/
    revisar y brief.md, la plantilla de delegacion que SKILL manda
    al montar equipo >=2 frentes: seq 740, se cuenta a todo el
    equipo, no solo al coordinador). El presupuesto cuenta
    exactamente esta lista: ni menos (subcuenta 560/740) ni lectura
    que nadie mando."""
    modos = [mode] if isinstance(mode, str) else list(mode)
    modos = [_mode_canonico(m) for m in modos]
    rutas = [os.path.join(PERFILES_DEFECTO, "SKILL.md")] + [
        os.path.join(PERFILES_DEFECTO, "detail", f"modo-{m}.md")
        for m in dict.fromkeys(modos)] + [
             os.path.join(PERFILES_DEFECTO, "detail", "pizarra.md"),
             os.path.join(PERFILES_DEFECTO, "detail",
                          "verificacion.md")]
    if equipo:
        rutas.append(os.path.join(PERFILES_DEFECTO, "detail",
                                  "brief.md"))
    if "seguridad" in modos:
        # g07: indice de la memoria de patrones confirmados; solo el
        # indice entra en el arranque (bytes contados aqui), las
        # plantillas se leen bajo demanda segun senales (bytes
        # declarados en el propio indice).
        rutas.append(os.path.join(PERFILES_DEFECTO,
                                  "patrones-seguridad", "INDICE.md"))
    return rutas


def _bytes_lectura(mode, es_coordinador=False, equipo=True):
    return sum(os.path.getsize(r)
               for r in _rutas_lectura(mode, es_coordinador, equipo)
               if os.path.isfile(r))


# Ruta canonica de db para el estimado de arranque: validate no conoce
# la --db de launch y la ruta real movia el total 453 B entre validate
# y launch (seq 599). El estimado es el mismo numero en los dos. La
# canonica es larga a proposito (seq 740: con db de 240 caracteres el
# brief real superaba el estimado en ~450 B/agente y presupuesto=
# estimado pasaba los dos con el arranque real por encima): la ruta
# de db entra dos veces en el brief (CONTEXTO y definicion de B), asi
# que con canonica de 201 el estimado cubre cualquier db real de
# hasta 201 caracteres; launch suma el exceso si la db real es mas
# larga y la puerta del plan se aplica sobre ese total real.
_DB_CANONICA = "/" + "d" * 191 + "/board.db"
_DB_EN_BRIEF = 2  # CONTEXTO + definicion de B


def _estimado_arranque(p, a_, info, coord):
    """Unico estimado de arranque por agente (seq 599/560): brief
    canonico (token de longitud real, db canonica) + skills + lectura
    obligatoria completa. validate y launch usan este numero."""
    nombre = a_["name"]
    brief = _brief(p, a_, info, _DB_CANONICA, coord,
                   agent_token="0" * 64)
    modos_agente = [_mode_canonico(p.get("mode", "crear"))] + [
        _mode_canonico(t["mode"]) for t in p.get("tasks") or []
        if isinstance(t, dict) and t.get("agent") == nombre
        and t.get("mode")]
    return len(brief.encode("utf-8")) + info["bytes_skills"] \
        + _bytes_lectura(modos_agente,
                         es_coordinador=(nombre == coord),
                         equipo=len(p.get("agents") or []) >= 2)


def validate(p, plan_dir=None):
    return _validate(p, plan_dir)[0]


def _validate(p, plan_dir=None):
    """(errores, infos): snapshot unico de perfil_info. launch usa este
    snapshot (una sola lectura de manifiesto/skills: lo validado es lo
    que entra en brief y registro, sin segunda lectura divergente)."""
    errs = []
    if not isinstance(p, dict):
        return ["plan debe ser objeto JSON"], {}
    _claves_desconocidas(p, CLAVES_PLAN, "plan", errs)
    if "presupuesto_bytes" in p and (
            not isinstance(p["presupuesto_bytes"], int)
            or isinstance(p["presupuesto_bytes"], bool)
            or p["presupuesto_bytes"] <= 0):
        errs.append("presupuesto_bytes debe ser entero positivo "
                    "(bytes de arranque por agente: brief+skills+lectura "
                    "obligatoria)")
    objetivo = p.get("objective")
    if _es_str(objetivo) and len(objetivo) > 4096:
        errs.append("objective maximo 4096 caracteres (cota de la pizarra)")
    if not _es_str(objetivo) or not objetivo.strip():
        errs.append("objective obligatorio (texto no vacio)")
    elif _objective_placeholder(objetivo):
        # seq 600/764: objective=TODO (o con sufijo de relleno:
        # "TODO: definir...") validaba y launch creaba la pizarra
        # con un objetivo placeholder. Un objetivo corto real sigue
        # valiendo ("Todo el equipo revisa X" no es placeholder).
        errs.append(f"objective placeholder rechazado: {objetivo!r} "
                    "(texto real, no TODO/TBD ni relleno)")
    elif _rompe_linea(objetivo):
        errs.append("objective de una linea (sin controles ni separadores "
                    "unicode U+2028/U+2029/U+0085: inyecta el brief)")
    mode = _mode_canonico(p.get("mode", "crear"))
    if mode not in MODOS:
        errs.append(f"mode invalido: {mode!r}")
    level = p.get("level", "estandar")
    if level not in NIVELES:
        errs.append(f"level invalido: {level!r}")
    if "acceptance" in p and not (_es_str(p["acceptance"])
                                  and len(p["acceptance"]) <= 4096
                                  and not _rompe_linea(p["acceptance"])):
        errs.append("acceptance texto de una linea (sin controles ni "
                    "separadores unicode U+2028/U+2029/U+0085: entra "
                    "en la linea CONTEXTO del brief)")
    if "perfiles_dir" in p and not (_es_str(p["perfiles_dir"])
                                    and p["perfiles_dir"].strip()
                                    and not _rompe_linea(p["perfiles_dir"])):
        errs.append("perfiles_dir texto no vacio de una linea")
    errs += errores_raices_declaradas(p, plan_dir)
    errs += _errores_limites(p)
    agents = p.get("agents")
    if not isinstance(agents, list) or not agents:
        errs.append("agents debe ser lista no vacia"); agents = []
    tasks = p.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        errs.append("tasks debe ser lista no vacia"); tasks = []
    if level == "expres" and (len(tasks) > 1 or len(agents) > 1):
        errs.append("exprés con equipo: va solo")
    if "coordinator" in p and p["coordinator"] not in [
            a.get("name") for a in agents if isinstance(a, dict)]:
        errs.append(f"coordinator no es un agente del plan: {p['coordinator']!r}")

    cache, infos, nombres = {}, {}, []
    for a_ in agents:
        if not isinstance(a_, dict):
            errs.append("agente debe ser objeto"); continue
        _claves_desconocidas(a_, CLAVES_AGENTE,
                             f"agente {a_.get('name')!r}", errs)
        nombre = a_.get("name")
        if not _es_str(nombre) or not NOMBRE_RE.match(nombre) \
                or ".." in nombre or len(nombre) > 64:
            errs.append(f"agente {nombre!r}: nombre inseguro o vacio")
            continue
        nombres.append(nombre)
        if "role" in a_ and not (_es_str(a_["role"]) and a_["role"].strip()
                                 and len(a_["role"]) <= 64
                                 and not _rompe_linea(a_["role"])):
            errs.append(f"agente {nombre}: role texto no vacio de una "
                        "linea, sin controles ni separadores unicode "
                        "(entra en el registro de la pizarra)")
        if _es_str(a_.get("perfil")) and len(a_["perfil"]) > 64:
            # El perfil va como role a la pizarra (max 64, seq 520).
            errs.append(f"agente {nombre}: perfil maximo 64 caracteres "
                        "(va como role a la pizarra)")
        if a_.get("perfil") and a_.get("role") and a_["role"] != a_["perfil"]:
            errs.append(f"agente {nombre}: role {a_['role']!r} sobrescribe "
                        f"perfil {a_['perfil']!r}; el perfil manda")
        if "sin_perfil_motivo" in a_:
            motivo = a_["sin_perfil_motivo"]
            # Como objective/title: una linea, sin control, acotado; el
            # motivo entra en el brief y no debe inyectar instrucciones.
            if not (_es_str(motivo) and motivo.strip()
                    and len(motivo) <= 200
                    and not _rompe_linea(motivo)):
                errs.append(f"agente {nombre}: sin_perfil_motivo texto no "
                            "vacio de una linea, sin caracteres de control "
                            "ni separadores unicode U+2028/U+2029/U+0085 "
                            "y maximo 200 caracteres")
        # Agentes con mismo perfil/skills/permisos comparten resolucion
        # (plan de 50: perfil_info no se repite 50 veces). Solo se reusa
        # sin errores: los mensajes de error llevan el nombre del agente.
        firma = None
        try:
            firma = json.dumps(
                {**{k: a_.get(k) for k in
                    ("perfil", "skills", "permisos")},
                 "tipos": sorted({t["tipo"] for t in tasks
                                  if isinstance(t, dict)
                                  and t.get("agent") == a_.get("name")
                                  and _es_str(t.get("tipo"))})},
                sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError):
            firma = None
        if firma and firma in cache.get("infos", {}):
            infos[nombre] = copy.deepcopy(cache["infos"][firma])
        else:
            infos[nombre] = perfil_info(p, a_, cache, plan_dir)
            if firma and not infos[nombre]["errs"]:
                cache.setdefault("infos", {})[firma] = copy.deepcopy(
                    infos[nombre])
        errs += infos[nombre]["errs"]
    if len(set(nombres)) != len(nombres):
        errs.append("agentes duplicados")
    elif len({n.casefold() for n in nombres}) != len(nombres):
        # seq 764: a/A pasaban; briefs a.md/A.md colisionan en FS
        # insensible a mayusculas y en la pizarra son casi el mismo.
        errs.append("agentes que difieren solo en mayusculas "
                    f"({sorted(nombres)}): nombres unicos sin "
                    "distinguir mayusculas")
    presupuesto = p.get("presupuesto_bytes")
    _lim_plan = p.get("limites") if isinstance(
        p.get("limites"), dict) else {}
    if presupuesto is None and _entero_positivo(
            _lim_plan.get("max_bytes_arranque_agente")):
        presupuesto = _lim_plan["max_bytes_arranque_agente"]
    if isinstance(presupuesto, int) and not isinstance(presupuesto, bool) \
            and presupuesto > 0:
        # Estimado unico (seq 522/599/560): el mismo numero que usa
        # launch, con la lectura obligatoria completa. Antes validate
        # estimaba sin token y con db='board.db' y launch rechazaba
        # 453 B despues lo que validate habia dejado pasar.
        coord_est = p.get("coordinator") or (nombres[0] if nombres
                                             else "coordinador")
        _total_arranque = 0
        for a_ in agents:
            if not isinstance(a_, dict) or a_.get("name") not in infos:
                continue
            nombre, info = a_["name"], infos[a_["name"]]
            try:
                estimado = _estimado_arranque(p, a_, info, coord_est)
            except Exception:
                estimado = info["bytes_perfil"] + info["bytes_skills"] \
                    + _bytes_lectura(mode if mode in MODOS else "crear")
            _total_arranque += estimado
            if estimado > presupuesto:
                errs.append(
                    f"agente {nombre}: arranque estimado {estimado} bytes "
                    f"(brief+skills+lectura obligatoria, "
                    f"~{estimado // 4} tokens) supera "
                    f"presupuesto_bytes={presupuesto}; recorta skills "
                    "extra o sube el presupuesto del plan")
    if _entero_positivo(_lim_plan.get("max_bytes_arranque_total")):
        # Suma de arranque de los agentes del plan contra el
        # tope total explicito (follow-ups suman despues en la
        # reserva de la pizarra).
        coord_est = p.get("coordinator") or (nombres[0] if nombres
                                             else "coordinador")
        total_est = 0
        for a_ in agents:
            if isinstance(a_, dict) and a_.get("name") in infos:
                try:
                    total_est += _estimado_arranque(
                        p, a_, infos[a_["name"]], coord_est)
                except Exception:
                    pass
        if total_est > _lim_plan["max_bytes_arranque_total"]:
            errs.append(
                f"limites.max_bytes_arranque_total="
                f"{_lim_plan['max_bytes_arranque_total']} superado: "
                f"la suma de arranque estimado de los agentes es "
                f"{total_est} bytes")
    con_tareas = {t.get("agent") for t in tasks if isinstance(t, dict)}
    for nombre in nombres:
        if nombre not in con_tareas:
            # seq 600: agente sin tareas validaba y launch le creaba
            # brief y registro sin frente que reclamar.
            errs.append(f"agente {nombre}: sin tareas en el plan "
                        "(cada agente lanzado reclama al menos una; "
                        "quita el agente o dale una tarea)")
    for nombre, info in infos.items():
        if not info.get("permisos"):
            continue
        nivel_board = BOARD_ORDEN.get(info["permisos"].get("board"), 1)
        if nivel_board == 0 and nombre in con_tareas:
            errs.append(f"agente {nombre}: permisos.board=lectura con "
                        "tareas es contradictorio (el brief manda claim/"
                        "publish/done); sube board a publish o quita "
                        "sus tareas")
        # seq 526: permisos.board con enforcement en validate (la
        # pizarra no lo impone en runtime, mismo uid: residual
        # declarado en el brief). Revisar exige poder dar verdict,
        # pero solo si board viene declarado (perfil del manifiesto o
        # permisos.board explicito en el plan): el defecto publish de
        # un agente sin perfil en seguridad no es una declaracion y
        # un revisor humano con motivo sigue validando.
        agente_plan = next((a_ for a_ in agents if isinstance(a_, dict)
                            and a_.get("name") == nombre), {})
        board_declarado = info.get("permisos_origen") == "manifiesto" \
            or (isinstance(agente_plan.get("permisos"), dict)
                and "board" in agente_plan["permisos"])
        if board_declarado and nivel_board < BOARD_ORDEN["verdict"] \
                and any(
                isinstance(t, dict) and t.get("agent") == nombre
                and kind_canonico(t.get("kind", "write")) == "review"
                for t in tasks):
            errs.append(f"agente {nombre}: tarea review exige "
                        f"permisos.board>=verdict y tiene "
                        f"board={info['permisos'].get('board')} "
                        "(el revisor da el verdict en la pizarra)")
    if mode == "seguridad":
        if level == "expres":
            errs.append("seguridad nunca es expres")
        for a_ in agents:
            if isinstance(a_, dict) and not a_.get("perfil") and \
                    not a_.get("sin_perfil_motivo"):
                errs.append(f"agente {a_.get('name')}: seguridad sin perfil "
                            "es agente generico; perfil o sin_perfil_motivo")
    kinds = [kind_canonico(t.get("kind", "write"))
             for t in tasks if isinstance(t, dict)]
    if mode == "crear" and not any(
            isinstance(t, dict) and (
                kind_canonico(t.get("kind", "write")) == "phase0"
                or (isinstance(t.get("meta"), dict)
                    and t["meta"].get("phase0")))
            for t in tasks):
        errs.append("crear exige tarea kind=phase0 (sin phase0 la pizarra "
                    "bloquea claim)")
    # 526: el coordinador cierra; si su board viene declarado y no
    # es coordinar, el brief le manda un close que su permiso niega.
    coord_nombre = p.get("coordinator") or (nombres[0] if nombres
                                            else None)
    if coord_nombre in infos and infos[coord_nombre].get("permisos"):
        agente_coord = next((a_ for a_ in agents
                             if isinstance(a_, dict)
                             and a_.get("name") == coord_nombre), {})
        # Solo declaracion explicita en el plan (526 literal): un
        # perfil de manifiesto como coordinador es eleccion del
        # plan y su board publish no se le impone aqui.
        board_decl = (isinstance(agente_coord.get("permisos"), dict)
                      and "board" in agente_coord["permisos"])
        if board_decl and BOARD_ORDEN.get(
                infos[coord_nombre]["permisos"].get("board"), 1) \
                < BOARD_ORDEN["coordinar"]:
            errs.append(
                f"coordinador {coord_nombre}: permisos.board="
                f"{infos[coord_nombre]['permisos'].get('board')} "
                "declarado y el brief le manda close; exige "
                "board=coordinar")
    # 563: auditar profundo sin tarea review deja el verificador a
    # improvisacion del coordinador.
    if mode == "auditar" and level == "profundo" \
            and "review" not in kinds:
        errs.append("auditar profundo exige tarea kind=review "
                    "(verificador independiente de los findings)")
    if mode == "seguridad":
        if "scope" not in kinds:
            errs.append("seguridad exige tarea kind=scope (alcance autorizado "
                        "antes de tocar nada)")
        if "review" not in kinds:
            errs.append("seguridad exige tarea kind=review "
                        "(verificacion/PoC independiente)")

    ids, por_id = [], {}
    for t in tasks:
        if not isinstance(t, dict):
            errs.append("tarea debe ser objeto"); continue
        _claves_desconocidas(t, CLAVES_TAREA, f"tarea {t.get('id')!r}", errs)
        if "mode" in t and _mode_canonico(t.get("mode")) not in MODOS:
            errs.append(f"tarea {t.get('id')!r}: mode invalido "
                        f"{t.get('mode')!r} (subfrente de otro modo: "
                        "mode opcional por tarea)")
        tid = t.get("id")
        if not _es_str(tid) or not NOMBRE_RE.match(tid) or ".." in tid \
                or len(tid) > 64:
            errs.append(f"tarea {tid!r}: id inseguro o vacio"); continue
        ids.append(tid); por_id[tid] = t
    if len(set(ids)) != len(ids):
        errs.append("tareas duplicadas")

    def depends_de(t):
        d = t.get("depends", [])
        return d if _lista_str(d) else []

    for t in tasks:
        if not isinstance(t, dict) or t.get("id") not in por_id:
            continue
        tid = t["id"]
        if t.get("agent") not in nombres:
            errs.append(f"{tid}: agente desconocido {t.get('agent')!r}")
        kind = kind_canonico(t.get("kind", "write"))
        if kind is None:
            errs.append(f"{tid}: kind desconocido {t.get('kind')!r} "
                        f"(validos: {', '.join(sorted(KINDS | set(KIND_ALIAS)))})")
        if "title" in t and not (_es_str(t["title"]) and t["title"].strip()
                                 and len(t["title"]) <= 4096
                                 and not _rompe_linea(t["title"])):
            errs.append(f"{tid}: title texto no vacio de una linea, sin "
                        "controles ni separadores unicode "
                        "U+2028/U+2029/U+0085")
        elif _es_str(t.get("title", tid)) and not _board_modulo(
        )._clean_text(t.get("title", tid), 2):
            # Espejo de board cmd_task (seq 520): title TODO/x/ok
            # validaba y launch moria en la pizarra.
            errs.append(f"{tid}: title placeholder rechazado por la "
                        f"pizarra (texto real, no TODO/x/ok): "
                        f"{t.get('title', tid)!r}")
        for f in ("dentro", "fuera", "contrato", "evidencia", "parada"):
            if not _es_str(t.get(f)) or not t[f].strip():
                errs.append(f"{tid}: falta {f} (texto no vacio)")
            elif _rompe_linea(t[f]) or len(t[f]) > 8192:
                errs.append(f"{tid}: {f} de una linea y maximo 8192 "
                            "caracteres (sin controles ni separadores "
                            "unicode U+2028/U+2029/U+0085: inyecta el "
                            "brief; cota de detail de la pizarra)")
        if "tipo" in t and (not _es_str(t["tipo"]) or
                            not SKILL_LOGICA_RE.match(t["tipo"])):
            errs.append(f"{tid}: tipo debe ser slug de minusculas "
                        f"(skills por tarea del manifiesto): {t['tipo']!r}")
        if _es_str(t.get("kind")) and _rompe_linea(t["kind"]):
            errs.append(f"{tid}: kind de una linea (kind_original entra "
                        "en el registro de la tarea)")
        if "depends" in t and not _lista_str(t["depends"]):
            errs.append(f"{tid}: depends debe ser lista de ids")
        for d in depends_de(t):
            if d not in por_id:
                errs.append(f"{tid}: dependencia {d} inexistente")
            if d == tid:
                errs.append(f"{tid}: depende de si misma")
        files = t.get("files", [])
        if "files" in t and not _lista_str(files):
            errs.append(f"{tid}: files debe ser lista de rutas"); files = []
        zonas = []
        if len(files) > 64:
            errs.append(f"{tid}: files maximo 64 rutas")
        for f in files:
            if "\\" in f:
                # seq 764: src\..\lab\x.py normalizaba a lab/x.py y
                # pasaba permisos lab/**, pero en Linux el literal
                # con backslash es un fichero en la raiz de zona,
                # fuera de lab. Backslash no es separador aqui.
                errs.append(f"{tid}: file con backslash rechazado "
                            f"{f!r} (en Linux no es separador: usa "
                            "/; normalizarlo dejaba la zona real "
                            "fuera de la declarada)")
                continue
            if not f.strip() or "," in f or _rompe_linea(f) \
                    or len(f) > 256 or f.count("*") > 8 \
                    or len(f.split("/")) > 32:
                errs.append(f"{tid}: file invalido {f!r} (<=256, <=32 "
                            "segmentos, <=8 '*': cotas de la pizarra)")
                continue
            if f.strip().startswith(("~", "/")) or \
                    (len(f.strip()) > 1 and f.strip()[1] == ":"):
                errs.append(f"{tid}: file debe ser relativo a la zona "
                            f"del proyecto, no absoluto ni ~: {f!r}")
                continue
            z = norm_zona(f)
            if not z or z == ".." or z.startswith("../") \
                    or z.startswith("/"):
                errs.append(f"{tid}: file fuera de zona {f!r}"); continue
            try:
                _board_modulo().validate_pattern(z, "file")
            except SystemExit as e:
                # Espejo de board (seq 520): llaves {a,b}, clase
                # invertida o que cruza / mueren en launch si no aqui.
                errs.append(f"{tid}: file {f!r}: {e}"); continue
            zonas.append(z)
        if kind in ("write", "docs") and not zonas:
            # seq 600: docs sin files validaba sin zona declarada.
            errs.append(f"{tid}: tarea {kind} exige files "
                        "(zona de escritura)")
        if "meta" in t:
            if not isinstance(t["meta"], dict):
                errs.append(f"{tid}: meta debe ser objeto")
            else:
                try:
                    if len(json.dumps(t["meta"], ensure_ascii=False)
                           .encode("utf-8")) > 60000:
                        errs.append(f"{tid}: meta maximo 60000 bytes "
                                    "(cota de la pizarra con el registro "
                                    "del lanzador)")
                except (TypeError, ValueError):
                    errs.append(f"{tid}: meta no serializable a JSON")
                insegura = _meta_insegura(t["meta"])
                if insegura:
                    errs.append(f"{tid}: meta insegura ({insegura})")
        # solo-lectura por codigo: matriz kind->capacidades (todo kind
        # con files; zona glob contenida en el limite, no coincidencia
        # literal del patron como ruta)
        coord_plan = p.get("coordinator") or (nombres[0] if nombres
                                               else None)
        errs += _errores_permisos_tarea(
            t, kind, zonas, infos.get(t.get("agent")),
            es_coordinador=(t.get("agent") == coord_plan))
        if "reviews" in t and kind != "review":
            reviews = t.get("reviews")
            if not _es_str(reviews) or _rompe_linea(reviews) \
                    or reviews not in por_id:
                errs.append(f"{tid}: reviews debe ser id de tarea "
                            f"existente de una linea: {reviews!r}")
        if kind == "review":
            reviews = t.get("reviews")
            if not _es_str(reviews) or not reviews:
                errs.append(f"{tid}: review exige reviews")
            elif reviews not in por_id:
                errs.append(f"{tid}: reviews inexistente {reviews}")
            else:
                if por_id[reviews].get("agent") == t.get("agent"):
                    errs.append(f"{tid}: revisor=autor")
                # depends transitivo hasta la tarea revisada
                vistos, pila = set(), list(depends_de(t))
                while pila:
                    cur = pila.pop()
                    if cur in vistos:
                        continue
                    vistos.add(cur)
                    if cur in por_id:
                        pila += depends_de(por_id[cur])
                if reviews not in vistos:
                    errs.append(f"{tid}: review exige depends (transitivo) "
                                f"de {reviews}")
    # Zonas de escritura solapadas sin dependencia. Indexado por
    # segmentos literales iniciales (seq 517): dos zonas solo pueden
    # solapar si un prefijo literal es prefijo del otro; el resto ni
    # se compara. Antes producto NFA de cada par de files de cada par
    # de tareas (10 tareas x 64 files disjuntas: >50 s). Ancestros de
    # dependencia se calculan una vez, no por par.
    # seq 600: kind=test tambien entra en el solape: ejecuta y escribe
    # caches/snapshots en su zona, asi que test sobre la zona de un
    # write sin dependencia es una carrera igual que write/write.
    escritoras = [t for t in tasks if isinstance(t, dict)
                  and t.get("id") in por_id
                  and kind_canonico(t.get("kind", "write"))
                  in KINDS_ESCRIBEN | {"test"}]
    ancestros = {}
    for t in escritoras:
        vistos, pila = set(), list(depends_de(t))
        while pila:
            cur = pila.pop()
            if cur in vistos:
                continue
            vistos.add(cur)
            if cur in por_id:
                pila += depends_de(por_id[cur])
        ancestros[t["id"]] = vistos
    zonas_por_tarea = {
        t["id"]: [norm_zona(f) for f in t.get("files", [])
                  if _es_str(f) and norm_zona(f)]
        for t in escritoras}
    # Trie de prefijos literales: nodo = [hijos, [(tarea, zona)]]
    raiz_trie = [{}, []]
    for t in escritoras:
        for z in zonas_por_tarea[t["id"]]:
            nodo = raiz_trie
            for seg in _segmentos_literales(z):
                nodo = nodo[0].setdefault(seg, [{}, []])
            nodo[1].append((t["id"], z))
    pares_candidatos = set()
    for t in escritoras:
        for z in zonas_por_tarea[t["id"]]:
            nodo, candidatos = raiz_trie, list(raiz_trie[1])
            for seg in _segmentos_literales(z):
                nodo = nodo[0].get(seg)
                if nodo is None:
                    break
                candidatos += nodo[1]
            else:
                # Descendientes: prefijos que extienden el de z.
                pila = list(nodo[0].values())
                while pila:
                    hijo = pila.pop()
                    candidatos += hijo[1]
                    pila += hijo[0].values()
            for otra_id, otra_z in candidatos:
                if otra_id != t["id"]:
                    pares_candidatos.add(
                        (min(t["id"], otra_id), max(t["id"], otra_id)))
    for id_a, id_b in sorted(pares_candidatos):
        if id_a in ancestros[id_b] or id_b in ancestros[id_a]:
            continue
        if any(zonas_solapan(x, y)
               for x in zonas_por_tarea[id_a]
               for y in zonas_por_tarea[id_b]):
            errs.append(f"zonas solapadas {id_a}/{id_b}")
    # ciclos (iterativo: sin crash por profundidad)
    estado = {}
    for raiz in por_id:
        if estado.get(raiz):
            continue
        pila = [(raiz, iter(depends_de(por_id[raiz])))]
        estado[raiz] = 1
        camino = [raiz]
        while pila:
            nodo, it = pila[-1]
            avance = next(it, None)
            if avance is None:
                estado[nodo] = 2; pila.pop(); camino.pop()
            elif avance in por_id:
                if estado.get(avance) == 1:
                    errs.append("ciclo dependencias")
                elif not estado.get(avance):
                    estado[avance] = 1
                    pila.append((avance, iter(depends_de(por_id[avance]))))
                    camino.append(avance)
    # sin duplicados exactos (raiz declarada se chequea en plan y agente)
    return list(dict.fromkeys(errs)), infos


_BOARD_MOD = None


def _board_modulo():
    """board.py importado en proceso (una vez): launch de 50 agentes no
    spawnea un Python por agente/tarea (antes ~39 s solo en arranques).
    run_argv es la misma entrada que usa batch/serve de la pizarra."""
    global _BOARD_MOD
    if _BOARD_MOD is None:
        # COLUMNS fijo: sin el, argparse mide el terminal en cada
        # add_argument de cada build_parser (miles de syscalls).
        os.environ.setdefault("COLUMNS", "100")
        spec = importlib.util.spec_from_file_location(
            "enjambre_board", BOARD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        # Parser cacheado en NUESTRA copia importada: build_parser por
        # llamada dominaba launch (151 llamadas en un plan de 50).
        # parse_args crea namespace nuevo en cada llamada.
        construir = mod.build_parser
        cache = {}

        def build_parser_cacheado():
            if "parser" not in cache:
                cache["parser"] = construir()
            return cache["parser"]

        mod.build_parser = build_parser_cacheado
        _BOARD_MOD = mod
    return _BOARD_MOD


def board(db, *args, env=None):
    # argparse escribe usage en stderr real al fallar: se captura para
    # que el error salga solo por el SystemExit de aqui.
    # 615/739: credenciales presentadas por llamada (cred_env),
    # nunca en argv ni heredadas del entorno del proceso: sin
    # env, ninguna credencial autentica la llamada.
    with contextlib.redirect_stderr(io.StringIO()):
        salida, codigo = _board_modulo().run_argv(
            list(args), default_db=db, cred_env=dict(env or {}))
    if codigo:
        # Sin volcar args enteros (title/meta pueden ser grandes): basta
        # el comando y la salida de la pizarra, truncada.
        raise SystemExit(f"board {args[0] if args else ''}: "
                         f"{salida.strip()[:2000]}")
    try:
        return json.loads(salida)
    except Exception:
        return salida


# --- Frontera OS (bubblewrap), seq 594/596/597/602 ---
# Allowlist de raiz, no denylist: un escribible solo entra si esta
# contenido en una raiz permitida validada. Las raices de sistema y
# los sensibles del home nunca son raiz valida, asi que declarar
# raiz_permitida=/ o ~ no legitima /etc ni ~/.ssh.
_RAICES_SISTEMA = ("/etc", "/usr", "/var", "/dev", "/proc", "/sys",
                   "/boot", "/root", "/bin", "/sbin", "/lib", "/lib32",
                   "/lib64", "/libx32", "/opt", "/srv", "/run")
_SENSIBLES_HOME = (".ssh", ".config", ".gnupg", ".aws", ".kube",
                   ".docker")
# Lectura de sistema minima: /usr entero (binarios/libs) y solo estos
# ficheros de /etc. El resto de / (home, /var, /run con sus sockets,
# /root) no existe dentro del sandbox.
_ETC_LECTURA = ("ld.so.cache", "passwd", "group", "hosts",
                "nsswitch.conf", "resolv.conf", "localtime",
                "ssl/certs", "gitconfig", "mime.types")
# Shim dentro del sandbox: cierra fds heredados >2 (seq 602; 0/1/2
# van tal cual, son la interfaz del comando: residual declarado
# seq 760) y aplica rlimits de recursos (seq 741: tamano de
# fichero, memoria virtual, CPU si se declara, core=0, nofile
# acotado) antes de exec. argv: fsize as cpu comando...
_CIERRA_FDS = (
    "import os,resource,sys\n"
    "for n in os.listdir('/proc/self/fd'):\n"
    " fd=int(n)\n"
    " if fd>2:\n"
    "  try: os.close(fd)\n"
    "  except OSError: pass\n"
    "fsize,memoria,cpu=(int(x) for x in sys.argv[1:4])\n"
    "for recurso,valor in ((resource.RLIMIT_FSIZE,fsize),"
    "(resource.RLIMIT_AS,memoria),(resource.RLIMIT_CORE,0)):\n"
    " resource.setrlimit(recurso,(valor,valor))\n"
    "if cpu:\n"
    " resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu))\n"
    "suave,duro=resource.getrlimit(resource.RLIMIT_NOFILE)\n"
    "resource.setrlimit(resource.RLIMIT_NOFILE,"
    "(min(suave,4096),duro))\n"
    "try:\n"
    " os.execvp(sys.argv[4],sys.argv[4:])\n"
    "except OSError as e:\n"
    " print('solo-lectura OS: no se puede ejecutar',sys.argv[4],e,"
    "file=sys.stderr); sys.exit(127)\n")
# Recursos por defecto del sandbox (seq 741): /tmp tmpfs acotado y
# rlimits; el lab bind no tiene cuota total (residual declarado:
# muchos ficheros bajo el limite por fichero pueden llenar disco).
TMPFS_DEFECTO_BYTES = 512 * 1024 * 1024
LIMITE_FICHERO_DEFECTO_BYTES = 512 * 1024 * 1024
LIMITE_MEMORIA_DEFECTO_BYTES = 4 * 1024 * 1024 * 1024


def _motivo_raiz_invalida(real):
    """None si `real` puede ser raiz/zona escribible; motivo si no.
    Una raiz valida es un directorio de run/zona concreto: nunca /,
    home, el repo, el tmpdir a secas, un ancestro de home/repo, una
    raiz de sistema ni un sensible del home."""
    home = os.path.realpath(os.path.expanduser("~"))
    repo = os.path.realpath(PERFILES_DEFECTO)
    tmp = os.path.realpath(tempfile.gettempdir())
    if real == os.sep:
        return "es /"
    if real in (home, repo, tmp, "/tmp"):
        # seq 733: /tmp literal tambien con TMPDIR corto (exec
        # --raiz /tmp creaba /tmp/lab y lo aceptaba como zona).
        return f"es {real} a secas (home/repo/tmpdir)"
    if _contenido_en(home, real) or _contenido_en(repo, real):
        return "es ancestro de home o del repo"
    if _contenido_en(real, repo):
        # seq 733: subdir del repo (repo/scripts) como zona.
        return "esta dentro del repo de la skill"
    if real == "/home" or (real.startswith("/home/")
                           and not _contenido_en(real, home)):
        return "es /home o el home de otro usuario"
    if _contenido_en(real, home) and real != home:
        primera = os.path.relpath(real, home).split(os.sep)[0]
        if primera.startswith("."):
            # seq 733: ~/.local (y cualquier dotdir del home).
            return f"esta en ~/{primera} (dotdir del home)"
    for sistema in _RAICES_SISTEMA:
        if _contenido_en(real, sistema):
            return f"esta en la raiz de sistema {sistema}"
    for sensible in _SENSIBLES_HOME:
        if _contenido_en(real, os.path.join(home, sensible)):
            return f"esta en ~/{sensible}"
    return None


def _motivo_lectura_invalida(real, raiz=None):
    """None si `real` puede declararse lectura; motivo si no
    (seq 733: la lectura no chequeaba ancestro y /home, /tmp,
    ~/workspace o el padre de la zona exponian home, sockets de
    fuera y briefs ajenos). Una lectura valida es una zona
    concreta: nunca /, ancestro de home/repo/zona, raiz de sistema
    o de montaje a secas, /tmp a secas, home de otro, dotdir del
    home, sensible, ni un directorio ancho directo del home o de /
    salvo que sea la propia raiz declarada."""
    home = os.path.realpath(os.path.expanduser("~"))
    repo = os.path.realpath(PERFILES_DEFECTO)
    tmp = os.path.realpath(tempfile.gettempdir())
    if _contenido_en(home, real):
        return "es / o ancestro del home (expone todo el home)"
    if real != repo and _contenido_en(repo, real):
        return "es ancestro del repo"
    if raiz is not None and real != raiz and _contenido_en(raiz, real):
        return "es ancestro de la zona (padre: expone hermanos, " \
               "pizarra y briefs ajenos)"
    if real in ("/tmp", tmp, "/mnt", "/media", "/home") \
            or real in _RAICES_SISTEMA:
        return f"es {real} a secas (raiz ancha/sistema/montaje)"
    for sistema in ("/etc", "/dev", "/proc", "/sys", "/root",
                    "/var", "/run"):
        if _contenido_en(real, sistema):
            return f"esta en la raiz de sistema {sistema} " \
                   "(sockets/secretos)"
    for sensible in _SENSIBLES_HOME:
        if _contenido_en(real, os.path.join(home, sensible)):
            return f"esta en ~/{sensible}"
    if real.startswith("/home/") and not _contenido_en(real, home):
        return "es el home de otro usuario"
    if _contenido_en(real, home) and real != home:
        primera = os.path.relpath(real, home).split(os.sep)[0]
        if primera.startswith("."):
            return f"esta en ~/{primera} (dotdir del home)"
    es_raiz = (raiz is not None and (
        real == raiz or _contenido_en(real, raiz))) \
        or _contenido_en(real, repo)
    if not es_raiz and (os.path.dirname(real) == home
                        or os.path.dirname(real) == os.sep):
        return "es un directorio ancho directo del home o de / " \
               "(declara la zona concreta dentro)"
    return None


def _verificar_escribible(real, permitidos=()):
    """Hardlink/socket/fifo/dispositivo preplantado en un escribible
    (seq 602/596): el bind no cubre inodes ni sockets preexistentes,
    asi que se rechazan antes de envolver. Symlink cuyo destino
    real queda fuera de escribibles/lectura/sistema, tambien: un
    lab/link -> ~/.ssh/id_rsa dejaria leer el secreto pese a la
    lectura acotada (y a socket/fifo hablaria con fuera)."""
    vistos = 0

    def _error_escaneo(e):
        # seq 736: os.walk sin onerror callaba un subdir chmod 000
        # con hardlink dentro y el comando se generaba igual. Lo
        # que no se puede escanear no se envuelve: fail-closed.
        raise SystemExit(
            f"solo-lectura OS: no se puede escanear {e.filename} "
            f"({e.strerror}); un escribible que no se puede "
            "verificar entero no se envuelve (permisos/lab limpio)")

    for dirpath, dirnames, filenames in os.walk(
            real, onerror=_error_escaneo):
        for nombre in dirnames + filenames:
            vistos += 1
            if vistos > 200000:
                raise SystemExit(
                    f"solo-lectura OS: escribible {real} demasiado "
                    "grande para verificar hardlinks/sockets "
                    "(>200000 entradas); usa un lab limpio")
            ruta = os.path.join(dirpath, nombre)
            st = os.lstat(ruta)
            if stat.S_ISLNK(st.st_mode):
                destino = os.path.realpath(ruta)
                if not any(_contenido_en(destino, base)
                           for base in permitidos):
                    raise SystemExit(
                        f"solo-lectura OS: symlink en escribible "
                        f"apunta fuera de la zona permitida: "
                        f"{ruta} -> {destino} (leerlo dentro "
                        "saltaria la lectura acotada; quitalo del "
                        "lab o declara su destino en lectura)")
                if os.path.exists(destino):
                    dst = os.stat(destino)
                    if not (stat.S_ISREG(dst.st_mode)
                            or stat.S_ISDIR(dst.st_mode)):
                        raise SystemExit(
                            f"solo-lectura OS: symlink en escribible "
                            f"apunta a socket/fifo/dispositivo: "
                            f"{ruta} -> {destino} (hablaria con un "
                            "proceso de fuera; quitalo del lab)")
                continue
            if stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1:
                    raise SystemExit(
                        f"solo-lectura OS: hardlink preplantado en "
                        f"escribible: {ruta} (nlink={st.st_nlink}; "
                        "escribirlo dentro modificaria el inode de "
                        "fuera; copia el fichero o usa un lab limpio)")
            elif not stat.S_ISDIR(st.st_mode):
                raise SystemExit(
                    f"solo-lectura OS: socket/fifo/dispositivo "
                    f"preplantado en escribible: {ruta} (quitalo "
                    "del lab antes de ejecutar)")


def _verificar_lectura(real):
    """Hardlink preplantado en la zona de lectura (seq 737): el
    ro-bind no lo cubre y dentro se leia el inode de fuera pese a
    la lectura acotada. Se rechaza al envolver, con escaneo
    ruidoso (seq 736). Residual declarado: .git no se escanea
    (objetos hardlinkados de un clon --local son normales y la
    zona legible ya incluye su .git) y un socket dentro de la
    zona sigue alcanzable."""
    vistos = 0

    def _error_escaneo(e):
        raise SystemExit(
            f"solo-lectura OS: no se puede escanear la lectura "
            f"{e.filename} ({e.strerror}); una zona que no se "
            "puede verificar entera no se envuelve")

    for dirpath, dirnames, filenames in os.walk(
            real, onerror=_error_escaneo):
        if ".git" in dirnames:
            dirnames.remove(".git")
        for nombre in filenames:
            vistos += 1
            if vistos > 200000:
                raise SystemExit(
                    f"solo-lectura OS: lectura {real} demasiado "
                    "grande para verificar hardlinks (>200000 "
                    "ficheros); declara una zona mas concreta")
            ruta = os.path.join(dirpath, nombre)
            st = os.lstat(ruta)
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                raise SystemExit(
                    f"solo-lectura OS: hardlink preplantado en "
                    f"lectura: {ruta} (nlink={st.st_nlink}; "
                    "leerlo dentro saltaria la lectura acotada; "
                    "copia el fichero o quitalo de la zona)")


# Nombres de entorno que nunca entran al sandbox por heredar_env ni
# env_extra (seq 746): secretos en cualquier capitalizacion,
# override de la allowlist de clearenv y variables que cargan
# codigo o apuntan a sockets del host.
_ENV_RESERVADAS = {"PATH", "HOME", "TMPDIR",
                   "PYTHONDONTWRITEBYTECODE"}
_ENV_PELIGROSAS = {
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
    "PYTHONBREAKPOINT", "PYTHONINSPECT", "NODE_OPTIONS",
    "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "BASH_ENV",
    "ENV", "ZDOTDIR", "GIT_SSH", "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "GNUPGHOME"}
_ENV_SECRETO_RE = re.compile(
    r"token|secret|passw|credential|api_?key|access_?key|"
    r"private|_key($|_)|session|cookie|bearer|(^|_)auth($|_)",
    re.IGNORECASE)


def _motivo_env_invalido(nombre):
    """None si el nombre puede entrar al sandbox; motivo si no."""
    if not isinstance(nombre, str) or not re.match(
            r"^[A-Za-z_][A-Za-z0-9_]*$", nombre):
        return "nombre invalido"
    if nombre in _ENV_RESERVADAS:
        return "pisa la allowlist de clearenv del sandbox"
    if nombre.startswith(("LD_", "DYLD_", "GIT_CONFIG_")) \
            or nombre in _ENV_PELIGROSAS:
        return "carga codigo o apunta a un socket del host"
    if _ENV_SECRETO_RE.search(nombre):
        return "parece un secreto; el entorno del sandbox va limpio"
    return None


def _python_sistema():
    for candidato in (shutil.which("python3"), sys.executable,
                      "/usr/bin/python3"):
        if candidato and os.path.isfile(candidato) and \
                _contenido_en(os.path.realpath(candidato), "/usr"):
            return os.path.realpath(candidato)
    return "/usr/bin/python3"


def comando_solo_lectura(argv, escribibles=(), red=False,
                         raiz_permitida=None,
                         permitir_red_sin_aislar=False,
                         lectura=None, env_extra=None, heredar_env=(),
                         tmpfs_bytes=TMPFS_DEFECTO_BYTES,
                         limite_fichero_bytes=
                         LIMITE_FICHERO_DEFECTO_BYTES,
                         limite_memoria_bytes=
                         LIMITE_MEMORIA_DEFECTO_BYTES,
                         limite_cpu_s=None):
    """Frontera OS gratuita (bubblewrap) para agentes solo-lectura/lab.

    Lectura acotada (seq 596/733): dentro solo existen /usr, los
    ficheros de /etc de _ETC_LECTURA, /dev y /proc minimos, /tmp
    privado acotado, la zona/lectura declarada en solo-lectura y los
    escribibles. La lectura tambien chequea ancestro: /home, /tmp,
    /mnt, ~/workspace, ~/.local, el padre de la zona y demas raices
    anchas se rechazan, y una lectura dentro de un escribible no
    queda escribible en silencio: se rechaza. Home y el resto de /
    no existen: secretos del home y sockets Unix de fuera son
    inalcanzables por ruta. Residuales declarados (seq 737/760):
    un socket dentro de la zona/lectura declarada sigue alcanzable,
    la zona legible incluye su .git (sin escanear: objetos
    hardlinkados de clon --local), stdin/stdout/stderr heredados
    van tal cual (interfaz del comando) y plantar un hardlink
    entre generar el comando y ejecutarlo es TOCTOU.
    Escribibles por allowlist de raiz (seq 594/733): con
    raiz_permitida, contenidos en ella y la raiz validada (nunca /,
    home, sistema, sensibles, repo ni dentro del repo, dotdirs del
    home, /tmp a secas ni ancestros); sin raiz, contenidos en el
    cwd-zona valido o bajo el tmpdir del sistema. /etc, /usr, /var,
    ~/.ssh, ~/.config y /dev se rechazan siempre.
    Entorno limpio (seq 596/746): --clearenv con allowlist (PATH,
    HOME y TMPDIR=/tmp, PYTHONDONTWRITEBYTECODE=1, LANG/TERM/TZ del
    host) mas env_extra y heredar_env declarados por nombre;
    secretos en cualquier capitalizacion, override de la allowlist
    y variables que cargan codigo o apuntan a sockets (LD_*,
    PYTHONPATH, SSH_AUTH_SOCK...) se rechazan en los dos.
    Recursos (seq 741): /tmp tmpfs con --size y rlimits de fichero/
    memoria/core/nofile (CPU si se declara) por shim; el lab bind
    no tiene cuota total (residual: muchos ficheros bajo el limite
    por fichero). --new-session (sin tty de control: TIOCSTI
    fuera), pid/ipc/uts propios, capabilities fuera, fds heredados
    >2 cerrados por shim antes de exec (seq 602), escaneo ruidoso
    fail-closed (seq 736) y hardlinks/sockets preplantados en
    escribibles y hardlinks en lectura rechazados al envolver.
    Sin red salvo red=True; si --unshare-net no funciona aqui,
    fail-closed salvo permitir_red_sin_aislar=True declarado, que
    avisa de que red y sockets abstractos NO quedan aislados.
    lectura=None: la raiz (o el cwd si es zona valida) en solo-lectura;
    lectura=(): ninguna; lista: esos directorios ademas. Devuelve
    lista para subprocess sin shell. Sin bwrap, SystemExit claro."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise SystemExit("solo-lectura OS: bubblewrap (bwrap) no esta en "
                         "esta maquina; sin el no hay frontera de "
                         "sistema de archivos, solo validate+registro")
    if isinstance(argv, str) or not argv or not all(
            isinstance(x, str) for x in argv):
        raise SystemExit("comando_solo_lectura: argv lista de textos "
                         "(no un texto: se partiria en letras)")
    if isinstance(escribibles, str):
        raise SystemExit("comando_solo_lectura: escribibles lista de "
                         "directorios, no un texto")
    for nombre_limite, valor in (
            ("tmpfs_bytes", tmpfs_bytes),
            ("limite_fichero_bytes", limite_fichero_bytes),
            ("limite_memoria_bytes", limite_memoria_bytes)):
        if not _entero_positivo(valor):
            raise SystemExit(f"comando_solo_lectura: {nombre_limite} "
                             f"entero positivo, no {valor!r} "
                             "(los limites de recursos se suben, "
                             "no se quitan)")
    if limite_cpu_s is not None and not _entero_positivo(limite_cpu_s):
        raise SystemExit(f"comando_solo_lectura: limite_cpu_s entero "
                         f"positivo o None, no {limite_cpu_s!r}")
    raiz = None
    if raiz_permitida is not None:
        if not isinstance(raiz_permitida, str):
            raise SystemExit("solo-lectura OS: raiz_permitida texto")
        raiz = os.path.realpath(os.path.expanduser(raiz_permitida))
        if not os.path.isdir(raiz):
            raise SystemExit("solo-lectura OS: raiz_permitida no es "
                             f"directorio existente: {raiz_permitida}")
        motivo = _motivo_raiz_invalida(raiz)
        if motivo:
            raise SystemExit(
                f"solo-lectura OS: raiz_permitida {raiz} no es una "
                f"zona valida ({motivo}); la raiz no legitima "
                "escribibles fuera del lab/zona: declara el "
                "directorio concreto del run")
    cwd = os.path.realpath(os.getcwd())
    tmp = os.path.realpath(tempfile.gettempdir())
    reales = []
    for d in escribibles:
        if not isinstance(d, str):
            raise SystemExit("solo-lectura OS: escribible debe ser "
                             f"texto: {d!r}")
        real = os.path.realpath(os.path.expanduser(d))
        if not os.path.isdir(real):
            raise SystemExit(f"solo-lectura OS: escribible no es "
                             f"directorio existente: {d} (crealo antes)")
        motivo = _motivo_raiz_invalida(real)
        if motivo:
            raise SystemExit(
                f"solo-lectura OS: escribible {real} rechazado "
                f"({motivo}); declara solo lab/informe o el "
                "directorio del run")
        if raiz is not None:
            if real == raiz:
                raise SystemExit(
                    f"solo-lectura OS: escribible {real} es la raiz "
                    "entera; declara lab/informe dentro de la raiz, "
                    "no la zona completa en escritura")
            if not _contenido_en(real, raiz):
                raise SystemExit(
                    f"solo-lectura OS: escribible {real} fuera de "
                    f"raiz_permitida {raiz} (allowlist de raiz)")
        elif not (_contenido_en(real, cwd)
                  and not _motivo_raiz_invalida(cwd)) \
                and not (real != tmp and _contenido_en(real, tmp)):
            raise SystemExit(
                f"solo-lectura OS: escribible {real} fuera de la "
                "allowlist de raiz (cwd-zona valido o bajo el "
                "tmpdir); declara raiz_permitida=<directorio del "
                "run> que lo contenga")
        if real not in reales:
            reales.append(real)
    # Lectura declarada en solo-lectura.
    if lectura is None:
        lectura = [raiz] if raiz else (
            [cwd] if not _motivo_raiz_invalida(cwd) else [])
    if isinstance(lectura, str):
        raise SystemExit("comando_solo_lectura: lectura lista de "
                         "directorios, no un texto")
    # Zona de referencia para el chequeo de ancestro de lectura:
    # la raiz declarada o el cwd-zona valido (seq 733).
    zona_ref = raiz or (cwd if not _motivo_raiz_invalida(cwd)
                        else None)
    lecturas = []
    for d in lectura:
        if not isinstance(d, str):
            raise SystemExit(f"solo-lectura OS: lectura debe ser "
                             f"texto: {d!r}")
        real = os.path.realpath(os.path.expanduser(d))
        if not os.path.isdir(real):
            raise SystemExit(f"solo-lectura OS: lectura no es "
                             f"directorio existente: {d}")
        motivo = _motivo_lectura_invalida(real, raiz=zona_ref)
        if motivo:
            raise SystemExit(
                f"solo-lectura OS: lectura {real} rechazada "
                f"({motivo}); declara la zona concreta")
        if any(_contenido_en(real, e) for e in reales):
            # seq 733: lectura pedida ro dentro de un escribible
            # quedaba escribible por orden de binds.
            raise SystemExit(
                f"solo-lectura OS: lectura {real} esta dentro de "
                "un escribible y quedaria escribible pese a "
                "pedirla ro; quita el escribible o declara la "
                "lectura fuera de el")
        if real not in lecturas:
            lecturas.append(real)
    for real in reales:
        _verificar_escribible(real, permitidos=reales + lecturas
                              + ["/usr"])
    for real in lecturas:
        _verificar_lectura(real)
    cmd = [bwrap, "--ro-bind", "/usr", "/usr"]
    for nombre in _ETC_LECTURA:
        src = os.path.join("/etc", nombre)
        if os.path.exists(src):
            cmd += ["--ro-bind", src, src]
    for enlace in ("bin", "lib", "lib32", "lib64", "libx32", "sbin"):
        ruta = "/" + enlace
        if os.path.islink(ruta):
            cmd += ["--symlink", os.readlink(ruta), ruta]
        elif os.path.isdir(ruta):
            cmd += ["--ro-bind", ruta, ruta]
    cmd += ["--dev", "/dev", "--proc", "/proc",
            "--size", str(tmpfs_bytes), "--tmpfs", "/tmp",
            "--die-with-parent", "--new-session",
            "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            "--cap-drop", "ALL", "--clearenv",
            "--setenv", "PATH",
            "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "--setenv", "HOME", "/tmp",
            "--setenv", "TMPDIR", "/tmp",
            "--setenv", "PYTHONDONTWRITEBYTECODE", "1"]
    for nombre in ("LANG", "TERM", "TZ"):
        if os.environ.get(nombre):
            cmd += ["--setenv", nombre, os.environ[nombre]]
    # 744: --setenv pone el VALOR en argv de bwrap (visible en
    # /proc): ningun nombre de secreto entra, ni heredado ni
    # en env_extra, en cualquier caso (api_token tambien);
    # _motivo_env_invalido une la lista de f05 con la de 744.
    for nombre in heredar_env or ():
        motivo = _motivo_env_invalido(nombre)
        if motivo:
            raise SystemExit(f"solo-lectura OS: heredar_env "
                             f"{nombre!r} rechazado ({motivo})")
        if nombre in os.environ:
            cmd += ["--setenv", nombre, os.environ[nombre]]
    for nombre, valor in (env_extra or {}).items():
        motivo = _motivo_env_invalido(nombre)
        if motivo or not isinstance(valor, str) or "\0" in valor:
            raise SystemExit(f"solo-lectura OS: env_extra "
                             f"{nombre!r} rechazado "
                             f"({motivo or 'valor invalido'})")
        cmd += ["--setenv", nombre, valor]
    for real in lecturas:
        cmd += ["--ro-bind", real, real]
    for real in reales:
        cmd += ["--bind", real, real]
    chdir = raiz or (cwd if cwd in lecturas else None) \
        or (reales[0] if reales else "/tmp")
    cmd += ["--chdir", chdir]
    if not red:
        if _bwrap_sin_red(bwrap):
            cmd.append("--unshare-net")
        elif permitir_red_sin_aislar:
            # Probado en esta maquina: --unshare-net puede fallar
            # (loopback RTM_NEWADDR) aunque el solo-lectura funcione.
            # Declarado por el operador: se avisa, no se simula.
            print("solo-lectura OS: --unshare-net no funciona aqui; "
                  "la red y los sockets abstractos NO quedan "
                  "aislados (el FS si va acotado) y "
                  "permitir_red_sin_aislar=True lo declara",
                  file=sys.stderr)
        else:
            raise SystemExit(
                "solo-lectura OS: --unshare-net no funciona en esta "
                "maquina y red=False exige aislamiento: fail-closed, "
                "no se devuelve un comando con red creyendo que no "
                "la hay. Pasa red=True si la tarea la necesita o "
                "permitir_red_sin_aislar=True para declararlo")
    # Shim: cierra fds heredados >2 y aplica rlimits antes de exec
    # (seq 602/741). Sin el, un fd escribible abierto por el padre
    # (shell 9>canary) escribe fuera pese a los binds; subprocess
    # close_fds no cubre shell. 0/1/2 van tal cual (seq 760).
    return cmd + ["--", _python_sistema(), "-c", _CIERRA_FDS,
                  str(limite_fichero_bytes),
                  str(limite_memoria_bytes),
                  str(limite_cpu_s or 0), *argv]


_BWRAP_SIN_RED = None


def _bwrap_sin_red(bwrap):
    global _BWRAP_SIN_RED
    if _BWRAP_SIN_RED is None:
        try:
            r = subprocess.run(
                [bwrap, "--ro-bind", "/usr", "/usr",
                 "--symlink", "usr/bin", "/bin",
                 "--symlink", "usr/lib", "/lib",
                 "--symlink", "usr/lib64", "/lib64",
                 "--dev", "/dev", "--unshare-net", "--",
                 "/usr/bin/true"],
                capture_output=True, timeout=10)
            _BWRAP_SIN_RED = r.returncode == 0
        except Exception:
            _BWRAP_SIN_RED = False
    return _BWRAP_SIN_RED


def _brief(p, a_, info, db_abs, coord, agent_token=None):
    mine = [t for t in p["tasks"] if t["agent"] == a_["name"]]
    seg = ("Modo SEGURIDAD: sin evento security-scope no se toca nada; "
           "PoC segura (safe_poc=true) reproducida por agente distinto del "
           "autor; disclosure sent/no-finding antes de cerrar success.\n"
           if p.get("mode") == "seguridad" else "")
    bloque = ""
    if info["perfil"] or info["skills"]:
        bloque = (f"\nPerfil de agente: {info['perfil'] or '(sin perfil, solo skills)'}\n"
                  "Eres un agente especializado, no generico. Antes de "
                  "empezar, lee enteras estas skills y aplica su metodo a "
                  "tu frente:\n"
                  + "\n".join(f"- {shlex.quote(s)}"
                              for s in info["skills"]) + "\n")
        if info.get("skills_tarea"):
            bloque += ("Skills por tipo de tarea (solo las de tus "
                       "tareas, manifiesto): " + "; ".join(
                           f"{tipo} -> {', '.join(refs_t)}"
                           for tipo, refs_t in
                           sorted(info["skills_tarea"].items())) + "\n")
        if info["texto"]:
            bloque += f"\n{info['texto']}\n"
    if info["permisos"]:
        bloque += ("\nPermisos (manifiesto v2, estrechados por el plan si "
                   f"aplica): {json.dumps(info['permisos'], ensure_ascii=False)}\n"
                   "Solo-lectura por codigo: validate aplica la matriz "
                   "por kind contra permisos (zona de escritura contenida "
                   "en permisos.write; exec/red segun kind) y el registro "
                   "queda en la pizarra; la pizarra no puede impedir una "
                   "escritura en el sistema de archivos (shell, mismo "
                   "uid): prevenir exige frontera del sistema operativo.\n")
        if info["permisos"]["fs"] in ("solo-lectura", "lab"):
            enjambre_py = os.path.join(AQUI, "enjambre.py")
            if shutil.which("bwrap"):
                bloque += (
                    "Frontera OS (bubblewrap), ejemplo literal desde "
                    "tu zona: `python3 " + shlex.quote(enjambre_py) +
                    ' exec --raiz "$PWD" -- python3 -m unittest '
                    "discover -s tests` (sustituye el comando tras -- "
                    "por el tuyo; crea lab/ e informe/ en la raiz y "
                    "solo ahi se escribe, la zona va en solo-lectura, "
                    "lectura acotada sin home ni sockets de fuera, "
                    "entorno limpio, /tmp privado, sin red y "
                    "fail-closed si --unshare-net no funciona aqui: "
                    "solo si el operador lo declara anade "
                    "--permitir-red-sin-aislar (permitir_red_sin_aislar) "
                    "antes del --, y "
                    "entonces red y sockets abstractos NO quedan "
                    "aislados). Escribibles por allowlist de raiz: "
                    "/etc, /usr, /var, ~/.ssh, ~/.config, /dev, /, "
                    "home y el repo se rechazan; lectura por ancestro "
                    "(/home, ~/workspace, padre de la zona) tambien; "
                    "hardlinks/sockets preplantados en lab y hardlinks "
                    "en la zona de lectura se rechazan y los fds "
                    "heredados >2 se cierran (stdin/stdout/stderr van "
                    "tal cual: son la interfaz del comando, no los "
                    "redirijas a ficheros de fuera). /tmp es tmpfs "
                    "acotado y hay rlimits de tamano de fichero y "
                    "memoria; el lab no tiene cuota total (residual) "
                    "y plantar un hardlink entre generar el comando "
                    "y ejecutarlo es TOCTOU residual: lab limpio. "
                    "permisos.board lo impone validate por "
                    "coherencia de plan (lectura sin tareas, review "
                    "con board>=verdict); la pizarra no lo impone en "
                    "runtime (mismo uid), no lo des por frontera.\n")
            else:
                bloque += ("Sin bubblewrap en esta maquina: no hay "
                           "frontera OS, solo validate+registro; "
                           "declaralo en tu informe, no lo simules.\n")
    for aviso in info.get("avisos") or []:
        bloque += f"\nAVISO PERMISOS: {aviso}.\n"
    if a_.get("sin_perfil_motivo"):
        bloque += (f"\nAVISO: agente sin perfil en modo {p.get('mode')} "
                   f"(motivo registrado: {a_['sin_perfil_motivo']}).\n")
    supuestos = "ninguno"
    limites_txt = ""
    if isinstance(p.get("limites"), dict) and \
            CLAVES_LIMITES_LEGADO & set(p["limites"]):
        lim = p["limites"]
        limites_txt = (
            f"LIMITES DUROS del plan (comprobados en codigo antes de "
            f"despachar, no negociables en el brief): max_agentes="
            f"{lim.get('max_agentes')}, max_coste_usd="
            f"{lim.get('max_coste_usd')} (suma de coste_estimado_usd "
            f"de las tareas), max_tiempo_s={lim.get('max_tiempo_s')} "
            "por trabajo. Si tu frente exige superarlos, para y "
            "escala: no se salta un tope trabajando mas.\n")
    try:
        _cont = limites_contables(p)
        limites_txt += (
            "LIMITES (reserva atomica en claim; ampliar solo "
            "approval limites registrada): "
            + ", ".join(f"{k}={_cont[k]}" for k in sorted(_cont))
            + ". ARRANQUE_BYTES=00000000: reclama con "
            "--bytes-arranque=<ese numero>; cada claim/"
            "follow-up cuenta un intento.\n")
    except SystemExit:
        pass  # validate ya rechazo el plan; brief no inventa
    es_coord = a_["name"] == coord
    lectura = _rutas_lectura(
        [_mode_canonico(p.get("mode", "crear"))] + [
            _mode_canonico(t["mode"]) for t in mine if t.get("mode")],
                             es_coordinador=es_coord,
                             equipo=len(p.get("agents") or []) >= 2)
    cierre = (
        # 632: sin --by (auto-reactivacion; --by uno mismo con
        # status done era circular y fallaba). Comandos entre
        # backticks, ejecutables literales tras definir B.
        f"Cierre (solo tu, coordinador): si quedaste done, "
        f"`$B agent-status {coord} active` y luego "
        "`$B close "
        "--outcome success "
        "--report-resultado hecho --report-evidencia tests "
        f"--report-pendiente ninguno --agent {coord} "
        "--input-tokens <total-del-run> --output-tokens "
        "<total-del-run>` (o sustituye los tokens por "
        "--cost-unknown-reason motivo si no hay coste "
        "registrado; el total sale de $B report; en "
        "auditar/seguridad sin findings anade al comando "
        "`--report-coverage '<zonas revisadas>'`). "
        "Sin informe/ack/coste no hay success.\n"
        if es_coord else
        f"Cierre: lo hace solo el coordinador {coord}; tu no "
        "ejecutas close ni agent-status sobre otros: entregas tu "
        "tarea done con evidencia y avisas al coordinador.\n")
    token_line = (
        f"TOKEN DE AGENTE (solo tuyo, no lo publiques ni lo pases"
        f" a otro agente): export ENJAMBRE_AGENT_TOKEN={agent_token}"
        "  # board lo exige si tu agente tiene token; sin el,"
        " publish/ack/claim/cost/verdict fallan. Si lo pierdes,"
        f" el coordinador rota: $B agent {a_['name']} --role <rol>"
        f" --rotate-token --by {coord} (con ENJAMBRE_BY_TOKEN="
        "<token-coord> en el entorno, nunca en argv).\n"
        if agent_token else "")
    estable = (
        "# Protocolo comun Enjambre (identico para todo agente del "
        "plan; tu brief concreto va despues)\n"
        "PUBLICAR: al descubrir lo que afecte a otros, no al terminar.\n"
        "BUZON OBLIGATORIO: al empezar y antes de entregar, "
        "`$B inbox --digest <tu-nombre>` y ack de cada "
        "important/critical (no-afecta|ajusto|bloqueado) por seq; "
        "ack-all --include-important solo si todo es no-afecta y "
        "ninguna entrega es de un finding. Sin ack el cierre success "
        "queda bloqueado en codigo.\n"
        "LIVENESS: reclama al empezar; publish, ack, inbox y verdict "
        "renuevan tu heartbeat y el lease de tu tarea viva (15 min) "
        "sin comando extra. Si trabajas sin publicar mas de ~10 min, "
        "heartbeat con tu lease por entorno, nunca en argv; si el "
        "lease caduca no resucita con heartbeat: recupera con claim "
        "de tu tarea o reclaim del coordinador y guarda el "
        "lease_token nuevo.\n"
        "COSTE: no inventes tokens; sin usage cierra con "
        "--cost-unknown-reason 'runtime no entrega usage'.\n"
        + limites_txt)
    txt = (estable + f"# Brief {a_['name']}\n" + token_line +
           f"OBJETIVO: {p['objective']}\n"
           f"MODO/NIVEL: {p.get('mode', 'crear')}/{p.get('level', 'estandar')} "
           "porque lo fija el plan del lanzador; reclasificar si el frente "
           "real no encaja y registrarlo en la pizarra\n"
           "LECTURA OBLIGATORIA antes de empezar (protocolo del modo, "
           "entero): "
           + " y ".join(shlex.quote(r) for r in lectura) + "\n"
           f"CONTEXTO: pizarra {shlex.quote(db_abs)}; board "
           f"{shlex.quote(BOARD)}; "
           f"aceptacion: {p.get('acceptance') or 'ninguna'}\n"
           f"{seg}{bloque}\n"
           f"SUPUESTOS: {supuestos}\n"
           f"BUZON: `$B inbox --digest {a_['name']}` al empezar y "
           "antes de entregar; ack por seq (`$B ack "
           f"{a_['name']} <seq> <impacto>`), o si todo es no-afecta "
           f"`$B ack-all {a_['name']} no-afecta "
           "--include-important` (no ackea findings).\n"
           # seq 735: B como funcion, no B="...": citar dentro de
           # comillas dobles se partia con espacios y ejecutaba
           # $(...) de una ruta especial al pegar la linea. La
           # funcion lleva las rutas citadas una vez y $B sigue
           # funcionando igual en cada comando.
           f"Comandos (bash literal): enjambre_board() {{ python3 "
           f"{shlex.quote(BOARD)} --db {shlex.quote(db_abs)} "
           f'"$@"; }}; B=enjambre_board; reclama '
           f"$B claim <tarea> {a_['name']} (guarda lease_token); reserva "
           f"tu zona $B reserve {a_['name']} --files=<zona-citada-de-"
           "tu-tarea> --task <tarea> (la zona va citada tal cual en "
           "tu tarea abajo: pegala sin quitar las comillas); evidencia "
           f"$B publish {a_['name']} test-result \"resumen\" --meta "
           "'{\"command\": \"python3 -m unittest tests.test_x\", "
           "\"exit_code\": 0, \"sha\": \"<sha hex 7-64 del "
           "commit>\"}' (sha obligatorio: sin el la pizarra rechaza); "
           "registra tu coste ANTES de cerrar "
           f"(incremento) $B cost <tarea> --agent {a_['name']} "
           "--input-tokens N --output-tokens N "
           "--idempotency-key "
           "<tarea>-<agente>-$(printf %s \"$LEASE\" | sha256sum "
           "| cut -c1-16) (LEASE es tu lease_token del claim; la "
           "clave lleva su sha256, nunca el lease en claro, que "
           "quedaria en usage; clave por agente+intento: el lease "
           "cambia en cada claim, reintento del mismo claim no "
           "duplica y otro agente no colisiona; si no conoces tus tokens NO los "
           "inventes: cierra con --cost-unknown-reason 'runtime "
           "no entrega usage' y el coordinador ingiere despues "
           "con ingest-usage o cost con ENJAMBRE_LEASE_TOKEN, "
           "que vale tras done); termina $B task-status "
           "<tarea> done "
           f"--evidence texto --by {a_['name']} "
           "(con ENJAMBRE_LEASE_TOKEN=<lease_token> en el entorno) "
           "(sin tareas vivas quedas done solo). "
           "BUCLE DISPATCH: al cerrar tu tarea tira de tu clase "
           f"con `$B claim-next {a_['name']} --clase "
           "<kind>[:<perfil>] --bytes-arranque=<ARRANQUE_BYTES>` "
           "(kind/perfil de tu tarea abajo; "
           "claim+reserva de zona atomicos, sin reserve aparte "
           "para la reclamada asi); repite hasta 3 tareas en "
           "total o task:null y entonces para. Al cerrar un fix "
           "nace su review automatica: la hace un agente fresco "
           "distinto del autor (claim-next lo impone; si eres el "
           "autor no la reclames). "
           f"Coordinador: {coord}. " + cierre)
    for t in mine:
        kind = kind_canonico(t.get("kind", "write"))
        # Ruta tal cual la escribio el plan (mayusculas incluidas): en FS
        # sensible a mayusculas la normalizada seria otro fichero.
        files = list(t.get("files", []))
        # Citadas para shell (seq 518): un file lab/$(id>...).py crudo
        # en el brief se ejecutaba al sustituir la zona sin citar.
        zona = ", ".join(shlex.quote(f) for f in files) or "ninguna"
        zona_csv = shlex.quote(",".join(files)) if files else "ninguna"
        if kind in KINDS_LEEN:
            restriccion = (f"RESTRICCIONES: zona de lectura {zona}; en "
                           "esa zona no se escribe (alcance de lectura)"
                           + ("; escritura solo en permisos.write"
                              if info["permisos"] else
                              "; fuera de esa zona no se escribe"))
        else:
            restriccion = (f"RESTRICCIONES: zona de escritura {zona}; "
                           "fuera de esa zona no se escribe")
        if info["permisos"]:
            restriccion += f"; permisos.write {info['permisos']['write']}"
        txt += (f"\n## {t['id']}\n"
                + (f"title: {t['title']}\n" if t.get("title") else "")
                + f"kind: {kind} | agent: {t['agent']} | "
                + (f"tipo: {t['tipo']} | " if t.get("tipo") else "")
                + f"reviews: {t.get('reviews') or 'ninguno'} | "
                f"depends: {', '.join(t.get('depends', [])) or 'ninguno'} | "
                f"files: {zona}"
                + (f" | coste_estimado_usd: {t['coste_estimado_usd']}"
                   if "coste_estimado_usd" in t else "")
                + (f" | tiempo_estimado_s: {t['tiempo_estimado_s']}"
                   if "tiempo_estimado_s" in t else "")
                + "\n"
                f"reserva: $B reserve {t['agent']} "
                f"--files={zona_csv} --task {t['id']}\n"
                f"DENTRO: {t['dentro']}\nFUERA: {t['fuera']}\n"
                f"CONTRATO: {t['contrato']}\n"
                f"{restriccion}\n"
                f"EVIDENCIA EXIGIDA: {t['evidencia']}\n"
                f"PARADA/ESCALADO: {t['parada']}"
                + ("" if a_["name"] == coord else
                   f" (escalar a {coord})") + "\n")
    return txt


def _colocar_exclusivo(origen, destino):
    """Coloca origen en destino sin pisar nunca: link (falla si destino
    existe) y, entre sistemas de archivos, copia O_CREAT|O_EXCL."""
    try:
        os.link(origen, destino)
        return
    except FileExistsError:
        raise
    except OSError as e:
        if e.errno not in (errno.EXDEV, errno.EPERM, errno.EOPNOTSUPP):
            raise
    fd = os.open(destino, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                 stat.S_IMODE(os.stat(origen).st_mode))
    try:
        with open(origen, "rb") as fh, os.fdopen(fd, "wb") as salida:
            shutil.copyfileobj(fh, salida)
    except BaseException:
        try:
            os.unlink(destino)
        except OSError:
            pass
        raise


def launch(p, db, out, plan_dir=None):
    """Atomico y sin pisar: snapshot unico de validacion (perfil_info no
    se relee), lock O_EXCL junto a la db durante todo el launch, y
    colocacion de briefs/db/marcador por link/O_EXCL (lo creado por otro
    tras el pre-chequeo no se sobrescribe; el rollback solo borra lo
    creado por este launch). Un fallo no deja db ni briefs a medias."""
    errs, infos = _validate(p, plan_dir)
    if errs:
        raise SystemExit("\n".join(errs))
    # Topes duros otra vez, explicitos, antes de tocar el FS: launch
    # sin validate previo no despacha un plan que supera limites
    # (Capy 2; _validate ya los incluye, esto es la segunda red).
    errores_limites = _errores_limites(p)
    if errores_limites:
        raise SystemExit("\n".join(errores_limites))
    # Revalidacion explicita del snapshot: ningun info con errores y la
    # matriz de permisos de cada tarea contra estos infos exactos.
    for nombre, info in infos.items():
        if info["errs"]:
            raise SystemExit("\n".join(info["errs"]))
    coord_snapshot = p.get("coordinator") or p["agents"][0]["name"]
    for t in p["tasks"]:
        zonas = [norm_zona(f) for f in t.get("files", [])]
        errores = _errores_permisos_tarea(
            t, kind_canonico(t.get("kind", "write")), zonas,
            infos.get(t["agent"]),
            es_coordinador=(t["agent"] == coord_snapshot))
        if errores:
            raise SystemExit("\n".join(errores))
    if not _es_str(db) or not db.strip() or not _es_str(out) \
            or not out.strip() or _rompe_linea(db) or _rompe_linea(out):
        raise SystemExit("launch exige --db y --out de una linea (las "
                         "rutas entran en el brief)")
    db_abs = os.path.abspath(os.path.expanduser(db))
    out_abs = os.path.abspath(os.path.expanduser(out))
    marcador_abs = db_abs + ".board-marker.json"
    destinos = {a["name"]: os.path.join(out_abs, a["name"] + ".md")
                for a in p["agents"]}
    # Colisiones entre destinos: db/marcador nunca pisan un brief ni el
    # directorio de briefs.
    for nombre, destino in destinos.items():
        if os.path.realpath(destino) in (os.path.realpath(db_abs),
                                         os.path.realpath(marcador_abs)):
            raise SystemExit(f"db/marcador coincide con el brief de "
                             f"{nombre}: {destino} (usa otra --db/--out)")
    if os.path.realpath(out_abs) in (os.path.realpath(db_abs),
                                     os.path.realpath(marcador_abs)):
        raise SystemExit(f"--out coincide con la db: {out_abs}")
    if os.path.lexists(db_abs) and (os.path.islink(db_abs)
                                    or os.path.isdir(db_abs)):
        raise SystemExit(f"db destino es symlink o directorio: {db_abs} "
                         "(usa una ruta nueva por run)")
    if os.path.exists(db_abs) and os.path.getsize(db_abs) > 0:
        raise SystemExit(f"db ya existe: {db_abs} (usa una nueva por run; "
                         "reusar envenena puertas)")
    if os.path.lexists(marcador_abs):
        raise SystemExit(f"marcador ya existe: {marcador_abs} (pizarra "
                         "anterior o huerfano; usa una --db nueva)")
    if os.path.lexists(out_abs) and not os.path.isdir(out_abs):
        raise SystemExit(f"--out existe y no es directorio: {out_abs}")
    existentes = [d for d in destinos.values() if os.path.lexists(d)]
    if existentes:
        raise SystemExit("brief destino ya existe: "
                         + ", ".join(existentes)
                         + " (usa un --out nuevo por run; launch no "
                           "sobrescribe briefs preexistentes)")
    coord = p.get("coordinator") or p["agents"][0]["name"]
    # Token por agente: se acuna aqui, solo su sha256 entra en la
    # pizarra y el token viaja solo en el brief 0600 de ese agente.
    agent_tokens = {a["name"]: secrets.token_hex(32)
                    for a in p["agents"]}
    briefs_txt = {a["name"]: _brief(p, a, infos[a["name"]], db_abs,
                                    coord, agent_tokens[a["name"]])
                  for a in p["agents"]}
    # Presupuesto de arranque: el MISMO estimado canonico que
    # validate (seq 599), con la lectura obligatoria completa
    # (seq 560). Si vino del plan es puerta tambien aqui, antes de
    # tocar el FS; el defecto solo avisa en brief/registro/retorno
    # y el aviso no se suma al estimado (mismo numero siempre).
    presupuesto_plan = p.get("presupuesto_bytes")
    _lim_plan = p.get("limites") if isinstance(
        p.get("limites"), dict) else {}
    if presupuesto_plan is None and _entero_positivo(
            _lim_plan.get("max_bytes_arranque_agente")):
        presupuesto_plan = _lim_plan["max_bytes_arranque_agente"]
    presupuesto = presupuesto_plan or PRESUPUESTO_DEFECTO_BYTES
    contables = limites_contables(p)
    arranque, avisos_presupuesto = {}, []
    for a in p["agents"]:
        nombre = a["name"]
        total = _estimado_arranque(p, a, infos[nombre], coord)
        # seq 740: db real mas larga que la canonica alarga el brief
        # real por encima del estimado; el exceso entra en la puerta.
        total += _DB_EN_BRIEF * max(
            0, len(db_abs) - len(_DB_CANONICA))
        arranque[nombre] = total
        if total > presupuesto:
            if presupuesto_plan:
                raise SystemExit(
                    f"agente {nombre}: arranque estimado {total} bytes "
                    f"(brief+skills+lectura obligatoria, "
                    f"~{total // 4} tokens) supera "
                    f"presupuesto_bytes={presupuesto} del plan; "
                    "launch no crea nada: recorta skills extra o "
                    "sube el presupuesto")
            aviso = (f"AVISO PRESUPUESTO: arranque de {nombre} "
                     f"{total} bytes (brief+skills+lectura "
                     f"obligatoria, ~{total // 4} tokens) supera "
                     f"presupuesto_bytes={presupuesto}")
            avisos_presupuesto.append(aviso)
            briefs_txt[nombre] += "\n" + aviso + ".\n"
        # Ancho fijo: sustituir el placeholder no cambia el
        # tamano del brief ni el estimado ya comprobado.
        briefs_txt[nombre] = briefs_txt[nombre].replace(
            "ARRANQUE_BYTES=00000000",
            f"ARRANQUE_BYTES={total:08d}", 1)
    if _entero_positivo(_lim_plan.get("max_bytes_arranque_total")) \
            and sum(arranque.values()) > \
            _lim_plan["max_bytes_arranque_total"]:
        raise SystemExit(
            f"limites.max_bytes_arranque_total="
            f"{_lim_plan['max_bytes_arranque_total']} superado: la "
            f"suma de arranque de los agentes es "
            f"{sum(arranque.values())} bytes; launch no crea nada")
    padre_db = os.path.dirname(db_abs) or "."
    padre_out = os.path.dirname(out_abs) or "."
    for padre in (padre_db, padre_out):
        try:
            os.makedirs(padre, exist_ok=True)
        except OSError as e:
            raise SystemExit(f"launch: no se puede crear {padre}: {e}")
        if not os.path.isdir(padre):
            raise SystemExit(f"launch: {padre} no es directorio")
    lock_ruta = db_abs + ".launch-lock"
    try:
        lock_fd = os.open(lock_ruta, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                          0o644)
    except FileExistsError:
        raise SystemExit(f"otro launch en curso sobre {db_abs} "
                         f"(lock {lock_ruta}; si es huerfano de un "
                         "launch muerto, borralo a mano)")
    tmp_db = os.path.join(
        padre_db, f".{os.path.basename(db_abs)}.tmp-{secrets.token_hex(4)}")
    tmp_briefs = None
    colocados = []  # solo archivos creados por este launch
    db_vacia_inode = None
    if os.path.exists(db_abs):
        db_vacia_inode = os.stat(db_abs).st_ino
    try:
        # Re-chequeo bajo lock: nada aparecio desde el pre-chequeo.
        if os.path.exists(db_abs) and os.path.getsize(db_abs) > 0:
            raise SystemExit(f"db ya existe: {db_abs}")
        if os.path.lexists(marcador_abs):
            raise SystemExit(f"marcador ya existe: {marcador_abs}")
        for destino in destinos.values():
            if os.path.lexists(destino):
                raise SystemExit(f"brief destino ya existe: {destino}")
        board(tmp_db, "init", f"--objective={p['objective']}",
              f"--mode={p.get('mode', 'crear')}",
              f"--level={p.get('level', 'estandar')}",
              f"--acceptance={p.get('acceptance', '')}",
              "--limites=" + json.dumps(contables))
        # Coordinador primero: es el bootstrap de lider (606);
        # si otro agente con token se registrara antes, crear
        # al lider en pizarra con tokens quedaria bloqueado.
        agentes_orden = sorted(
            p["agents"], key=lambda a: a["name"] != coord)
        for a in agentes_orden:
            topics = ",".join(sorted({t["id"] for t in p["tasks"]
                                      if t["agent"] == a["name"]}))
            files = ",".join(sorted({norm_zona(f) for t in p["tasks"]
                                     if t["agent"] == a["name"]
                                     for f in t.get("files", [])}))
            rol = (a.get('perfil') or a.get('role')
                   or ('lider' if a["name"] == coord else 'agente'))
            if a["name"] == coord and not _board_modulo().is_lead(
                    {"name": a["name"], "role": rol}):
                # Coordinador con perfil/rol no-lider: en la
                # pizarra nace lider (rotar tokens, ingest-usage
                # y close exigen lider); el perfil sigue en su
                # brief, el rol de pizarra es la puerta.
                rol = "lider"
            args = ["agent", a["name"], "--role=" + rol,
                    "--token-hash=" + hashlib.sha256(
                        agent_tokens[a["name"]].encode()).hexdigest()]
            if topics:
                args.append(f"--topics={topics}")
            if files:
                args.append(f"--files={files}")
            if a["name"] == coord:
                board(tmp_db, *args)  # bootstrap de lider
            else:
                # El coordinador ya registrado autoriza el alta
                # (tambien si el plan trae otro lider, 606) con
                # su credencial por entorno, nunca en argv.
                args.append(f"--by={coord}")
                board(tmp_db, *args, env={
                    "ENJAMBRE_BY_TOKEN": agent_tokens[coord]})
        ordered, done, rest = [], set(), list(p["tasks"])
        while rest:
            ready = [t for t in rest
                     if all(d in done for d in t.get("depends", []))]
            if not ready:
                raise SystemExit("ciclo dependencias")
            for t in ready:
                ordered.append(t); done.add(t["id"]); rest.remove(t)
        for t in ordered:
            kind = kind_canonico(t.get("kind", "write"))
            meta = dict(t.get("meta") or {})
            meta.update({"agent": t["agent"], "owner": t["agent"],
                         "kind": kind})
            if t.get("kind") and t["kind"].strip().lower() != kind:
                meta["kind_original"] = t["kind"]
            if t.get("reviews"):
                meta["reviews"] = t["reviews"]
            if "limites" in p:
                meta["limites"] = p["limites"]
            for clave in ("coste_estimado_usd", "tiempo_estimado_s",
                          "tipo"):
                if clave in t:
                    meta[clave] = t[clave]
            if t.get("tipo") and infos[t["agent"]].get(
                    "skills_tarea", {}).get(t["tipo"]):
                meta["skills_tarea"] = \
                    infos[t["agent"]]["skills_tarea"][t["tipo"]]
            if kind == "phase0":
                meta["phase0"] = True
            info = infos[t["agent"]]
            if info["perfil"]:
                meta["perfil"] = info["perfil"]
            if info["permisos"]:
                meta["permisos"] = info["permisos"]
            if info.get("permisos_origen"):
                meta["permisos_origen"] = info["permisos_origen"]
            if info.get("avisos"):
                meta["avisos_permisos"] = info["avisos"]
            args = ["task", t["id"], f"--title={t.get('title', t['id'])}",
                    "--detail=" + json.dumps(
                        {k: t.get(k) for k in
                         ("dentro", "fuera", "contrato", "evidencia",
                          "parada")}, ensure_ascii=False),
                    "--meta=" + json.dumps(meta, ensure_ascii=False)]
            if t.get("depends"):
                args.append("--depends="
                            + ",".join(dict.fromkeys(t["depends"])))
            if t.get("files"):
                args.append("--files="
                            + ",".join(norm_zona(f) for f in t["files"]))
            board(tmp_db, *args)
        for a in p["agents"]:
            info = infos[a["name"]]
            if info["perfil"] or info["permisos"] or info.get("avisos") \
                    or a.get("sin_perfil_motivo") \
                    or arranque[a["name"]] > presupuesto:
                registro = {"agent": a["name"], "perfil": info["perfil"],
                            "permisos": info["permisos"],
                            "permisos_origen": info.get("permisos_origen"),
                            "manifiesto_version":
                                info.get("manifiesto_version"),
                            "avisos_permisos": info.get("avisos") or [],
                            "sin_perfil_motivo": a.get("sin_perfil_motivo"),
                            "tipos": info.get("tipos") or [],
                            "skills_tarea": info.get("skills_tarea") or {},
                            "arranque_bytes": arranque[a["name"]],
                            "presupuesto_bytes": presupuesto,
                            **info["hashes"]}
                board(tmp_db, "publish", a["name"], "note",
                      f"registro perfil/permisos {a['name']}",
                      "--severity=info", f"--to={coord}",
                      "--meta=" + json.dumps(registro, ensure_ascii=False),
                      env={"ENJAMBRE_AGENT_TOKEN":
                           agent_tokens[a["name"]]})
        tmp_briefs = tempfile.mkdtemp(prefix=".briefs-tmp-", dir=padre_out)
        for nombre, txt in briefs_txt.items():
            fd = os.open(os.path.join(tmp_briefs, nombre + ".md"),
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(txt)
        try:
            os.makedirs(out_abs, exist_ok=True)
        except OSError as e:
            raise SystemExit(f"launch: no se puede crear --out "
                             f"{out_abs}: {e}")
        for nombre in briefs_txt:
            destino = destinos[nombre]
            origen = os.path.join(tmp_briefs, nombre + ".md")
            try:
                _colocar_exclusivo(origen, destino)
            except FileExistsError:
                raise SystemExit(
                    f"brief destino ya existe: {destino} (launch no "
                    "sobrescribe briefs preexistentes)")
            colocados.append(destino)
        if db_vacia_inode is not None:
            # db vacia preexistente: solo se retira si sigue siendo el
            # mismo inode vacio; si otro la lleno, no se pisa.
            st = os.stat(db_abs) if os.path.exists(db_abs) else None
            if st is None or st.st_ino != db_vacia_inode or st.st_size:
                raise SystemExit(f"db cambio durante launch: {db_abs} "
                                 "(no se pisa)")
            os.unlink(db_abs)
        try:
            _colocar_exclusivo(tmp_db, db_abs)
        except FileExistsError:
            raise SystemExit(f"db ya existe: {db_abs} (aparecio durante "
                             "launch; no se pisa)")
        colocados.append(db_abs)
        marcador_tmp = tmp_db + ".board-marker.json"
        if os.path.exists(marcador_tmp):
            try:
                with open(marcador_tmp, encoding="utf-8") as fh:
                    datos_marcador = json.load(fh)
                datos_marcador["board"] = os.path.basename(db_abs)
                corregido = marcador_tmp + ".corregido"
                with open(corregido, "w", encoding="utf-8") as fh:
                    json.dump(datos_marcador, fh, ensure_ascii=False)
                _colocar_exclusivo(corregido, marcador_abs)
                os.unlink(corregido)
            except FileExistsError:
                raise SystemExit(f"marcador ya existe: {marcador_abs} "
                                 "(no se pisa)")
            colocados.append(marcador_abs)
        # tmp_db no se anula (seq 516): el finally borra el nombre
        # temporal (hardlink de la db colocada o copia EXDEV) y su
        # marcador tmp; la db destino conserva el inode/datos.
    except BaseException:
        for ruta in colocados:
            try:
                os.unlink(ruta)
            except OSError:
                pass
            for sufijo in ("-wal", "-shm", "-journal"):
                try:
                    os.unlink(ruta + sufijo)
                except OSError:
                    pass
        raise
    finally:
        if tmp_db:
            for sufijo in ("", "-wal", "-shm", "-journal",
                           ".board-marker.json",
                           ".board-marker.json.corregido"):
                try:
                    os.unlink(tmp_db + sufijo)
                except OSError:
                    pass
        if tmp_briefs:
            shutil.rmtree(tmp_briefs, ignore_errors=True)
        os.close(lock_fd)
        try:
            os.unlink(lock_ruta)
        except OSError:
            pass
    # 575: backup automatico de la pizarra recien lanzada
    # (<db>.bak-auto-launch-*, rotacion 3). Un fallo se
    # declara en el retorno, no deshace el launch.
    backup_info = {}
    try:
        import datetime as _dt
        stamp = _dt.datetime.now(_dt.timezone.utc).strftime(
            "%Y%m%dT%H%M%S")
        dest = (f"{db_abs}.bak-auto-launch-{stamp}-"
                f"{secrets.token_hex(3)}")
        # 747: backup en pizarra con tokens firma el
        # coordinador con su credencial (fuera de argv).
        board(db_abs, "backup", dest, "--by", coord,
              env={"ENJAMBRE_BY_TOKEN": agent_tokens[coord]})
        backup_info["backup"] = dest
        import glob as _glob
        autos = sorted(_glob.glob(db_abs + ".bak-auto-*"),
                       key=lambda f: os.path.getmtime(f)
                       if os.path.exists(f) else 0)
        for old in autos[:-3]:
            with contextlib.suppress(OSError):
                os.unlink(old)
    except Exception as e:  # noqa: BLE001 - declarado
        backup_info["backup_error"] = str(e)[:500]
    return {"db": db_abs,
            "briefs": destinos,
            "agents": len(p["agents"]), "tasks": len(p["tasks"]),
            "arranque_bytes": arranque,
            "presupuesto_bytes": presupuesto,
            "avisos_presupuesto": avisos_presupuesto,
            "limites": p.get("limites"),
            "limites_contables": contables,
            **backup_info}



def ingest_usage(db, path, by, by_token=None):
    """Ingesta del coordinador: JSONL {agent,task,provider,model,
    input,output,session[,usd,phase,idempotency_key]} -> cost
    idempotente por session (reingerir el mismo fichero no duplica;
    misma session con otros valores = error de esa fila). El agente
    no conoce sus tokens: esto lo alimenta el runtime/coordinador,
    nunca se inventa un numero. Limite de fuente (570): para
    agentes Muse no hay exportador de usage del runtime; hasta
    que la fuente emita JSONL, el coste se declara desconocido
    con motivo, no se fabrica. Una fila historica con
    provider=gemini (run viejo) se ingiere igual: es registro de
    coste ya incurrido, no despacho nuevo (g10)."""
    inserted = duplicates = 0
    errors = []
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("fila no es objeto JSON")
            agent = row.get("agent")
            if not _es_str(agent) or not agent.strip():
                raise ValueError("agent obligatorio")
            task = row.get("task") or "-"
            if not _es_str(task):
                raise ValueError("task debe ser texto o null")
            def _tok(*keys):
                for k in keys:
                    if k in row:
                        v = row[k]
                        if isinstance(v, bool) or not isinstance(v, int) \
                                or v < 0:
                            raise ValueError(f"{k} entero >=0")
                        return v
                return 0
            tin = _tok("input", "input_tokens", "prompt_tokens")
            tout = _tok("output", "output_tokens", "completion_tokens")
            usd = row.get("usd", row.get("cost_usd", 0)) or 0
            if isinstance(usd, bool) \
                    or not isinstance(usd, (int, float)) \
                    or usd != usd or usd in (float("inf"),
                                             float("-inf")) \
                    or usd < 0:
                raise ValueError("usd numero finito >=0")
            session = row.get("session") or row.get("idempotency_key")
            if not _es_str(session) or not session.strip():
                raise ValueError("session (o idempotency_key)"
                                 " obligatoria: es la clave idempotente")
            key = "ingest-" + hashlib.sha256(
                session.strip().encode()).hexdigest()[:40]
            args = ["cost", task, f"--agent={agent.strip()}",
                    f"--by={by}", f"--input-tokens={tin}",
                    f"--output-tokens={tout}", f"--usd={usd}",
                    f"--idempotency-key={key}"]
            for campo, flag in (("provider", "--provider"),
                                ("model", "--model"),
                                ("phase", "--phase")):
                if campo in row and row[campo] is not None \
                        and not _es_str(row[campo]):
                    raise ValueError(f"{campo} debe ser texto")
                if _es_str(row.get(campo)) and row[campo].strip():
                    args.append(f"{flag}={row[campo].strip()}")
            res = board(db, *args, env=(
                {"ENJAMBRE_BY_TOKEN": by_token} if by_token else None))
            if isinstance(res, dict) and res.get("duplicate"):
                duplicates += 1
            else:
                inserted += 1
        except (Exception, SystemExit) as e:
            # 630: fila mala (incluida la que board rechaza con
            # SystemExit: conflicto de session, coste cero,
            # agente/tarea inexistente, --by no lider) no tumba
            # el resto: se recoge por linea y se sigue.
            errors.append({"line": n, "error": str(e)[:500]})
    return {"ok": not errors, "inserted": inserted,
            "duplicates": duplicates, "errors": errors}


# Avisos legítimos: no bloquean un success ya cerrado con informe.
ADVISORY = {"impuesto-coordinacion", "placement-caducado",
            "reserva-caducada", "stuck-repeated", "stuck-many-events",
            "coste-cobertura-parcial", "agente-sin-tarea",
            "agente-sin-token"}
ADVISORY_TRAS_SUCCESS = {"approval-caducada", "finding-uncertain",
                         "stuck-no-heartbeat"}


def verify(db):
    """No aprueba fracasos (outcome/informe/criterios/important sin
    entregar/coste) ni bloquea avisos legítimos; acción desconocida bloquea."""
    blockers, advisories = [], []
    na = board(db, "next-actions")
    rep = board(db, "report")
    if not isinstance(rep, dict):
        blockers.append({"action": "report-no-json",
                         "detail": "report de la pizarra no es JSON objeto"})
        rep = {}
    success = rep.get("outcome") == "success"
    cov = rep.get("cost_coverage") or {}
    # 785 residual: si next-actions ya emite el advisory accionable
    # (done sin coste ni motivo, con conteos), verify no añade el
    # suyo: un solo coste-cobertura-parcial, el de next-actions.
    na_coste = isinstance(na, dict) and any(
        isinstance(x, dict)
        and x.get("action") == "coste-cobertura-parcial"
        for x in na.get("actions") or [])
    if not na_coste and (cov.get("tasks_without_cost_or_reason") or (
            cov.get("tasks_done")
            and (cov.get("tasks_pct") or 0) < 100)):
        # 633: advisory visible aunque todo este declarado o el
        # total de close cubra el run: tasks_pct manda.
        advisories.append({
            "action": "coste-cobertura-parcial",
            "tasks_pct": cov.get("tasks_pct"),
            "agents_pct": cov.get("agents_pct"),
            "tasks_cost_unknown_declared":
                cov.get("tasks_cost_unknown_declared"),
            "detail": "cobertura de coste por tarea <100%: usage"
                      " no atribuido a todas las tareas done"
                      " (declarado desconocido o total de close"
                      " sin atribucion)"})
    if not isinstance(na, dict) or not isinstance(na.get("actions"), list):
        blockers.append({"action": "next-actions-no-json",
                         "detail": "next-actions no es JSON con actions"})
    else:
        for x in na["actions"]:
            if not isinstance(x, dict) or not _es_str(x.get("action")):
                blockers.append({"action": "next-action-invalida",
                                 "detail": repr(x)})
            elif x["action"] in ADVISORY or \
                    (success and x["action"] in ADVISORY_TRAS_SUCCESS) or \
                    (x["action"] == "coste-sin-registrar"
                     and rep.get("cost_unknown_reason")):
                advisories.append(x)
            else:
                blockers.append(x)
    if not success:
        blockers.append({"action": "sin-cierre-success",
                         "detail": f"outcome={rep.get('outcome')}: falta "
                                   "close success con informe final"})
    else:
        fr = rep.get("final_report")
        if not isinstance(fr, dict) or any(
                not _es_str(fr.get(k)) or not fr[k].strip()
                for k in ("resultado", "evidencia", "pendiente")):
            blockers.append({"action": "sin-informe-final",
                             "detail": "success sin final-report completo "
                                       "(resultado/evidencia/pendiente)"})
        criterios = rep.get("success_criteria")
        if isinstance(criterios, dict):
            for nombre, ok in criterios.items():
                if ok is False:
                    blockers.append({"action": "criterio-success-falso",
                                     "detail": nombre})
        tareas = rep.get("tasks")
        if isinstance(tareas, dict):
            for estado in ("pending", "running", "blocked", "review",
                           "failed"):
                if tareas.get(estado):
                    blockers.append({"action": "tareas-sin-cerrar",
                                     "detail": f"{estado}={tareas[estado]}"})
        if rep.get("unacked_important"):
            blockers.append({"action": "important-sin-ack",
                             "detail": rep["unacked_important"]})
    return {"ok": not blockers, "blockers": blockers,
            "advisories": advisories, "report": rep}


# --- Kit ciego Capy 1: verificador Muse ciego (fix4-f13) ---
_KIT_CIEGO_MOD = None


def _kit_ciego_modulo():
    """kit_ciego.py hermano, importado en proceso una vez."""
    global _KIT_CIEGO_MOD
    if _KIT_CIEGO_MOD is None:
        spec = importlib.util.spec_from_file_location(
            "enjambre_kit_ciego", os.path.join(AQUI, "kit_ciego.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _KIT_CIEGO_MOD = mod
    return _KIT_CIEGO_MOD


def kit_ciego_para_verificar(finding, familia_buscador, db=None,
                             autor=None, autor_token=None):
    """Kit congelado + prompt ciego para otro agente Muse.

    Orden 2026-12-20: nada despacha a Gemini; todo lo hace
    Muse. El verificador es otro agente Muse sin las notas del
    buscador, con el mismo kit congelado+hash+control.
    Limitacion declarada: es la misma familia de modelos, la
    independencia viene de la ceguera (solo la prueba), no de
    otra familia. Produccion fail-closed:
    exigir_escaner_existente=True (la carpeta scripts/ viaja
    junta; sin _escaner.py no se verifica a ciegas con el
    respaldo minimo). Con db+autor publica el sha256 del kit en
    la pizarra (meta, topic kit-ciego); el prompt NO se publica:
    va solo al agente verificador. familia_buscador se conserva
    como registro de quien encontro el finding."""
    if bool(db) != bool(autor):
        raise ValueError("kit ciego: db y autor van juntos o ninguno")
    kc = _kit_ciego_modulo()
    # Puerta (g10): familia desconocida se rechaza; "gemini" solo
    # vale como registro historico, verifica un agente Muse.
    kc.familia_verificadora(familia_buscador)
    kit = kc.construir_kit(finding)
    kc.exigir_kit_limpio(kit, exigir_escaner_existente=True)
    salida = {
        "ok": True,
        "kit": kit,
        "sha256": kit["sha256"],
        "verificador": "agente-claude-ciego",
        "familia_buscador": familia_buscador,
        "limitacion": "misma familia de modelos: independencia "
                      "por ceguera (sin notas del buscador), "
                      "kit congelado y control, no por familia",
        "campos_excluidos": kc.campos_excluidos(finding),
        "prompt": kc.prompt_verificador_ciego(kit),
    }
    if db:
        meta = {"kit_ciego_sha256": kit["sha256"],
                "kit_ciego_id": kit["id"],
                "verificador": "agente-claude-ciego"}
        salida["publicado"] = board(
            db, "publish", autor, "note",
            f"kit ciego {kit['id']} congelado para verificador "
            f"Muse ciego: sha256 {kit['sha256']}",
            "--topics", "kit-ciego",
            "--meta", json.dumps(meta, ensure_ascii=False),
            env=({"ENJAMBRE_AGENT_TOKEN": autor_token}
                 if autor_token else None))
    return salida


def veredicto_kit_ciego(respuesta):
    """Parsea la respuesta del verificador ciego.

    El veredicto solo cuenta si el control se comporta como su
    esperado (COMO-ESPERADO): control que tambien dispara, o
    respuesta sin formato, es no-concluyente y no confirma ni
    refuta el finding."""
    texto = respuesta if isinstance(respuesta, str) else ""
    prueba = control = None
    for linea in texto.splitlines():
        m = re.match(r"\s*PRUEBA\s*:\s*(REPRODUCE|NO-REPRODUCE|"
                     r"NO-CONCLUYENTE)\b", linea, re.IGNORECASE)
        if m:
            prueba = m.group(1).upper()
        m = re.match(r"\s*CONTROL\s*:\s*(COMO-ESPERADO|"
                     r"NO-COMO-ESPERADO|NO-CONCLUYENTE)\b",
                     linea, re.IGNORECASE)
        if m:
            control = m.group(1).upper()
    if prueba is None or control is None:
        return {"valido": False, "resultado": "no-concluyente",
                "prueba": prueba, "control": control,
                "motivo": "respuesta sin PRUEBA/CONTROL en el "
                          "formato del prompt ciego"}
    if control != "COMO-ESPERADO":
        return {"valido": False, "resultado": "no-concluyente",
                "prueba": prueba, "control": control,
                "motivo": "el control no se comporto como su "
                          "esperado: la prueba no discrimina"}
    if prueba == "NO-CONCLUYENTE":
        return {"valido": False, "resultado": "no-concluyente",
                "prueba": prueba, "control": control,
                "motivo": "prueba no concluyente con control ok"}
    return {"valido": True,
            "resultado": "confirmado" if prueba == "REPRODUCE"
            else "refutado",
            "prueba": prueba, "control": control,
            "motivo": "prueba y control como esperado"}


def _cli_exec(args):
    """CLI exec (seq 597): la via cableada para agentes solo-lectura/
    lab. Valida TODO antes de crear nada (seq 734: antes creaba los
    escribibles con makedirs y luego rechazaba, dejando directorios
    fuera de la raiz; un escribible fichero era traceback). Solo
    tras validar raiz/escribibles/lectura/env crea lab/ e informe/
    en la raiz (sin seguir symlinks), envuelve con
    comando_solo_lectura y exec: el codigo de salida es el del
    comando. Uso: enjambre.py exec [--raiz DIR]
    [--escribible DIR]... [--lectura DIR]... [--red]
    [--permitir-red-sin-aislar] [--env K=V]... [--heredar-env NOMBRE]...
    -- comando [args...]  (relativos contra la raiz). Los flags los
    elige quien invoca: frontera cooperativa salvo que el padre
    fije el comando entero (residual declarado, seq 597/760)."""
    if "--" not in args:
        raise SystemExit("exec exige -- antes del comando: "
                         "enjambre.py exec --raiz \"$PWD\" -- <comando>")
    corte = args.index("--")
    opciones, comando = args[:corte], args[corte + 1:]
    if not comando:
        raise SystemExit("exec: falta el comando tras --")
    ap = argparse.ArgumentParser(prog="enjambre.py exec")
    ap.add_argument("--raiz", default=os.getcwd())
    ap.add_argument("--escribible", action="append", default=[])
    ap.add_argument("--lectura", action="append", default=[])
    ap.add_argument("--red", action="store_true")
    ap.add_argument("--permitir-red-sin-aislar", action="store_true")
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--heredar-env", action="append", default=[])
    a = ap.parse_args(opciones)
    # Raiz real (symlink resuelto) validada antes de crear nada:
    # --raiz symlink a home ya no crea ~/lab antes de rechazar.
    raiz = os.path.realpath(os.path.expanduser(a.raiz))
    if not os.path.isdir(raiz):
        raise SystemExit(f"exec: --raiz no es directorio: {a.raiz}")
    motivo = _motivo_raiz_invalida(raiz)
    if motivo:
        raise SystemExit(f"exec: --raiz {raiz} no es una zona valida "
                         f"({motivo}); declara el directorio "
                         "concreto del run")

    def contra_raiz(ruta):
        ruta = os.path.expanduser(ruta)
        return ruta if os.path.isabs(ruta) else os.path.join(raiz, ruta)

    escribibles = [os.path.normpath(contra_raiz(e))
                   for e in a.escribible] or [
        os.path.join(raiz, "lab"), os.path.join(raiz, "informe")]
    for destino in escribibles:
        if destino == raiz or not _contenido_en(destino, raiz):
            raise SystemExit(
                f"exec: escribible {destino} fuera de la raiz "
                f"{raiz} (o es la raiz entera); no se crea nada")
        # Cada componente existente entre raiz y destino: symlink
        # no se sigue y fichero existente es error claro, todo
        # antes de makedirs.
        actual = raiz
        for parte in os.path.relpath(destino, raiz).split(os.sep):
            actual = os.path.join(actual, parte)
            if os.path.islink(actual):
                raise SystemExit(
                    f"exec: escribible pasa por symlink, no se "
                    f"sigue: {actual} (un lab enlazado fuera "
                    "anula la frontera); no se crea nada")
            if os.path.lexists(actual) and not os.path.isdir(actual):
                raise SystemExit(
                    f"exec: escribible no es directorio: {actual} "
                    "(existe como fichero/otro); no se crea nada")
        motivo = _motivo_raiz_invalida(
            os.path.realpath(destino)) if os.path.isdir(destino) \
            else None
        if motivo:
            raise SystemExit(f"exec: escribible {destino} rechazado "
                             f"({motivo}); no se crea nada")
    lecturas = [raiz] + [os.path.normpath(contra_raiz(e))
                         for e in a.lectura]
    for ruta in lecturas:
        real = os.path.realpath(ruta)
        if not os.path.isdir(real):
            raise SystemExit(f"exec: --lectura no es directorio "
                             f"existente: {ruta}; no se crea nada")
        motivo = _motivo_lectura_invalida(real, raiz=raiz)
        if motivo:
            raise SystemExit(f"exec: --lectura {real} rechazada "
                             f"({motivo}); no se crea nada")
        if any(_contenido_en(real, e) for e in escribibles):
            raise SystemExit(f"exec: --lectura {real} esta dentro "
                             "de un escribible y quedaria "
                             "escribible; no se crea nada")
    env_extra = {}
    for par in a.env:
        if "=" not in par:
            raise SystemExit(f"exec: --env exige K=V: {par!r}")
        clave, valor = par.split("=", 1)
        motivo = _motivo_env_invalido(clave)
        if motivo:
            raise SystemExit(f"exec: --env {clave!r} rechazado "
                             f"({motivo}); no se crea nada")
        env_extra[clave] = valor
    for nombre in a.heredar_env:
        motivo = _motivo_env_invalido(nombre)
        if motivo:
            raise SystemExit(f"exec: --heredar-env {nombre!r} "
                             f"rechazado ({motivo}); no se crea nada")
    # Todo validado: ahora si se crean los escribibles.
    for destino in escribibles:
        try:
            os.makedirs(destino, exist_ok=True)
        except OSError as e:
            raise SystemExit(f"exec: no se puede crear escribible "
                             f"{destino}: {e}")
        if os.path.islink(destino) or not os.path.isdir(destino):
            raise SystemExit(f"exec: escribible no es directorio: "
                             f"{destino}")
    cmd = comando_solo_lectura(
        comando, escribibles=escribibles, red=a.red,
        raiz_permitida=raiz,
        permitir_red_sin_aislar=a.permitir_red_sin_aislar,
        lectura=lecturas,
        env_extra=env_extra, heredar_env=tuple(a.heredar_env))
    # Cierre de fds heredados tambien en este proceso (el shim lo
    # repite dentro): un 9>canary de shell no llega al sandbox.
    for nombre in os.listdir("/proc/self/fd"):
        fd = int(nombre)
        if fd > 2:
            try:
                os.close(fd)
            except OSError:
                pass
    os.execvpe(cmd[0], cmd, os.environ)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "exec":
        _cli_exec(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "evidencia":
        # Un comando unificado kit+reproduccion+reporte (F2):
        # delega en scripts/evidencia.py hermano, sin Gemini.
        _spec = importlib.util.spec_from_file_location(
            "enjambre_evidencia", os.path.join(AQUI, "evidencia.py"))
        _mod = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        sys.exit(_mod.main(sys.argv[2:]))
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["validate", "launch", "verify",
                                    "ingest-usage", "exec",
                                    "kit-ciego",
                                    "kit-ciego-veredicto"])
    ap.add_argument("plan", nargs="?")
    ap.add_argument("--db")
    ap.add_argument("--out", default="briefs")
    ap.add_argument("--by")
    ap.add_argument("--familia-buscador",
                    help="kit-ciego: familia que encontro el finding "
                         "(registro; gemini solo historico); "
                         "verifica otro agente Muse ciego, nada "
                         "despacha a Gemini")
    ap.add_argument("--autor",
                    help="kit-ciego: agente que publica el sha256 "
                         "en la pizarra (con --db; token en "
                         "ENJAMBRE_AGENT_TOKEN)")
    ap.add_argument("--by-token", default=None,
                    help="token del lider (mejor: ENJAMBRE_BY_TOKEN"
                         " en el entorno, fuera de argv)")
    a = ap.parse_args()
    if a.cmd == "verify":
        if not a.db:
            ap.error("verify exige --db")
        v = verify(a.db)
        print(json.dumps(v, ensure_ascii=False, indent=1))
        sys.exit(0 if v["ok"] else 1)
    if a.cmd == "kit-ciego":
        if not a.plan or not a.familia_buscador:
            ap.error("kit-ciego exige finding.json y "
                     "--familia-buscador claude "
                     "(gemini solo registro historico)")
        try:
            with open(a.plan, encoding="utf-8") as fh:
                finding = json.load(fh, object_pairs_hook=_sin_duplicadas)
            r = kit_ciego_para_verificar(
                finding, a.familia_buscador, db=a.db, autor=a.autor,
                autor_token=os.environ.get("ENJAMBRE_AGENT_TOKEN"))
        except Exception as e:
            raise SystemExit(f"kit-ciego rechazado: {e}")
        print(json.dumps(r, ensure_ascii=False, indent=1))
        sys.exit(0)
    if a.cmd == "kit-ciego-veredicto":
        if not a.plan:
            ap.error("kit-ciego-veredicto exige respuesta.txt")
        with open(a.plan, encoding="utf-8") as fh:
            r = veredicto_kit_ciego(fh.read())
        print(json.dumps(r, ensure_ascii=False, indent=1))
        sys.exit(0 if r["valido"] else 2)
    if a.cmd == "ingest-usage":
        if not a.db or not a.plan or not a.by:
            ap.error("ingest-usage exige --db, fichero.jsonl y"
                     " --by <lider>")
        r = ingest_usage(a.db, a.plan, a.by,
                         a.by_token or os.environ.get(
                             "ENJAMBRE_BY_TOKEN"))
        print(json.dumps(r, ensure_ascii=False, indent=1))
        sys.exit(0 if r["ok"] else 1)
    if not a.plan:
        ap.error(f"{a.cmd} exige plan")
    try:
        with open(a.plan, encoding="utf-8") as fh:
            p = json.load(fh, object_pairs_hook=_sin_duplicadas)
    except Exception as e:
        raise SystemExit(f"plan invalido {a.plan}: {e}")
    plan_dir = os.path.dirname(os.path.abspath(a.plan))
    if a.cmd == "validate":
        e = validate(p, plan_dir)
        print(json.dumps({"ok": not e, "errors": e}, ensure_ascii=False))
        sys.exit(1 if e else 0)
    if not a.db:
        ap.error("launch exige --db")
    print(json.dumps(launch(p, a.db, a.out, plan_dir), ensure_ascii=False, indent=1))
