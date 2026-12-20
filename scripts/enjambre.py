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
en ambos casos con aviso en brief y registro, nunca en silencio. `validate`
rechaza tarea write fuera de permisos.write y el plan solo puede
estrecharlos. Límite
honesto: la pizarra no puede impedir una escritura en el sistema de
archivos de un proceso con shell y el mismo uid; la puerta es
validate+registro, prevenir exige frontera del sistema operativo.
"""
import argparse, hashlib, json, os, re, secrets, shutil, subprocess, sys, tempfile, unicodedata

AQUI = os.path.dirname(os.path.abspath(__file__))
BOARD = os.path.join(AQUI, "board.py")
PERFILES_DEFECTO = os.path.dirname(AQUI)  # raíz del repo: manifiesto+perfiles/
MODOS = {"arreglar", "crear", "auditar", "refactorizar", "optimizar",
         "investigar", "desplegar", "seguridad", "datos", "campana"}
NIVELES = {"expres", "estandar", "profundo"}
KIND_ALIAS = {"fix": "write", "edit": "write", "implement": "write",
              "implementation": "write", "code": "write", "verify": "review"}
KINDS = {"write", "read", "audit", "review", "phase0", "scope", "research",
         "test", "integration", "deploy", "campaign", "docs"}
NOMBRE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SKILL_LOGICA_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
FS_ORDEN = {"solo-lectura": 0, "lab": 1, "escritura": 2}
EXEC_ORDEN = {"no": 0, "lab": 1, "si": 2}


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


def _glob_regex(patron):
    i, out = 0, []
    while i < len(patron):
        c = patron[i]
        if c == "*":
            if patron[i:i + 2] == "**":
                if patron[i:i + 3] == "**/":
                    out.append("(?:.*/)?"); i += 3
                elif i > 0 and patron[i - 1] == "/" and i + 2 == len(patron):
                    out.append(".*"); i += 2
                else:
                    out.append(".*"); i += 2
            else:
                out.append("[^/]*"); i += 1
        elif c == "?":
            out.append("[^/]"); i += 1
        else:
            out.append(re.escape(c)); i += 1
    return re.compile("^" + "".join(out) + "$")


def coincide(ruta, patron):
    """ruta normalizada dentro del patrón de permiso/zona."""
    if patron in ("**", "*"):
        return True
    if any(c in patron for c in "*?["):
        return bool(_glob_regex(patron).match(ruta)) or \
            bool(_glob_regex(patron).match(ruta + "/"))
    return ruta == patron or ruta.startswith(patron + "/")


def zonas_solapan(a, b):
    return coincide(a, b) or coincide(b, a)


def _base_patron(patron):
    corte = min([patron.find(c) for c in "*?[" if c in patron] or [len(patron)])
    return patron[:corte].rstrip("/")


def patron_contenido(patron, limite):
    """patron (del plan) no amplía limite (del perfil)."""
    if limite in ("**", "*"):
        return True
    if patron == limite:
        return True
    base = _base_patron(patron)
    if not base:
        return False
    if not coincide(base, limite):
        return False
    # limite con glob de un nivel (lab/*.py) no contiene un ** del plan
    if "**" in patron and "**" not in limite:
        return False
    return True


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
    return any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
               for c in s)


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
        return any(unicodedata.category(c) in ("Cf", "Zl", "Zp")
                   or (unicodedata.category(c) == "Cc" and ord(c) >= 0x7f)
                   for c in x)
    reservadas = {"agent", "owner", "kind", "kind_original", "reviews",
                  "perfil", "permisos", "permisos_origen",
                  "avisos_permisos"}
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
        for raiz in raices:
            cand = os.path.join(raiz, ref, "SKILL.md")
            if os.path.isfile(cand):
                real = os.path.realpath(cand)
                if not _contenido_en(real, raiz):
                    return None, (f"{quien}: skill fuera de raices "
                                  f"permitidas: {ref} (symlink sale de la "
                                  f"raiz {raiz})")
                return real, None
        return None, (f"{quien}: skill inexistente {ref} "
                      f"(buscada en raices: {', '.join(raices)})")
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


def norm_permisos(raw, quien, errs):
    """Permisos completos o None si raw es None. Errores acumulados."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        errs.append(f"{quien}: permisos debe ser objeto"); return None
    desconocidas = set(raw) - {"fs", "write", "exec", "red", "board"}
    if desconocidas:
        errs.append(f"{quien}: permisos claves desconocidas {sorted(desconocidas)}")
    fs = raw.get("fs", "solo-lectura")
    if fs not in FS_ORDEN:
        errs.append(f"{quien}: permisos.fs invalido {fs!r}"); fs = "solo-lectura"
    ejec = raw.get("exec", "no")
    if ejec not in EXEC_ORDEN:
        errs.append(f"{quien}: permisos.exec invalido {ejec!r}"); ejec = "no"
    red = raw.get("red", False)
    if not isinstance(red, bool):
        errs.append(f"{quien}: permisos.red debe ser true/false"); red = False
    board_ = raw.get("board", "publish")
    if board_ not in {"lectura", "publish", "verdict", "coordinar"}:
        errs.append(f"{quien}: permisos.board invalido {board_!r}")
        board_ = "publish"
    if "write" in raw:
        write = raw["write"]
        if not _lista_str(write) or any(
                not w.strip() or "," in w or _rompe_linea(w)
                for w in write):
            errs.append(f"{quien}: permisos.write debe ser lista de rutas")
            write = []
        write = [norm_zona(w) for w in write]
    else:
        write = {"solo-lectura": [], "lab": ["lab/**"],
                 "escritura": ["**"]}[fs]
    return {"fs": fs, "write": write, "exec": ejec, "red": red,
            "board": board_}


def estrechar(perfil_perm, plan_raw, quien, errs):
    """Permisos efectivos: el plan estrecha, nunca amplía."""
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
            if plan_perm["board"] not in (perfil_perm["board"], "lectura"):
                errs.append(f"{quien}: permisos del plan amplia board "
                            f"({perfil_perm['board']} -> {plan_perm['board']})")
            else:
                efectivo["board"] = plan_perm["board"]
        if "write" in plan_raw:
            for patron in plan_perm["write"]:
                if not any(patron_contenido(patron, limite)
                           for limite in perfil_perm["write"]):
                    errs.append(f"{quien}: permisos del plan amplia write: "
                                f"{patron} fuera de {perfil_perm['write']}")
            efectivo["write"] = plan_perm["write"]
    return efectivo


def cargar_manifiesto(base):
    """(manifiesto, errores de esquema). Nunca crash por tipos."""
    man = os.path.join(base, "manifiesto.json")
    if not os.path.isfile(man):
        return None, [f"sin manifiesto en {base} (define perfiles_dir en el plan)"]
    try:
        with open(man, encoding="utf-8") as fh:
            datos = json.load(fh)
    except Exception as e:
        return None, [f"manifiesto de perfiles invalido en {man}: {e}"]
    errs = []
    if not isinstance(datos, dict):
        return None, [f"manifiesto debe ser objeto JSON: {man}"]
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
        if not _es_str(d.get("archivo")) or not d["archivo"].strip():
            errs.append(f"{quien}: archivo debe ser texto no vacio")
        if not _lista_str(d.get("skills")) or not d.get("skills"):
            errs.append(f"{quien}: skills debe ser lista no vacia de textos")
        if "frentes" in d and not _lista_str(d["frentes"]):
            errs.append(f"{quien}: frentes debe ser lista de textos")
        if "descripcion" in d and not _es_str(d["descripcion"]):
            errs.append(f"{quien}: descripcion debe ser texto")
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


def _sha256(ruta):
    with open(ruta, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def perfil_info(p, a_, cache=None, plan_dir=None):
    """Resolución completa del agente: errores, texto, skills absolutas,
    permisos efectivos y hashes. Sin perfil ni skills: como antes."""
    quien = f"agente {a_.get('name') if isinstance(a_, dict) else '?'}"
    info = {"errs": [], "texto": "", "skills": [], "permisos": None,
            "perfil": None, "hashes": {}, "avisos": [],
            "manifiesto_version": None, "permisos_origen": None}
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
    if info["skills"]:
        info["hashes"]["sha256_skills"] = {s: _sha256(s)
                                           for s in info["skills"]}
    return info


def perfil_agente(p, a_, plan_dir=None):
    # (errores, texto_perfil, skills absolutas). Sin perfil ni skills
    # devuelve ([], "", []) y el plan se comporta como antes.
    info = perfil_info(p, a_, plan_dir=plan_dir)
    return info["errs"], info["texto"], info["skills"]


def validate(p, plan_dir=None):
    errs = []
    if not isinstance(p, dict):
        return ["plan debe ser objeto JSON"]
    objetivo = p.get("objective")
    if not _es_str(objetivo) or not objetivo.strip():
        errs.append("objective obligatorio (texto no vacio)")
    elif _rompe_linea(objetivo):
        errs.append("objective de una linea (sin controles ni separadores "
                    "unicode U+2028/U+2029/U+0085: inyecta el brief)")
    mode = p.get("mode", "crear")
    if mode not in MODOS:
        errs.append(f"mode invalido: {mode!r}")
    level = p.get("level", "estandar")
    if level not in NIVELES:
        errs.append(f"level invalido: {level!r}")
    if "acceptance" in p and not (_es_str(p["acceptance"])
                                  and not _rompe_linea(p["acceptance"])):
        errs.append("acceptance texto de una linea (sin controles ni "
                    "separadores unicode U+2028/U+2029/U+0085: entra "
                    "en la linea CONTEXTO del brief)")
    if "perfiles_dir" in p and not (_es_str(p["perfiles_dir"])
                                    and p["perfiles_dir"].strip()
                                    and not _rompe_linea(p["perfiles_dir"])):
        errs.append("perfiles_dir texto no vacio de una linea")
    errs += errores_raices_declaradas(p, plan_dir)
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
        nombre = a_.get("name")
        if not _es_str(nombre) or not NOMBRE_RE.match(nombre) or ".." in nombre:
            errs.append(f"agente {nombre!r}: nombre inseguro o vacio")
            continue
        nombres.append(nombre)
        if "role" in a_ and not (_es_str(a_["role"]) and a_["role"].strip()
                                 and not _rompe_linea(a_["role"])):
            errs.append(f"agente {nombre}: role texto no vacio de una "
                        "linea, sin controles ni separadores unicode "
                        "(entra en el registro de la pizarra)")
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
        infos[nombre] = perfil_info(p, a_, cache, plan_dir)
        errs += infos[nombre]["errs"]
    if len(set(nombres)) != len(nombres):
        errs.append("agentes duplicados")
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
        tid = t.get("id")
        if not _es_str(tid) or not NOMBRE_RE.match(tid) or ".." in tid:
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
                                 and not _rompe_linea(t["title"])):
            errs.append(f"{tid}: title texto no vacio de una linea, sin "
                        "controles ni separadores unicode "
                        "U+2028/U+2029/U+0085")
        for f in ("dentro", "fuera", "contrato", "evidencia", "parada"):
            if not _es_str(t.get(f)) or not t[f].strip():
                errs.append(f"{tid}: falta {f} (texto no vacio)")
            elif _rompe_linea(t[f]):
                errs.append(f"{tid}: {f} de una linea (sin controles ni "
                            "separadores unicode U+2028/U+2029/U+0085: "
                            "inyecta el brief)")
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
        for f in files:
            if not f.strip() or "," in f or _rompe_linea(f):
                errs.append(f"{tid}: file invalido {f!r}"); continue
            z = norm_zona(f)
            if not z or z == ".." or z.startswith("../"):
                errs.append(f"{tid}: file fuera de zona {f!r}"); continue
            zonas.append(z)
        if kind == "write" and not zonas:
            errs.append(f"{tid}: tarea write exige files (zona de escritura)")
        if "meta" in t:
            if not isinstance(t["meta"], dict):
                errs.append(f"{tid}: meta debe ser objeto")
            else:
                try:
                    json.dumps(t["meta"])
                except (TypeError, ValueError):
                    errs.append(f"{tid}: meta no serializable a JSON")
                insegura = _meta_insegura(t["meta"])
                if insegura:
                    errs.append(f"{tid}: meta insegura ({insegura})")
        # solo-lectura por código: write fuera de permisos.write se rechaza
        info = infos.get(t.get("agent"))
        if kind == "write" and info and info["permisos"]:
            limites = info["permisos"]["write"]
            for z in zonas:
                if not any(coincide(z, limite) for limite in limites):
                    errs.append(
                        f"{tid}: write fuera de permisos.write de "
                        f"{t['agent']}: {z} no esta en {limites} "
                        "(solo-lectura por codigo; la pizarra no impide "
                        "escribir en FS, esta puerta es validate+registro)")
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
    # zonas de escritura solapadas sin dependencia (normalizadas, con
    # variantes de kind write y prefijos de directorio/glob)
    escritoras = [t for t in tasks if isinstance(t, dict)
                  and t.get("id") in por_id
                  and kind_canonico(t.get("kind", "write")) == "write"]
    for i, a in enumerate(escritoras):
        for b in escritoras[i + 1:]:
            if a["id"] in depends_de(b) or b["id"] in depends_de(a):
                continue
            za = [norm_zona(f) for f in a.get("files", []) if _es_str(f)]
            zb = [norm_zona(f) for f in b.get("files", []) if _es_str(f)]
            if any(zonas_solapan(x, y) for x in za for y in zb):
                errs.append(f"zonas solapadas {a['id']}/{b['id']}")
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
    return list(dict.fromkeys(errs))


def board(db, *args):
    r = subprocess.run([sys.executable, BOARD, "--db", db, *args],
                       capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"board {' '.join(args)}: {r.stderr or r.stdout}")
    try:
        return json.loads(r.stdout)
    except Exception:
        return r.stdout


def _brief(p, a_, info, db_abs, coord):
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
                  + "\n".join(f"- `{s}`" for s in info["skills"]) + "\n")
        if info["texto"]:
            bloque += f"\n{info['texto']}\n"
    if info["permisos"]:
        bloque += ("\nPermisos (manifiesto v2, estrechados por el plan si "
                   f"aplica): {json.dumps(info['permisos'], ensure_ascii=False)}\n"
                   "Solo-lectura por codigo: validate rechaza tarea write "
                   "fuera de permisos.write y el registro queda en la "
                   "pizarra; la pizarra no puede impedir una escritura en "
                   "el sistema de archivos (shell, mismo uid): prevenir "
                   "exige frontera del sistema operativo.\n")
    for aviso in info.get("avisos") or []:
        bloque += f"\nAVISO PERMISOS: {aviso}.\n"
    if a_.get("sin_perfil_motivo"):
        bloque += (f"\nAVISO: agente sin perfil en modo {p.get('mode')} "
                   f"(motivo registrado: {a_['sin_perfil_motivo']}).\n")
    supuestos = ("sin perfil ni skills: comportamiento anterior"
                 if not info["perfil"] and not info["skills"] else "ninguno")
    txt = (f"# Brief {a_['name']}\n"
           f"OBJETIVO: {p['objective']}\n"
           f"MODO/NIVEL: {p.get('mode', 'crear')}/{p.get('level', 'estandar')} "
           "porque lo fija el plan del lanzador; reclasificar si el frente "
           "real no encaja y registrarlo en la pizarra\n"
           f"CONTEXTO: pizarra {db_abs}; board {BOARD}; "
           f"aceptacion: {p.get('acceptance') or 'ninguna'}\n"
           f"{seg}{bloque}\n"
           "PUBLICAR: al descubrir lo que afecte a otros, no al terminar.\n"
           f"BUZON OBLIGATORIO: al empezar y antes de entregar, "
           f"`inbox {a_['name']}` y ack de cada important/critical "
           "(no-afecta|ajusto|bloqueado); sin ack el cierre success queda "
           "bloqueado en codigo.\n"
           f"SUPUESTOS: {supuestos}\n"
           f"Comandos: B=python3 {BOARD} --db {db_abs}; reclama "
           f"B claim <tarea> {a_['name']} (guarda lease_token); reserva "
           f"tu zona B reserve {a_['name']} --files <zona> --task "
           "<tarea>; evidencia "
           f"B publish {a_['name']} test-result resumen --meta "
           "command/exit_code/sha; registra tu coste ANTES de cerrar "
           f"(incremento) B cost <tarea> --agent {a_['name']} "
           "--input-tokens N --output-tokens N "
           "--idempotency-key <tarea>-final; termina B task-status "
           "<tarea> done "
           f"--evidence texto --by {a_['name']} --lease-token <token> "
           "(sin tareas vivas quedas done solo). "
           f"Coordinador: {coord}. Cierre: si quedaste done, "
           f"B agent-status {coord} active y luego B close "
           "--outcome success "
           "--report-resultado hecho --report-evidencia tests "
           f"--report-pendiente ninguno --agent {coord} "
           "--input-tokens <total-del-run> --output-tokens "
           "<total-del-run> (o --cost-unknown-reason motivo si no "
           "hay coste registrado). Sin informe/ack/coste no hay "
           "success.\n")
    for t in mine:
        kind = kind_canonico(t.get("kind", "write"))
        files = [norm_zona(f) for f in t.get("files", [])]
        txt += (f"\n## {t['id']}\n"
                f"kind: {kind} | agent: {t['agent']} | "
                f"reviews: {t.get('reviews') or 'ninguno'} | "
                f"depends: {', '.join(t.get('depends', [])) or 'ninguno'} | "
                f"files: {', '.join(files) or 'ninguno'}\n"
                f"DENTRO: {t['dentro']}\nFUERA: {t['fuera']}\n"
                f"CONTRATO: {t['contrato']}\n"
                f"RESTRICCIONES: zona {', '.join(files) or 'ninguna'}; "
                f"fuera de esa zona no se escribe"
                + (f"; permisos.write {info['permisos']['write']}"
                   if info["permisos"] else "") + "\n"
                f"EVIDENCIA EXIGIDA: {t['evidencia']}\n"
                f"PARADA/ESCALADO: {t['parada']} (escalar a {coord})\n")
    return txt


def launch(p, db, out, plan_dir=None):
    """Atómico: pizarra y briefs se montan en temporal; un fallo no deja
    db ni briefs a medias y el reintento no queda envenenado."""
    errs = validate(p, plan_dir)
    if errs:
        raise SystemExit("\n".join(errs))
    if not _es_str(db) or not db.strip() or not _es_str(out) \
            or not out.strip() or _rompe_linea(db) or _rompe_linea(out):
        raise SystemExit("launch exige --db y --out de una linea (las "
                         "rutas entran en el brief)")
    db_abs = os.path.abspath(os.path.expanduser(db))
    out_abs = os.path.abspath(os.path.expanduser(out))
    if os.path.exists(db_abs) and os.path.getsize(db_abs) > 0:
        raise SystemExit(f"db ya existe: {db_abs} (usa una nueva por run; "
                         "reusar envenena puertas)")
    # Briefs preexistentes nunca se sobrescriben ni se borran en un
    # rollback: si el destino ya existe, launch rechaza antes de tocar
    # nada (usa un --out nuevo por run, como la db).
    existentes = [os.path.join(out_abs, a["name"] + ".md")
                  for a in p["agents"]
                  if os.path.lexists(os.path.join(out_abs,
                                                  a["name"] + ".md"))]
    if existentes:
        raise SystemExit("brief destino ya existe: "
                         + ", ".join(existentes)
                         + " (usa un --out nuevo por run; launch no "
                           "sobrescribe briefs preexistentes)")
    coord = p.get("coordinator") or p["agents"][0]["name"]
    cache = {}
    infos = {a["name"]: perfil_info(p, a, cache, plan_dir) for a in p["agents"]}
    briefs_txt = {a["name"]: _brief(p, a, infos[a["name"]], db_abs, coord)
                  for a in p["agents"]}
    padre_db = os.path.dirname(db_abs) or "."
    os.makedirs(padre_db, exist_ok=True)
    tmp_db = os.path.join(
        padre_db, f".{os.path.basename(db_abs)}.tmp-{secrets.token_hex(4)}")
    tmp_briefs = None
    colocados = []  # solo archivos creados por este launch
    db_colocada = False
    try:
        board(tmp_db, "init", "--objective", p["objective"], "--mode",
              p.get("mode", "crear"), "--level", p.get("level", "estandar"),
              "--acceptance", p.get("acceptance", ""))
        for a in p["agents"]:
            topics = ",".join(sorted({t["id"] for t in p["tasks"]
                                      if t["agent"] == a["name"]}))
            files = ",".join(sorted({norm_zona(f) for t in p["tasks"]
                                     if t["agent"] == a["name"]
                                     for f in t.get("files", [])}))
            args = ["agent", a["name"], "--role",
                    a.get("perfil") or a.get("role") or "agente"]
            if topics:
                args += ["--topics", topics]
            if files:
                args += ["--files", files]
            board(tmp_db, *args)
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
            # agent/kind/reviews persisten en la tarea (meta/owner): la
            # pizarra no los descarta y el revisor queda registrado.
            meta.update({"agent": t["agent"], "owner": t["agent"],
                         "kind": kind})
            if t.get("kind") and t["kind"].strip().lower() != kind:
                meta["kind_original"] = t["kind"]
            if t.get("reviews"):
                meta["reviews"] = t["reviews"]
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
            args = ["task", t["id"], "--title", t.get("title", t["id"]),
                    "--detail", json.dumps(
                        {k: t.get(k) for k in
                         ("dentro", "fuera", "contrato", "evidencia", "parada")},
                        ensure_ascii=False),
                    "--meta", json.dumps(meta, ensure_ascii=False)]
            if t.get("depends"):
                args += ["--depends", ",".join(dict.fromkeys(t["depends"]))]
            if t.get("files"):
                args += ["--files",
                         ",".join(norm_zona(f) for f in t["files"])]
            board(tmp_db, *args)
        for a in p["agents"]:
            info = infos[a["name"]]
            if info["perfil"] or info["permisos"] or info.get("avisos") \
                    or a.get("sin_perfil_motivo"):
                registro = {"agent": a["name"], "perfil": info["perfil"],
                            "permisos": info["permisos"],
                            "permisos_origen": info.get("permisos_origen"),
                            "manifiesto_version":
                                info.get("manifiesto_version"),
                            "avisos_permisos": info.get("avisos") or [],
                            "sin_perfil_motivo": a.get("sin_perfil_motivo"),
                            **info["hashes"]}
                board(tmp_db, "publish", a["name"], "note",
                      f"registro perfil/permisos {a['name']}",
                      "--severity", "info", "--to", coord,
                      "--meta", json.dumps(registro, ensure_ascii=False))
        padre_out = os.path.dirname(out_abs) or "."
        os.makedirs(padre_out, exist_ok=True)
        tmp_briefs = tempfile.mkdtemp(prefix=".briefs-tmp-", dir=padre_out)
        for nombre, txt in briefs_txt.items():
            with open(os.path.join(tmp_briefs, nombre + ".md"), "w",
                      encoding="utf-8") as fh:
                fh.write(txt)
        os.makedirs(out_abs, exist_ok=True)
        for nombre in briefs_txt:
            destino = os.path.join(out_abs, nombre + ".md")
            origen = os.path.join(tmp_briefs, nombre + ".md")
            try:
                # link no sobrescribe: si el destino aparecio tras el
                # pre-chequeo, FileExistsError y el rollback no lo toca.
                os.link(origen, destino)
            except FileExistsError:
                raise SystemExit(
                    f"brief destino ya existe: {destino} (launch no "
                    "sobrescribe briefs preexistentes)")
            except OSError:
                if os.path.lexists(destino):
                    raise SystemExit(
                        f"brief destino ya existe: {destino} (launch no "
                        "sobrescribe briefs preexistentes)")
                os.replace(origen, destino)
            colocados.append(destino)
        os.replace(tmp_db, db_abs)
        db_colocada = True
        marcador = tmp_db + ".board-marker.json"
        if os.path.exists(marcador):
            os.replace(marcador, db_abs + ".board-marker.json")
        tmp_db = None
    except BaseException:
        # Rollback solo de lo creado por este launch; lo preexistente
        # (briefs rechazados arriba) queda intacto.
        for ruta in colocados:
            try:
                os.unlink(ruta)
            except OSError:
                pass
        if db_colocada:
            for sufijo in ("", "-wal", "-shm", "-journal",
                           ".board-marker.json"):
                try:
                    os.unlink(db_abs + sufijo)
                except OSError:
                    pass
        raise
    finally:
        if tmp_db:
            for sufijo in ("", "-wal", "-shm", "-journal",
                           ".board-marker.json"):
                try:
                    os.unlink(tmp_db + sufijo)
                except OSError:
                    pass
        if tmp_briefs:
            shutil.rmtree(tmp_briefs, ignore_errors=True)
    return {"db": db_abs,
            "briefs": {n: os.path.join(out_abs, n + ".md")
                       for n in briefs_txt},
            "agents": len(p["agents"]), "tasks": len(p["tasks"])}


# Avisos legítimos: no bloquean un success ya cerrado con informe.
ADVISORY = {"impuesto-coordinacion", "placement-caducado",
            "reserva-caducada", "stuck-repeated", "stuck-many-events"}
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


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["validate", "launch", "verify"])
    ap.add_argument("plan", nargs="?")
    ap.add_argument("--db")
    ap.add_argument("--out", default="briefs")
    a = ap.parse_args()
    if a.cmd == "verify":
        if not a.db:
            ap.error("verify exige --db")
        v = verify(a.db)
        print(json.dumps(v, ensure_ascii=False, indent=1))
        sys.exit(0 if v["ok"] else 1)
    if not a.plan:
        ap.error(f"{a.cmd} exige plan")
    try:
        with open(a.plan, encoding="utf-8") as fh:
            p = json.load(fh)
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
