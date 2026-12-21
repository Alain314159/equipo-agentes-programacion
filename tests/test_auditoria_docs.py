#!/usr/bin/env python3
"""Smoke de documentacion (auditoria 2026-12-20, seq 93-97/113):

- Los bloques shell del README que usan scripts/ se ejecutan tal cual,
  en orden y POR BLOQUE (proceso propio con marcador de fin: un
  `exit 0` anticipado no salta las aserciones en verde), en una copia
  temporal del repo con HOME temporal y entorno limpio (sin heredar
  ENJAMBRE_SKILLS_DIR ni el HOME real: prueba maquina limpia): uso
  rapido hasta `close --outcome success`, auditoria con agentes
  registrados y seq real, lanzador validate/launch/verify, perfil,
  investigar y campana, cada bloque con su asercion propia. El parser
  de fences es CommonMark (bash/sh/shell en cualquier caja, tilde,
  espacios, CRLF): un bloque shell no puede escaparse del smoke por
  como este cercado; el unico exento es el de clone. Si un comando del
  README se rompe, este test (y CI) se pone rojo.
- Coherencia doc<->codigo: marcadores obligatorios de cada puerta
  (approval deploy:, measurement/split, parity, phase0, identidad sin
  auth, sin_perfil solo-lectura, matriz de kinds, bubblewrap, coste
  idempotente, comandos nuevos, esquema del plan) en el detail/README/
  extracto que debe ensenarla, y techo de bytes por detail.
- El README menciona el lanzador y los perfiles (enjambre.py,
  perfiles_dir): la doc no puede quedarse atras del HEAD. El bloque
  con perfil se ejecuta de verdad: la copia temporal lleva tambien
  manifiesto.json/perfiles/skills/SKILL.md/detail, sin lo que un plan
  con perfil valido fallaba en el harness aunque funcionara en el repo.
- SKILL.md es nucleo corto con carga progresiva: presupuesto de bytes
  del nucleo y cada modo en su detail/modo-<modo>.md referenciado.
- CI: checkout sin credenciales persistidas, push solo a main,
  cancelacion solo en PR, smoke no duplicado, dependabot agrupado.
- pyproject.toml no puede volver a declarar un paquete vacio
  instalable en silencio (py-modules = []): o no hay pyproject
  (pip install . falla claro) o declara modulos reales.

Solo biblioteca estandar.
"""
import json
import os
import re
import sys
import unicodedata
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
README = os.path.join(ROOT, "README.md")
TIMEOUT = 180


_FENCE_ABRE = re.compile(
    r"^ {0,3}(`{3,}|~{3,})[ \t]*([A-Za-z0-9_+.-]*)[ \t]*$")
_LANGS_SHELL = {"bash", "sh", "shell"}


def bloques_fence(texto):
    """[(lang, cuerpo)] de todos los bloques cercados CommonMark:
    backtick o tilde, info string en cualquier caja, CRLF y hasta 3
    espacios de indentacion. Fence sin cerrar = error, no silencio."""
    bloques, actual = [], None
    for linea in texto.splitlines():
        if actual is None:
            m = _FENCE_ABRE.match(linea)
            if m:
                actual = [m.group(1), m.group(2).casefold(), []]
        else:
            cierre = re.match(
                r"^ {0,3}(%s{%d,})[ \t]*$"
                % (re.escape(actual[0][0]), len(actual[0])), linea)
            if cierre:
                bloques.append((actual[1], "\n".join(actual[2]) + "\n"))
                actual = None
            else:
                actual[2].append(linea)
    if actual is not None:
        raise ValueError("fence sin cerrar: %s%s" % (actual[0], actual[1]))
    return bloques


def bloques_shell(texto):
    return [cuerpo for lang, cuerpo in bloques_fence(texto)
            if lang in _LANGS_SHELL]


# Asercion propia por bloque ejecutable: (marca en el bloque,
# [textos que su salida debe contener]). Un bloque nuevo sin entrada
# aqui pone el test rojo: nada se ejecuta sin asercion propia.
_ASERCIONES_BLOQUE = (
    ("work/demo", ('"outcome": "success"', '"informe_final": true')),
    ("work/auditoria", ("Hallazgos confirmados",)),
    ("work/lanzador", ("verify sale 1",)),
    ("work/perfil", ("work/perfil/briefs/verificador.md",)),
    ("work/investigar", ("Protocolo pre-registrado #",
                         "Campana: 1 placements", "canjes 3 por ola")),
)


class ReadmeSmokeTest(unittest.TestCase):
    def test_bloques_readme_ejecutables_tal_cual(self):
        with open(README, encoding="utf-8") as fh:
            texto = fh.read()
        # El bloque de clone/unittest no se ejecuta (url de ejemplo y la
        # suite ya corre en CI); todo bloque shell que toca scripts/ si,
        # este cercado como este (bash/sh/shell, tilde, CRLF...).
        todos = bloques_shell(texto)
        bloques = [b for b in todos if "scripts/" in b]
        # Ningun bloque puede escaparse del smoke por no mencionar
        # scripts/: el unico exento es el de clone (url de ejemplo).
        exentos = [b for b in todos if "scripts/" not in b]
        self.assertEqual(len(exentos), 1, exentos)
        self.assertIn("git clone", exentos[0])
        self.assertGreaterEqual(
            len(bloques), 5,
            "se esperaban uso rapido, auditoria, lanzador, perfil e "
            "investigar/campana como bloques ejecutables")
        self.assertTrue(
            any('"perfil":' in b for b in bloques),
            "ningun bloque ejecutable usa perfil")
        with tempfile.TemporaryDirectory() as tmp:
            for nombre in ("scripts", "perfiles", "skills", "detail"):
                shutil.copytree(
                    os.path.join(ROOT, nombre), os.path.join(tmp, nombre),
                    ignore=shutil.ignore_patterns("__pycache__"))
            for nombre in ("manifiesto.json", "SKILL.md"):
                shutil.copy(os.path.join(ROOT, nombre),
                            os.path.join(tmp, nombre))
            # Maquina limpia: HOME temporal vacio y entorno minimo, sin
            # heredar ENJAMBRE_SKILLS_DIR/PYTHONPATH/config de git real.
            home = os.path.join(tmp, "home-vacio")
            os.makedirs(home)
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                   "HOME": home, "TMPDIR": tmp, "LANG": "C.UTF-8",
                   "GIT_CONFIG_NOSYSTEM": "1"}
            # Por bloque, en orden y en el mismo arbol (los bloques se
            # apoyan en work/ de los anteriores solo por convencion de
            # rutas), pero proceso propio con marcador de fin: si un
            # bloque sale antes de tiempo (exit 0 anticipado) el
            # marcador no aparece y el test se pone rojo.
            for i, bloque in enumerate(bloques):
                esperadas = [salidas for marca, salidas
                             in _ASERCIONES_BLOQUE if marca in bloque]
                self.assertEqual(
                    len(esperadas), 1,
                    "bloque %d sin asercion propia unica: %r"
                    % (i, bloque[:120]))
                marcador = "__FIN_BLOQUE_%d__" % i
                guion = ("set -euo pipefail\n" + bloque
                         + "\necho " + marcador + "\n")
                r = subprocess.run(["bash", "-c", guion], cwd=tmp, env=env,
                                   capture_output=True, text=True,
                                   timeout=TIMEOUT)
                self.assertEqual(
                    r.returncode, 0,
                    "bloque README %d fallo:\n" % i
                    + r.stdout[-3000:] + r.stderr[-3000:])
                self.assertIn(
                    marcador, r.stdout.splitlines(),
                    "bloque %d no llego al final (exit anticipado?):\n"
                    % i + r.stdout[-2000:])
                for esperada in esperadas[0]:
                    self.assertIn(
                        esperada, r.stdout,
                        "bloque %d: falta %r en su salida" % (i, esperada))
            # El lanzador monto pizarra y briefs.
            self.assertTrue(os.path.exists(
                os.path.join(tmp, "work", "lanzador", "briefs", "impl.md")))
            # El ejemplo con perfil monto briefs con el perfil dentro.
            brief = os.path.join(tmp, "work", "perfil", "briefs",
                                 "verificador.md")
            self.assertTrue(os.path.exists(brief))
            with open(brief, encoding="utf-8") as fh:
                self.assertIn("verificador-independiente", fh.read())

    def test_parser_fences_no_deja_escapar_bloques_shell(self):
        texto = (
            "```bash\necho a\n```\n"
            "~~~sh\necho b\n~~~\n"
            "``` Bash \r\necho c\r\n```\r\n"
            "````shell\necho d\n``` no cierra\n````\n"
            "```text\nno shell\n```\n"
            "```\nsin lang\n```\n")
        self.assertEqual(
            bloques_shell(texto),
            ["echo a\n", "echo b\n", "echo c\n",
             "echo d\n``` no cierra\n"])
        with self.assertRaises(ValueError):
            bloques_fence("```bash\necho sin cierre\n")

    def test_readme_menciona_lanzador_y_perfiles(self):
        with open(README, encoding="utf-8") as fh:
            texto = fh.read()
        for marca in ("scripts/enjambre.py", "perfiles_dir",
                      "manifiesto.json", "validate", "launch", "verify"):
            self.assertIn(marca, texto)


class SkillCargaProgresivaTest(unittest.TestCase):
    MODOS = ("arreglar", "crear", "auditar", "refactorizar", "optimizar",
             "investigar", "desplegar", "seguridad", "datos", "campana")

    def test_nucleo_corto_y_modos_en_detail(self):
        ruta = os.path.join(ROOT, "SKILL.md")
        with open(ruta, encoding="utf-8") as fh:
            nucleo = fh.read()
        # Presupuesto: el monolito era 58.473 B; el nucleo no puede
        # volver a crecer a eso sin que este test lo ponga rojo.
        self.assertLessEqual(os.path.getsize(ruta), 16000)
        self.assertNotIn("## Modo ", nucleo)
        for modo in self.MODOS:
            detail = os.path.join(ROOT, "detail", "modo-%s.md" % modo)
            self.assertTrue(os.path.exists(detail), detail)
            self.assertIn("detail/modo-%s.md" % modo, nucleo)
            with open(detail, encoding="utf-8") as fh:
                self.assertIn("## Modo ", fh.read())
        for comun in ("brief", "pizarra", "verificacion"):
            self.assertTrue(os.path.exists(
                os.path.join(ROOT, "detail", "%s.md" % comun)), comun)
            self.assertIn("detail/%s.md" % comun, nucleo)


class DocsCoherenciaTest(unittest.TestCase):
    """Cada puerta de codigo se ensena donde se lee el protocolo: si un
    cluster cambia una puerta y la doc no, este test se pone rojo."""

    def _texto(self, *partes):
        with open(os.path.join(ROOT, *partes), encoding="utf-8") as fh:
            return re.sub(r"\s+", " ", fh.read())

    def test_puertas_de_cierre_por_modo_en_su_detail(self):
        casos = {
            "modo-desplegar.md": ("deploy:<artefacto>", "delivery",
                                  "incident", "approval-request",
                                  "aprobacion_vigente"),
            "modo-datos.md": ("measurement", "meta.split",
                              "baseline_exception", "split_declarado"),
            "modo-optimizar.md": ("measurement", "baseline_exception",
                                  "baseline_y_after"),
            "modo-refactorizar.md": ("parity-result", "parity_exempt:",
                                     "zone_change:", "paridad_completa"),
            "modo-crear.md": ("phase0", "options", "kind: phase0"),
            "modo-arreglar.md": ("evidencia_test_o_errores",
                                 "integration"),
            "modo-auditar.md": ("retest_of", "retest_exception:",
                                "confirmados_con_retest"),
            "modo-investigar.md": ("claims_con_2_fuentes",
                                   "preguntas_respondidas"),
            "modo-campana.md": ("placements", "disclosure"),
            "modo-seguridad.md": ("security-scope", "disclosure"),
        }
        for fichero, marcas in casos.items():
            texto = self._texto("detail", fichero)
            for marca in marcas:
                self.assertIn(marca, texto, "%s: falta %r" % (fichero, marca))

    def test_identidad_approval_coste_y_comandos_nuevos(self):
        for partes in (("SKILL.md",), ("README.md",),
                       ("detail", "pizarra.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = self._texto(*partes)
            self.assertIn("etiqueta, no una credencial", texto, partes)
            self.assertIn("idempotency-key", texto, partes)
        pizarra = self._texto("detail", "pizarra.md")
        for marca in ("deploy:<artefacto>", "retest_exception:<seq>",
                      "parity_exempt:<tarea>", "zone_change:<tarea>",
                      "approval-request", "backup", "restore", "integrity",
                      "agent-status", "[--task <id>]", "120 s",
                      "incremento"):
            self.assertIn(marca, pizarra, marca)
        readme = self._texto("README.md")
        for marca in ("--idempotency-key implementa-final",
                      "reclaim --task <id>", "comando_solo_lectura",
                      "presupuesto_bytes", "backup", "restore --yes"):
            self.assertIn(marca, readme, marca)

    def test_sin_perfil_matriz_bwrap_y_esquema_plan(self):
        brief = self._texto("detail", "brief.md")
        for marca in ("sin_perfil_motivo", "solo-lectura por defecto",
                      "write: []", "Matriz kind",
                      "`write`, `docs`, `integration`, `deploy`, "
                      "`campaign`, `phase0`",
                      "read`, `audit`, `review`, `scope`, `research`, `test",
                      "comando_solo_lectura", "bubblewrap",
                      "Esquema del plan", "presupuesto_bytes",
                      "coordinator", "dentro", "launch-lock"):
            self.assertIn(marca, brief, marca)
        for partes in (("README.md",),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = self._texto(*partes)
            for marca in ("solo-lectura por defecto",
                          "comando_solo_lectura", "bubblewrap"):
                self.assertIn(marca, texto, (partes, marca))

    def test_extracto_seguridad_al_dia(self):
        texto = self._texto("skills", "enjambre-seguridad", "SKILL.md")
        self.assertIn("<repo>/scripts/board.py", texto)
        self.assertNotIn("14.800", texto)
        self.assertNotIn("<skill>/scripts/board.py", texto)
        for marca in ("backup", "restore", "integrity", "agent-status",
                      "retest_exception:<seq>"):
            self.assertIn(marca, texto, marca)

    def test_techo_bytes_por_detail(self):
        # El nucleo tiene presupuesto (16.000); los details tambien, o
        # crecen por cluster sin que nadie lo note. Techo con holgura
        # sobre el mayor actual (brief.md): subirlo es decision, no
        # accidente.
        detalle = os.path.join(ROOT, "detail")
        for nombre in sorted(os.listdir(detalle)):
            if nombre.endswith(".md"):
                self.assertLessEqual(
                    os.path.getsize(os.path.join(detalle, nombre)), 10000,
                    "detail/%s supera el techo de 10.000 B" % nombre)


def _norm(texto):
    """Minusculas sin acentos y espacios colapsados: compara la misma
    frase canonica entre SKILL/detail (ascii) y README/extracto."""
    texto = unicodedata.normalize("NFKD", texto)
    texto = "".join(c for c in texto if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", texto.casefold())


class DocsDivergenciasR3Test(unittest.TestCase):
    """R3 v12/v15 (617-625, 561/562/564): cada divergencia doc<->codigo
    cazada en la ronda pone rojo este test si vuelve. Los ejemplos de
    ingest-usage y rotacion se EJECUTAN tal cual estan escritos en
    cada doc (solo se sustituyen los placeholders), no se copian."""

    CUATRO = (("SKILL.md",), ("README.md",), ("detail", "pizarra.md"),
              ("skills", "enjambre-seguridad", "SKILL.md"))

    def _doc(self, *partes):
        with open(os.path.join(ROOT, *partes), encoding="utf-8") as fh:
            return _norm(fh.read())

    def test_identidad_token_coherente_en_las_cuatro_docs(self):
        for partes in self.CUATRO:
            texto = self._doc(*partes)
            for marca in ("token por agente", "brief 0600", "sha256",
                          "enjambre_agent_token", "--agent-token",
                          "--rotate-token", "enjambre_by_token",
                          "etiqueta, no una credencial",
                          "residual", "mismo uid"):
                self.assertIn(marca, texto, (partes, marca))
            self.assertNotIn("sin autenticacion", texto, partes)
            self.assertNotIn("sin auth", texto, partes)
        for nombre in sorted(os.listdir(os.path.join(ROOT, "detail"))):
            if nombre.endswith(".md"):
                texto = self._doc("detail", nombre)
                self.assertNotIn("sin autenticacion", texto, nombre)
                self.assertNotIn("identidad sin auth", texto, nombre)

    def test_ingest_close_coste_en_las_cuatro_docs(self):
        for partes in self.CUATRO:
            texto = self._doc(*partes)
            for marca in ("ingest-usage uso.jsonl",
                          "--report-coverage", "cobertura_o_findings",
                          "re-cierre", "--agent <lider>",
                          "no-success con trabajo vivo",
                          "task-status done --cost-unknown-reason",
                          "cost_coverage", "coste-cobertura-parcial",
                          "coste desconocido", "no se inventa",
                          "enjambre_lease_token", "sin_tareas_abiertas",
                          "artefacto pendiente",
                          "integracion_profunda"):
                self.assertIn(marca, texto, (partes, marca))
            # El orden que falla (exit 2) no puede volver a ninguna doc.
            self.assertNotIn("ingest-usage --db", texto, partes)

    def test_approval_tabla_pizarra_y_meta_numerica(self):
        for partes in (("README.md",), ("detail", "pizarra.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = self._doc(*partes)
            for marca in ("deploy:app", "730 dias", "no trivial",
                          "se conserva tal cual"):
                self.assertIn(marca, texto, (partes, marca))
        pizarra = self._doc("detail", "pizarra.md")
        for marca in ("--mint-token", "--token-hash",
                      "ack-all [--include-important]",
                      "solo info", "release", "fencing",
                      "heartbeat", "ok:false",
                      "hypothesis_con_experiment",
                      "contract_sin_breaking_pendiente",
                      "integration_resuelta", "findings_sin_verdict",
                      "preguntas_sin_responder", "claims_sin_fuentes",
                      "placements_pendientes", "incidentes_abiertos",
                      "approval_request_pendiente", "paridad_pendiente",
                      "mediciones_sin_par", "seguridad_pendiente",
                      "_board.approval_object"):
            self.assertIn(marca, pizarra, marca)
        for partes in (("README.md",), ("detail", "modo-auditar.md"),
                       ("skills", "enjambre-seguridad", "SKILL.md")):
            texto = self._doc(*partes)
            for marca in ("0-10", "hacer-ya", "no-hacer"):
                self.assertIn(marca, texto, (partes, marca))
            self.assertIn("media", texto, partes)

    def test_puertas_genericas_e_integracion_en_details(self):
        for modo in SkillCargaProgresivaTest.MODOS:
            texto = self._doc("detail", "modo-%s.md" % modo)
            self.assertIn("sin_tareas_abiertas", texto, modo)
            self.assertIn("artefacto pendiente", texto, modo)
        for modo in ("arreglar", "crear", "refactorizar"):
            texto = self._doc("detail", "modo-%s.md" % modo)
            self.assertIn("integracion_profunda", texto, modo)
            self.assertIn("merged_sha", texto, modo)

    def test_extracto_sin_deriva_contra_la_raiz(self):
        # Cada fragmento canonico debe estar en el extracto Y en su
        # doc raiz: si la raiz cambia la frase y el extracto no, rojo.
        extracto = self._doc("skills", "enjambre-seguridad", "SKILL.md")
        self.assertNotIn("13,5 kb", extracto)
        pares = (
            (("SKILL.md",), "token por agente"),
            (("SKILL.md",), "--report-coverage"),
            (("SKILL.md",), "ingest-usage uso.jsonl"),
            (("detail", "pizarra.md"), "--include-important"),
            (("detail", "pizarra.md"), "730 dias"),
            (("detail", "pizarra.md"), "sin_tareas_abiertas"),
            (("detail", "modo-auditar.md"), "0-10"),
            (("README.md",), "cost_coverage"),
            (("README.md",), "coste desconocido"),
        )
        for partes, marca in pares:
            self.assertIn(marca, self._doc(*partes), (partes, marca))
            self.assertIn(marca, extracto, ("extracto", marca))

    def test_opciones_documentadas_existen_en_codigo(self):
        codigo = ""
        scripts = os.path.join(ROOT, "scripts")
        for nombre in sorted(os.listdir(scripts)):
            if nombre.endswith(".py"):
                with open(os.path.join(scripts, nombre),
                          encoding="utf-8") as fh:
                    codigo += fh.read()
        # 754: el README documenta las opciones de ci_local.py; la
        # guarda debe mirar tambien ahi o documentarlas pone rojo.
        with open(os.path.join(ROOT, "ci_local.py"),
                  encoding="utf-8") as fh:
            codigo += fh.read()
        docs = [("SKILL.md",), ("README.md",),
                ("skills", "enjambre-seguridad", "SKILL.md")]
        docs += [("detail", n) for n in
                 sorted(os.listdir(os.path.join(ROOT, "detail")))
                 if n.endswith(".md")]
        for partes in docs:
            with open(os.path.join(ROOT, *partes),
                      encoding="utf-8") as fh:
                opciones = set(re.findall(r"--[a-z][a-z0-9-]*", fh.read()))
            # --report-* es notacion de prefijo, no una opcion.
            opciones.discard("--report-")
            for opcion in sorted(opciones):
                self.assertIn(opcion, codigo, (partes, opcion))

    def test_ejemplos_ingest_y_rotacion_ejecutables_tal_cual(self):
        board = os.path.join(ROOT, "scripts", "board.py")
        enjambre = os.path.join(ROOT, "scripts", "enjambre.py")

        def corre(argv):
            r = subprocess.run(argv, capture_output=True, text=True,
                               timeout=60)
            return r

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "board.db")
            r = corre([sys.executable, board, "--db", db, "init",
                       "--objective", "Docs R3", "--mode", "arreglar",
                       "--level", "estandar"])
            self.assertEqual(r.returncode, 0, r.stderr)
            tokens = {}
            for nombre, rol in (("lider", "lead"), ("impl", "impl")):
                r = corre([sys.executable, board, "--db", db, "agent",
                           nombre, "--role", rol, "--mint-token"])
                self.assertEqual(r.returncode, 0, r.stderr)
                tokens[nombre] = json.loads(r.stdout)["agent_token"]
            corre([sys.executable, board, "--db", db, "task", "t1",
                   "--title", "Tarea docs"])
            for i, partes in enumerate(self.CUATRO):
                with open(os.path.join(ROOT, *partes),
                          encoding="utf-8") as fh:
                    texto = re.sub(r"\s+", " ", fh.read())
                # ingest-usage tal cual: placeholders sustituidos.
                # 615: credencial por entorno, nunca en argv.
                m = re.search(
                    r"ENJAMBRE_BY_TOKEN=<token-lider> "
                    r"(?:python3 scripts/)?enjambre\.py --db <db> "
                    r"--by <lider> ingest-usage uso\.jsonl", texto)
                self.assertIsNotNone(m, partes)
                uso = os.path.join(tmp, "uso%d.jsonl" % i)
                with open(uso, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(
                        {"agent": "impl", "task": "t1",
                         "provider": "p", "model": "m", "input": 10,
                         "output": 5, "session": "docs-%d" % i}) + "\n")
                argv = [sys.executable, enjambre, "--db", db, "--by",
                        "lider", "ingest-usage", uso]
                env = {**os.environ,
                       "ENJAMBRE_BY_TOKEN": tokens["lider"]}
                r = subprocess.run(argv, capture_output=True,
                                   text=True, timeout=60, env=env)
                self.assertEqual(r.returncode, 0,
                                 (partes, r.stdout, r.stderr))
                self.assertEqual(json.loads(r.stdout)["inserted"], 1)
                r = subprocess.run(argv, capture_output=True,
                                   text=True, timeout=60, env=env)
                # reingesta: duplicates, no duplica
                self.assertEqual(json.loads(r.stdout)["duplicates"], 1)
                # Rotacion tal cual esta escrita en esa doc.
                m = re.search(
                    r"ENJAMBRE_BY_TOKEN=<token-lider> (?:B )?"
                    r"agent <nombre> --role <rol> --rotate-token "
                    r"--by <lider>", texto)
                self.assertIsNotNone(m, partes)
                r = subprocess.run(
                    [sys.executable, board, "--db", db, "agent",
                     "impl", "--role", "impl", "--rotate-token",
                     "--by", "lider"],
                    capture_output=True, text=True, timeout=60,
                    env=env)
                self.assertEqual(r.returncode, 0, (partes, r.stderr))
                self.assertTrue(json.loads(r.stdout)["agent_token"])


class CiDocsTest(unittest.TestCase):
    def _leer(self, *partes):
        with open(os.path.join(ROOT, *partes), encoding="utf-8") as fh:
            return fh.read()

    def test_workflow_sin_duplicar_ni_token_persistido(self):
        wf = self._leer(".github", "workflows", "test.yml")
        # Cada checkout sin credenciales persistidas.
        lineas = [l.strip() for l in wf.splitlines()]
        self.assertEqual(
            sum(1 for l in lineas if l.startswith("- uses: actions/checkout@")),
            lineas.count("persist-credentials: false"))
        # 636: permisos minimos fijados (write pondria rojo aqui,
        # antes pasaba: mutacion M12 de v16), timeout en TODOS los
        # jobs, matriz y shards fijados, fail-fast off, job lint.
        self.assertIn("permissions:\n  contents: read", wf)
        self.assertNotIn("contents: write", wf)
        self.assertNotIn("write-all", wf)
        jobs = [l for l in lineas if l in ("test:", "lint:")]
        self.assertEqual(len(jobs), 2, jobs)
        self.assertEqual(lineas.count("timeout-minutes: 15"), 2)
        self.assertIn("fail-fast: false", wf)
        self.assertIn(
            'python-version: ["3.10", "3.11", "3.12", "3.13"]', wf)
        self.assertIn("shard: [0, 1]", wf)
        self.assertIn("--shard ${{ matrix.shard }}/2", wf)
        self.assertIn("--docs-python 3.12", wf)
        # Lint y tests salen de ci_local.py (634: lo mismo en local
        # que en CI, ruff fijado en un solo sitio).
        self.assertIn("python ci_local.py --tests-only", wf)
        self.assertIn("python ci_local.py --lint-only", wf)
        # 777 residual: run exactos (sustituir el comando dejando
        # la subcadena en un comentario pasaba) y sin env/secrets.
        self.assertEqual(
            [l for l in lineas if l.startswith("run:")],
            ["run: >-", "run: python ci_local.py --lint-only"])
        self.assertEqual(
            [l for l in lineas
             if l.startswith("python ci_local.py")],
            ["python ci_local.py --tests-only"])
        self.assertFalse(
            [l for l in lineas if l.startswith("env:")], lineas)
        self.assertNotIn("secrets.", wf)
        self.assertNotIn("github.token", wf)
        ci = self._leer("ci_local.py")
        self.assertIn('RUFF_VERSION = "0.17.8"', ci)
        self.assertIn('"check", "scripts", "tests"', ci)
        # push solo a main (el PR cubre las ramas) y cancelacion
        # solo en pull_request: main nunca se cancela a si mismo.
        self.assertIn("branches: [main]", wf)
        self.assertIn(
            "cancel-in-progress: ${{ github.event_name == "
            "'pull_request' }}", wf)
        self.assertIn("head.repo.full_name", wf)
        # Smoke no duplicado: docs va en su shard, una sola pata.
        self.assertNotIn("test_auditoria_docs.py' -v", wf)
        # Acciones fijadas por SHA completo con version exacta.
        for linea in wf.splitlines():
            if "uses: actions/" in linea:
                self.assertRegex(linea, r"@[0-9a-f]{40} # v\d+\.\d+\.\d+")


    def test_dependabot_agrupado_y_gitignore_work(self):
        dep = self._leer(".github", "dependabot.yml")
        self.assertIn("groups:", dep)
        self.assertIn('patterns: ["*"]', dep)
        self.assertIn("work/", self._leer(".gitignore").splitlines())


class PyprojectTest(unittest.TestCase):
    def test_sin_paquete_vacio_instalable_en_silencio(self):
        ruta = os.path.join(ROOT, "pyproject.toml")
        if not os.path.exists(ruta):
            # Sin pyproject ni setup.py, `pip install .` falla con un
            # error claro ("Directory '.' is not installable") en vez
            # de instalar un paquete vacio. Es el estado actual.
            self.assertFalse(os.path.exists(os.path.join(ROOT, "setup.py")))
            return
        with open(ruta, encoding="utf-8") as fh:
            texto = fh.read()
        self.assertNotRegex(
            texto, r"py-modules\s*=\s*\[\s*\]",
            "pyproject declara un paquete vacio: pip install . "
            "instalaria solo dist-info, en silencio")


if __name__ == "__main__":
    unittest.main()
