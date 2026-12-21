#!/usr/bin/env python3
"""Regresiones fix4-f02 (R4 puertas): 700/701 evidencia,
702 clase glob vacia, 703 norm_url, 711 diferimiento,
715 historico resuelto, 719 objetivo init, 797 foto atomica
de sqlite_sequence bajo carga concurrente CLI/batch real."""
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import unittest
sys.path.insert(0, os.path.dirname(__file__))
import harness

ROOT = os.path.join(os.path.dirname(__file__), "..")
BOARD_PY = os.path.join(ROOT, "scripts", "board.py")
spec = importlib.util.spec_from_file_location("board", BOARD_PY)
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
SHA = "0123456789abcdef0123456789abcdef01234567"


class H(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "board.db")

    def runb(self, *args, db=None):
        return board.run_argv(["--db", db or self.db, *args])

    def ok(self, *args, db=None):
        text, code = self.runb(*args, db=db)
        self.assertEqual(code, 0, f"{args}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *args, db=None):
        text, code = self.runb(*args, db=db)
        self.assertNotEqual(code, 0, f"{args} debio fallar: {text}")
        return text

    def meta(self, **kw):
        return json.dumps(kw)

    def init(self, mode="arreglar", level="estandar", db=None):
        return self.ok("init", "--objective", "probar puertas",
                       "--mode", mode, "--level", level, db=db)

    def agents(self, db=None):
        self.ok("agent", "lider", "--role", "lead", db=db)
        self.ok("agent", "ana", "--role", "impl", db=db)
        self.ok("agent", "beto", "--role", "impl", db=db)


class Evidence700701715Test(H):
    def test_700_excepcion_parcial_declara(self):
        for txt in ("sin fallos salvo uno", "sin fallos salvo una",
                    "sin fallos salvo one",
                    "sin fallos salvo algunos",
                    "sin fallos salvo pocos",
                    "sin fallos salvo varios",
                    "todos pasan salvo uno",
                    "todos pasan salvo dos",
                    "todos pasan salvo 2",
                    "todos pasan salvo tres",
                    "pasan todos menos dos",
                    "all pass but two", "all but two passed",
                    "casi todos pasan bien", "most tests passed",
                    "la mayoria paso", "quedan dos por pasar",
                    "todos pasan salvo una prueba",
                    "salvo un fallo, el resto pasa"):
            self.assertTrue(
                board._evidence_declares_failure(txt), txt)

    def test_701_fallo_comun_declara(self):
        for txt in ("exit code 1 en la suite",
                    "salio con codigo 1", "rc=1",
                    "por probar todavia",
                    "falta probar el cierre",
                    "never tested this",
                    "no se probo el arreglo",
                    "tests flaky todavia", "suite intermitente",
                    "timeout en los tests", "tests colgados",
                    "segfault en la suite", "la suite crasheo",
                    "excepcion no capturada",
                    "CI no verde todavia", "not green yet CI",
                    "tests en amarillo", "yellow CI still",
                    "sin cobertura de tests", "cobertura cero",
                    "la suite no arranco", "no se pudo ejecutar",
                    "unable to run suite",
                    "sin resultados de tests",
                    "resultados pendientes",
                    "esperando resultados de CI",
                    "rojo el CI todavia",
                    "no termina de compilar"):
            self.assertTrue(
                board._evidence_declares_failure(txt), txt)

    def test_715_historico_resuelto_no_declara(self):
        for txt in ("fallos corregidos y suite verde",
                    "se corrigieron los fallos y ahora pasan",
                    "error corregido y verificado en verde",
                    "regresion corregida y suite verde",
                    "antes fallaban, ahora pasan todos",
                    "build no esta roto",
                    "todos pasan salvo el omitido por diseno",
                    "not one test failed",
                    "suite verde sin fallos",
                    "sin fallos conocidos", "cero errores",
                    "no hay regresiones", "tests no en rojo",
                    "sin timeouts", "flaky resuelto",
                    "exit code 0, suite verde"):
            self.assertFalse(
                board._evidence_declares_failure(txt), txt)
        # Guardas: lo no resuelto sigue declarando.
        for txt in ("fallos no corregidos",
                    "antes fallaban y siguen fallando",
                    "error corregido pero suite roja",
                    "fallos corregidos pero quedan dos por pasar"):
            self.assertTrue(
                board._evidence_declares_failure(txt), txt)

    def test_700_701_done_no_cierra_y_715_si(self):
        self.init(); self.agents()
        self.ok("task", "t1", "--title", "arreglar puerta")
        c = self.ok("claim", "t1", "ana")
        self.ok("publish", "ana", "test-result", "suite verde",
                "--task", "t1", "--meta", self.meta(
                    command="python3 -m unittest", exit_code=0,
                    sha=SHA))
        for ev in ("todos pasan salvo uno",
                   "sin fallos salvo uno",
                   "casi todos pasan bien",
                   "exit code 1 en la suite",
                   "por probar todavia", "never tested this",
                   "tests flaky todavia",
                   "timeout en los tests"):
            self.bad("task-status", "t1", "done", "--by", "ana",
                     "--lease-token", c["lease_token"],
                     "--evidence", ev)
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence",
                "fallos corregidos y suite verde")


class Placeholder711715Test(H):
    FRASES = ("pending content here", "empty for now please",
              "nothing here yet folks",
              "nada por aqui todavia",
              "informacion pendiente de cargar",
              "datos pendientes de cargar",
              "lo redacto manana", "finish writing later",
              "writing pending still",
              "texto sin terminar aun",
              "incompleto todavia esto",
              "esto esta incompleto",
              "falta el contenido principal",
              "contenido faltante aqui", "missing content here",
              "content missing still",
              "awaiting content delivery",
              "esperando el contenido",
              "texto de muestra aqui",
              "pendiente definir alcance",
              "definir luego alcance",
              "por concretar todavia", "a concretar luego",
              "mercurio venus tierra marte")

    def test_711_diferimiento_bloquea(self):
        for txt in self.FRASES:
            self.assertFalse(board._clean_text(txt, 2), txt)
            self.assertFalse(board._clean_text(txt, 10), txt)

    def test_715_revision_aprobada_y_correccion_pasan(self):
        for txt in ("pendiente de revision del cliente, "
                    "aprobado ayer por lider",
                    "sin redactar no: redactado y aprobado",
                    "en curso el despliegue verificado",
                    "cobertura completa de puertas con "
                    "evidencia"):
            self.assertTrue(board._clean_text(txt, 2), txt)
        for txt in ("pendiente de revision",
                    "queda por redactar verificado",
                    "queda por redactar no verificado"):
            self.assertFalse(board._clean_text(txt, 2), txt)

    def test_711_cli_finding_y_coverage(self):
        self.init("auditar"); self.agents()
        self.bad("publish", "ana", "finding", "hallazgo real",
                 "--meta", self.meta(
                     location="scripts/board.py:1",
                     scenario="pending content here",
                     evidence="evidencia real reproducida",
                     fix="arreglo real aplicado",
                     check="comprobacion real ejecutada"))
        for cov in ("pending content here",
                    "empty for now please"):
            self.bad("close", "--outcome", "success",
                     "--reason", "cierre con cobertura real",
                     "--agent", "lider",
                     "--report-coverage", cov)


class Glob702Test(H):
    def test_702_clase_vacia_rechazada(self):
        for pat in ("src/[!].py", "src/[^].py", "src/[].py"):
            with self.assertRaises(SystemExit, msg=pat):
                board.validate_pattern(pat)
        # Controles legitimos: cuerpo con ']' literal y '['
        # suelto siguen valiendo.
        for pat in ("src/[]a].py", "src/[!]a].py", "src/[]].py",
                    "src/[^a].py", "src/a[b.py"):
            self.assertEqual(board.validate_pattern(pat), pat)
        self.init(); self.agents()
        self.bad("reserve", "ana", "--files", "src/[!].py")
        self.ok("reserve", "ana", "--files", "src/[]a].py")
        self.bad("reserve", "beto", "--files", "src/a.py")


class Url703Test(H):
    def test_703_matrix_y_numerico_fusionan_raiz(self):
        same = [("https://e.com/p;id=5",
                 "https://e.com/p?id=5"),
                ("https://e.com/p;jsessionid=abc",
                 "https://e.com/p"),
                ("https://e.com/p?id=5.0",
                 "https://e.com/p?id=5"),
                ("https://e.com/p?id=0x5",
                 "https://e.com/p?id=5"),
                ("https://e.com/p?article_id=5.00",
                 "https://e.com/p?article_id=5")]
        for a, b in same:
            self.assertEqual(board.norm_url(a),
                             board.norm_url(b), (a, b))
            n = board.norm_url(a)
            self.assertEqual(board.norm_url(n), n, a)
        # Un slug '5.0' no es un id: no se toca.
        self.assertNotEqual(
            board.norm_url("https://e.com/p?slug=5.0"),
            board.norm_url("https://e.com/p?slug=5"))
        # Estricta: matrix queda literal (variante distinguible)
        # y sigue idempotente; el numerico si fusiona.
        self.assertNotEqual(
            board.norm_url("https://e.com/p;id=5", strict=True),
            board.norm_url("https://e.com/p?id=5", strict=True))
        n = board.norm_url("https://e.com/p;id=5", strict=True)
        self.assertEqual(board.norm_url(n, strict=True), n)
        self.assertEqual(
            board.norm_url("https://e.com/p?id=0x5",
                           strict=True),
            board.norm_url("https://e.com/p?id=5", strict=True))

    def test_703_tenant_sufijos_no_fusionan(self):
        for suf in ("modal.run", "framer.website",
                    "bubbleapps.io", "softr.app", "glide.page",
                    "adalo.com"):
            for pre in ("es", "www", "api", "m", "cdn", "en"):
                self.assertNotEqual(
                    board.norm_url(
                        f"https://{pre}.{suf}/paper"),
                    board.norm_url(f"https://{suf}/paper"),
                    (pre, suf))


class Init719Test(H):
    def test_719_objetivo_frase_placeholder_rechazado(self):
        for i, obj in enumerate((
                "por definir", "sin objetivo definido",
                "objetivo pendiente de definir", "pendiente",
                "lorem ipsum dolor", "TBD luego", "unknown yet",
                "sin definir todavia", "pending content here",
                "empty for now")):
            db = os.path.join(self.dir, f"b{i}.db")
            self.bad("init", "--objective", obj,
                     "--mode", "arreglar", db=db)

    def test_719_objetivo_legitimo_pasa(self):
        for i, obj in enumerate((
                "todo el sistema de puertas", "fix", "arreglar",
                "x", "ok", "definir alcance del sistema")):
            db = os.path.join(self.dir, f"ok{i}.db")
            self.ok("init", "--objective", obj,
                    "--mode", "arreglar", db=db)


class Sequence797Test(H):
    def test_797_sequence_manipulada_sigue_rechazada(self):
        self.init(); self.agents()
        self.ok("publish", "ana", "note", "hola real")
        con = sqlite3.connect(self.db)
        con.execute("UPDATE sqlite_sequence SET seq=0 "
                    "WHERE name='events'")
        con.commit(); con.close()
        text, code = self.runb("integrity")
        self.assertNotEqual(code, 0)
        self.assertTrue(any(
            x.startswith("sequence:events")
            for x in json.loads(text)["data_problems"]))
        self.bad("publish", "ana", "note", "reutiliza id")

    def test_797_carga_concurrente_cli_batch_sin_perder(self):
        # Carga real con procesos: 8 escritores CLI x 4
        # publish secuenciales cada uno + 8 procesos batch x
        # 4 lineas, todos concurrentes contra la misma
        # pizarra. Con la foto no atomica la apertura abortaba
        # por falso seq<max y se perdian publishes (R4 v11:
        # 57/1000); aqui deben entrar los 64, sin duplicados.
        self.init()
        self.ok("agent", "lider", "--role", "lead")
        writers, per = 8, 4
        for i in range(writers):
            self.ok("agent", f"w{i:02d}", "--role", "impl")
        writer_src = (
            "import subprocess,sys\n"
            "db,board_py,author,prefix,per=sys.argv[1:6]\n"
            "for j in range(int(per)):\n"
            "    r=subprocess.run([sys.executable,board_py,"
            "'--db',db,'publish',author,'note',"
            "f'{prefix}-{j}','--severity','info'],"
            "capture_output=True,text=True,timeout=60)\n"
            "    if r.returncode!=0:\n"
            "        print(r.stdout,r.stderr);sys.exit(1)\n")
        procs = []
        for i in range(writers):
            p = subprocess.Popen(
                [sys.executable, "-c", writer_src, self.db,
                 BOARD_PY, f"w{i:02d}", f"conc-cli-{i:02d}",
                 str(per)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True)
            self.addCleanup(p.kill)
            procs.append(p)
        batch_procs = []
        for i in range(writers):
            lines = "".join(json.dumps({"argv": [
                "publish", f"w{i:02d}", "note",
                f"conc-batch-{i:02d}-{j}",
                "--severity", "info"]}) + "\n"
                for j in range(per))
            p = subprocess.Popen(
                [sys.executable, BOARD_PY, "--db", self.db,
                 "batch"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True)
            self.addCleanup(p.kill)
            batch_procs.append((p, lines))
        fallos = []
        for p in procs:
            out, err = p.communicate(timeout=180)
            if p.returncode != 0:
                fallos.append(("cli", out, err))
        for p, lines in batch_procs:
            out, err = p.communicate(input=lines, timeout=180)
            if p.returncode != 0:
                fallos.append(("batch", out, err))
        self.assertEqual(fallos, [])
        con = sqlite3.connect(f"file:{self.db}?mode=ro",
                              uri=True)
        total, distintos = con.execute(
            "SELECT COUNT(*), COUNT(DISTINCT summary) FROM "
            "events WHERE summary LIKE 'conc-%'").fetchone()
        integrity = con.execute(
            "PRAGMA integrity_check").fetchone()[0]
        con.close()
        self.assertEqual(total, 2 * writers * per)
        self.assertEqual(distintos, 2 * writers * per)
        self.assertEqual(integrity, "ok")


if __name__ == "__main__":
    unittest.main()
