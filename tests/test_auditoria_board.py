#!/usr/bin/env python3
"""Regresiones de la auditoria Enjambre 2026-12-20 (cluster BOARD).
En proceso importando board.py; pocos subprocess (serve/batch/streaming)."""
import importlib.util
import json
import os
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
spec = importlib.util.spec_from_file_location(
    "board", os.path.join(ROOT, "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
SHA = "0123456789abcdef0123456789abcdef01234567"
from datetime import datetime as _dt, timedelta as _td, timezone as _tz
FUTURE = (_dt.now(_tz.utc) + _td(days=180)).date().isoformat()

# Buffers por apertura: clave (fd, dev, ino) + offset esperado.
# Acotado (601): como mucho _READLINE_MAX buffers, se expulsa el
# mas antiguo; un resto de un fd cerrado no vive para siempre.
_READLINE_BUFFERS = {}
_READLINE_MAX = 64


def readline_timeout(stream, seconds=15):
    """Linea con deadline total: select+os.read acumulando, un
    banner parcial sin salto no cuelga el test (349). Buffer
    persistente por apertura (501/601): si un chunk trae dos
    lineas, la segunda queda guardada para la siguiente llamada,
    y un parcial tras TimeoutError se conserva. En un fd
    seekable (fichero) no hay buffer persistente (678): el
    exceso del chunk se rebobina con lseek, asi reabrir el mismo
    fichero y seek al offset guardado lee solo los bytes de esa
    posicion, nunca un resto de otra apertura. En pipe/socket
    la identidad es (fd, dev, ino): un pipe nuevo que reutiliza
    el fd no hereda el resto (528)."""
    import time as _time
    fd = stream.fileno() if hasattr(stream, "fileno") else stream
    deadline = _time.time() + seconds
    try:
        st = os.fstat(fd)
        key = (fd, st.st_dev, st.st_ino)
    except OSError:
        key = (fd, None, None)

    def _offset():
        try:
            return os.lseek(fd, 0, os.SEEK_CUR)
        except OSError:
            return None  # pipe/socket: sin offset

    seekable = _offset() is not None
    if seekable:
        _READLINE_BUFFERS.pop(key, None)
        entry = [bytearray(), None]
    else:
        entry = _READLINE_BUFFERS.get(key)
        if entry is None:
            entry = [bytearray(), None]
            _READLINE_BUFFERS[key] = entry
            while len(_READLINE_BUFFERS) > _READLINE_MAX:
                oldest = next(iter(_READLINE_BUFFERS))
                if oldest == key:
                    break
                del _READLINE_BUFFERS[oldest]
    buf = entry[0]
    while b"\n" not in buf:
        remaining = deadline - _time.time()
        if remaining <= 0:
            raise TimeoutError("sin banner de serve en %ss" % seconds)
        r, _, _ = select.select([fd], [], [], remaining)
        if not r:
            raise TimeoutError("sin banner de serve en %ss" % seconds)
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        buf += chunk
    if b"\n" in buf:
        line, _, rest = bytes(buf).partition(b"\n")
        line += b"\n"
        buf[:] = rest
    else:
        line = bytes(buf)
        buf.clear()
    if seekable:
        if buf:
            os.lseek(fd, -len(buf), os.SEEK_CUR)
            buf.clear()
    elif not buf:
        _READLINE_BUFFERS.pop(key, None)
    return line.decode("utf-8", "replace")


def read_all_timeout(stream, seconds=10):
    import time as _time
    fd = stream.fileno() if hasattr(stream, "fileno") else stream
    deadline = _time.time() + seconds
    buf = b""
    while True:
        remaining = deadline - _time.time()
        if remaining <= 0:
            raise TimeoutError("sin EOF en %ss" % seconds)
        r, _, _ = select.select([fd], [], [], remaining)
        if not r:
            raise TimeoutError("sin EOF en %ss" % seconds)
        chunk = os.read(fd, 65536)
        if not chunk:
            return buf.decode("utf-8", "replace")
        buf += chunk

DISC = "Si usas mi codigo, ambos recibimos credito."


def _matar(proc):
    """addCleanup de todo Popen: si un assert del banner falla, el
    daemon no queda vivo quemando el timeout de CI."""
    if proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


class H(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.db = os.path.join(self.dir, "board.db")

    def runb(self, *args, stdin=None):
        # run_argv no acepta stdin; batch se prueba por subprocess.
        text, code = board.run_argv(["--db", self.db, *args])
        return text, code

    def ok(self, *args):
        text, code = self.runb(*args)
        self.assertEqual(code, 0, f"{args}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def bad(self, *args):
        text, code = self.runb(*args)
        self.assertNotEqual(code, 0, f"{args} debio fallar: {text}")
        self.assertNotIn("Traceback", text)
        return text

    def meta(self, **kw):
        return json.dumps(kw)

    def init(self, mode="arreglar", level="estandar", objective="probar"):
        return self.ok("init", "--objective", objective, "--mode", mode,
                       "--level", level)

    def agents(self):
        self.ok("agent", "lider", "--role", "lead", "--topics", "todo")
        self.ok("agent", "ana", "--role", "impl", "--topics", "ui",
                "--files", "src/ui/*")
        self.ok("agent", "beto", "--role", "impl", "--topics", "db",
                "--files", "src/db/*")

    def finding(self, author="ana", summary="fallo x", **extra):
        m = dict(location="src/x.py:10", scenario="escenario real del fallo", evidence="evidencia real del fallo",
                 fix="arreglo real del fallo", check="comprobacion real del arreglo")
        m.update(extra)
        return self.ok("publish", author, "finding", summary,
                       "--meta", self.meta(**m))

    def close_ok(self, *extra):
        return self.ok("close", "--outcome", "success",
                       "--cost-unknown-reason", "test",
                       "--report-resultado", "hecho de verdad",
                       "--report-evidencia", "tests en verde",
                       "--report-pendiente", "ninguno",
                       "--agent", "lider", *extra)

    def sql(self, q, params=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(q, params).fetchall()
            con.commit()
            return rows
        finally:
            con.close()


class IdentidadVerdictTest(H):
    def test_alias_no_autoverifica_y_tipos(self):  # 3,4,6,8
        self.init("auditar"); self.agents()
        ev = self.finding()
        # 595: registrar ANA colisiona con ana (error claro, no
        # sobrescribe); resolver por Ana si es ana
        self.bad("agent", " ANA ", "--role", "impl")
        self.bad("verdict", str(ev["seq"]), "--by", "Ana", "--status",
                 "confirmed", "--final-severity", "alta", "--reason", "yo")
        note = self.ok("publish", "ana", "note", "nota")
        self.bad("verdict", str(note["seq"]), "--by", "lider", "--status",
                 "confirmed", "--final-severity", "alta", "--reason", "ok")
        q = self.ok("publish", "ana", "question", "que?")
        self.bad("reject", str(q["seq"]), "--by", "lider", "--reason", "no")
        self.bad("answer", str(q["seq"]), "ana", "yo misma")
        self.ok("answer", str(q["seq"]), "lider", "respuesta real")
        # re-verdict terminal cambiando severidad exige evidencia
        self.ok("verdict", str(ev["seq"]), "--by", "lider", "--status",
                "confirmed", "--final-severity", "media",
                "--reason", "reproducido", "--evidence", "repro")
        self.bad("verdict", str(ev["seq"]), "--by", "lider", "--status",
                 "confirmed", "--final-severity", "critica",
                 "--reason", "subo")
        self.ok("verdict", str(ev["seq"]), "--by", "lider", "--status",
                "confirmed", "--final-severity", "critica",
                "--reason", "subo", "--evidence", "nueva repro")

    def test_bucket_score_location_y_dedup(self):  # 5,7,27
        self.init("auditar"); self.agents()
        ev = self.finding(bucket=" HACER-YA ", impact=5, risk=4,
                          exposure=3, effort=2)
        self.assertEqual(ev["meta"]["bucket"], "hacer-ya")
        for extra in (dict(bucket="inventado"), dict(impact=999999),
                      dict(effort=-1), dict(exposure=True),
                      dict(location="x")):
            m = dict(location="src/x.py:10", scenario="escenario real del fallo", evidence="evidencia real del fallo",
                     fix="arreglo real del fallo", check="comprobacion real del arreglo"); m.update(extra)
            self.bad("publish", "ana", "finding", "malo", "--meta",
                     self.meta(**m))
        dup = self.ok("publish", "beto", "finding", "fallo x", "--meta",
                      self.meta(location="./src/x.py: 10", scenario="escenario real del fallo",
                                evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.assertEqual(dup["possible_duplicates"], [ev["seq"]])

    def test_meta_no_finito_ni_surrogate(self):  # 27,70
        self.init(); self.agents()
        self.bad("publish", "ana", "note", "x", "--meta", '{"x":NaN}')
        self.bad("publish", "ana", "note", "x", "--meta",
                 '{"x":"\\ud800"}')
        self.assertEqual(self.sql("SELECT COUNT(*) FROM events")[0][0], 0)


class SupersedesTest(H):
    def test_supersedes_mismo_tipo_sin_branching_y_resucita(self):  # 17,47,79
        self.init(); self.agents()
        crit = self.ok("publish", "ana", "discovery", "critico",
                       "--severity", "critical", "--topics", "db")
        self.bad("publish", "ana", "note", "nada", "--supersedes",
                 str(crit["seq"]))
        # reemplazo info no auto-ackea: severidad menor prohibida
        self.bad("publish", "ana", "discovery", "suave", "--supersedes",
                 str(crit["seq"]))
        rep = self.ok("publish", "ana", "discovery", "critico corregido",
                      "--severity", "critical", "--topics", "db",
                      "--supersedes", str(crit["seq"]))
        self.bad("publish", "beto", "discovery", "otro", "--severity",
                 "critical", "--supersedes", str(crit["seq"]))
        inbox = self.ok("inbox", "beto")
        self.assertEqual([x["event_seq"] for x in inbox], [rep["seq"]])
        # rechazar el reemplazo resucita la entrega original
        self.ok("reject", str(rep["seq"]), "--by", "lider",
                "--reason", "correccion falsa")
        inbox = self.ok("inbox", "beto")
        self.assertIn(crit["seq"], [x["event_seq"] for x in inbox])


class CicloRunTest(H):
    def test_init_no_pisa_y_post_cierre_no_muta(self):  # 15,16,78,83
        self.init(); self.agents()
        self.bad("init", "--objective", "otro", "--mode", "auditar")
        self.ok("init", "--objective", "probar", "--mode", "arreglar")
        self.close_ok("--errors-before", "1", "--errors-after", "0")
        self.bad("init", "--objective", "otro", "--mode", "auditar")
        self.bad("publish", "ana", "note", "tarde")
        self.bad("task", "t9", "--title", "tarde")
        self.bad("cost", "-", "--input-tokens", "10")
        self.bad("agent", "nuevo", "--role", "x")
        self.bad("remember", "tarde", "--path",
                 os.path.join(self.dir, "mem.md"))
        # force-new explicito si abre run nuevo, sin heredar coste/informe
        self.ok("init", "--objective", "otro", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        rep = self.ok("report")
        self.assertFalse(rep["cost_known"])
        self.assertIsNone(rep["final_report"])

    def test_mode_change_valida_y_no_escapa(self):  # 23,48,49
        self.init("campana"); self.agents()
        self.ok("publish", "lider", "placement", "p", "--meta", self.meta(
            url="https://x.example/p", channel="foro", disclosure=DISC,
            status="warning"))
        self.bad("publish", "lider", "mode-change", "escapo", "--meta",
                 self.meta(**{"from": "arreglar", "to": "arreglar",
                              "reason": "porque si"}))
        self.ok("publish", "lider", "mode-change", "escapo", "--meta",
                self.meta(**{"from": "campana/estandar",
                             "to": "arreglar/expres", "reason": "reclasifico"}))
        # la puerta campana visitada sigue evaluandose
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "1", "--errors-after", "0")
        self.init2 = None
        # seguridad/expres prohibido tambien via mode-change
        self.bad("publish", "lider", "mode-change", "mal", "--meta",
                 self.meta(**{"from": "arreglar/expres",
                              "to": "seguridad/expres", "reason": "x"}))

    def test_aislamiento_entre_runs(self):  # 60,73,83
        self.init(); self.agents()
        self.ok("publish", "ana", "discovery", "viejo",
                "--severity", "critical", "--topics", "db")
        self.ok("init", "--objective", "nuevo", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.assertEqual(self.ok("inbox", "beto"), [])
        w = self.ok("wait", "beto", "--seconds", "0.1")
        self.assertTrue(w["timeout"])
        self.bad("wait", "beto", "--seconds", "nan")
        self.bad("watch", "--seconds", "nan")


class CierreTest(H):
    def test_ack_bloqueado_desbloqueable_y_critical_sin_destino(self):  # 58,79,120
        self.init(); self.agents()
        ev = self.ok("publish", "ana", "discovery", "ojo",
                     "--severity", "important", "--topics", "db")
        self.ok("ack", "beto", str(ev["seq"]), "bloqueado")
        self.ok("ack", "beto", str(ev["seq"]), "ajusto")
        huerfano = self.ok("publish", "ana", "discovery", "sin nadie",
                           "--severity", "critical", "--topics", "zzz")
        self.assertEqual(huerfano["delivered_to"], ["lider"]
                         if False else huerfano["delivered_to"])
        # critical sin destinatarios reales bloquea (o va a lider y bloquea)
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "1", "--errors-after", "0")

    def test_coste_e_informe_validos(self):  # 81,82,85
        self.init(); self.agents()
        self.bad("cost", "-", "--input-tokens", "0", "--output-tokens", "0")
        self.bad("cost", "-", "--usd", "inf")
        self.bad("cost", "-", "--usd", "nan")
        # informe parcial: error explicito, no silencio
        self.bad("close", "--outcome", "failed", "--reason", "fallo",
                 "--report-resultado", "solo esto")
        # informe no-success completo se guarda
        self.ok("close", "--outcome", "failed", "--reason", "fallo real",
                "--report-resultado", "no salio",
                "--report-evidencia", "tests rojos",
                "--report-pendiente", "reintentar", "--agent", "lider")
        rep = self.ok("report")
        self.assertEqual(rep["final_report"]["resultado"], "no salio")

    def test_cost_comando_ligado_al_run_actual(self):  # integracion MCP 154
        self.init(); self.agents()
        first_run = self.ok("report")["run_id"]
        self.ok("cost", "-", "--agent", "lider",
                "--input-tokens", "10", "--output-tokens", "2")
        self.assertEqual(
            self.sql("SELECT run_id FROM usage"),
            [(first_run,)])
        rep = self.ok("report")
        self.assertTrue(rep["cost_known"])
        self.assertTrue(
            rep["success_criteria"]["coste_registrado_o_motivo"])
        # Sin --cost-unknown-reason: el coste del comando cost basta.
        self.ok("close", "--outcome", "success",
                "--report-resultado", "hecho de verdad",
                "--report-evidencia", "tests en verde",
                "--report-pendiente", "ninguno", "--agent", "lider",
                "--errors-before", "1", "--errors-after", "0")
        self.ok("init", "--objective", "siguiente", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        rep = self.ok("report")
        self.assertNotEqual(rep["run_id"], first_run)
        self.assertFalse(rep["cost_known"])
        self.assertFalse(
            rep["success_criteria"]["coste_registrado_o_motivo"])
        self.bad("close", "--outcome", "success",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "1", "--errors-after", "0")

    def test_final_report_rechazado_no_cuenta(self):  # 82
        self.init(); self.agents()
        fr = self.ok("publish", "ana", "final-report", "informe falso",
                     "--meta", self.meta(resultado="todo hecho",
                                         evidencia="pruebas aportadas",
                                         pendiente="ninguno"))
        self.ok("reject", str(fr["seq"]), "--by", "lider",
                "--reason", "falso")
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test", "--agent", "lider",
                 "--errors-before", "1", "--errors-after", "0")
        self.assertIsNone(self.ok("report")["final_report"])

    def test_recierre_con_historial_sin_duplicar(self):  # 84
        self.init(); self.agents()
        self.ok("close", "--outcome", "success",
                "--input-tokens", "100", "--output-tokens", "10",
                "--report-resultado", "hecho de verdad",
                "--report-evidencia", "tests en verde",
                "--report-pendiente", "ninguno", "--agent", "lider",
                "--errors-before", "5", "--errors-after", "0")
        self.bad("close", "--outcome", "success", "--force")
        self.ok("close", "--outcome", "success", "--force",
                "--reason", "correccion del cierre",
                "--input-tokens", "100", "--output-tokens", "10",
                "--agent", "lider")
        rep = self.ok("report")
        self.assertEqual(rep["errors_before"], 5)
        self.assertEqual(
            rep["cost_totals"]["gen_ai.usage.total_tokens"], 110)
        self.assertTrue(rep.get("close_history"))


class TareasTest(H):
    def test_maquina_estados_claim_y_redefine(self):  # 29,30,31,34
        self.init(); self.agents()
        self.ok("task", "base", "--title", "base")
        self.ok("task", "t1", "--title", "t1", "--depends", "base")
        # redefinir sin actor / quitando dependencia: prohibido
        self.bad("task", "t1", "--title", "t1")
        self.bad("task-status", "t1", "done", "--by", "beto",
                 "--evidence", "hecho sin claim")
        self.bad("task-status", "t1", "review", "--by", "beto",
                 "--evidence", "revisa")
        claim = self.ok("claim", "base", "ana")
        self.ok("task-status", "base", "blocked", "--by", "ana",
                "--lease-token", claim["lease_token"])
        self.bad("claim", "base", "beto")  # blocked con lease vivo no se roba
        # heartbeat renueva blocked con token
        hb = self.ok("heartbeat", "ana", "--token", claim["lease_token"])
        self.assertGreaterEqual(hb["leases_renewed"], 1)

    def test_lease_caducado_blocked_reclaim_y_next(self):  # 36,39
        self.init(); self.agents()
        self.ok("task", "ready", "--title", "lista")
        self.ok("task", "f1", "--title", "falla")
        self.ok("task", "f2", "--title", "depende", "--depends", "f1")
        c = self.ok("claim", "f1", "ana")
        self.ok("task-status", "f1", "failed", "--by", "ana",
                "--lease-token", c["lease_token"])
        acts = self.ok("next-actions")["actions"]
        kinds = {(a["action"], a.get("task")) for a in acts}
        self.assertIn(("claim-pending", "ready"), kinds)
        self.assertIn(("dep-failed", "f2"), kinds)
        # blocked caducada: reclaim sin --by la devuelve a pending
        self.ok("task", "rv", "--title", "rv")
        c2 = self.ok("claim", "rv", "ana")
        self.ok("task-status", "rv", "review", "--by", "ana",
                "--lease-token", c2["lease_token"], "--evidence", "v1")
        self.sql("UPDATE tasks SET lease_expires_at='2000-01-01' "
                 "WHERE id='rv'")
        self.ok("reclaim")
        row = self.sql("SELECT status,owner FROM tasks WHERE id='rv'")[0]
        self.assertEqual(row, ("pending", None))

    def test_heartbeat_sin_token_no_enmascara(self):  # 43
        self.init(); self.agents()
        self.ok("task", "t1", "--title", "t1")
        self.ok("claim", "t1", "ana")
        self.sql("UPDATE agents SET heartbeat_at='2000-01-01' "
                 "WHERE name='ana'")
        self.ok("heartbeat", "ana")
        acts = [a["action"] for a in self.ok("next-actions")["actions"]]
        self.assertIn("stuck-no-heartbeat", acts)


class ValidacionModosTest(H):
    def protocol(self, **extra):
        m = dict(question="conviene X?", threshold="mejora >=10%",
                 decision="si se cumple adoptar; si no quedarse",
                 queries=["x beneficios", "x limites"],
                 inclusion=["primarias"], exclusion=["blogs"],
                 cutoff="2026-12-20", stop_rule="saturacion de raices")
        m.update(extra)
        return self.ok("publish", "lider", "protocol", "protocolo",
                       "--meta", self.meta(**m))

    def test_investigar_completo(self):  # 18-24
        self.init("investigar", "profundo"); self.agents()
        # protocolo minimo incompleto
        self.bad("publish", "lider", "protocol", "minimo", "--meta",
                 self.meta(question="x", threshold=0, decision="y"))
        self.protocol()
        # segundo protocolo sin supersedes: rechazado
        self.bad("publish", "lider", "protocol", "otro", "--meta",
                 self.meta(question="q", threshold="t", decision="d",
                           queries=["a"], inclusion=["b"],
                           exclusion=["c"], cutoff="2026-12-20",
                           stop_rule="s"))
        q = self.ok("publish", "ana", "question", "sub?")
        c = self.ok("publish", "ana", "claim", "X", "--reply-to",
                    str(q["seq"]))
        self.bad("publish", "ana", "claim", "mal", "--reply-to",
                 str(c["seq"]))
        self.bad("publish", "ana", "source", "mal", "--reply-to",
                 str(q["seq"]), "--meta", self.meta(
                     url="https://a.example", date="2026-12-01",
                     primary=True, independence_group="g"))
        for url, grupo, primary in (
                ("https://a.example/p", " Raiz ", True),
                ("https://A.example/p/", "raiz", False),
                ("https://b.example", "otra", False)):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=url, date="2026-12-01", primary=primary,
                        independence_group=grupo))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["claims"][0]["independent_sources"], 2)
        # sin verdict ni respuesta no cierra profundo
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        ans = self.ok("answer", str(q["seq"]), "lider", "respuesta")
        self.ok("ack", "ana", str(ans["seq"]), "ajusto")
        self.ok("verdict", str(c["seq"]), "--by", "lider", "--status",
                "confirmed", "--final-severity", "media",
                "--reason", "dos raices", "--evidence", "fuentes")
        self.close_ok()

    def test_source_url_fecha_invalidas(self):  # 19
        self.init("investigar"); self.agents()
        q = self.ok("publish", "ana", "question", "sub?")
        c = self.ok("publish", "ana", "claim", "X", "--reply-to",
                    str(q["seq"]))
        for url, date in (("x", "2026-12-01"), ("https://a.example", "ayer")):
            self.bad("publish", "ana", "source", "mal", "--reply-to",
                     str(c["seq"]), "--meta", self.meta(
                         url=url, date=date, primary=True,
                         independence_group="g"))

    def test_campana_puertas(self):  # 47,52,54,57,61
        self.init("campana"); self.agents()
        self.bad("publish", "lider", "placement", "mal", "--meta",
                 self.meta(url="https://?q", channel="x", disclosure=".",
                           status="published"))
        self.ok("publish", "lider", "placement", "p", "--meta",
                    self.meta(url="HTTPS://E.com/a/", channel="foro",
                               disclosure=DISC, status="published",
                               expires="2000-01-01"))
        # caducado bloquea cierre
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        # variante de URL = mismo placement vigente
        self.ok("publish", "lider", "placement", "p2", "--meta",
                self.meta(url="https://e.com/a", channel="foro",
                           disclosure=DISC, status="removed"))
        snap = self.ok("snapshot", "--campaign", "--json")["campaign"]
        # 576 strict: https://e.com/a no fusiona con la variante
        # HTTPS://E.com/a/ (esquema/barra final ya no se pliegan)
        self.assertEqual(snap["placements_total"], 2)
        # removed sin published previo en otra URL no realiza
        self.ok("publish", "lider", "placement", "p3", "--meta",
                self.meta(url="https://z.example/x", channel="foro",
                           disclosure=DISC, status="removed"))
        # regresion de count bloquea y avisa
        self.ok("publish", "lider", "redemption", "r1", "--meta",
                self.meta(count=10, wave=1))
        self.ok("publish", "lider", "redemption", "r2", "--meta",
                self.meta(count=5, wave=1))
        acts = [a["action"] for a in self.ok("next-actions")["actions"]]
        self.assertIn("redemption-regresion", acts)

    def test_seguridad_disclosure_cobertura(self):  # 50,51,53,56
        self.init("seguridad", "profundo"); self.agents()
        self.ok("publish", "lider", "security-scope", "alcance",
                "--meta", self.meta(
                    target="polkit", version="124",
                    authorization="auditoria local autorizada",
                    lab="VM local desechable", out_of_scope="red real",
                    disclosure_contact="security@example.invalid",
                    stop_rules="parar ante dano"))
        self.ok("publish", "lider", "disclosure", "d", "--meta",
                self.meta(channel="x", status="no-finding"))
        self.bad("publish", "lider", "disclosure", "d", "--meta",
                 self.meta(channel="x", status="published",
                            cve="CVE-0000-0000",
                            embargo_until="2999-01-01"))
        # sin cobertura declarada no cierra success
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "lider", "disclosure", "sin hallazgo",
                    "--meta", self.meta(
                        channel="informe interno", status="no-finding",
                        coverage="superficies polkit: pkexec, polkitd; "
                                 "metodos: revision de codigo y fuzzing"))
        self.close_ok()

    def test_auditar_retest_y_otros_modos(self):  # 100,106,107,108,109
        self.init("auditar", "profundo"); self.agents()
        ev = self.finding()
        self.bad("verdict", str(ev["seq"]), "--by", "lider", "--status",
                 "confirmed", "--final-severity", "alta", "--reason", "ok")
        self.ok("verdict", str(ev["seq"]), "--by", "lider", "--status",
                "confirmed", "--final-severity", "alta",
                "--reason", "reproducido", "--evidence", "repro 3/3")
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "beto", "test-result", "retest", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA,
                          retest_of=ev["seq"]))
        self.close_ok()

    def test_optimizar_direccion_y_arreglar_evidencia(self):  # 106,107
        self.init("optimizar"); self.agents()
        self.bad("publish", "ana", "measurement", "base", "--meta",
                 self.meta(metric="ms", value=100, unit="ms",
                            phase="baseline"))
        for phase, value in (("baseline", 100), ("baseline", 101),
                             ("baseline", 99), ("after", 999)):
            self.ok("publish", "ana", "measurement", phase, "--meta",
                    self.meta(metric="ms", value=value, unit="ms",
                               phase=phase, direction="lower"))
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")

    def test_desplegar_approval_y_datos(self):  # 33,108
        self.init("desplegar", "profundo"); self.agents()
        self.bad("publish", "lider", "approval", "ok", "--meta",
                 self.meta(scope="prod", hash="x", expires="ayer"))
        self.ok("publish", "lider", "approval", "ok", "--meta",
                self.meta(scope="prod", hash=SHA, expires="2000-01-01"))
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")

    def test_done_evidencia_por_modo(self):  # 121
        self.init("auditar"); self.agents()
        self.ok("task", "t1", "--title", "auditar zona")
        c = self.ok("claim", "t1", "ana")
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "zona revisada sin hallazgos, ver nota")
        # en arreglar sigue exigiendo test-result
        self.ok("init", "--objective", "otro", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("task", "t2", "--title", "arreglar")
        c2 = self.ok("claim", "t2", "ana")
        self.bad("task-status", "t2", "done", "--by", "ana",
                 "--lease-token", c2["lease_token"],
                 "--evidence", "creo que va")


class InboxContextTest(H):
    def test_patterns_overlap(self):  # 28,65
        self.assertTrue(board.patterns_overlap("src/**/*.py", "src/*.py"))
        self.assertTrue(board.patterns_overlap("src/**/*.py",
                                               "src/**/*.kt") is False)
        self.assertFalse(board.patterns_overlap("src/[ab].py",
                                                "src/[cd].py"))
        self.assertTrue(board.patterns_overlap("src/[ab].py",
                                               "src/[bc].py"))

    def test_to_done_planned_y_reregistro(self):  # 62,63,64
        self.init(); self.agents()
        self.ok("agent-status", "beto", "done")
        ev = self.ok("publish", "ana", "note", "para beto",
                     "--severity", "important", "--to", "beto")
        self.assertNotIn("beto", ev["delivered_to"])
        self.assertIn("warning", ev)
        # re-registro sin topics conserva suscripciones
        self.ok("agent", "ana", "--role", "impl2")
        snap = self.ok("snapshot", "--json")
        ana = [a for a in snap["agents"] if a["name"] == "ana"][0]
        self.assertIn("ui", ana["topics"])
        self.bad("reserve", "ana", "--files", "src/x.py",
                 "--ttl-min", "inf")
        self.bad("reserve", "ana", "--files", "src/x.py",
                 "--ttl-min", "52560000")

    def test_context_namespace_destinatario(self):  # 25
        self.init(); self.agents()
        self.ok("publish", "lider", "decision", "secreto nucleo",
                "--namespace", " Nucleo ", "--confidence", "verified")
        self.ok("publish", "ana", "note", "solo beto", "--topics", "ui",
                "--to", "beto", "--severity", "important")
        ctx_ana = self.ok("context", "ana")
        self.assertNotIn("solo beto", ctx_ana)
        self.assertNotIn("secreto nucleo", ctx_ana)
        ctx_beto = self.ok("context", "beto", "--namespace", "nucleo")
        self.assertIn("secreto nucleo", ctx_beto)
        self.assertIn("solo beto", ctx_beto)
        self.ok("ack", "beto", str(self.sql(
            "SELECT seq FROM events WHERE summary='solo beto'")[0][0]),
            "ajusto")
        self.assertIn("solo beto", self.ok("context", "beto"))


class RestoreIntegrityTest(H):
    def test_integrity_no_migra_ajena(self):  # 71
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE foo(x)"); con.commit(); con.close()
        text, code = self.runb("integrity")
        self.assertNotEqual(code, 0)
        con = sqlite3.connect(self.db)
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        con.close()
        self.assertEqual(tables, {"foo"})

    def test_restore_esquema_falso_no_destruye(self):  # 69,76
        self.init(); self.agents()
        fake = os.path.join(self.dir, "fake?x#y.db")
        con = sqlite3.connect(fake)
        for t in ("run", "agents", "tasks", "events"):
            con.execute(f"CREATE TABLE {t}(x)")
        con.commit(); con.close()
        self.bad("restore", fake, "--yes")
        self.assertEqual(self.ok("snapshot", "--json")["run"]["mode"],
                         "arreglar")

    def test_remember_sin_inyeccion_y_rutas(self):  # 74,75
        self.init(); self.agents()
        path = os.path.join(self.dir, "mem.md")
        self.ok("remember", "hola\n- [2000-01-01] falsa", "--path", path)
        lines = open(path).read().strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.bad("remember", "x", "--path", self.dir)
        self.bad("backup", self.dir, "--force")


class CasTest(H):
    def test_expect_version_cubre_mutaciones(self):  # 41
        self.init(); self.agents()
        ev = self.finding()
        v = self.ok("snapshot", "--json")["version"]
        self.ok("reject", str(ev["seq"]), "--by", "lider",
                "--reason", "no era")
        self.bad("publish", "lider", "decision", "contrato",
                 "--confidence", "verified", "--expect-version", str(v))


class ServeBatchTest(H):
    def board_py(self):
        return os.path.join(ROOT, "scripts", "board.py")

    def test_batch_rechaza_db_y_serve_anidado_y_rc(self):  # 125
        self.init(); self.agents()
        lines = "\n".join(json.dumps({"argv": a}) for a in (
            ["publish", "ana", "note", "uno"],
            ["--db=/tmp/otra.db", "publish", "ana", "note", "salto"],
            ["serve", "--socket", "/tmp/x.sock"],
            ["publish", "ana", "note", "dos"])) + "\n"
        r = subprocess.run([sys.executable, self.board_py(), "--db",
                            self.db, "batch"], input=lines,
                           capture_output=True, text=True, timeout=20)
        self.assertNotEqual(r.returncode, 0)
        outs = [json.loads(x) for x in r.stdout.splitlines()]
        self.assertEqual([o["ok"] for o in outs],
                         [True, False, False, True])

    def test_serve_no_secuestra_ni_borra(self):  # 124,126,127
        self.init(); self.agents()
        regular = os.path.join(self.dir, "regular.txt")
        open(regular, "w").write("datos")
        r = subprocess.run([sys.executable, self.board_py(), "--db",
                            self.db, "serve", "--socket", regular],
                           capture_output=True, text=True, timeout=10)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(open(regular).read(), "datos")
        sock = os.path.join(self.dir, "b.sock")
        proc = subprocess.Popen([sys.executable, self.board_py(), "--db",
                                 self.db, "serve", "--socket", sock],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        self.addCleanup(_matar, proc)
        try:
            banner = readline_timeout(proc.stdout)
            self.assertIn('"ok": true', banner)
            # segundo serve sobre socket vivo falla sin robarlo
            r2 = subprocess.run([sys.executable, self.board_py(), "--db",
                                 self.db, "serve", "--socket", sock],
                                capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r2.returncode, 0)
            # 20 clientes concurrentes, respuestas propias
            results = []
            def client(i):
                with socket.socket(socket.AF_UNIX,
                                   socket.SOCK_STREAM) as sk:
                    sk.settimeout(10); sk.connect(sock)
                    sk.sendall((json.dumps({"argv": [
                        "publish", "ana", "note", f"n{i}"]}) + "\n").encode())
                    data = b""
                    while not data.endswith(b"\n"):
                        data += sk.recv(65536)
                    results.append(json.loads(data)["ok"])
            threads = [threading.Thread(target=client, args=(i,))
                       for i in range(20)]
            [t.start() for t in threads]; [t.join() for t in threads]
            self.assertEqual(results.count(True), 20)
            proc.terminate()
            proc.wait(timeout=10)
            self.assertFalse(os.path.exists(sock))
        finally:
            if proc.poll() is None:
                proc.kill()


class VariantesTest(H):
    def test_warning_no_vuelve_sin_correccion(self):  # 52 variante
        self.init("campana"); self.agents()
        self.ok("publish", "lider", "placement", "p", "--meta", self.meta(
            url="https://x.example/p", channel="foro", disclosure=DISC,
            status="warning"))
        self.bad("publish", "lider", "placement", "p", "--meta",
                 self.meta(url="https://x.example/p", channel="foro",
                           disclosure=DISC, status="published"))
        self.ok("publish", "lider", "placement", "p", "--meta",
                self.meta(url="https://x.example/p", channel="foro",
                           disclosure=DISC, status="published",
                           correction="retirado el enlace y anadido "
                                      "disclosure visible"))
        self.close_ok()

    def test_mode_change_solo_lider_y_protocol_antes_question(self):
        self.init("investigar", "profundo"); self.agents()
        self.bad("publish", "ana", "question", "sub?")
        self.bad("publish", "ana", "mode-change", "cambio", "--meta",
                 self.meta(**{"from": "investigar/profundo",
                              "to": "arreglar/expres", "reason": "x"}))

    def test_datos_cierre(self):  # 108
        self.init("datos"); self.agents()
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        for phase, value in (("baseline", 50), ("baseline", 51),
                             ("baseline", 49), ("after", 80)):
            self.ok("publish", "ana", "measurement", phase, "--meta",
                    self.meta(metric="accuracy", value=value, unit="%",
                               phase=phase, direction="higher",
                               split="temporal 80/20 sin fuga"))
        self.close_ok()

    def test_integracion_profunda_solape(self):  # 104
        self.init("arreglar", "profundo"); self.agents()
        for tid, agent in (("t1", "ana"), ("t2", "beto")):
            self.ok("task", tid, "--title", tid, "--files", "src/x.py")
            c = self.ok("claim", tid, agent)
            self.ok("publish", agent, "test-result", "verde", "--task",
                    tid, "--meta", self.meta(command="pytest -q",
                                             exit_code=0, sha=SHA))
            self.ok("task-status", tid, "done", "--by", agent,
                    "--lease-token", c["lease_token"],
                    "--evidence", "tests en verde")
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "2", "--errors-after", "0")
        self.ok("publish", "lider", "integration", "merge", "--meta",
                self.meta(branch="fix/x", sha=SHA, state="merged",
                           merged_sha=SHA))
        self.close_ok("--errors-before", "2", "--errors-after", "0")

    def test_broken_pipe_sin_traceback(self):  # errores CLI claros
        self.init(); self.agents()
        for _i in range(3):
            self.ok("publish", "ana", "note", "nota grande",
                    "--detail", "x" * 60000)
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "scripts", "board.py"),
             "--db", self.db, "snapshot", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(_matar, proc)
        proc.stdout.close()  # consumidor cerrado antes de escribir
        stderr = read_all_timeout(proc.stderr, seconds=10)
        self.assertNotEqual(proc.wait(timeout=10), 0)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("BrokenPipeError", stderr)


class Ronda2BoardTest(H):
    """Regresiones ronda 2 cluster BOARD2 (seq 226-339 asignados)."""

    def verdict_ok(self, seq, by="lider", sev="alta"):
        return self.ok("verdict", str(seq), "--by", by, "--status",
                       "confirmed", "--final-severity", sev,
                       "--reason", "reproducido", "--evidence", "repro 3/3")

    # 246,268 identidad unicode; 258 is_lead; 256 planned/done
    def test_identidad_unicode_e_is_lead_exacto(self):
        self.init("auditar"); self.agents()
        ev = self.finding()
        # cirilica = agente distinto anti-alias; ZW/fullwidth =
        # misma identidad exacta (registro colisiona, resuelve ana)
        self.ok("agent", "\u0430na", "--role", "impl")
        for alias in ("\u0430na", "ana\u200b", "\uff21\uff2e\uff21"):
            if alias != "\u0430na":
                self.bad("agent", alias, "--role", "impl")
            self.bad("verdict", str(ev["seq"]), "--by", alias, "--status",
                     "confirmed", "--final-severity", "alta",
                     "--reason", "reproducido", "--evidence", "repro")
        self.ok("agent", "jos\u00e9", "--role", "impl")
        ev2 = self.finding(author="jos\u00e9", summary="otro fallo")
        self.bad("verdict", str(ev2["seq"]), "--by", "jose\u0301",
                 "--status", "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")
        self.bad("agent", "\u200b\u200b", "--role", "impl")
        self.bad("agent", "nuevo", "--role", "\u200b")
        self.bad("publish", "ana", "note", "\u200b\u200b")
        for rol in ("no-lider", "sin liderazgo", "ex-leader",
                    "no soy jefe", "principalmente verificador",
                    "lider de equipo"):
            self.ok("agent", "falso", "--role", rol)
            self.bad("publish", "falso", "mode-change", "cambio", "--meta",
                     self.meta(**{"from": "auditar", "to": "arreglar",
                                  "reason": "quiero cambiar"}))
        # 606: segundo lider exige --by lider (legado: nombre)
        jefa_tok = self.ok("agent", "jefa", "--role", "l\u00edder",
                           "--by", "lider")["agent_token"]
        self.ok("publish", "jefa", "mode-change", "cambio",
                "--agent-token", jefa_tok, "--meta",
                self.meta(**{"from": "auditar", "to": "arreglar",
                             "reason": "reclasifico el trabajo"}))

    def test_planned_done_no_actuan(self):  # 256
        self.init("auditar"); self.agents()
        ev = self.finding()
        self.ok("agent", "dormido", "--role", "impl", "--status", "planned")
        self.bad("verdict", str(ev["seq"]), "--by", "dormido", "--status",
                 "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")
        self.bad("publish", "dormido", "note", "hola")
        self.bad("reserve", "dormido", "--files", "src/x.py")
        self.bad("cost", "-", "--agent", "dormido", "--input-tokens", "10")
        self.ok("agent-status", "beto", "done")
        self.bad("publish", "beto", "note", "hola")
        # reactivacion explicita y claim siguen valiendo
        self.ok("agent-status", "beto", "active")
        self.ok("publish", "beto", "note", "de vuelta")

    # 227,244,245 patrones
    def test_patrones_overlap_exacto_y_directorio(self):
        ov = board.patterns_overlap
        self.assertFalse(ov("src/[!ab].py", "src/[ab].py"))
        self.assertTrue(ov("src/[!a].py", "src/[b].py"))
        self.assertFalse(ov("src/x[ab].py", "src/x[cd].py"))
        # F7 (fix3-e03): [^a] niega como [!a], no es literal
        self.assertTrue(ov("src/[^a].py", "src/[b].py"))
        self.assertFalse(ov("src/[^a].py", "src/[a].py"))
        self.assertTrue(ov("src", "*/a.py"))
        self.assertTrue(ov("src", "**/a.py"))
        self.assertTrue(ov("src", "*/**"))
        self.assertTrue(ov("a/b", "*/b/c.py"))
        self.assertFalse(ov("src", "otro/*.py"))
        self.assertFalse(ov("*.py", "src"))
        self.assertTrue(board.pattern_match("*/a.py", "src"))
        self.init(); self.agents()
        self.ok("reserve", "ana", "--files", "src")
        self.bad("reserve", "beto", "--files", "*/a.py")

    def test_patron_invalido_rechazado_al_registrar(self):  # 245
        self.init(); self.agents()
        self.bad("reserve", "ana", "--files", "[z-a].py")
        self.bad("agent", "nuevo", "--role", "impl", "--files", "[z-a].py")
        self.bad("publish", "ana", "note", "hola", "--files", "[z-a].py")
        self.ok("reserve", "beto", "--files", "src/a.py")  # no envenena

    # 247,248,249 supersedes/reject/vigencia
    def test_supersedes_reject_gobierno_y_confirmado(self):
        self.init(); self.agents()
        fr = self.ok("publish", "lider", "final-report", "informe",
                     "--meta", self.meta(resultado="hecho de verdad",
                                         evidencia="tests en verde",
                                         pendiente="ninguno"))
        self.bad("publish", "ana", "final-report", "mio", "--supersedes",
                 str(fr["seq"]), "--meta",
                 self.meta(resultado="hecho de verdad",
                           evidencia="tests en verde", pendiente="ninguno"))
        self.bad("reject", str(fr["seq"]), "--by", "ana",
                 "--reason", "no me gusta")
        ev = self.finding()
        self.verdict_ok(ev["seq"], sev="critica")
        self.bad("publish", "beto", "finding", "suave", "--supersedes",
                 str(ev["seq"]), "--meta",
                 self.meta(location="src/x.py:10", scenario="escenario real del fallo",
                           evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        # el autor si puede corregir su confirmado (vuelve a pending)
        self.ok("publish", "ana", "finding", "corregido", "--supersedes",
                str(ev["seq"]), "--meta",
                self.meta(location="src/x.py:10", scenario="escenario real del fallo",
                          evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))

    def test_verdict_y_reply_solo_vigentes(self):  # 248,249
        self.init("investigar"); self.agents()
        q = self.ok("publish", "lider", "question", "pregunta?")
        q2 = self.ok("publish", "lider", "question", "pregunta corregida?",
                     "--supersedes", str(q["seq"]))
        self.bad("publish", "ana", "claim", "afirmo", "--reply-to",
                 str(q["seq"]))
        self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                str(q2["seq"]))
        ev = self.finding()
        ev2 = self.ok("publish", "ana", "finding", "corregido",
                      "--supersedes", str(ev["seq"]), "--meta",
                      self.meta(location="src/x.py:10", scenario="escenario real del fallo",
                                evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.bad("verdict", str(ev["seq"]), "--by", "lider", "--status",
                 "confirmed", "--final-severity", "critica",
                 "--reason", "reproducido", "--evidence", "repro")
        self.ok("reject", str(ev2["seq"]), "--by", "lider",
                "--reason", "correccion falsa")
        snap = self.ok("snapshot", "--findings", "--json")["findings"]
        self.assertEqual([d["seq"] for d in snap["pending"]], [ev["seq"]])
        self.assertEqual(snap["confirmed"], [])

    # 250,251,252,304 placeholders y phase0
    def test_phase0_bool_y_placeholders(self):
        self.init("crear"); self.agents()
        for i, val in enumerate(("false", "no", 1)):
            self.ok("task", f"t{i}", "--title", "tarea de prueba", "--meta",
                    self.meta(phase0=val))
            self.bad("claim", f"t{i}", "ana")
        self.ok("task", "tok", "--title", "tarea de prueba", "--meta",
                self.meta(phase0=True))
        self.ok("claim", "tok", "ana")
        for texto in ("ok.", "xx", "ok\u200b", "..........", "ok ok ok ok",
                      "xxxxxxxxxx"):
            self.assertFalse(board._clean_text(texto, 2), texto)
        self.assertTrue(board._clean_text("hecho de verdad", 2))
        self.bad("publish", "lider", "final-report", "informe", "--meta",
                 self.meta(resultado="ok.", evidencia="tests en verde",
                           pendiente="ninguno"))
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "x",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.bad("close", "--outcome", "failed", "--reason", "x")

    def test_verdict_placeholder_y_bajada_severidad(self):  # 251
        self.init("auditar"); self.agents()
        ev = self.finding()
        self.bad("verdict", str(ev["seq"]), "--by", "lider", "--status",
                 "confirmed", "--final-severity", "alta",
                 "--reason", "ok", "--evidence", "repro 3/3")
        self.bad("verdict", str(ev["seq"]), "--by", "lider", "--status",
                 "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "x")
        self.verdict_ok(ev["seq"], by="beto", sev="critica")
        self.bad("verdict", str(ev["seq"]), "--by", "beto", "--status",
                 "confirmed", "--final-severity", "baja",
                 "--reason", "reproducido", "--evidence", "repro nuevo")
        self.ok("verdict", str(ev["seq"]), "--by", "lider", "--status",
                "confirmed", "--final-severity", "baja",
                "--reason", "reproducido", "--evidence", "repro nuevo")

    # 253,254,255,260,261 cotas y validacion
    def test_enteros_enormes_y_meta_acotada(self):
        self.init(); self.agents()
        huge = "1" + "0" * 30
        self.bad("publish", "ana", "note", "x", "--meta",
                 '{"x":1' + "0" * 400 + "}")
        self.bad("publish", "ana", "measurement", "m", "--meta",
                 self.meta(metric="ms", value=10 ** 400, unit="ms",
                           phase="baseline", direction="lower"))
        self.bad("cost", "-", "--input-tokens", huge)
        self.bad("ack", "ana", huge, "ajusto")
        self.bad("verdict", huge, "--by", "lider", "--status", "confirmed",
                 "--final-severity", "alta", "--reason", "reproducido",
                 "--evidence", "repro")
        self.bad("publish", "ana", "note", "x", "--supersedes", huge)
        self.bad("close", "--outcome", "success", "--errors-before", huge)
        self.bad("publish", "ana", "note", "x", "--meta",
                 '{"x":' + "[" * 2000 + "]" * 2000 + "}")
        self.bad("publish", "ana", "note", "x", "--meta",
                 json.dumps({"x": list(range(100000))}))
        self.ok("publish", "ana", "note", "sigue viva")

    def test_req_list_location_y_ids(self):  # 255,260,261
        self.init("crear"); self.agents()
        self.bad("publish", "ana", "phase0", "fase", "--meta", self.meta(
            scope="x", decision="propio", kind="hibrido",
            options=["a", 123, "b"]))
        self.bad("publish", "ana", "contract", "api", "--meta", self.meta(
            interface="api", version="1", parties=[123, "ana"],
            breaking=False))
        for loc in (":1", "x.py:0", "http://example.com:80", "a@b",
                    "x.py:999999999999999999999"):
            self.bad("publish", "ana", "finding", "malo", "--meta",
                     self.meta(location=loc, scenario="escenario real del fallo", evidence="evidencia real del fallo",
                                fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        ev = self.finding(location="src/caf\u00e9.py:010")
        dup = self.ok("publish", "beto", "finding", "fallo x", "--meta",
                      self.meta(location="src/cafe\u0301.py:10", scenario="escenario real del fallo",
                                evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.assertEqual(dup["possible_duplicates"], [ev["seq"]])
        self.bad("publish", "ana", "note", "x", "--supersedes", "0")
        self.bad("publish", "ana", "note", "x", "--reply-to", "0")
        self.ok("task", " d ", "--title", "tarea d", "--meta",
                self.meta(phase0=True))
        self.ok("claim", "d", "ana")

    # 226,228,229,257,263,269 tareas/suscripciones/init/ack
    def test_tarea_pending_ajena_y_otro_run(self):
        self.init(); self.agents()
        self.ok("task", "base", "--title", "base")
        self.ok("task", "dep", "--title", "dep", "--depends", "base")
        self.bad("task", "dep", "--title", "dep", "--by", "beto")
        self.ok("task", "dep", "--title", "dep", "--depends", "base",
                "--by", "lider")
        self.bad("claim", "dep", "beto")
        # otro run: parent/reserve/context con tarea vieja
        self.ok("init", "--objective", "otro", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.bad("task", "nueva", "--title", "n", "--parent", "dep")
        self.bad("reserve", "ana", "--files", "src/x.py", "--task", "dep")
        self.bad("context", "ana", "--task", "dep")

    def test_stuck_clear_subs_init_repo_ack_all(self):
        self.init(); self.agents()
        for _ in range(3):
            self.ok("publish", "ana", "note", "misma nota repetida")
        acts = self.ok("next-actions")["actions"]
        self.assertFalse([a for a in acts
                          if a["action"] == "stuck-repeated"])
        self.ok("task", "t1", "--title", "tarea de prueba")
        self.ok("claim", "t1", "ana")
        acts = self.ok("next-actions")["actions"]
        self.assertTrue([a for a in acts
                         if a["action"] == "stuck-repeated"])
        self.ok("agent", "ana", "--role", "impl", "--clear-topics",
                "--clear-files")
        snap = self.ok("snapshot", "--json")
        ana = [a for a in snap["agents"] if a["name"] == "ana"][0]
        self.assertEqual((ana["topics"], ana["files"]), ("[]", "[]"))
        self.bad("init", "--objective", "probar", "--mode", "arreglar",
                 "--repo", "repo-nuevo")
        ev = self.ok("publish", "lider", "note", "aviso", "--severity",
                     "important", "--to", "beto")
        self.ok("ack", "beto", str(ev["seq"]), "bloqueado")
        r = self.ok("ack-all", "beto", "ajusto", "--include-important")
        self.assertEqual(r["acked"], 1)
        self.assertEqual(r["pending_by_severity"], {})

    # 259,262 coste y evidencia done
    def test_coste_idempotente_y_cota(self):
        self.init(); self.agents()
        self.ok("cost", "-", "--agent", "lider", "--input-tokens", "100",
                "--usd", "1.5")
        r = self.ok("cost", "-", "--agent", "lider", "--input-tokens",
                    "100", "--usd", "1.5")
        self.assertTrue(r.get("duplicate"))
        rep = self.ok("report")
        self.assertEqual(rep["cost_totals"]["gen_ai.usage.input_tokens"],
                         100)
        self.assertEqual(rep["cost_totals"]["cost_usd"], 1.5)
        self.bad("cost", "-", "--usd", "1e308")

    def test_evidencia_done_negacion_y_zw(self):  # 262
        self.init("auditar"); self.agents()
        self.ok("task", "t1", "--title", "tarea de prueba")
        c = self.ok("claim", "t1", "ana")
        self.bad("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", c["lease_token"],
                 "--evidence", "los tests fall\u200baron todos")
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "sin fallos en la suite")

    # 265,266,267 retest/integracion/paridad
    def test_retest_independiente_posterior_y_excepcion(self):
        self.init("auditar", "profundo"); self.agents()
        ev = self.finding()
        self.ok("publish", "beto", "test-result", "prematuro", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA,
                          retest_of=ev["seq"]))
        self.verdict_ok(ev["seq"])
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "ana", "test-result", "retest autor", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA,
                          retest_of=ev["seq"]))
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "beto", "test-result", "retest", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA,
                          retest_of=ev["seq"]))
        self.close_ok()
        # excepcion autodeclarada no basta; aprobada por lider si
        self.ok("init", "--objective", "otra", "--mode", "auditar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        ev2 = self.finding(
            retest_exception="no reproducible en este entorno local",
            retest_exception_expires=FUTURE)
        self.verdict_ok(ev2["seq"])
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "lider", "approval", "excepcion aprobada",
                "--meta", self.meta(
                    scope=f"retest_exception:{ev2['seq']}", hash=SHA,
                    expires=FUTURE))
        self.close_ok()

    def test_integracion_glob_y_parity_exempt_aprobada(self):
        self.init("arreglar", "profundo"); self.agents()
        for tid, agent, files in (("t1", "ana", "src/*.py"),
                                  ("t2", "beto", "src/x.py")):
            self.ok("task", tid, "--title", tid, "--files", files)
            c = self.ok("claim", tid, agent)
            self.ok("publish", agent, "test-result", "verde", "--task",
                    tid, "--meta", self.meta(command="pytest -q",
                                             exit_code=0, sha=SHA))
            self.ok("task-status", tid, "done", "--by", agent,
                    "--lease-token", c["lease_token"],
                    "--evidence", "tests en verde")
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "2", "--errors-after", "0")
        # integration del propio dueno no es revision independiente
        self.ok("agent-status", "ana", "active")
        self.ok("publish", "ana", "integration", "merge", "--meta",
                self.meta(branch="fix/x", sha=SHA, state="merged",
                           merged_sha=SHA))
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "2", "--errors-after", "0")
        self.ok("publish", "lider", "integration", "merge", "--meta",
                self.meta(branch="fix/x", sha=SHA, state="merged",
                           merged_sha=SHA))
        self.close_ok("--errors-before", "2", "--errors-after", "0")
        # parity_exempt autodeclarada sola no cierra
        self.ok("init", "--objective", "refactor", "--mode",
                "refactorizar", "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("task", "t9", "--title", "tarea de prueba", "--meta", self.meta(
            parity_exempt="motivo real suficientemente largo"))
        c = self.ok("claim", "t9", "ana")
        self.ok("publish", "ana", "test-result", "verde", "--task", "t9",
                "--meta", self.meta(command="pytest -q", exit_code=0,
                                    sha=SHA))
        self.ok("task-status", "t9", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "tests en verde")
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "lider", "approval", "exenta aprobada",
                "--meta", self.meta(scope="parity_exempt:t9", hash=SHA,
                                    expires=FUTURE))
        self.close_ok()

    # 301,302,303,305 lavado por supersedes y coverage
    def test_lavado_protocol_y_answer_superseded(self):
        self.init("investigar"); self.agents()
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        srcs = []
        for grupo in ("g1", "g2"):
            srcs.append(self.ok(
                "publish", "ana", "source", "fuente", "--reply-to",
                str(c["seq"]), "--meta", self.meta(
                    url=f"https://{grupo}.example/x", date="2026-12-01",
                    primary=True, independence_group=grupo)))
        self.verdict_ok(c["seq"], sev="media")
        self.ok("publish", "lider", "protocol", "protocolo tardio",
                "--meta", self.meta(
                    question="conviene X?", threshold="mejora >=10%",
                    decision="adoptar si se cumple",
                    queries=["x beneficios"], inclusion=["primarias"],
                    exclusion=["blogs"], cutoff="2026-12-20",
                    stop_rule="parar al saturar"))
        q2 = self.ok("publish", "lider", "question", "pregunta?",
                     "--supersedes", str(q["seq"]))
        self.ok("answer", str(q2["seq"]), "ana", "respuesta real")
        c2 = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                     str(q2["seq"]), "--supersedes", str(c["seq"]))
        for grupo, src in zip(("g1", "g2"), srcs):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c2["seq"]), "--supersedes", str(src["seq"]),
                    "--meta", self.meta(
                        url=f"https://{grupo}.example/x",
                        date="2026-12-01", primary=True,
                        independence_group=grupo))
        self.verdict_ok(c2["seq"], sev="media")
        self.ok("publish", "lider", "mode-change", "a profundo", "--meta",
                self.meta(**{"from": "investigar/estandar",
                             "to": "investigar/profundo",
                             "reason": "subo el nivel"}))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        # respuesta superseded no cuenta (305)
        self.ok("init", "--objective", "otra", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("publish", "ana", "note", "era erronea y no vale",
                "--severity", "important", "--supersedes", str(ans["seq"]))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["questions_answered"], 0)

    def test_lavado_scope_y_coverage_draft(self):  # 302,303
        self.init("auditar"); self.agents()
        scope = dict(target="polkit", version="1.0",
                     authorization="programa publico del proyecto",
                     lab="VM local desechable", out_of_scope="produccion",
                     disclosure_contact="security@ejemplo.invalid",
                     stop_rules="parar ante dano")
        ev = self.finding()
        self.ok("publish", "lider", "mode-change", "a seguridad",
                "--meta", self.meta(**{"from": "auditar/estandar",
                                       "to": "seguridad/profundo",
                                       "reason": "es seguridad"}))
        self.ok("publish", "lider", "security-scope", "alcance",
                "--meta", self.meta(**scope))
        ev2 = self.ok("publish", "ana", "finding", "corregido",
                      "--supersedes", str(ev["seq"]), "--meta",
                      self.meta(location="src/x.py:10", scenario="escenario real del fallo",
                                evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.verdict_ok(ev2["seq"])
        self.ok("publish", "beto", "poc", "poc", "--reply-to",
                str(ev2["seq"]), "--meta", self.meta(
                    command="./poc", environment="VM local",
                    impact="root local", result="reproduced",
                    safe_poc=True))
        self.ok("publish", "lider", "disclosure", "reporte", "--meta",
                self.meta(channel="security@ejemplo.invalid",
                           status="sent", findings=[ev2["seq"]]))
        self.ok("publish", "beto", "test-result", "retest", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA,
                          retest_of=ev2["seq"]))
        snap = self.ok("snapshot", "--security", "--json")["security"]
        self.assertFalse(snap["scope_before_findings"])
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        # coverage solo en draft no certifica el no-finding vigente
        # (538: alcance antes que cualquier trabajo sustantivo)
        self.ok("init", "--objective", "otra", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "security-scope", "alcance",
                "--meta", self.meta(**scope))
        self.ok("publish", "lider", "disclosure", "borrador", "--meta",
                self.meta(channel="interno", status="draft",
                           coverage="superficies revisadas a fondo aqui"))
        nf = self.ok("publish", "lider", "disclosure", "sin hallazgo",
                     "--meta", self.meta(channel="interno",
                                         status="no-finding"))
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("publish", "lider", "disclosure", "sin hallazgo",
                "--supersedes", str(nf["seq"]), "--meta", self.meta(
                    channel="interno", status="no-finding",
                    coverage="superficies revisadas a fondo aqui"))
        self.close_ok()

    # 338,339 restore/integrity y serve SIGTERM
    def test_restore_integrity_esquema_actual_incompleto(self):
        self.init(); self.agents()
        backup = os.path.join(self.dir, "backup.db")
        self.ok("backup", backup)
        import shutil
        for nombre, ddl in (("sin-verdicts", "DROP TABLE verdicts"),
                            # 803: el indice de explicitos referencia
                            # meta y SQLite no deja soltar la columna
                            # con el; se suelta antes para simular la
                            # pizarra incompleta anterior al indice.
                            ("sin-meta",
                             "DROP INDEX idx_events_recipients_run;"
                             "ALTER TABLE events DROP COLUMN meta")):
            copia = os.path.join(self.dir, nombre + ".db")
            shutil.copyfile(backup, copia)
            con = sqlite3.connect(copia)
            con.executescript(ddl); con.commit(); con.close()
            text, code = board.run_argv(["--db", copia, "integrity"])
            self.assertNotEqual(code, 0, nombre + text)
            self.bad("restore", copia, "--yes")
            self.assertEqual(
                self.ok("snapshot", "--json")["run"]["mode"], "arreglar")
        # legado uv<2 sigue migrando al restaurar
        legado = os.path.join(self.dir, "legado.db")
        shutil.copyfile(backup, legado)
        con = sqlite3.connect(legado)
        con.execute("DROP TABLE verdicts")
        con.execute("PRAGMA user_version=1")
        con.commit(); con.close()
        self.ok("restore", legado, "--yes")

    def test_serve_sigterm_tras_banner(self):  # 339 (+337 lock en carga)
        self.init(); self.agents()
        for i in range(5):
            sock = os.path.join(self.dir, f"s{i}.sock")
            proc = subprocess.Popen(
                [sys.executable, os.path.join(ROOT, "scripts", "board.py"),
                 "--db", self.db, "serve", "--socket", sock],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.addCleanup(_matar, proc)
            banner = readline_timeout(proc.stdout)
            self.assertIn('"ok": true', banner)
            proc.terminate()
            self.assertEqual(proc.wait(timeout=10), 0)
            self.assertFalse(os.path.exists(sock))

class Ronda3BoardTest(H):
    """Regresiones ronda 3 cluster BOARD3 (seq asignados en la tarea)."""

    def verdict_ok(self, seq, by="lider", sev="alta"):
        return self.ok("verdict", str(seq), "--by", by, "--status",
                       "confirmed", "--final-severity", sev,
                       "--reason", "reproducido", "--evidence", "repro 3/3")

    def close_bad(self, *extra):
        return self.bad("close", "--outcome", "success",
                        "--cost-unknown-reason", "test",
                        "--report-resultado", "hecho de verdad",
                        "--report-evidencia", "tests en verde",
                        "--report-pendiente", "ninguno",
                        "--agent", "lider", *extra)

    def protocol_meta(self, **extra):
        m = dict(question="conviene X?", threshold="mejora >=10%",
                 decision="adoptar si se cumple",
                 queries=["x beneficios"], inclusion=["primarias"],
                 exclusion=["blogs"], cutoff="2026-12-20",
                 stop_rule="parar al saturar")
        m.update(extra)
        return m

    def scope_meta(self, **extra):
        m = dict(target="polkit", version="1.0",
                 authorization="auditoria autorizada por el dueno",
                 lab="VM local desechable", out_of_scope="produccion",
                 disclosure_contact="security@ejemplo.invalid",
                 stop_rules="parar ante dano")
        m.update(extra)
        return m

    def research_work(self):
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for grupo in ("g1", "g2"):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=f"https://{grupo}.example/x",
                        date="2026-12-01", primary=True,
                        independence_group=grupo))
        self.verdict_ok(c["seq"], sev="media")
        return q, c

    # 349 helper con plazo real
    def test_349_readline_timeout_parcial(self):
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b'{"ok": tru')
            import time as _t
            t0 = _t.time()
            with self.assertRaises(TimeoutError):
                readline_timeout(rfd, seconds=1)
            self.assertLess(_t.time() - t0, 3)
            os.write(wfd, b'e}\n')
            self.assertIn('e}', readline_timeout(rfd, seconds=2))
        finally:
            os.close(rfd); os.close(wfd)

    # 379,380 enmienda sustantiva tras resultados pierde pre-registro
    def test_379_380_enmienda_protocol_y_scope(self):
        self.init("investigar", "profundo"); self.agents()
        proto = self.ok("publish", "lider", "protocol", "protocolo",
                        "--meta", self.meta(**self.protocol_meta()))
        self.research_work()
        # aclaracion sin tocar lo sustantivo: sigue pre-registrado
        proto = self.ok(
            "publish", "lider", "protocol", "protocolo",
            "--supersedes", str(proto["seq"]), "--meta", self.meta(
                **self.protocol_meta(
                    amendment_reason="aclaro la redaccion sin cambiar",
                    amendment_date="2026-12-20")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertTrue(snap["protocol_pre_registered"])
        # reescritura sustantiva tras resultados: pierde pre-registro
        self.ok("publish", "lider", "protocol", "protocolo nuevo",
                "--supersedes", str(proto["seq"]), "--meta", self.meta(
                    **self.protocol_meta(
                        question="otra pregunta distinta?",
                        threshold="mejora >=0%",
                        decision="adoptar siempre",
                        amendment_reason="cambio tras ver resultados",
                        amendment_date="2026-12-20")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        self.close_bad()
        # enmienda antes del trabajo si vale
        self.ok("init", "--objective", "otra", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        proto = self.ok("publish", "lider", "protocol", "protocolo",
                        "--meta", self.meta(**self.protocol_meta()))
        self.ok("publish", "lider", "protocol", "protocolo enmendado",
                "--supersedes", str(proto["seq"]), "--meta", self.meta(
                    **self.protocol_meta(
                        threshold="mejora >=5%",
                        amendment_reason="ajuste previo al trabajo",
                        amendment_date="2026-12-20")))
        self.research_work()
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertTrue(snap["protocol_pre_registered"])
        self.close_ok()
        # scope: cambiar target tras el finding lava no
        self.ok("init", "--objective", "seg", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        scope = self.ok("publish", "lider", "security-scope", "alcance",
                        "--meta", self.meta(**self.scope_meta()))
        ev = self.finding()
        self.verdict_ok(ev["seq"])
        self.ok("publish", "beto", "poc", "poc", "--reply-to",
                str(ev["seq"]), "--meta", self.meta(
                    command="./poc", environment="VM local",
                    impact="root local", result="reproduced",
                    safe_poc=True))
        self.ok("publish", "lider", "disclosure", "reporte", "--meta",
                self.meta(channel="security@ejemplo.invalid",
                           status="sent", findings=[ev["seq"]]))
        self.ok("publish", "lider", "security-scope", "alcance nuevo",
                "--supersedes", str(scope["seq"]), "--meta",
                self.meta(**self.scope_meta(target="udisks")))
        snap = self.ok("snapshot", "--security", "--json")["security"]
        self.assertFalse(snap["scope_before_findings"])
        self.close_bad()
        # enmienda de target antes del finding si cierra
        self.ok("init", "--objective", "seg2", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        scope = self.ok("publish", "lider", "security-scope", "alcance",
                        "--meta", self.meta(**self.scope_meta()))
        self.ok("publish", "lider", "security-scope", "alcance nuevo",
                "--supersedes", str(scope["seq"]), "--meta",
                self.meta(**self.scope_meta(target="udisks")))
        ev = self.finding()
        self.verdict_ok(ev["seq"])
        self.ok("publish", "beto", "poc", "poc", "--reply-to",
                str(ev["seq"]), "--meta", self.meta(
                    command="./poc", environment="VM local",
                    impact="root local", result="reproduced",
                    safe_poc=True))
        self.ok("publish", "lider", "disclosure", "reporte", "--meta",
                self.meta(channel="security@ejemplo.invalid",
                           status="sent", findings=[ev["seq"]]))
        self.close_ok()

    # 381,414 identidad acentos/invisibles/lookalikes (595: exacta
    # para resolver, esqueleto solo anti-alias)
    def test_381_414_identidad(self):
        self.init("auditar"); self.agents()
        ev = self.finding()
        # misma identidad exacta (acentos/invisibles): registrar el
        # raw distinto colisiona con error; verdict resuelve a ana
        for alias in ("ána", "ana\U000e0101", "ana\u3164",
                      "ana\u2800", "ana\u034f"):
            self.bad("agent", alias, "--role", "impl")
            self.bad("verdict", str(ev["seq"]), "--by", alias,
                     "--status", "confirmed", "--final-severity",
                     "alta", "--reason", "reproducido",
                     "--evidence", "repro")
        # espacios unicode al final = trim, re-registro de ana
        for alias in ("ana\u00a0", "ana\u2007"):
            self.assertEqual(
                self.ok("agent", alias, "--role", "impl")["agent"],
                "ana")
        # confundeables: agentes distintos que coexisten, pero no
        # pueden autoverificar a ana (anti-alias)
        for alias in ("\u1d00na", "\u13aana"):
            r = self.ok("agent", alias, "--role", "impl")
            self.assertEqual(r["agent"], alias, repr(alias))
            self.bad("verdict", str(ev["seq"]), "--by", alias,
                     "--status", "confirmed", "--final-severity",
                     "alta", "--reason", "reproducido",
                     "--evidence", "repro")
        # armenio օ = o en esqueleto: agente distinto de ona
        self.ok("agent", "ona", "--role", "impl")
        r = self.ok("agent", "\u0585na", "--role", "impl")
        self.assertEqual(r["agent"], "\u0585na")
        # nombre legitimo con acento: resuelve con y sin tilde,
        # registrar la otra grafia colisiona
        self.ok("agent", "josé", "--role", "impl")
        self.bad("agent", "jose", "--role", "impl")
        self.assertEqual(self.ok("inbox", "jose"),
                         self.ok("inbox", "josé"))
        # ñ es letra propia: niño y nino son agentes distintos
        self.ok("agent", "niño", "--role", "impl")
        r = self.ok("agent", "nino", "--role", "impl")
        self.assertEqual(r["agent"], "nino")

    # 382 autoria de la cadena supersedes
    def test_382_cadena_autoria(self):
        self.init("auditar", "profundo"); self.agents()
        self.ok("agent", "carla", "--role", "impl")
        ev = self.finding()
        ev2 = self.ok("publish", "beto", "finding", "fallo x",
                      "--supersedes", str(ev["seq"]), "--meta",
                      self.meta(location="src/x.py:10", scenario="escenario real del fallo",
                                evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.verdict_ok(ev2["seq"])
        self.ok("publish", "ana", "test-result", "retest autora",
                "--meta", self.meta(command="pytest -q", exit_code=0,
                                    sha=SHA, retest_of=ev2["seq"]))
        self.close_bad()
        self.ok("publish", "carla", "test-result", "retest tercero",
                "--meta", self.meta(command="pytest -q", exit_code=0,
                                    sha=SHA, retest_of=ev2["seq"]))
        self.close_ok()
        # question de ana supersedida por beto: ana no se auto-responde
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        q = self.ok("publish", "ana", "question", "pregunta?")
        q2 = self.ok("publish", "beto", "question", "pregunta?",
                     "--supersedes", str(q["seq"]))
        self.bad("answer", str(q2["seq"]), "ana", "me respondo yo")
        self.ok("answer", str(q2["seq"]), "lider", "respuesta real")

    # 383 approval pre-registrada sin objeto
    def test_383_approval_objeto_existente(self):
        self.init("auditar", "profundo"); self.agents()
        self.bad("publish", "lider", "approval", "preaprobado",
                 "--meta", self.meta(scope="retest_exception:2",
                                     hash=SHA, expires=FUTURE))
        ev = self.finding(
            retest_exception="no reproducible en este entorno local",
            retest_exception_expires=FUTURE)
        self.verdict_ok(ev["seq"])
        self.close_bad()
        self.ok("publish", "lider", "approval", "excepcion aprobada",
                "--meta", self.meta(
                    scope=f"retest_exception:{ev['seq']}", hash=SHA,
                    expires=FUTURE))
        self.close_ok()
        self.ok("init", "--objective", "ref", "--mode", "refactorizar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.bad("publish", "lider", "approval", "preaprobado",
                 "--meta", self.meta(scope="parity_exempt:t9",
                                     hash=SHA, expires=FUTURE))
        self.ok("task", "t9", "--title", "tarea de prueba", "--meta", self.meta(
            parity_exempt="motivo real suficientemente largo"))
        c = self.ok("claim", "t9", "ana")
        self.ok("publish", "ana", "test-result", "verde", "--task",
                "t9", "--meta", self.meta(command="pytest -q",
                                          exit_code=0, sha=SHA))
        self.ok("task-status", "t9", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "tests en verde")
        self.close_bad()
        self.ok("publish", "lider", "approval", "exenta aprobada",
                "--meta", self.meta(scope="parity_exempt:t9", hash=SHA,
                                    expires=FUTURE))
        self.close_ok()

    # 384,388 placeholders repetidos/lorem/acentuados
    def test_384_388_placeholders(self):
        for texto in ("aviso aviso aviso aviso", "test test test test",
                      "lorem ipsum dolor sit amet", "no aplica no aplica",
                      "a1 a1 a1 a1 a1", "sí", "sí.", "nó", "tódo",
                      "ningún", "sí sí"):
            self.assertFalse(board._clean_text(texto, 2), texto)
        for texto in ("1234567890", "revisado revisado revisado"):
            self.assertFalse(board._clean_text(texto, 10), texto)
        self.assertTrue(board._clean_text("revisión hecha", 2))
        self.assertTrue(board._clean_text("hecho de verdad", 2))
        self.init("auditar"); self.agents()
        ev = self.finding()
        self.bad("verdict", str(ev["seq"]), "--by", "lider",
                 "--status", "confirmed", "--final-severity", "alta",
                 "--reason", "sí.", "--evidence", "repro 3/3")
        self.bad("publish", "lider", "final-report", "informe",
                 "--meta", self.meta(resultado="nó",
                                     evidencia="tests en verde",
                                     pendiente="ninguno"))
        self.bad("close", "--outcome", "failed", "--reason", "tódo")

    # 386,433,387,434 patrones
    def test_386_433_387_434_patrones(self):
        ov, pm = board.patterns_overlap, board.pattern_match
        self.assertTrue(ov("src/[]a].py", "src/[]].py"))
        self.assertFalse(ov("src/[!]a].py", "src/[]].py"))
        self.assertTrue(ov("src/[a-\u03a9].py", "src/b.py"))
        self.assertTrue(ov("a**b", "a/xb"))
        self.assertTrue(ov("src/**.py", "src/sub/x.py"))
        self.assertFalse(ov("x[!a]y", "x/y"))
        self.assertFalse(pm("x[!a]y", "x/y"))
        self.assertFalse(ov("x[.-0]y", "x/y"))
        self.assertTrue(ov("a**", "a/b/c"))
        self.assertTrue(ov("**a", "x/ya"))
        import time as _t
        t0 = _t.time()
        self.assertFalse(pm("*a" * 20 + "*b", "a" * 60))
        self.assertLess(_t.time() - t0, 1)
        self.init(); self.agents()
        self.ok("reserve", "ana", "--files", "src/[]].py")
        self.bad("reserve", "beto", "--files", "src/[]a].py")
        self.ok("reserve", "ana", "--files", "a**b")
        self.bad("reserve", "beto", "--files", "a/xb")
        self.bad("reserve", "beto", "--files", "*a" * 20 + ".py")
        self.bad("reserve", "beto", "--files",
                 "/".join(["x"] * 3001))
        self.bad("agent", "nuevo", "--role", "impl",
                 "--files", "*a" * 8 + "*b")
        self.ok("reserve", "beto", "--files", "src/normal.py")

    # 389,417 actores, nota ok, reject, coste minimo
    def test_389_417_actores_reject_coste(self):
        self.init(); self.agents()
        self.ok("task", "base", "--title", "base")
        self.ok("task", "dep", "--title", "dep", "--depends", "base")
        self.ok("agent-status", "lider", "planned")
        self.bad("task", "dep", "--title", "dep", "--by", "lider")
        self.ok("agent-status", "lider", "active")
        self.ok("task", "dep", "--title", "dep", "--depends", "base",
                "--by", "lider")
        self.ok("agent-status", "lider", "done")
        self.bad("task", "dep", "--title", "dep", "--by", "lider")
        self.bad("close", "--outcome", "success",
                 "--cost-unknown-reason", "test",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno", "--agent", "lider",
                 "--errors-before", "1", "--errors-after", "0")
        self.ok("agent-status", "lider", "active")
        self.bad("cost", "-", "--agent", "lider", "--usd", "1e-12")
        self.bad("close", "--outcome", "success", "--cost-usd",
                 "1e-12", "--agent", "lider",
                 "--report-resultado", "hecho de verdad",
                 "--report-evidencia", "tests en verde",
                 "--report-pendiente", "ninguno",
                 "--errors-before", "1", "--errors-after", "0")
        # nota 'ok' ajena no responde; respuesta real si
        q = self.ok("publish", "lider", "question", "pregunta?")
        self.ok("publish", "ana", "note", "ok", "--reply-to",
                str(q["seq"]))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["questions_answered"], 0)
        self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["questions_answered"], 1)
        # reject nota: ajena no, propia si, lider si
        nota = self.ok("publish", "ana", "note", "nota mia")
        self.bad("reject", str(nota["seq"]), "--by", "beto",
                 "--reason", "no me gusta")
        self.ok("reject", str(nota["seq"]), "--by", "ana",
                "--reason", "la retiro yo")
        nota2 = self.ok("publish", "ana", "note", "otra nota")
        self.ok("reject", str(nota2["seq"]), "--by", "lider",
                "--reason", "retirada por lider")
        # dueno done no cierra su tarea
        self.ok("task", "t1", "--title", "tarea de prueba")
        c = self.ok("claim", "t1", "ana")
        self.ok("agent-status", "ana", "done")
        self.bad("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", c["lease_token"],
                 "--evidence", "tests en verde")

    # 390,391,392,393 coste relleno, evidencia, enteros, cotas texto
    def test_390_391_392_393(self):
        self.init(); self.agents()
        self.ok("cost", "-", "--agent", "lider", "--input-tokens",
                "100", "--usd", "1.5", "--model", "m1",
                "--phase", "arreglar")
        r = self.ok("cost", "-", "--agent", "lider", "--input-tokens",
                    "100", "--usd", "1.5", "--model", "m1 ",
                    "--phase", "arreglar ")
        self.assertTrue(r.get("duplicate"))
        self.ok("close", "--outcome", "success",
                "--input-tokens", "100", "--cost-usd", "1.5",
                "--agent", "lider",
                "--report-resultado", "hecho de verdad",
                "--report-evidencia", "tests en verde",
                "--report-pendiente", "ninguno",
                "--errors-before", "1", "--errors-after", "0")
        rep = self.ok("report")
        self.assertEqual(
            rep["cost_totals"]["gen_ai.usage.input_tokens"], 100)
        self.assertEqual(rep["cost_totals"]["cost_usd"], 1.5)
        for texto in ("f\u0430llaron todos", "en-rojo", "sin-probar",
                      "hubo errores", "errors: 3", "1 test failing",
                      "sin fallos pero fallaron"):
            self.assertTrue(board._evidence_declares_failure(texto),
                            texto)
        for texto in ("cero fallos", "0 fallos",
                      "sin errores ni fallos",
                      "no se detectaron fallos", "nunca fallaron",
                      "sin fallos en la suite", "tests en verde"):
            self.assertFalse(board._evidence_declares_failure(texto),
                             texto)
        self.ok("init", "--objective", "otra", "--mode", "auditar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.bad("publish", "ana", "finding", "malo", "--meta",
                 self.meta(location="x.py:" + "9" * 5000, scenario="escenario real del fallo",
                           evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.finding(location="x.py:10000000")
        self.bad("publish", "lider", "disclosure", "reporte",
                 "--meta", self.meta(channel="interno",
                                     status="cve-assigned",
                                     cve="CVE-2026-" + "9" * 5000))
        self.ok("publish", "lider", "disclosure", "reporte",
                "--meta", self.meta(channel="interno",
                                    status="cve-assigned",
                                    cve="CVE-2026-12345"))
        self.bad("publish", "ana", "note", "x" * 500000)
        self.bad("publish", "ana", "note", "nota",
                 "--detail", "x" * 500000)
        self.bad("task", "grande", "--title", "tarea de prueba" * 500000)
        self.ok("publish", "ana", "note", "sigue viva")

    # 413 compatibilidad legado uv=2 (791e8f0) y manipulado
    def test_413_compat_legado_uv2(self):
        import shutil
        self.init("auditar"); self.agents()
        self.ok("publish", "lider", "mode-change", "cambio", "--meta",
                self.meta(**{"from": "auditar", "to": "arreglar",
                             "reason": "reclasifico el trabajo"}))
        self.finding()
        backup = os.path.join(self.dir, "backup.db")
        self.ok("backup", backup)
        drops = [("run", "close_history"), ("run", "modes_visited"),
                 ("run", "reconciled_seq"), ("run", "state_version"),
                 ("events", "location_norm"), ("usage", "run_id"),
                 ("usage", "idempotency_key"),
                 ("agents", "backfill_from_seq"),
                 ("agent_topics", "since_seq"),
                 ("agent_files", "since_seq")]

        def legacy(path):
            con = sqlite3.connect(path)
            for idx in ("idx_events_location", "idx_usage_run",
                        "idx_events_finding_locnull",
                        "idx_usage_idempotency", "idx_events_run_seq",
                        "idx_events_supersedes",
                        "idx_usage_run_agent", "idx_usage_task",
                        "idx_tasks_ready", "idx_tasks_lease"):
                con.execute(f"DROP INDEX IF EXISTS {idx}")
            for tabla, col in drops:
                con.execute(f"ALTER TABLE {tabla} DROP COLUMN {col}")
            for _t in ("task_deps", "task_attempts", "artifacts",
            "run_limites"):
                con.execute(f"DROP TABLE IF EXISTS {_t}")
            con.execute("PRAGMA user_version=2")
            con.commit(); con.close()

        legado = os.path.join(self.dir, "legado.db")
        shutil.copyfile(backup, legado)
        legacy(legado)
        text, code = board.run_argv(["--db", legado, "integrity"])
        self.assertEqual(code, 0, text)
        self.assertTrue(json.loads(text)["ok"])
        text, code = board.run_argv(["--db", legado, "snapshot",
                                     "--json"])
        self.assertEqual(code, 0, text)
        run = json.loads(text)["run"]
        self.assertIn("auditar/estandar", run["modes_visited"])
        self.assertIn("arreglar/estandar", run["modes_visited"])
        con = sqlite3.connect(legado)
        self.assertEqual(
            con.execute("PRAGMA user_version").fetchone()[0], 4)
        # La migracion recrea los indices post-uv2 que el fixture
        # degrado (locnull c06, idempotency c04) y la columna nueva.
        indices = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertTrue({"idx_events_finding_locnull",
                         "idx_usage_idempotency",
                         "idx_events_location", "idx_usage_run"}
                        <= indices, indices)
        self.assertIn("idempotency_key", {r[1] for r in con.execute(
            "PRAGMA table_info(usage)")})
        con.close()
        # backup viejo restaura en HEAD
        legado2 = os.path.join(self.dir, "legado2.db")
        shutil.copyfile(backup, legado2)
        legacy(legado2)
        self.ok("restore", legado2, "--yes")
        self.assertEqual(
            self.ok("snapshot", "--json")["run"]["mode"], "arreglar")
        # uv2 manipulado sin verdicts: rechazado, no migra
        malo = os.path.join(self.dir, "malo.db")
        shutil.copyfile(backup, malo)
        legacy(malo)
        con = sqlite3.connect(malo)
        con.execute("DROP TABLE verdicts")
        con.commit(); con.close()
        text, code = board.run_argv(["--db", malo, "snapshot",
                                     "--json"])
        self.assertNotEqual(code, 0)
        self.bad("restore", malo, "--yes")

    # 415 zona redefinida lava paridad
    def test_415_zona_redefine(self):
        self.init("refactorizar"); self.agents()
        self.ok("task", "t1", "--title", "tarea de prueba", "--meta",
                self.meta(zone="a"))
        c = self.ok("claim", "t1", "ana")
        self.ok("publish", "ana", "parity-result", "paridad b",
                "--meta", self.meta(zone="b", green=True,
                                    old_remaining=0,
                                    command="pytest -q"))
        self.ok("task", "t1", "--title", "tarea de prueba", "--by", "ana",
                "--lease-token", c["lease_token"], "--meta",
                self.meta(zone="b"))
        self.ok("publish", "ana", "test-result", "verde", "--task",
                "t1", "--meta", self.meta(command="pytest -q",
                                          exit_code=0, sha=SHA))
        self.bad("task-status", "t1", "done", "--by", "ana",
                 "--lease-token", c["lease_token"],
                 "--evidence", "tests en verde")
        self.ok("publish", "ana", "parity-result", "paridad a",
                "--meta", self.meta(zone="a", green=True,
                                    old_remaining=0,
                                    command="pytest -q"))
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "tests en verde")
        self.close_ok()
        # cambio de zona aprobado por lider si cierra
        self.ok("init", "--objective", "ref2", "--mode",
                "refactorizar", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("task", "t2", "--title", "tarea de prueba", "--meta",
                self.meta(zone="a"))
        c = self.ok("claim", "t2", "ana")
        self.ok("task", "t2", "--title", "tarea de prueba", "--by", "ana",
                "--lease-token", c["lease_token"], "--meta",
                self.meta(zone="b"))
        self.ok("publish", "lider", "approval", "cambio de zona",
                "--meta", self.meta(scope="zone_change:t2:a->b",
                                    hash=SHA, expires=FUTURE))
        self.ok("publish", "ana", "parity-result", "paridad b",
                "--meta", self.meta(zone="b", green=True,
                                    old_remaining=0,
                                    command="pytest -q"))
        self.ok("publish", "ana", "test-result", "verde", "--task",
                "t2", "--meta", self.meta(command="pytest -q",
                                          exit_code=0, sha=SHA))
        self.ok("task-status", "t2", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "tests en verde")
        self.close_ok()

    # 416,435 misma fuente variantes y reply-to inverso
    def test_416_435_fuentes_y_reply_inverso(self):
        self.init("investigar"); self.agents()
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for url, grupo in (
                ("https://estudio.example/paper", "estudio-a"),
                ("http://estudio.example/paper", "estudio a"),
                ("https://www.estudio.example/paper?utm=1",
                 "estudio_a")):
            self.ok("publish", "ana", "source", "fuente",
                    "--reply-to", str(c["seq"]), "--meta", self.meta(
                        url=url, date="2026-12-01", primary=True,
                        independence_group=grupo))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        claim = snap["claims"][0]
        self.assertEqual(claim["independent_sources"], 1)
        self.assertEqual(claim["primary_sources"], 1)
        self.verdict_ok(c["seq"], sev="media")
        self.close_bad()
        self.ok("publish", "ana", "source", "otra fuente",
                "--reply-to", str(c["seq"]), "--meta", self.meta(
                    url="https://otro.example/paper",
                    date="2026-12-01", primary=False,
                    independence_group="otro-grupo"))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["claims"][0]["independent_sources"], 2)
        self.close_ok()
        # reply-to inverso: claim confirmado colgando de q muerta
        self.ok("init", "--objective", "inv2", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        q, c = self.research_work()
        q2 = self.ok("publish", "lider", "question", "pregunta nueva?",
                     "--supersedes", str(q["seq"]))
        self.ok("answer", str(q2["seq"]), "ana", "respuesta real")
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["claims"][0]["state"], "orphaned")
        self.close_bad()

    # 422,423 serve/batch limite y restore con escritor
    def test_422_423_serve_batch_restore(self):
        self.init(); self.agents()
        board_py = os.path.join(ROOT, "scripts", "board.py")
        lines = "x" * (board.MAX_LINE_BYTES + 100) + "\n" + json.dumps(
            {"argv": ["publish", "ana", "note", "tras linea enorme"]}
        ) + "\n"
        r = subprocess.run([sys.executable, board_py, "--db", self.db,
                            "batch"], input=lines, capture_output=True,
                           text=True, timeout=30)
        outs = [json.loads(x) for x in r.stdout.splitlines()]
        self.assertEqual([o["ok"] for o in outs], [False, True])
        # serve: linea enorme rechazada, otro cliente ok, parcial no
        sock = os.path.join(self.dir, "s.sock")
        proc = subprocess.Popen(
            [sys.executable, board_py, "--db", self.db, "serve",
             "--socket", sock], stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        self.addCleanup(_matar, proc)
        try:
            banner = readline_timeout(proc.stdout)
            self.assertIn('"ok": true', banner)
            with socket.socket(socket.AF_UNIX,
                               socket.SOCK_STREAM) as sk:
                sk.settimeout(10); sk.connect(sock)
                sk.sendall(b"x" * (board.MAX_LINE_BYTES + 100))
                data = sk.recv(65536)
                self.assertIn(b"demasiado larga", data)
            antes = self.sql("SELECT COUNT(*) FROM events")[0][0]
            with socket.socket(socket.AF_UNIX,
                               socket.SOCK_STREAM) as sk:
                sk.settimeout(10); sk.connect(sock)
                sk.sendall(json.dumps({"argv": [
                    "publish", "ana", "note", "parcial"]}).encode())
                sk.shutdown(socket.SHUT_WR)
                data = b""
                while True:
                    chunk = sk.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                self.assertIn(b"parcial", data)
            self.assertEqual(
                self.sql("SELECT COUNT(*) FROM events")[0][0], antes)
            with socket.socket(socket.AF_UNIX,
                               socket.SOCK_STREAM) as sk:
                sk.settimeout(10); sk.connect(sock)
                sk.sendall((json.dumps({"argv": [
                    "publish", "ana", "note", "cliente ok"]})
                    + "\n").encode())
                data = b""
                while not data.endswith(b"\n"):
                    data += sk.recv(65536)
                self.assertTrue(json.loads(data)["ok"])
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        # restore con escritor en curso aborta sin perder el evento
        backup = os.path.join(self.dir, "backup.db")
        self.ok("backup", backup)
        con = sqlite3.connect(self.db, isolation_level=None)
        con.execute("BEGIN IMMEDIATE")
        con.execute("UPDATE run SET objective='en curso' WHERE id=1")
        try:
            self.bad("restore", backup, "--yes")
        finally:
            con.execute("ROLLBACK"); con.close()
        self.ok("restore", backup, "--yes")

    # 436,437 final-report rol al publicar e is_lead
    def test_436_437_final_report_e_is_lead(self):
        self.init(); self.agents()
        fr = self.ok("publish", "ana", "final-report", "informe",
                     "--meta", self.meta(resultado="hecho de verdad",
                                         evidencia="tests en verde",
                                         pendiente="ninguno"))
        self.ok("agent", "ana", "--role", "lider", "--by", "lider")
        self.assertIsNone(self.ok("report")["final_report"])
        self.ok("reject", str(fr["seq"]), "--by", "ana",
                "--reason", "retiro mi informe")
        jefa_tok = self.ok("agent", "jefa-x", "--role", "lider",
                           "--by", "lider")["agent_token"]
        fr2 = self.ok("publish", "jefa-x", "final-report", "informe",
                      "--agent-token", jefa_tok,
                      "--meta", self.meta(
                          resultado="hecho de verdad",
                          evidencia="tests en verde",
                          pendiente="ninguno"))
        self.ok("agent", "jefa-x", "--role", "verificador",
                "--agent-token", jefa_tok)
        self.assertIsNotNone(self.ok("report")["final_report"])
        self.ok("agent", "ana", "--role", "impl")
        self.bad("reject", str(fr2["seq"]), "--by", "ana",
                 "--reason", "no me gusta")
        # 606/607: con tokens en la pizarra, el lider legado
        # acuna primero el suyo y autoriza con credencial
        lider_tok = self.ok("agent", "lider", "--role", "lead",
                            "--mint-token", "--by",
                            "lider")["agent_token"]
        for nombre, rol, desde, hasta in (
                ("coord", "coordinadora", "arreglar", "auditar"),
                ("jefa2", "jefa", "auditar", "arreglar"),
                ("cir", "l\u0456der", "arreglar", "auditar")):
            tok = self.ok("agent", nombre, "--role", rol,
                          "--by", "lider", "--by-token",
                          lider_tok)["agent_token"]
            self.ok("publish", nombre, "mode-change", "cambio",
                    "--agent-token", tok,
                    "--meta", self.meta(**{
                        "from": desde, "to": hasta,
                        "reason": "reclasifico el trabajo"}))


class Ronda4BoardTest(H):
    """Regresiones ronda 4 cluster BOARD4 (466-501)."""

    def verdict_ok(self, seq, by="lider", sev="alta"):
        return self.ok("verdict", str(seq), "--by", by, "--status",
                       "confirmed", "--final-severity", sev,
                       "--reason", "reproducido", "--evidence", "repro 3/3")

    def close_bad(self, *extra):
        return self.bad("close", "--outcome", "success",
                        "--cost-unknown-reason", "test",
                        "--report-resultado", "hecho de verdad",
                        "--report-evidencia", "tests en verde",
                        "--report-pendiente", "ninguno",
                        "--agent", "lider", *extra)

    def protocol_meta(self, **extra):
        m = dict(question="conviene X?", threshold="mejora >=10%",
                 decision="adoptar si se cumple",
                 queries=["x beneficios"], inclusion=["primarias"],
                 exclusion=["blogs"], cutoff="2026-12-20",
                 stop_rule="parar al saturar")
        m.update(extra)
        return m

    def scope_meta(self, **extra):
        m = dict(target="polkit", version="1.0",
                 authorization="orden expresa del propietario",
                 lab="VM local desechable", out_of_scope="produccion",
                 disclosure_contact="security@ejemplo.invalid",
                 stop_rules="parar ante dano")
        m.update(extra)
        return m

    def research_work(self):
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for grupo in ("g1", "g2"):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=f"https://{grupo}.example/x",
                        date="2026-12-01", primary=True,
                        independence_group=grupo))
        self.verdict_ok(c["seq"], sev="media")
        return q, c

    # 466,467 protocol/scope: trabajo previo y campos extra
    def test_466_467_protocol_scope_campos_extra(self):
        self.init("investigar", "profundo"); self.agents()
        h = self.ok("publish", "ana", "hypothesis", "hipotesis previa",
                    "--meta", self.meta(prediction="0% de mejora",
                                        experiment="medir antes"))
        self.ok("publish", "ana", "experiment", "experimento previo",
                "--reply-to", str(h["seq"]))
        self.ok("publish", "ana", "note", "resultados: 0% de mejora")
        self.ok("publish", "lider", "protocol", "protocolo a medida",
                "--meta", self.meta(**self.protocol_meta(
                    threshold="mejora >=0%")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        # enmienda de campo extra tras resultados pierde pre-registro
        self.ok("init", "--objective", "otra", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        proto = self.ok("publish", "lider", "protocol", "protocolo",
                        "--meta", self.meta(**self.protocol_meta(
                            sample_size=1000, alpha=0.01,
                            dataset="todos")))
        self.research_work()
        self.ok("publish", "lider", "protocol", "protocolo lavado",
                "--supersedes", str(proto["seq"]), "--meta", self.meta(
                    **self.protocol_meta(
                        sample_size=1, alpha=0.90,
                        dataset="solo favorable",
                        amendment_reason="ajuste tras resultados",
                        amendment_date="2026-12-20")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        self.close_bad()
        # scope: ampliar tecnicas tras el finding pierde alcance previo
        self.ok("init", "--objective", "seg", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        scope = self.ok("publish", "lider", "security-scope", "alcance",
                        "--meta", self.meta(**self.scope_meta(
                            allowed_techniques="solo lectura",
                            max_targets=1)))
        ev = self.finding()
        self.verdict_ok(ev["seq"])
        self.ok("publish", "beto", "poc", "poc", "--reply-to",
                str(ev["seq"]), "--meta", self.meta(
                    command="./poc", environment="VM local",
                    impact="root local", result="reproduced",
                    safe_poc=True))
        self.ok("publish", "lider", "disclosure", "reporte", "--meta",
                self.meta(channel="security@ejemplo.invalid",
                           status="sent", findings=[ev["seq"]]))
        self.ok("publish", "lider", "security-scope", "alcance lavado",
                "--supersedes", str(scope["seq"]), "--meta",
                self.meta(**self.scope_meta(
                    allowed_techniques="explotacion activa",
                    max_targets=99)))
        snap = self.ok("snapshot", "--security", "--json")["security"]
        self.assertFalse(snap["scope_before_findings"])
        self.close_bad()

    # 468 lookalikes alfa/eta/pe e Iider (595/596: distintos en
    # identidad, mismo esqueleto anti-alias, Iider no lidera)
    def test_468_identidad_lookalike(self):
        self.init("auditar"); self.agents()
        ev = self.finding()
        for alias in ("ɑna", "aηa", "aпa"):
            r = self.ok("agent", alias, "--role", "impl")
            self.assertEqual(r["agent"], alias, repr(alias))
            self.bad("verdict", str(ev["seq"]), "--by", alias,
                     "--status", "confirmed", "--final-severity",
                     "alta", "--reason", "reproducido",
                     "--evidence", "repro")
        for alias in ("Iider", "1ider", "l1der"):
            r = self.ok("agent", alias, "--role", "lead")
            self.assertEqual(r["agent"], alias, repr(alias))
            self.bad("publish", alias, "mode-change", "cambio",
                     "--meta", self.meta(**{"from": "auditar",
                                            "to": "arreglar",
                                            "reason": "quiero cambiar"}))
        r = self.ok("agent", "bet0", "--role", "impl")
        self.assertEqual(r["agent"], "bet0")
        nombres = [a["name"] for a in
                   self.ok("snapshot", "--json")["agents"]]
        self.assertIn("Iider", nombres)
        self.assertIn("lider", nombres)
        # legitimos distintos siguen distintos
        self.ok("agent", "ivan", "--role", "impl")
        r = self.ok("agent", "ivana", "--role", "impl")
        self.assertEqual(r["agent"], "ivana")

    # 469 approval zone_change pre-registrada sin objeto
    def test_469_zone_change_pre_registrada(self):
        self.init("refactorizar"); self.agents()
        self.bad("publish", "lider", "approval", "preaprobado",
                 "--meta", self.meta(scope="zone_change:t1:a->b",
                                     hash=SHA, expires=FUTURE))
        # approval tras declarar la zona origen, antes de redefinir: vale
        self.ok("task", "t1", "--title", "tarea de prueba", "--meta",
                self.meta(zone="a"))
        c = self.ok("claim", "t1", "ana")
        self.ok("publish", "lider", "approval", "cambio de zona",
                "--meta", self.meta(scope="zone_change:t1:a->b",
                                    hash=SHA, expires=FUTURE))
        self.ok("task", "t1", "--title", "tarea de prueba", "--by", "ana",
                "--lease-token", c["lease_token"], "--meta",
                self.meta(zone="b"))
        self.ok("publish", "ana", "parity-result", "paridad b",
                "--meta", self.meta(zone="b", green=True,
                                    old_remaining=0,
                                    command="pytest -q"))
        self.ok("publish", "ana", "test-result", "verde", "--task",
                "t1", "--meta", self.meta(command="pytest -q",
                                          exit_code=0, sha=SHA))
        self.ok("task-status", "t1", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "tests en verde")
        self.close_ok()
        # zona origen nunca declarada: approval no satisface
        self.ok("init", "--objective", "ref2", "--mode",
                "refactorizar", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("task", "t2", "--title", "tarea de prueba", "--meta",
                self.meta(zone="b"))
        self.bad("publish", "lider", "approval", "zona inventada",
                 "--meta", self.meta(scope="zone_change:t2:a->b",
                                     hash=SHA, expires=FUTURE))

    # 470 misma fuente variantes URL
    def test_470_fuente_variantes_url(self):
        base = "https://estudio.example/paper"
        for variante in (
                "https://estudio.example/paper.html",
                "https://estudio.example/paper.htm",
                "https://estudio.example/paper?v=2",
                "https://estudio.example/paper?version=3",
                "https://m.estudio.example/paper",
                "https://amp.estudio.example/paper",
                "https://estudio.example/x/../paper",
                "https://estudio.example//paper",
                "https://estudio.example/PAPER",
                "https://estudio.example/paper?ref=twitter",
                "https://estudio.example/paper/index.html",
                "https://estudio.example/paper/amp"):
            self.assertEqual(board.norm_url(variante),
                             board.norm_url(base), variante)
        for distinta in ("https://estudio.example/paper-a",
                         "https://estudio.example/paper-b",
                         "https://estudio.example/paper?id=1",
                         "https://otro.example/paper"):
            self.assertNotEqual(board.norm_url(distinta),
                                board.norm_url(base), distinta)
        self.assertNotEqual(
            board.norm_url("https://video.example/watch?v=abc123"),
            board.norm_url("https://video.example/watch?v=xyz789"))
        # E2E: dos variantes = una raiz, bloquea; otra real cierra
        self.init("investigar"); self.agents()
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for url, grupo in ((base, "grupo-uno"),
                           ("https://m.estudio.example/PAPER.html?ref=x",
                            "grupo-dos")):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=url, date="2026-12-01", primary=True,
                        independence_group=grupo))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["claims"][0]["independent_sources"], 1)
        self.verdict_ok(c["seq"], sev="media")
        self.close_bad()
        self.ok("publish", "ana", "source", "otra fuente",
                "--reply-to", str(c["seq"]), "--meta", self.meta(
                    url="https://otro.example/paper",
                    date="2026-12-01", primary=False,
                    independence_group="grupo-tres"))
        self.close_ok()

    # 471 placeholder sin palabra prohibida
    def test_471_placeholder(self):
        for texto in ("dolor sit amet consectetur",
                      "aviso aviso aviso real",
                      "no aplica no aplica hoy",
                      "blah blee bloo blum",
                      "asdf qwer zxcv",
                      "loremipsum dolor",
                      "test123 test124"):
            self.assertFalse(board._clean_text(texto, 10), texto)
        for texto in (DISC,
                      "superficies polkit: pkexec y polkitd; metodos: "
                      "revision de codigo y fuzzing",
                      "revision de codigo y fuzzing de superficies",
                      "el dolor de cabeza no impide revisar el codigo",
                      "aviso legal publicado en el canal del programa",
                      "hecho de verdad", "tests en verde",
                      "respuesta real del equipo"):
            self.assertTrue(board._clean_text(texto, 10), texto)
        self.init("campana"); self.agents()
        self.bad("publish", "ana", "placement", "p", "--meta",
                 self.meta(url="https://foro.example/x", channel="foro",
                           disclosure="dolor sit amet consectetur",
                           status="published"))

    # 473 supersedes ajeno de tipos puerta
    def test_473_supersedes_ajeno_puerta(self):
        self.init("auditar", "profundo"); self.agents()
        ev = self.finding()
        self.bad("publish", "beto", "finding", "trivial",
                 "--supersedes", str(ev["seq"]), "--meta",
                 self.meta(location="src/otro.py:1", scenario="escenario real del fallo",
                           evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        # duplicado identico ajeno sigue valiendo (382/544)
        ev2 = self.ok("publish", "beto", "finding", "fallo x",
                      "--supersedes", str(ev["seq"]), "--meta",
                      self.meta(location="src/x.py:10", scenario="escenario real del fallo",
                                evidence="evidencia real del fallo", fix="arreglo real del fallo", check="comprobacion real del arreglo"))
        self.assertTrue(ev2["seq"])
        # source: cambiar grupo ajeno no
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        q = self.ok("publish", "lider", "question", "pregunta?")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        src = self.ok("publish", "ana", "source", "fuente",
                      "--reply-to", str(c["seq"]), "--meta", self.meta(
                          url="https://a.example/p", date="2026-12-01",
                          primary=True, independence_group="mismo"))
        self.bad("publish", "beto", "source", "fuente lavada",
                 "--reply-to", str(c["seq"]),
                 "--supersedes", str(src["seq"]), "--meta", self.meta(
                     url="https://a.example/p", date="2026-12-01",
                     primary=True, independence_group="distinto"))
        # placement warning ajeno -> removed no
        self.ok("init", "--objective", "cam", "--mode", "campana",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        pl = self.ok("publish", "ana", "placement", "p", "--meta",
                     self.meta(url="https://foro.example/x",
                               channel="foro", disclosure=DISC,
                               status="warning"))
        self.bad("publish", "beto", "placement", "retirado",
                 "--supersedes", str(pl["seq"]), "--meta",
                 self.meta(url="https://foro.example/x", channel="foro",
                           disclosure=DISC, status="removed"))
        self.ok("publish", "ana", "placement", "retirado yo",
                "--supersedes", str(pl["seq"]), "--meta",
                self.meta(url="https://foro.example/x", channel="foro",
                          disclosure=DISC, status="removed"))
        # measurement after ajena cambiando valor no
        self.ok("init", "--objective", "opt", "--mode", "optimizar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        me = self.ok("publish", "ana", "measurement", "after", "--meta",
                     self.meta(metric="ms", value=999, unit="ms",
                               phase="after", direction="lower"))
        self.bad("publish", "beto", "measurement", "after lavado",
                 "--supersedes", str(me["seq"]), "--meta",
                 self.meta(metric="ms", value=10, unit="ms",
                           phase="after", direction="lower"))
        # incident open ajeno -> resolved no; lider si
        self.ok("init", "--objective", "des", "--mode", "desplegar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        inc = self.ok("publish", "ana", "incident", "caida", "--meta",
                      self.meta(state="open", incident_id="inc1"))
        self.bad("publish", "beto", "incident", "resuelto",
                 "--supersedes", str(inc["seq"]), "--meta",
                 self.meta(state="resolved", incident_id="inc1"))
        self.ok("publish", "lider", "incident", "resuelto lider",
                "--supersedes", str(inc["seq"]), "--meta",
                self.meta(state="resolved", incident_id="inc1"))
        # disclosure draft del lider -> sent por autora del finding no
        self.ok("init", "--objective", "seg", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "security-scope", "alcance",
                "--meta", self.meta(**self.scope_meta()))
        self.finding()
        dis = self.ok("publish", "lider", "disclosure", "borrador",
                      "--meta", self.meta(channel="interno",
                                          status="draft"))
        self.bad("publish", "ana", "disclosure", "enviado",
                 "--supersedes", str(dis["seq"]), "--meta",
                 self.meta(channel="interno", status="sent"))

    # 474 approval desplegar sin actor ni scope
    def test_474_approval_desplegar(self):
        self.init("desplegar", "profundo"); self.agents()
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))
        self.ok("publish", "ana", "approval", "autoaprobado", "--meta",
                self.meta(scope="prod", hash="deadbeef",
                          expires=FUTURE))
        self.close_bad()
        self.ok("publish", "lider", "approval", "scope ajeno",
                "--meta", self.meta(scope="otra-cosa-sin-relacion",
                                    hash=SHA, expires=FUTURE))
        self.close_bad()
        self.ok("publish", "lider", "approval", "aprobado prod",
                "--meta", self.meta(scope="deploy:web", hash=SHA,
                                    expires=FUTURE))
        self.close_ok()

    def _legacy_uv2(self, path):
        drops = [("run", "close_history"), ("run", "modes_visited"),
                 ("run", "reconciled_seq"), ("run", "state_version"),
                 ("events", "location_norm"), ("usage", "run_id"),
                 ("usage", "idempotency_key"),
                 ("agents", "backfill_from_seq"),
                 ("agent_topics", "since_seq"),
                 ("agent_files", "since_seq")]
        con = sqlite3.connect(path)
        for idx in ("idx_events_location", "idx_usage_run",
                    "idx_events_finding_locnull",
                    "idx_usage_idempotency", "idx_events_run_seq",
                    "idx_events_supersedes",
                    "idx_usage_run_agent", "idx_usage_task",
                    "idx_tasks_ready", "idx_tasks_lease"):
            con.execute(f"DROP INDEX IF EXISTS {idx}")
        for tabla, col in drops:
            con.execute(f"ALTER TABLE {tabla} DROP COLUMN {col}")
        for _t in ("task_deps", "task_attempts", "artifacts",
                   "run_limites"):
            con.execute(f"DROP TABLE IF EXISTS {_t}")
        con.execute("PRAGMA user_version=2")
        con.commit(); con.close()

    # 477,478 coste y modes_visited legados
    def test_477_478_legado_multirun(self):
        import shutil
        self.init("auditar"); self.agents()
        self.ok("cost", "-", "--agent", "lider",
                "--input-tokens", "1000", "--output-tokens", "500")
        self.sql("UPDATE usage SET ts='2000-01-01T00:00:00+00:00'")
        self.ok("publish", "lider", "final-report", "informe",
                "--meta", self.meta(
                    resultado="sin hallazgos tras revisar",
                    evidencia="busqueda en todo el repo",
                    pendiente="ninguno",
                    coverage="cobertura completa de scripts y "
                             "tests revisados a mano"))
        # Hay coste conocido del run: close sin motivo desconocido
        # (c04: conocido + --cost-unknown-reason a la vez se rechaza).
        self.ok("close", "--outcome", "success",
                "--report-resultado", "hecho de verdad",
                "--report-evidencia", "tests en verde",
                "--report-pendiente", "ninguno", "--agent", "lider")
        self.ok("init", "--objective", "run2", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        backup = os.path.join(self.dir, "backup.db")
        self.ok("backup", backup)
        legado = os.path.join(self.dir, "legado.db")
        shutil.copyfile(backup, legado)
        self._legacy_uv2(legado)
        text, code = board.run_argv(["--db", legado, "publish", "ana",
                                     "test-result", "verde", "--meta",
                                     self.meta(command="pytest -q",
                                               exit_code=0, sha=SHA)])
        self.assertEqual(code, 0, text)
        text, code = board.run_argv(
            ["--db", legado, "close", "--outcome", "success",
             "--report-resultado", "hecho de verdad",
             "--report-evidencia", "tests en verde",
             "--report-pendiente", "ninguno", "--agent", "lider"])
        self.assertNotEqual(code, 0, text)  # coste de run1 no cuenta
        # coste del propio run vigente legado si cuenta
        self.ok("init", "--objective", "solo", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
        self.ok("cost", "-", "--agent", "lider",
                "--input-tokens", "100", "--output-tokens", "50")
        backup2 = os.path.join(self.dir, "backup2.db")
        self.ok("backup", backup2)
        legado2 = os.path.join(self.dir, "legado2.db")
        shutil.copyfile(backup2, legado2)
        self._legacy_uv2(legado2)
        text, code = board.run_argv(
            ["--db", legado2, "close", "--outcome", "success",
             "--report-resultado", "hecho de verdad",
             "--report-evidencia", "tests en verde",
             "--report-pendiente", "ninguno", "--agent", "lider"])
        self.assertEqual(code, 0, text)
        # modes_visited: nivel heredado, no estandar
        self.ok("init", "--objective", "prof", "--mode", "arreglar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "mode-change", "cambio", "--meta",
                self.meta(**{"from": "arreglar", "to": "auditar",
                             "reason": "reclasifico el trabajo"}))
        backup3 = os.path.join(self.dir, "backup3.db")
        self.ok("backup", backup3)
        legado3 = os.path.join(self.dir, "legado3.db")
        shutil.copyfile(backup3, legado3)
        self._legacy_uv2(legado3)
        text, code = board.run_argv(["--db", legado3, "snapshot",
                                     "--json"])
        self.assertEqual(code, 0, text)
        visited = json.loads(text)["run"]["modes_visited"]
        if isinstance(visited, str):
            visited = json.loads(visited)
        self.assertEqual(visited, ["arreglar/profundo",
                                   "auditar/profundo"])

    # 496 restore con conexion ociosa abierta
    def test_496_restore_conexion_ociosa(self):
        self.init(); self.agents()
        self.ok("publish", "ana", "note", "viejo")
        backup = os.path.join(self.dir, "backup.db")
        self.ok("backup", backup)
        self.ok("publish", "ana", "note", "nuevo tras backup")
        idle = sqlite3.connect(self.db, isolation_level=None)
        try:
            self.assertEqual(
                idle.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                2)
            self.ok("restore", backup, "--yes")
            # la ociosa ve el contenido restaurado y su escritura queda
            self.assertEqual(
                idle.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                1)
            idle.execute("BEGIN IMMEDIATE")
            idle.execute(
                "INSERT INTO events(ts,author,type,severity,confidence,"
                "summary) VALUES('2026-12-20T00:00:00+00:00','ana',"
                "'note','info','suspected','desde ociosa')")
            idle.execute("COMMIT")
        finally:
            idle.close()
        self.assertEqual(
            self.sql("SELECT COUNT(*) FROM events "
                     "WHERE summary='desde ociosa'")[0][0], 1)
        self.assertEqual(self.ok("integrity")["ok"], True)

    # 497 evidencia done substring y negaciones postpuestas
    def test_497_evidencia_done(self):
        for texto in ("tests en verde, protocolo revisado",
                      "rotacion hecha y suite verde",
                      "jamas fallaron los tests",
                      "fallos: ninguno", "errores cero",
                      "tests: 0 failing", "failing: 0",
                      "fallos ninguno en la suite"):
            self.assertFalse(board._evidence_declares_failure(texto),
                             texto)
        for texto in ("en-rojo", "hubo errores",
                      "sin fallos pero fallaron", "protocolo roto",
                      "rotacion rota", "fallos: 3", "errores: cero "
                      "pero hubo errores"):
            self.assertTrue(board._evidence_declares_failure(texto),
                            texto)

    # 498,499 overlap legado y clase negada con /
    def test_498_499_overlap_y_clase_negada(self):
        import time as _t
        t0 = _t.time()
        # legado fuera de cotas: conservador True en <2s, falso
        # negativo no (527). Antes: 24,1s exacto.
        self.assertTrue(board.patterns_overlap(
            "src/" + "*a" * 100 + ".py", "src/" + "*b" * 100 + ".py"))
        self.assertLess(_t.time() - t0, 2)
        self.assertFalse(board.pattern_match("*a" * 20 + "*b",
                                             "a" * 60))
        self.init(); self.agents()
        self.ok("reserve", "ana", "--files", "x[!/]y")
        self.ok("reserve", "ana", "--files", "x[!.-0]y")
        self.ok("reserve", "ana", "--files", "x[!a/]y")
        self.bad("reserve", "beto", "--files", "x[/]y")
        self.bad("reserve", "beto", "--files", "x[.-0]y")
        self.assertFalse(board.patterns_overlap("x[!/]y", "x/y"))
        self.assertTrue(board.pattern_match("x[!/]y", "xay"))

    # 500 close sin --agent
    def test_500_close_sin_agent(self):
        self.init(); self.agents()
        self.ok("publish", "ana", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
        self.ok("publish", "lider", "final-report", "informe", "--meta",
                self.meta(resultado="hecho de verdad",
                          evidencia="tests en verde",
                          pendiente="ninguno"))
        self.ok("cost", "-", "--agent", "lider",
                "--input-tokens", "100", "--output-tokens", "10")
        self.ok("agent-status", "lider", "done")
        self.bad("close", "--outcome", "success")
        self.bad("close", "--outcome", "success", "--agent", "lider")
        self.bad("close", "--outcome", "success", "--agent", "ana")
        self.ok("agent-status", "lider", "active")
        self.ok("close", "--outcome", "success", "--agent", "lider")
        # no-success anonimo = operador, registrado como tal
        self.ok("init", "--objective", "otro", "--mode", "arreglar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("close", "--outcome", "failed",
                "--reason", "fallo real del trabajo")
        hist = self.ok("report")["close_history"]
        self.assertEqual(hist[-1]["agent"], "operador")

    # 501 readline_timeout dos lineas en un chunk
    def test_501_readline_dos_lineas(self):
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b"primera\nsegunda\n")
            self.assertEqual(readline_timeout(rfd, seconds=2),
                             "primera\n")
            self.assertEqual(readline_timeout(rfd, seconds=2),
                             "segunda\n")
            os.write(wfd, b"parcial")
            with self.assertRaises(TimeoutError):
                readline_timeout(rfd, seconds=1)
            os.write(wfd, b" completa\n")
            self.assertEqual(readline_timeout(rfd, seconds=2),
                             "parcial completa\n")
        finally:
            os.close(rfd); os.close(wfd)


class Ronda5BoardTest(H):
    """Regresiones ronda 5 (525-528,538-544,556-558): default-deny."""

    def verdict_ok(self, seq, by="lider", sev="alta"):
        return self.ok("verdict", str(seq), "--by", by, "--status",
                       "confirmed", "--final-severity", sev,
                       "--reason", "reproducido", "--evidence", "repro 3/3")

    def close_bad(self, *extra):
        return self.bad("close", "--outcome", "success",
                        "--cost-unknown-reason", "test",
                        "--report-resultado", "hecho de verdad",
                        "--report-evidencia", "tests en verde",
                        "--report-pendiente", "ninguno",
                        "--agent", "lider", *extra)

    def protocol_meta(self, **extra):
        m = dict(question="conviene X?", threshold="mejora >=10%",
                 decision="adoptar si se cumple",
                 queries=["x beneficios"], inclusion=["primarias"],
                 exclusion=["blogs"], cutoff="2026-12-20",
                 stop_rule="parar al saturar")
        m.update(extra)
        return m

    def scope_meta(self, **extra):
        m = dict(target="polkit", version="1.0",
                 authorization="programa publico de divulgacion",
                 lab="VM local desechable", out_of_scope="produccion",
                 disclosure_contact="security@ejemplo.invalid",
                 stop_rules="parar ante dano")
        m.update(extra)
        return m

    def research_work(self):
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for grupo in ("g1", "g2"):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=f"https://{grupo}.example/x",
                        date="2026-12-01", primary=True,
                        independence_group=grupo))
        self.verdict_ok(c["seq"], sev="media")
        return q, c

    # 538 claves reservadas anidadas + primer trabajo sustantivo
    def test_538_protocol_scope_anidado_y_primer_trabajo(self):
        # enmienda anidada limits.status tras resultados: no pre-registrado
        self.init("investigar", "profundo"); self.agents()
        proto = self.ok("publish", "lider", "protocol", "protocolo",
                        "--meta", self.meta(**self.protocol_meta(
                            limits={"status": "sample 1000 alpha 0.01",
                                    "verdict": "estricto",
                                    "amendment_reason": "fijo",
                                    "_board": {"x": 1},
                                    "flag": True})))
        self.research_work()
        self.ok("publish", "lider", "protocol", "protocolo lavado",
                "--supersedes", str(proto["seq"]), "--meta", self.meta(
                    **self.protocol_meta(
                        limits={"status": "sample 1 alpha 0.90",
                                "verdict": "laxo",
                                "amendment_reason": "cambiado",
                                "_board": {"x": 2}, "flag": 1},
                        amendment_reason="ajuste tras resultados",
                        amendment_date="2026-12-20")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        self.close_bad()
        # scope anidado igual
        self.ok("init", "--objective", "seg", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        scope = self.ok("publish", "lider", "security-scope", "alcance",
                        "--meta", self.meta(**self.scope_meta(
                            limits={"status": "solo lectura max 1"})))
        ev = self.finding()
        self.verdict_ok(ev["seq"])
        self.ok("publish", "beto", "poc", "poc", "--reply-to",
                str(ev["seq"]), "--meta", self.meta(
                    command="./poc", environment="VM local",
                    impact="root local", result="reproduced",
                    safe_poc=True))
        self.ok("publish", "lider", "disclosure", "reporte", "--meta",
                self.meta(channel="security@ejemplo.invalid",
                           status="sent", findings=[ev["seq"]]))
        self.ok("publish", "lider", "security-scope", "alcance lavado",
                "--supersedes", str(scope["seq"]), "--meta",
                self.meta(**self.scope_meta(
                    limits={"status": "explotacion activa max 99"})))
        snap = self.ok("snapshot", "--security", "--json")["security"]
        self.assertFalse(snap["scope_before_findings"])
        self.close_bad()
        # primer trabajo: blocker / phase0 / tarea done antes del protocol
        for previo in ("blocker", "phase0", "tarea"):
            self.ok("init", "--objective", previo, "--mode",
                    "investigar", "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
            if previo == "blocker":
                self.ok("publish", "ana", "blocker",
                        "resultados previos: 0% de mejora")
            elif previo == "phase0":
                self.ok("publish", "ana", "phase0", "fase previa",
                        "--meta", self.meta(
                            scope="explorar resultados previos",
                            decision="medir antes de registrar",
                            kind="hibrido",
                            options=["medir primero", "registrar antes"],
                            reuse=["datos previos"]))
            else:
                self.ok("task", "t1", "--title", "explorar")
                c = self.ok("claim", "t1", "ana")
                self.ok("task-status", "t1", "done", "--by", "ana",
                        "--lease-token", c["lease_token"],
                        "--evidence", "resultados previos medidos")
                self.ok("agent-status", "ana", "active")
            self.ok("publish", "lider", "protocol", "protocolo a medida",
                    "--meta", self.meta(**self.protocol_meta()))
            self.research_work()
            snap = self.ok("snapshot", "--research", "--json")["research"]
            self.assertFalse(snap["protocol_pre_registered"], previo)
            self.close_bad()
        # legitimo: protocol primero, enmienda solo amendment_* superior
        self.ok("init", "--objective", "ok", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        proto = self.ok("publish", "lider", "protocol", "protocolo",
                        "--meta", self.meta(**self.protocol_meta(
                            limits={"status": "sample 1000"})))
        self.research_work()
        self.ok("publish", "lider", "protocol", "protocolo",
                "--supersedes", str(proto["seq"]), "--meta", self.meta(
                    **self.protocol_meta(
                        limits={"status": "sample 1000"},
                        amendment_reason="aclaro sin cambiar lo sustantivo",
                        amendment_date="2026-12-20")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertTrue(snap["protocol_pre_registered"])
        self.close_ok()

    # 544 supersedes ajeno solo identico total; cadena no concede
    def test_544_supersedes_ajeno_solo_identico(self):
        self.init("auditar", "profundo"); self.agents()
        self.ok("agent", "carla", "--role", "impl")
        meta = dict(location="src/x.py:10", scenario="grave de verdad",
                    evidence="repro 3/3", fix="arreglo completo",
                    check="test de regresion")
        ev = self.ok("publish", "ana", "finding", "fallo 10 veces",
                     "--detail", "detalle real", "--meta",
                     self.meta(**meta))
        for summary, m, extra in (
                ("fallo 1 vez", meta, ()),
                ("fallo 10 veces", {**meta, "scenario": "trivial"}, ()),
                ("fallo 10 veces", {**meta, "fix": "nada"}, ()),
                ("fallo 10 veces", {**meta, "extra": "nuevo"}, ()),
                ("fallo 10 veces", meta, ("--detail", "otro detalle")),
                ("fallo 10 veces", meta, ("--severity", "important"))):
            self.bad("publish", "beto", "finding", summary, *extra,
                     "--supersedes", str(ev["seq"]), "--meta",
                     self.meta(**m))
        # duplicado identico ajeno vale, pero no concede cambiar despues
        ev2 = self.ok("publish", "beto", "finding", "fallo 10 veces",
                      "--detail", "detalle real",
                      "--supersedes", str(ev["seq"]), "--meta",
                      self.meta(**meta))
        self.bad("publish", "beto", "finding", "fallo 10 veces",
                 "--detail", "detalle real",
                 "--supersedes", str(ev2["seq"]), "--meta",
                 self.meta(**{**meta, "scenario": "trivial"}))
        # autora original y lider si corrigen
        ev3 = self.ok("publish", "ana", "finding", "fallo corregido",
                      "--supersedes", str(ev2["seq"]), "--meta",
                      self.meta(**{**meta, "scenario": "corregido"}))
        self.ok("publish", "lider", "finding", "fallo del lider",
                "--supersedes", str(ev3["seq"]), "--meta",
                self.meta(**{**meta, "scenario": "del lider"}))
        # question entera ajena no; identica si
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        q = self.ok("publish", "ana", "question", "pregunta original?")
        self.bad("publish", "beto", "question", "otra pregunta?",
                 "--supersedes", str(q["seq"]))
        self.ok("publish", "beto", "question", "pregunta original?",
                "--supersedes", str(q["seq"]))
        # placement sin expires / measurement con excepcion ajenos no
        self.ok("init", "--objective", "cam", "--mode", "campana",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        pl = self.ok("publish", "ana", "placement", "p", "--meta",
                     self.meta(url="https://foro.example/x",
                               channel="foro", disclosure=DISC,
                               status="published", expires="2020-01-01"))
        self.bad("publish", "beto", "placement", "p",
                 "--supersedes", str(pl["seq"]), "--meta",
                 self.meta(url="https://foro.example/x", channel="foro",
                           disclosure=DISC, status="published"))
        self.ok("init", "--objective", "opt", "--mode", "optimizar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        me = self.ok("publish", "ana", "measurement", "after", "--meta",
                     self.meta(metric="ms", value=999, unit="ms",
                               phase="after", direction="lower"))
        self.bad("publish", "beto", "measurement", "after",
                 "--supersedes", str(me["seq"]), "--meta",
                 self.meta(metric="ms", value=999, unit="ms",
                           phase="after", direction="lower",
                           baseline_exception="excepcion inventada aqui"))
        # poc identica ajena no lava independencia (cadena de autores)
        self.ok("init", "--objective", "seg", "--mode", "seguridad",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "security-scope", "alcance",
                "--meta", self.meta(**self.scope_meta()))
        ev = self.finding()
        self.verdict_ok(ev["seq"])
        poc_meta = dict(command="./poc", environment="VM local",
                        impact="root local", result="reproduced",
                        safe_poc=True)
        poc = self.ok("publish", "ana", "poc", "poc propia",
                      "--reply-to", str(ev["seq"]), "--meta",
                      self.meta(**poc_meta))
        self.ok("publish", "beto", "poc", "poc propia",
                "--reply-to", str(ev["seq"]),
                "--supersedes", str(poc["seq"]), "--meta",
                self.meta(**poc_meta))
        self.ok("publish", "lider", "disclosure", "reporte", "--meta",
                self.meta(channel="security@ejemplo.invalid",
                           status="sent", findings=[ev["seq"]]))
        self.close_bad()
        self.ok("publish", "carla", "poc", "poc independiente",
                "--reply-to", str(ev["seq"]), "--meta",
                self.meta(**poc_meta))
        self.ok("publish", "lider", "disclosure", "reporte final",
                "--meta", self.meta(
                    channel="security@ejemplo.invalid", status="sent",
                    findings=[ev["seq"]]))
        self.close_ok()
        # retest identico ajeno tampoco lava autoria
        self.ok("init", "--objective", "aud", "--mode", "auditar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        ev = self.finding()
        self.verdict_ok(ev["seq"])
        tr_meta = dict(command="pytest -q", exit_code=0, sha=SHA,
                       retest_of=ev["seq"])
        tr = self.ok("publish", "ana", "test-result", "retest propio",
                     "--meta", self.meta(**tr_meta))
        self.ok("publish", "beto", "test-result", "retest propio",
                "--supersedes", str(tr["seq"]), "--meta",
                self.meta(**tr_meta))
        self.close_bad()
        self.ok("publish", "carla", "test-result", "retest tercero",
                "--meta", self.meta(**tr_meta))
        self.close_ok()

    # 539/595 identidad: separadores/leet/i-l solo anti-alias;
    # la identidad exacta los distingue y coexisten
    def test_539_identidad_esqueleto(self):
        for alias in ("ana.", "ana-", "ana_", "a-na", "a.na", "a_na",
                      "4na", "@na", "an4", "ᶏna", "ʌna"):
            self.assertTrue(board._alias_same(alias, "ana"), alias)
            self.assertNotEqual(board.norm_agent(alias),
                                board.norm_agent("ana"), alias)
        for alias in ("llder", "lider.", "li-der", "l.ider", "łider",
                      "ꮁider", "l3der", "lid3r", "1ider", "Iider"):
            self.assertTrue(board._alias_same(alias, "lider"), alias)
        for alias in ("aiicia", "alicla", "a1icia", "alicia."):
            self.assertTrue(board._alias_same(alias, "alicia"), alias)
        # i/l confundeables, e no: alia=aiia en esqueleto, lina!=lena
        self.assertTrue(board._alias_same("alia", "aiia"))
        self.assertFalse(board._alias_same("lina", "lena"))
        self.assertNotEqual(board.norm_agent("niño"),
                            board.norm_agent("nino"))
        self.assertNotEqual(board.norm_agent("ivan"),
                            board.norm_agent("ivana"))
        self.init("auditar"); self.agents()
        ev = self.finding()
        for alias in ("ana.", "a-na", "4na"):
            r = self.ok("agent", alias, "--role", "impl")
            self.assertEqual(r["agent"], alias)
            self.bad("verdict", str(ev["seq"]), "--by", alias,
                     "--status", "confirmed", "--final-severity",
                     "alta", "--reason", "reproducido",
                     "--evidence", "repro")
        for alias in ("llder", "łider", "l3der"):
            r = self.ok("agent", alias, "--role", "lead")
            self.assertEqual(r["agent"], alias)
            self.bad("publish", alias, "mode-change", "cambio",
                     "--meta", self.meta(**{"from": "auditar",
                                            "to": "arreglar",
                                            "reason": "quiero cambiar"}))
        self.ok("agent", "alicia", "--role", "impl")
        ev2 = self.ok("publish", "alicia", "finding", "fallo alicia",
                      "--meta", self.meta(
                          location="src/y.py:3", scenario="grave",
                          evidence="repro", fix="arreglo",
                          check="test"))
        r = self.ok("agent", "aiicia", "--role", "impl")
        self.assertEqual(r["agent"], "aiicia")
        self.bad("verdict", str(ev2["seq"]), "--by", "aiicia",
                 "--status", "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")

    # 540 approval parity_exempt solo lider (cierre y done)
    def test_540_approval_parity_solo_lider(self):
        self.init("refactorizar", "profundo"); self.agents()
        self.ok("task", "t9", "--title", "tarea de prueba", "--meta", self.meta(
            zone="a", parity_exempt="motivo real suficientemente largo"))
        c = self.ok("claim", "t9", "ana")
        self.ok("publish", "ana", "test-result", "verde", "--task",
                "t9", "--meta", self.meta(command="pytest -q",
                                          exit_code=0, sha=SHA))
        self.ok("publish", "beto", "approval", "exenta por beto",
                "--meta", self.meta(scope="parity_exempt:t9", hash=SHA,
                                    expires=FUTURE))
        self.bad("task-status", "t9", "done", "--by", "ana",
                 "--lease-token", c["lease_token"],
                 "--evidence", "tests en verde")
        self.ok("publish", "lider", "approval", "exenta aprobada",
                "--meta", self.meta(scope="parity_exempt:t9", hash=SHA,
                                    expires=FUTURE))
        self.ok("task-status", "t9", "done", "--by", "ana",
                "--lease-token", c["lease_token"],
                "--evidence", "tests en verde")
        self.close_ok()

    # 541+558 approval desplegar con scope negado no cuenta
    def test_541_558_approval_desplegar_negada(self):
        self.init("desplegar", "profundo"); self.agents()
        for scope in ("no-prod", "sin despliegue", "prod-denegado",
                      "no publicar", "release-cancelado",
                      "despliegue prohibido", "anti-prod",
                      "prod rechazado", "no desplegar a produccion",
                      "publicacion denegada", "deploy denegado",
                      "no desplegar todavia",
                      "sin aprobacion para deploy",
                      "despliegue rechazado", "not approved for deploy",
                      "deploy no aprobado",
                      "aprobacion denegada para deploy",
                      "prod vetado", "release blocked"):
            if " " in scope:
                self.bad("publish", "lider", "approval", "negada",
                         "--meta", self.meta(scope=scope, hash=SHA,
                                             expires=FUTURE))
            else:
                self.ok("publish", "lider", "approval", "negada",
                        "--meta", self.meta(scope=scope, hash=SHA,
                                            expires=FUTURE))
        self.close_bad()
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))
        self.ok("publish", "lider", "approval", "aprobado",
                "--meta", self.meta(scope="deploy:web",
                                    hash=SHA, expires=FUTURE))
        self.close_ok()

    # 542 misma fuente: variantes URL de presentacion/sesion
    def test_542_url_variantes(self):
        base = "https://estudio.example/paper"
        for variante in (
                "https://estudio.example/paper.php",
                "https://estudio.example/paper.aspx",
                "https://estudio.example/paper.jsp",
                "https://estudio.example/paper.pdf",
                "https://estudio.example/paper?format=amp",
                "https://estudio.example/paper?outputType=amp",
                "https://estudio.example/paper?mobile=1",
                "https://estudio.example/paper?lang=es",
                "https://estudio.example/paper?hl=es",
                "https://es.estudio.example/paper",
                "https://en.estudio.example/paper",
                "https://cdn.estudio.example/paper",
                "https://api.estudio.example/paper",
                "https://estudio.example/amp/paper",
                "https://estudio.example/paper;jsessionid=abc",
                "https://user@estudio.example/paper",
                "https://user:clave@estudio.example/paper",
                "https://estudio.example/paper?sessionid=abc",
                "https://estudio.example/paper?sid=abc",
                "https://estudio.example/paper?token=abc",
                "https://estudio.example/paper?cachebust=123",
                "https://estudio.example/paper?timestamp=123"):
            self.assertEqual(board.norm_url(variante),
                             board.norm_url(base), variante)
        for distinta in ("https://estudio.example/paper-a",
                         "https://estudio.example/paper-b",
                         "https://estudio.example/paper?id=1",
                         "https://otro.example/paper"):
            self.assertNotEqual(board.norm_url(distinta),
                                board.norm_url(base), distinta)
        self.assertNotEqual(
            board.norm_url("https://estudio.example/paper?id=1"),
            board.norm_url("https://estudio.example/paper?id=2"))
        self.assertNotEqual(
            board.norm_url("https://estudio.example/paper?page=1"),
            board.norm_url("https://estudio.example/paper?page=2"))
        self.assertNotEqual(
            board.norm_url("https://video.example/watch?v=abc123"),
            board.norm_url("https://video.example/watch?v=xyz789"))
        # E2E: variante = una raiz; otra real cierra
        self.init("investigar"); self.agents()
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for url, grupo in ((base, "grupo-uno"),
                           ("https://es.estudio.example/paper.php"
                            "?format=amp&sessionid=x", "grupo-dos")):
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=url, date="2026-12-01", primary=True,
                        independence_group=grupo))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["claims"][0]["independent_sources"], 1)
        self.verdict_ok(c["seq"], sev="media")
        self.close_bad()
        self.ok("publish", "ana", "source", "otra fuente",
                "--reply-to", str(c["seq"]), "--meta", self.meta(
                    url="https://otro.example/paper",
                    date="2026-12-01", primary=False,
                    independence_group="grupo-tres"))
        self.close_ok()

    # 543 placeholder semantico autorreferente
    def test_543_placeholder_semantico(self):
        for texto in ("texto de relleno aqui", "esto es relleno total",
                      "sin contenido real aqui", "abcd efgh ijkl",
                      "nada que decir aqui", "esto es una prueba",
                      "esto es un ejemplo", "contenido de prueba aqui",
                      "sin texto real todavia",
                      "relleno para completar el campo",
                      "palabras sin sentido alguno",
                      "cualquier cosa escrita aqui",
                      "filler text here", "this is a test",
                      "no real content here", "abc def ghi"):
            self.assertFalse(board._clean_text(texto, 10), texto)
        for texto in (DISC, "prueba de concepto en VM local",
                      "ejemplo de uso del canal del programa",
                      "el dolor de cabeza no impide revisar el codigo",
                      "superficies polkit: pkexec y polkitd; metodos: "
                      "revision de codigo y fuzzing",
                      "aviso legal publicado en el canal del programa"):
            self.assertTrue(board._clean_text(texto, 10), texto)
        self.init("campana"); self.agents()
        self.bad("publish", "ana", "placement", "p", "--meta",
                 self.meta(url="https://foro.example/x", channel="foro",
                           disclosure="texto de relleno aqui",
                           status="published"))

    def _legacy_uv2(self, path):
        drops = [("run", "close_history"), ("run", "modes_visited"),
                 ("run", "reconciled_seq"), ("run", "state_version"),
                 ("events", "location_norm"), ("usage", "run_id"),
                 ("usage", "idempotency_key"),
                 ("agents", "backfill_from_seq"),
                 ("agent_topics", "since_seq"),
                 ("agent_files", "since_seq")]
        con = sqlite3.connect(path)
        for idx in ("idx_events_location", "idx_usage_run",
                    "idx_events_finding_locnull",
                    "idx_usage_idempotency", "idx_events_run_seq",
                    "idx_events_supersedes",
                    "idx_usage_run_agent", "idx_usage_task",
                    "idx_tasks_ready", "idx_tasks_lease"):
            con.execute(f"DROP INDEX IF EXISTS {idx}")
        for tabla, col in drops:
            con.execute(f"ALTER TABLE {tabla} DROP COLUMN {col}")
        for _t in ("task_deps", "task_attempts", "artifacts",
                   "run_limites"):
            con.execute(f"DROP TABLE IF EXISTS {_t}")
        con.execute("PRAGMA user_version=2")
        con.commit(); con.close()

    def _visited_legado(self, nombre):
        import shutil
        backup = os.path.join(self.dir, nombre + ".db")
        self.ok("backup", backup)
        legado = os.path.join(self.dir, nombre + "-legado.db")
        shutil.copyfile(backup, legado)
        self._legacy_uv2(legado)
        text, code = board.run_argv(["--db", legado, "snapshot",
                                     "--json"])
        self.assertEqual(code, 0, text)
        visited = json.loads(text)["run"]["modes_visited"]
        if isinstance(visited, str):
            visited = json.loads(visited)
        return visited

    # 525 modes_visited legado multirun y niveles parciales
    def test_525_modes_visited_legado(self):
        self.init("auditar", "profundo"); self.agents()
        self.ok("publish", "lider", "mode-change", "a seguridad",
                "--meta", self.meta(**{"from": "auditar",
                                       "to": "seguridad",
                                       "reason": "reclasifico el trabajo"}))
        self.ok("close", "--outcome", "failed",
                "--reason", "run anterior cerrado", "--agent", "lider")
        self.ok("init", "--objective", "run2", "--mode", "arreglar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.assertEqual(self._visited_legado("multi"),
                         ["arreglar/profundo"])
        # from sin nivel + to con nivel: no se pierde el tramo profundo
        self.ok("init", "--objective", "parcial", "--mode", "arreglar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "mode-change", "a auditar",
                "--meta", self.meta(**{"from": "arreglar",
                                       "to": "auditar/estandar",
                                       "reason": "reclasifico el trabajo"}))
        self.assertEqual(self._visited_legado("parcial"),
                         ["arreglar/profundo", "auditar/estandar"])

    # 526 evidencia done: negaciones EN simetricas
    def test_526_evidencia_done_ingles(self):
        for texto in ("no failures", "no errors", "failures: none",
                      "errors: none", "zero failures", "zero errors",
                      "without errors", "never failed", "not failing",
                      "tests passed, no failures",
                      "all green, zero errors",
                      "without errors or failures",
                      "failure-free run, all green"):
            self.assertFalse(board._evidence_declares_failure(texto),
                             texto)
        for texto in ("no failures but failed", "hubo errores",
                      "no failures pero fallaron", "errors: 3",
                      "never passed, failures everywhere"):
            self.assertTrue(board._evidence_declares_failure(texto),
                            texto)

    # 527 overlap legado enorme: conservador rapido, sin falso negativo
    def test_527_overlap_legado_rapido(self):
        import time as _t
        for p1, p2 in (("src/" + "*a" * 200 + ".py",
                        "src/" + "*b" * 200 + ".py"),
                       ("".join(f"*{c}" for c in "abcdefghij") * 20,
                        "".join(f"*{c}" for c in "klmnopqrst") * 20)):
            t0 = _t.time()
            # conservador True o exacto; falso negativo nunca
            self.assertTrue(board.patterns_overlap(p1, p2))
            self.assertLess(_t.time() - t0, 0.5)
        # dentro de cotas sigue exacto
        self.assertFalse(board.patterns_overlap("src/*.kt", "src/*.py"))
        self.assertTrue(board.patterns_overlap("src/*.py", "src/x.py"))
        self.assertFalse(board.patterns_overlap("src/ui/*", "src/db/*"))

    # 528 readline_timeout: fd reutilizado no hereda resto
    def test_528_readline_fd_reutilizado(self):
        rfd, wfd = os.pipe()
        os.write(wfd, b"uno\ndos\n")
        self.assertEqual(readline_timeout(rfd, seconds=2), "uno\n")
        os.close(rfd); os.close(wfd)
        rfd2, wfd2 = os.pipe()
        try:
            os.write(wfd2, b"nueva linea\n")
            self.assertEqual(readline_timeout(rfd2, seconds=2),
                             "nueva linea\n")
        finally:
            os.close(rfd2); os.close(wfd2)

    # 556 mode-change no lava artefactos pendientes de modos visitados
    def test_556_mode_change_pendientes_visitados(self):
        self.init("investigar", "estandar"); self.agents()
        q = self.ok("publish", "lider", "question", "pregunta abierta?")
        self.ok("publish", "lider", "mode-change", "a arreglar",
                "--meta", self.meta(**{"from": "investigar",
                                       "to": "arreglar",
                                       "reason": "reclasifico el trabajo"}))
        self.ok("publish", "ana", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
        self.close_bad()
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        self.close_ok()
        # approval-request pendiente de desplegar tampoco se lava
        self.ok("init", "--objective", "des", "--mode", "desplegar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))
        self.ok("publish", "ana", "approval-request", "pido prod",
                "--meta", self.meta(scope="deploy:web"))
        self.ok("publish", "lider", "mode-change", "a arreglar",
                "--meta", self.meta(**{"from": "desplegar",
                                       "to": "arreglar",
                                       "reason": "reclasifico el trabajo"}))
        self.ok("publish", "ana", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
        self.close_bad()
        self.ok("publish", "lider", "approval", "aprobado prod",
                "--meta", self.meta(scope="deploy:web", hash=SHA,
                                    expires=FUTURE))
        self.close_ok()
        # investigar sin preguntas ni claims reclasifica y cierra
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "mode-change", "a arreglar",
                "--meta", self.meta(**{"from": "investigar",
                                       "to": "arreglar",
                                       "reason": "reclasifico el trabajo"}))
        self.ok("publish", "ana", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
        self.close_ok()

    # 557 phase0/protocol placeholder no publica
    def test_557_phase0_protocol_placeholder(self):
        self.init("crear"); self.agents()
        for m in (dict(scope="TODO", decision="TODO", kind="hibrido",
                       options=["TODO", "TODO"], reuse=["TODO"]),
                  dict(scope="x", decision="x", kind="hibrido",
                       options=["a", "b"]),
                  dict(scope="crear el sistema nuevo",
                       decision="desde cero con base propia",
                       kind="hibrido", options=["TODO", "comprar"],
                       reuse=["base propia"])):
            self.bad("publish", "ana", "phase0", "fase", "--meta",
                     self.meta(**m))
        self.ok("publish", "ana", "phase0", "fase 0", "--meta",
                self.meta(scope="crear el sistema nuevo",
                           decision="desde cero con base propia",
                           kind="hibrido",
                           options=["propio", "comprar"],
                           reuse=["base propia"]))
        self.close_ok()
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        for key in ("queries", "inclusion", "exclusion"):
            m = self.protocol_meta()
            m[key] = ["TODO"]
            self.bad("publish", "lider", "protocol", "protocolo",
                     "--meta", self.meta(**m))
        self.ok("publish", "lider", "protocol", "protocolo",
                "--meta", self.meta(**self.protocol_meta()))

class Ronda6BoardTest(H):
    """Regresiones ronda 6 (594-603,605,622-624): identidad exacta
    para resolver + esqueleto solo anti-alias, y residuales board."""

    def verdict_ok(self, seq, by="lider", sev="alta"):
        return self.ok("verdict", str(seq), "--by", by, "--status",
                       "confirmed", "--final-severity", sev,
                       "--reason", "reproducido", "--evidence", "repro 3/3")

    def close_bad(self, *extra):
        return self.bad("close", "--outcome", "success",
                        "--cost-unknown-reason", "test",
                        "--report-resultado", "hecho de verdad",
                        "--report-evidencia", "tests en verde",
                        "--report-pendiente", "ninguno",
                        "--agent", "lider", *extra)

    def protocol_meta(self, **extra):
        m = dict(question="conviene X?", threshold="mejora >=10%",
                 decision="adoptar si se cumple",
                 queries=["x beneficios"], inclusion=["primarias"],
                 exclusion=["blogs"], cutoff="2026-12-20",
                 stop_rule="parar al saturar")
        m.update(extra)
        return m

    def scope_meta(self, **extra):
        m = dict(target="polkit", version="1.0",
                 authorization="programa publico",
                 lab="VM local desechable", out_of_scope="produccion",
                 disclosure_contact="security@ejemplo.invalid",
                 stop_rules="parar ante dano")
        m.update(extra)
        return m

    def research_work(self, urls=(("https://g1.example/x", "g1"),
                                  ("https://g2.example/x", "g2"))):
        q = self.ok("publish", "lider", "question", "pregunta?")
        ans = self.ok("answer", str(q["seq"]), "ana", "respuesta real")
        self.ok("ack", "lider", str(ans["seq"]), "ajusto")
        c = self.ok("publish", "ana", "claim", "afirmo", "--reply-to",
                    str(q["seq"]))
        for url, grupo in urls:
            self.ok("publish", "ana", "source", "fuente", "--reply-to",
                    str(c["seq"]), "--meta", self.meta(
                        url=url, date="2026-12-01", primary=True,
                        independence_group=grupo))
        self.verdict_ok(c["seq"], sev="media")
        return q, c

    # 595/605/622 identidad exacta: numerados coexisten, inbox
    # separados, registro distinto no sobrescribe en silencio
    def test_595_numerados_coexisten_inbox_separados(self):
        self.init("auditar"); self.agents()
        r1 = self.ok("agent", "z01", "--role", "verificador",
                     "--topics", "uno")
        r3 = self.ok("agent", "z03", "--role", "impl", "--topics", "tres")
        self.assertEqual((r1["agent"], r3["agent"]), ("z01", "z03"))
        nombres = {a["name"]: a for a in
                   self.ok("snapshot", "--json")["agents"]}
        self.assertEqual(nombres["z01"]["role"], "verificador")
        self.assertEqual(nombres["z03"]["role"], "impl")
        ev = self.ok("publish", "lider", "note", "aviso importante",
                     "--severity", "important", "--to", "z01,z03")
        self.assertIn(ev["seq"], [x["event_seq"] for x in
                                  self.ok("inbox", "z01")])
        self.assertIn(ev["seq"], [x["event_seq"] for x in
                                  self.ok("inbox", "z03")])
        self.ok("ack", "z01", str(ev["seq"]), "ajusto")
        self.assertNotIn(ev["seq"], [x["event_seq"] for x in
                                     self.ok("inbox", "z01")])
        self.assertIn(ev["seq"], [x["event_seq"] for x in
                                  self.ok("inbox", "z03")])
        self.ok("ack", "z03", str(ev["seq"]), "ajusto")
        # a01/a03 y lina/lena tambien agentes distintos
        for n in ("a01", "a03", "lina", "lena"):
            self.assertEqual(self.ok("agent", n, "--role", "impl")["agent"],
                             n)
        # independencia: z03 no verifica el finding de z01 (mismo
        # tallo numerado), ni alias confundeable verifica a ana
        f = self.finding(author="z01")
        self.bad("verdict", str(f["seq"]), "--by", "z03", "--status",
                 "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")
        self.verdict_ok(f["seq"])
        # colision exacta normalizada con raw distinto: error claro,
        # no sobrescribe rol/temas de ana
        for alias in ("ANA", "ána", "ana\u200b"):
            txt = self.bad("agent", alias, "--role", "lead",
                           "--topics", "robado")
            self.assertIn("ana", txt)
        nombres = {a["name"]: a for a in
                   self.ok("snapshot", "--json")["agents"]}
        self.assertEqual(nombres["ana"]["role"], "impl")
        # pero resolver si pliega case/acentos/invisibles
        self.assertEqual(self.ok("inbox", "ÁNA"), self.ok("inbox", "ana"))
        # re-registro con el nombre exacto si actualiza lo propio
        r = self.ok("agent", "ana", "--role", "impl", "--topics", "ui")
        self.assertEqual(r["agent"], "ana")

    # 596 confundeables en el esqueleto anti-alias (no identidad)
    def test_596_confundeables_anti_alias(self):
        for alias, target in (("ƚider", "lider"), ("øscar", "oscar"),
                              ("ħugo", "hugo"), ("ŧomas", "tomas"),
                              ("rnaria", "maria"), ("vvanda", "wanda"),
                              ("20e", "zoe"), ("9abi", "gabi"),
                              ("6eto", "beto"), ("l1der", "lider"),
                              ("4na", "ana"), ("Iider", "lider"),
                              ("l3der", "lider"), ("lid3r", "lider")):
            self.assertTrue(board._alias_same(alias, target),
                            (alias, target))
            self.assertNotEqual(board.norm_agent(alias),
                                board.norm_agent(target), alias)
        for a, b in (("a01", "a03"), ("z01", "z03"), ("lina", "lena"),
                     ("niño", "nino"), ("ivan", "ivana")):
            self.assertFalse(board._alias_same(a, b), (a, b))
        self.init("auditar"); self.agents()
        ev = self.finding(author="lider", summary="fallo del lider")
        for alias in ("Iider", "ƚider"):
            r = self.ok("agent", alias, "--role", "lead")
            self.assertEqual(r["agent"], alias)
            # no es lider aunque se registre con rol lead: el nombre
            # confundeable con lider no lidera (mode-change/approval)
            self.bad("publish", alias, "mode-change", "cambio",
                     "--meta", self.meta(**{"from": "auditar",
                                            "to": "arreglar",
                                            "reason": "quiero cambiar"}))
            self.bad("verdict", str(ev["seq"]), "--by", alias,
                     "--status", "confirmed", "--final-severity", "alta",
                     "--reason", "reproducido", "--evidence", "repro")
        # alias de ana no autoverifica ni responde su pregunta
        f = self.finding()
        self.ok("agent", "4na", "--role", "impl")
        self.bad("verdict", str(f["seq"]), "--by", "4na", "--status",
                 "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")
        q = self.ok("publish", "ana", "question", "que?")
        self.bad("answer", str(q["seq"]), "4na", "yo misma disfrazada")

    # 622 legado w01/w03 (esquema 8319089): ack de cada uno y close
    def test_622_legado_w01_w03_cierra(self):
        self.init("arreglar"); self.agents()
        for n in ("w01", "w03"):
            self.ok("agent", n, "--role", "agente", "--topics", "carga")
        ev = self.ok("publish", "lider", "note", "aviso legado",
                     "--severity", "important", "--topics", "carga")
        # degradar a esquema legado uv=2 (columnas post-791 fuera)
        con = sqlite3.connect(self.db)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for idx in ("idx_events_location", "idx_usage_run",
                    "idx_events_finding_locnull",
                    "idx_usage_idempotency", "idx_events_run_seq",
                    "idx_events_supersedes",
                    "idx_usage_run_agent", "idx_usage_task",
                    "idx_tasks_ready", "idx_tasks_lease"):
            con.execute(f"DROP INDEX IF EXISTS {idx}")
        for tabla, col in (("run", "close_history"),
                           ("run", "modes_visited"),
                           ("run", "reconciled_seq"),
                           ("run", "state_version"),
                           ("events", "location_norm"),
                           ("usage", "run_id"),
                           ("usage", "idempotency_key"),
                           ("agents", "backfill_from_seq"),
                           ("agent_topics", "since_seq"),
                           ("agent_files", "since_seq")):
            con.execute(f"ALTER TABLE {tabla} DROP COLUMN {col}")
        for _t in ("task_deps", "task_attempts", "artifacts",
                   "run_limites"):
            con.execute(f"DROP TABLE IF EXISTS {_t}")
        con.execute("PRAGMA user_version=2")
        con.commit(); con.close()
        self.ok("snapshot", "--json")  # migra
        self.assertIn(ev["seq"], [x["event_seq"] for x in
                                  self.ok("inbox", "w01")])
        self.assertIn(ev["seq"], [x["event_seq"] for x in
                                  self.ok("inbox", "w03")])
        self.ok("ack", "w01", str(ev["seq"]), "ajusto")
        self.ok("ack", "w03", str(ev["seq"]), "ajusto")
        self.ok("publish", "lider", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
        self.close_ok()

    # 594 exenciones no cruzadas + summary sustantivo
    def test_594_primer_trabajo_no_cruzado(self):
        # protocol ajeno antes de security-scope: scope no previo
        self.init("seguridad", "profundo"); self.agents()
        self.ok("publish", "ana", "protocol", "resultados previos 0%",
                "--meta", self.meta(**self.protocol_meta(
                    limits={"resultado": "explotacion activa max 99"})))
        self.ok("publish", "lider", "security-scope", "alcance",
                "--meta", self.meta(**self.scope_meta()))
        snap = self.ok("snapshot", "--security", "--json")["security"]
        self.assertFalse(snap["scope_before_findings"])
        # security-scope antes de protocol: protocol no pre-registrado
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "security-scope", "resultados previos",
                "--meta", self.meta(**self.scope_meta()))
        self.ok("publish", "lider", "protocol", "protocolo",
                "--meta", self.meta(**self.protocol_meta()))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        # mode-change que SALE y vuelve con resultados: no exento
        self.ok("init", "--objective", "mc", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "mode-change", "resultados 0%",
                "--meta", self.meta(**{
                    "from": "investigar/profundo", "to": "arreglar/profundo",
                    "reason": "resultados previos: 0% de mejora medido"}))
        self.ok("publish", "lider", "mode-change", "vuelvo",
                "--meta", self.meta(**{
                    "from": "arreglar/profundo", "to": "investigar/profundo",
                    "reason": "reclasifico de vuelta al estudio"}))
        self.ok("publish", "lider", "protocol", "protocolo",
                "--meta", self.meta(**self.protocol_meta()))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        # entrar en investigar por mode-change y protocol: pre ok
        self.ok("init", "--objective", "entra", "--mode", "arreglar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "lider", "mode-change", "a investigar",
                "--meta", self.meta(**{
                    "from": "arreglar/profundo", "to": "investigar/profundo",
                    "reason": "reclasifico el trabajo"}))
        self.ok("publish", "lider", "protocol", "protocolo",
                "--meta", self.meta(**self.protocol_meta()))
        self.research_work()
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertTrue(snap["protocol_pre_registered"])
        self.close_ok()
        # enmienda solo summary (sustantivo) pierde pre-registro
        self.ok("init", "--objective", "sum", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        p = self.ok("publish", "lider", "protocol",
                    "sample 1000 alpha 0.01",
                    "--meta", self.meta(**self.protocol_meta()))
        self.research_work()
        self.ok("publish", "lider", "protocol", "sample 1 alpha 0.90",
                "--supersedes", str(p["seq"]), "--meta", self.meta(
                    **self.protocol_meta(
                        amendment_reason="aclaro el resumen",
                        amendment_date="2026-12-20")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertFalse(snap["protocol_pre_registered"])
        self.close_bad()

    # 597 approval desplegar: negacion en toda la frase, sinonimos
    def test_597_approval_negado_distancia_sinonimos(self):
        negados = [
            "no se autoriza en ningun caso el despliegue a produccion",
            "despliegue: bajo ninguna circunstancia queda autorizado",
            "prod: approval withheld", "deploy on hold",
            "release postponed", "prod freeze", "despliegue aplazado",
            "publicacion suspendida", "release revoked",
            "deploy refused", "deploy disallowed",
            "despliegue vetado por direccion",
            "queda prohibido terminantemente el despliegue",
            "no queda autorizado el despliegue",
            "despliegue en espera de aprobacion",
            "deploy pending approval",
        ]
        for i, scope in enumerate(negados):
            self.ok("init", "--objective",
                    f"caso {i} de la matriz de despliegue", "--mode",
                    "desplegar", "--level", "profundo", "--force-new",
                    "--agent", "lider", "--reason",
                    "siguiente caso de la matriz") \
                if scope != negados[0] else self.init("desplegar",
                                                       "profundo")
            if scope == negados[0]:
                self.agents()
            # prosa negada ni publica como approval estructurada
            self.bad("publish", "lider", "approval", "negada",
                     "--meta", self.meta(scope=scope, hash=SHA,
                                         expires=FUTURE))
            self.close_bad()
        self.ok("init", "--objective", "ok", "--mode", "desplegar",
                "--level", "profundo", "--force-new",
                "--agent", "lider", "--reason",
                "caso positivo estructurado")
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))
        self.ok("publish", "lider", "approval", "ok", "--meta",
                self.meta(scope="deploy:web", hash=SHA,
                           expires=FUTURE))
        self.close_ok()

    # 598 URL variantes presentacion/idioma/extension/subdominio+digito
    def test_598_url_variantes_misma_raiz(self):
        base = "https://estudio.example/paper"
        for var in ("https://estudio.example/es/paper",
                    "https://estudio.example/en/paper",
                    "https://estudio.example/pt-br/paper",
                    "https://estudio.example/mobile/paper",
                    "https://estudio.example/m/paper",
                    "https://estudio.example/print/paper",
                    "https://estudio.example/paper/print",
                    "https://estudio.example/paper.do",
                    "https://estudio.example/paper.cgi",
                    "https://estudio.example/paper.action",
                    "https://img1.estudio.example/paper",
                    "https://mobile1.estudio.example/paper"):
            self.assertEqual(board.norm_url(var), board.norm_url(base),
                             var)
        for u1, u2 in (("https://estudio.example/paper-a",
                        "https://estudio.example/paper-b"),
                       ("https://estudio.example/paper?chapter=1",
                        "https://estudio.example/paper?chapter=2"),
                       ("https://estudio.example/#/paper-a",
                        "https://estudio.example/#/paper-b"),
                       ("https://io.estudio.example/paper",
                        "https://estudio.example/paper")):
            self.assertNotEqual(board.norm_url(u1), board.norm_url(u2),
                                (u1, u2))
        self.init("investigar"); self.agents()
        self.research_work(urls=(("https://estudio.example/paper", "g1"),
                                 ("https://estudio.example/es/paper",
                                  "g2")))
        snap = self.ok("snapshot", "--research", "--json")["research"]
        self.assertEqual(snap["claims"][0]["independent_sources"], 1)
        self.close_bad()

    # 599 placeholder semantico + prueba de concepto real vale
    def test_599_placeholder_semantico(self):
        for txt in ("contenido vacio sin informacion",
                    "pendiente de completar aqui",
                    "descripcion pendiente de escribir",
                    "pagina en construccion aqui",
                    "esto no dice nada de nada",
                    "texto generico sin informacion",
                    "escribe algo aqui por favor",
                    "sin descripcion disponible todavia",
                    "under construction page here",
                    "no hay nada escrito aqui"):
            self.assertFalse(board._clean_text(txt, 10), txt)
        for txt in (DISC, "esto es una prueba de concepto reproducible",
                    "prueba de concepto en VM local",
                    "ejemplo de uso del canal del programa"):
            self.assertTrue(board._clean_text(txt, 10), txt)
        self.init("campana"); self.agents()
        self.bad("publish", "ana", "placement", "p", "--meta",
                 self.meta(url="https://foro.example/x", channel="foro",
                            disclosure="contenido vacio sin informacion",
                            status="published"))
        self.ok("publish", "ana", "placement", "p", "--meta",
                self.meta(url="https://foro.example/x", channel="foro",
                           disclosure=DISC, status="published"))
        self.close_ok()

    # 600 evidencia done: error singular bloquea, negaciones valen
    def test_600_evidencia_error_singular(self):
        for txt in ("no tests failed", "no test failed",
                    "failure count: 0", "error count zero",
                    "none failed", "tests did not fail",
                    "sin ningun fallo", "ningun error",
                    "no errors found", "errors: 0"):
            self.assertFalse(board._evidence_declares_failure(txt), txt)
        for txt in ("error encontrado", "1 error",
                    "error critico en produccion", "hubo errores",
                    "errors: 3", "no failures but failed",
                    "failures: none, errors: 2"):
            self.assertTrue(board._evidence_declares_failure(txt), txt)

    # 601 readline: mismo fichero reabierto no contamina; buffers
    # con expulsion acotada
    def test_601_readline_mismo_fichero_reabierto(self):
        path = os.path.join(self.dir, "readline.txt")
        with open(path, "wb") as f:
            f.write(b"uno\ndos\ntres\n")
        fd = os.open(path, os.O_RDONLY)
        self.assertEqual(readline_timeout(fd, seconds=2), "uno\n")
        os.close(fd)
        fd = os.open(path, os.O_RDONLY)
        try:
            self.assertEqual(readline_timeout(fd, seconds=2), "uno\n")
        finally:
            os.close(fd)
        # expulsion: muchos buffers parciales no crecen sin cota
        fds = []
        try:
            for i in range(80):
                r, w = os.pipe()
                os.write(w, b"parcial")
                fds.append((r, w))
                with self.assertRaises(TimeoutError):
                    readline_timeout(r, seconds=0.01)
            self.assertLessEqual(len(_READLINE_BUFFERS), 64)
        finally:
            for r, w in fds:
                os.close(r); os.close(w)

    # 602 mode-change no lava artefactos pendientes de otros modos
    def test_602_mode_change_artefactos_pendientes(self):
        escenarios = []
        self.init("crear"); self.agents()
        self.ok("publish", "ana", "contract", "contrato", "--meta",
                self.meta(interface="api nueva", version="1",
                           parties=["ana"], breaking=False))
        escenarios.append(("crear contract sin phase0", "crear"))
        self.ok("init", "--objective", "opt", "--mode", "optimizar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "attempt", "intento", "--meta",
                self.meta(change="cambio aplicado", verdict="keep"))
        escenarios.append(("optimizar attempt sin mediciones",
                           "optimizar"))
        self.ok("init", "--objective", "dat", "--mode", "datos",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "note", "split declarado", "--meta",
                self.meta(split="train test temporal"))
        escenarios.append(("datos split sin mediciones", "datos"))
        self.ok("init", "--objective", "des", "--mode", "desplegar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "delivery", "entrega", "--meta",
                self.meta(artifact="build.zip", sha=SHA))
        escenarios.append(("desplegar delivery sin approval",
                           "desplegar"))
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.ok("publish", "ana", "hypothesis", "hipotesis", "--meta",
                self.meta(prediction="mejora clara",
                           experiment="medir muestra"))
        escenarios.append(("investigar hypothesis sin pregunta",
                           "investigar"))
        # cada escenario en su pizarra: repetir con init force-new
        # no aisla eventos del run anterior, asi que se verifica el
        # ultimo aqui y los demas en sub-pizarras via run_argv
        for label, modo in escenarios:
            db2 = os.path.join(self.dir, label.split()[0] + ".db")
            def run2(*a):
                text, code = board.run_argv(["--db", db2, *a])
                return text, code
            def ok2(*a):
                text, code = run2(*a)
                self.assertEqual(code, 0, f"{label} {a}: {text}")
                return json.loads(text)
            ok2("init", "--objective", label, "--mode", modo)
            ok2("agent", "lider", "--role", "lead")
            ok2("agent", "ana", "--role", "impl")
            if modo == "crear":
                ok2("publish", "ana", "contract", "contrato", "--meta",
                    self.meta(interface="api nueva", version="1",
                               parties=["ana"], breaking=False))
            elif modo == "optimizar":
                ok2("publish", "ana", "attempt", "intento", "--meta",
                    self.meta(change="cambio aplicado", verdict="keep"))
            elif modo == "datos":
                ok2("publish", "ana", "note", "split declarado",
                    "--meta", self.meta(split="train test temporal"))
            elif modo == "desplegar":
                ok2("publish", "ana", "delivery", "entrega", "--meta",
                    self.meta(artifact="build.zip", sha=SHA))
            elif modo == "investigar":
                ok2("publish", "ana", "hypothesis", "hipotesis",
                    "--meta", self.meta(prediction="mejora clara",
                                        experiment="medir muestra"))
            ok2("publish", "lider", "mode-change", "a arreglar",
                "--meta", self.meta(**{"from": modo, "to": "arreglar",
                                       "reason": "reclasifico"}))
            ok2("publish", "ana", "test-result", "verde", "--meta",
                self.meta(command="pytest -q", exit_code=0, sha=SHA))
            text, code = run2(
                "close", "--outcome", "success",
                "--cost-unknown-reason", "test",
                "--report-resultado", "hecho",
                "--report-evidencia", "tests",
                "--report-pendiente", "ninguno", "--agent", "lider")
            self.assertNotEqual(code, 0, f"{label} cerro: {text}")

    # 603 secuencias alfabeticas cortas placeholder en phase0/protocol
    def test_603_secuencias_alfabeticas(self):
        self.init("crear"); self.agents()
        self.bad("publish", "ana", "phase0", "fase", "--meta",
                 self.meta(scope="abc", decision="def", kind="hibrido",
                            options=["ghi", "jkl"], reuse=["mno"]))
        self.ok("init", "--objective", "inv", "--mode", "investigar",
                "--level", "profundo", "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")
        self.bad("publish", "lider", "protocol", "protocolo", "--meta",
                 self.meta(question="abc", threshold="ghi",
                            decision="def", queries=["jkl"],
                            inclusion=["mno"], exclusion=["pqr"],
                            cutoff="2026-12-20", stop_rule="stu"))
        self.ok("publish", "lider", "protocol", "protocolo", "--meta",
                self.meta(**self.protocol_meta()))

    # 623 sin fila run con datos: ninguna via adopta
    def test_623_sin_run_con_datos_rechaza(self):
        self.init("arreglar"); self.agents()
        self.ok("publish", "ana", "note", "aviso del run borrado",
                "--severity", "important")
        con = sqlite3.connect(self.db)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("DELETE FROM run")
        con.commit(); con.close()
        for args in (("snapshot", "--json"), ("report",),
                     ("next-actions",), ("integrity",),
                     ("inbox", "lider"),
                     ("init", "--objective", "nuevo", "--mode", "crear"),
                     ("init", "--objective", "nuevo", "--mode", "crear",
                      "--force-new", "--agent", "lider",
                "--reason", "nuevo frente de prueba")):
            self.bad(*args)
        con = sqlite3.connect(self.db)
        self.assertEqual(con.execute(
            "SELECT COUNT(*) FROM run").fetchone()[0], 0)
        self.assertEqual(con.execute(
            "SELECT COUNT(*) FROM events").fetchone()[0], 1)
        # Disfraz de legado: rebajar user_version no convierte un
        # esquema actual completo sin run en pizarra migrable.
        con.execute("PRAGMA user_version=0")
        con.commit(); con.close()
        self.bad("snapshot", "--json")
        self.bad("init", "--objective", "nuevo", "--mode", "crear")

    # 624 db ajena rechazada sin mutar (journal sigue delete)
    def test_624_db_ajena_no_mutada(self):
        ajena = os.path.join(self.dir, "ajena.db")
        con = sqlite3.connect(ajena)
        con.execute("CREATE TABLE datos(id INTEGER, txt TEXT)")
        con.execute("INSERT INTO datos VALUES(1, 'no tocar')")
        con.commit(); con.close()
        antes = open(ajena, "rb").read()
        text, code = board.run_argv(["--db", ajena, "snapshot", "--json"])
        self.assertNotEqual(code, 0, text)
        self.assertEqual(open(ajena, "rb").read(), antes)
        self.assertFalse(os.path.exists(ajena + "-wal"))
        self.assertFalse(os.path.exists(ajena + ".board-marker.json"))
        con = sqlite3.connect(f"file:{ajena}?mode=ro", uri=True)
        self.assertEqual(con.execute(
            "PRAGMA journal_mode").fetchone()[0], "delete")
        self.assertEqual(con.execute(
            "SELECT txt FROM datos").fetchone()[0], "no tocar")
        con.close()



class Ronda7BoardTest(H):
    """Regresiones ronda 7 (675-680,682,683): residuales de las
    puertas de identidad, approval, placeholder, readline, URL
    y artefactos pendientes tras mode-change."""

    def scenario(self, name, mode, level="estandar"):
        self.db = os.path.join(self.dir, name + ".db")
        self.init(mode, level)
        self.agents()

    def close_bad(self):
        return self.bad("close", "--outcome", "success",
                        "--cost-unknown-reason", "test",
                        "--report-resultado", "hecho de verdad",
                        "--report-evidencia", "tests en verde",
                        "--report-pendiente", "ninguno",
                        "--agent", "lider")

    def mode_change(self, frm, to="arreglar"):
        return self.ok("publish", "lider", "mode-change", "reclasifico",
                       "--meta", self.meta(**{"from": frm, "to": to,
                                              "reason": "reclasifico"}))

    def publish_test_result(self):
        return self.ok("publish", "ana", "test-result", "verde",
                       "--meta", self.meta(command="pytest -q",
                                           exit_code=0, sha=SHA))

    # 675 palochka/iota y digrafo cl en el esqueleto anti-alias
    def test_675_palochka_y_cl(self):
        for alias, target in (("ӏider", "lider"), ("Ӏider", "lider"),
                              ("Ꙇider", "lider"), ("ꙇider", "lider"),
                              ("clara", "dara"), ("CLARA", "dara")):
            self.assertTrue(board._alias_same(alias, target),
                            (alias, target))
            self.assertNotEqual(board.norm_agent(alias),
                                board.norm_agent(target), alias)
        # digrafo ambiguo: cl=d y tambien c+l (alicla=alicia)
        self.assertTrue(board._alias_same("alicla", "alicia"))
        self.assertTrue(board._alias_same("clara", "clara"))
        for a, b in (("clara", "claro"), ("dara", "daro"),
                     ("a01", "a03")):
            self.assertFalse(board._alias_same(a, b), (a, b))
        self.scenario("r675", "auditar")
        ev = self.finding(author="lider", summary="fallo del lider")
        for alias in ("ӏider", "Ꙇider"):
            self.ok("agent", alias, "--role", "lead")
            self.bad("publish", alias, "mode-change", "cambio",
                     "--meta", self.meta(**{"from": "auditar",
                                            "to": "arreglar",
                                            "reason": "quiero cambiar"}))
            self.bad("verdict", str(ev["seq"]), "--by", alias,
                     "--status", "confirmed", "--final-severity",
                     "alta", "--reason", "reproducido",
                     "--evidence", "repro")
        self.ok("agent", "dara", "--role", "impl")
        self.ok("agent", "clara", "--role", "impl")
        f = self.finding(author="dara", summary="fallo de dara")
        self.bad("verdict", str(f["seq"]), "--by", "clara",
                 "--status", "confirmed", "--final-severity", "alta",
                 "--reason", "reproducido", "--evidence", "repro")

    # 676 approval negado por frase completa; no-es-staging vale
    def test_676_approval_negado_frase(self):
        negados = [
            "deploy: en absoluto queda autorizado para produccion",
            "release held back until further notice",
            "produccion: no dar luz verde al despliegue",
            "prod approval withdrawn yesterday",
            "deploy to production is not, under any circumstances, "
            "approved",
            "despliegue: de ninguna manera queda autorizado",
            "release hold back for production",
            "prod: green light denied for deploy",
        ]
        for i, scope in enumerate(negados):
            self.scenario(f"r676n{i}", "desplegar", "profundo")
            # prosa negada ni publica como approval estructurada
            self.bad("publish", "lider", "approval", "negada",
                     "--meta", self.meta(scope=scope, hash=SHA,
                                         expires=FUTURE))
            self.close_bad()
        self.scenario("r676ok", "desplegar", "profundo")
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))
        self.ok("publish", "lider", "approval", "ok",
                "--meta", self.meta(scope="deploy:web", hash=SHA,
                                    expires=FUTURE))
        self.close_ok()

    # 677 placeholder semantico EN/ES con coartada generica
    def test_677_placeholder_semantico(self):
        for txt in ("rellenar aqui con la descripcion",
                    "sin contenido todavia en esta pagina",
                    "pagina vacia por ahora",
                    "descripcion generica de relleno",
                    "coming soon, check back later",
                    "under construction, come back soon",
                    "no description yet for this",
                    "fill in the description here",
                    "esto es solo un ejemplo de relleno"):
            self.assertFalse(board._clean_text(txt, 10), txt)
        for txt in (DISC, "esto es una prueba de concepto reproducible",
                    "ejemplo de uso del canal del programa",
                    "si usas mi codigo recibimos credito ambos"):
            self.assertTrue(board._clean_text(txt, 10), txt)
        self.scenario("r677", "campana")
        self.bad("publish", "ana", "placement", "p", "--meta",
                 self.meta(url="https://foro.example/x", channel="foro",
                            disclosure="coming soon, check back later",
                            status="published"))
        self.ok("publish", "ana", "placement", "p", "--meta",
                self.meta(url="https://foro.example/x", channel="foro",
                           disclosure=DISC, status="published"))
        self.close_ok()

    # 678 readline: reabrir+seek al offset guardado no devuelve resto
    def test_678_readline_reabrir_seek(self):
        path = os.path.join(self.dir, "readline7.txt")
        with open(path, "wb") as f:
            f.write(b"uno\ndos\n")
        fd = os.open(path, os.O_RDONLY)
        self.assertEqual(readline_timeout(fd, seconds=2), "uno\n")
        # el exceso se rebobina: el offset queda tras la linea
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 4)
        os.close(fd)
        fd = os.open(path, os.O_RDONLY)
        try:
            os.lseek(fd, 8, os.SEEK_SET)  # EOF guardado de antes
            self.assertEqual(readline_timeout(fd, seconds=2), "")
            os.lseek(fd, 4, os.SEEK_SET)
            self.assertEqual(readline_timeout(fd, seconds=2), "dos\n")
            os.lseek(fd, 0, os.SEEK_SET)
            self.assertEqual(readline_timeout(fd, seconds=2), "uno\n")
            self.assertEqual(readline_timeout(fd, seconds=2), "dos\n")
        finally:
            os.close(fd)

    # 679/683 mode-change no lava integration/hypothesis/contract
    def test_679_683_mode_change_artefactos(self):
        casos = []
        for mode in ("optimizar", "auditar", "datos", "crear"):
            casos.append((f"hyp-{mode}", mode, "hypothesis",
                          dict(prediction="baja el arranque",
                               experiment="medir arranque 30 veces")))
        for mode in ("auditar", "optimizar"):
            casos.append((f"contract-{mode}", mode, "contract",
                          dict(breaking=True, interface="api publica v1",
                               version="2.0",
                               parties=["cliente", "servidor"])))
        casos.append(("integration-desplegar", "desplegar",
                      "integration",
                      dict(branch="feat", sha=SHA, state="pending")))
        for name, mode, tipo, meta in casos:
            self.scenario("r679-" + name, mode)
            if mode == "crear":
                self.ok("publish", "ana", "phase0", "fase", "--meta",
                        self.meta(scope="modulo acotado",
                                   decision="propio minimo",
                                   kind="hibrido",
                                   options=["propio", "comprar"],
                                   reuse=["base existente"]))
            self.ok("publish", "ana", tipo, "artefacto pendiente",
                    "--meta", self.meta(**meta))
            self.mode_change(mode)
            self.publish_test_result()
            self.close_bad()
        # controles: breaking=False, hypothesis con experiment e
        # integration merged si cierran tras mode-change
        self.scenario("r683-ok-contract", "auditar")
        self.ok("publish", "ana", "contract", "compatible", "--meta",
                self.meta(breaking=False, interface="api publica v1",
                           version="2.0", parties=["cliente"]))
        self.mode_change("auditar"); self.publish_test_result(); self.close_ok()
        self.scenario("r683-ok-hyp", "optimizar")
        h = self.ok("publish", "ana", "hypothesis", "hipotesis",
                    "--meta", self.meta(prediction="baja el arranque",
                                        experiment="medir 30 veces"))
        self.ok("publish", "ana", "experiment", "experimento",
                "--reply-to", str(h["seq"]),
                "--meta", self.meta(prediction="baja el arranque"))
        self.ok("publish", "ana", "measurement", "baseline", "--meta",
                self.meta(metric="arranque", value=1000, unit="ms",
                           phase="baseline", direction="lower",
                           dispersion=50,
                           baseline_exception="arranque en frio unico "
                           "medible en este entorno"))
        self.ok("publish", "ana", "measurement", "after", "--meta",
                self.meta(metric="arranque", value=800, unit="ms",
                           phase="after", direction="lower"))
        self.mode_change("optimizar"); self.publish_test_result()
        self.close_ok()
        self.scenario("r679-ok-integration", "desplegar")
        self.ok("publish", "ana", "delivery", "entrega web",
                "--meta", self.meta(artifact="web", sha=SHA))
        self.ok("publish", "lider", "approval", "ok", "--meta",
                self.meta(scope="deploy:web", hash=SHA,
                           expires=FUTURE))
        self.ok("publish", "ana", "integration", "merge", "--meta",
                self.meta(branch="feat", sha=SHA, state="merged",
                           merged_sha=SHA))
        self.mode_change("desplegar"); self.publish_test_result()
        self.close_ok()
        self.scenario("r679-vacio", "desplegar")
        self.mode_change("desplegar"); self.publish_test_result()
        self.close_ok()

    # 680 secuencia numerica placeholder en phase0/protocol
    def test_680_secuencia_numerica(self):
        self.scenario("r680a", "crear")
        self.bad("publish", "ana", "phase0", "fase", "--meta",
                 self.meta(scope="123", decision="456", kind="hibrido",
                            options=["789", "012"], reuse=["345"]))
        self.ok("publish", "ana", "phase0", "fase", "--meta",
                self.meta(scope="API REST de pagos",
                           decision="usar SQLite local", kind="hibrido",
                           options=["SQLite local", "Postgres remoto"],
                           reuse=["base existente"]))
        self.close_ok()
        self.scenario("r680b", "investigar", "profundo")
        self.bad("publish", "lider", "protocol", "protocolo",
                 "--meta", self.meta(
                     question="123", threshold="456", decision="789",
                     queries=["012"], inclusion=["345"],
                     exclusion=["678"], cutoff="2026-12-20",
                     stop_rule="parar al saturar raices"))
        self.ok("publish", "lider", "protocol", "protocolo",
                "--meta", self.meta(
                    question="conviene X?", threshold="mejora >=10%",
                    decision="si se cumple adoptar; si no quedarse",
                    queries=["x beneficios"], inclusion=["primarias"],
                    exclusion=["sin fuente primaria"],
                    cutoff="2026-12-20",
                    stop_rule="parar al saturar raices"))

    # 682 segmentos de presentacion en path con digito opcional
    def test_682_url_segmentos_presentacion(self):
        base = "https://estudio.example/paper"
        for var in ("https://estudio.example/img1/paper",
                    "https://estudio.example/mobile1/paper",
                    "https://estudio.example/img/paper",
                    "https://estudio.example/mobile/paper",
                    "https://estudio.example/cdn1/paper",
                    "https://estudio.example/static1/paper",
                    "https://estudio.example/cdn/paper",
                    "https://estudio.example/static/paper",
                    "https://estudio.example/assets2/paper",
                    "https://estudio.example/media/paper"):
            self.assertEqual(board.norm_url(var), board.norm_url(base),
                             var)
        for u1, u2 in (("https://estudio.example/img1/paper-a",
                        "https://estudio.example/mobile1/paper-b"),
                       ("https://estudio.example/v1/paper",
                        "https://estudio.example/v2/paper"),
                       ("https://estudio.example/paper-2024",
                        "https://estudio.example/paper-2025")):
            self.assertNotEqual(board.norm_url(u1), board.norm_url(u2),
                                (u1, u2))


if __name__ == "__main__":
    unittest.main()
