"""Fase g03 (F1): limites contables duros con reserva atomica
y datos v4 aditiva sin estados nuevos.

Sin USD/tokens ficticios: los topes imponibles son
agentes-intento (con follow-ups), concurrencia, rondas,
minutos pared y bytes de arranque total/por agente, con
defecto seguro por nivel y ampliacion solo con approval
registrada. Integracion con el bloque `limites` Capy2 ya
existente (mismo bloque, legado todo-o-nada intacto).
"""
import glob
import hashlib
import json
import multiprocessing
import os
import shutil
import sqlite3
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "scripts"))
sys.path.insert(0, os.path.dirname(__file__))
import board
import enjambre
import harness


def _carrera_worker(db_path, desde, n, cola):
    ok = limite = otros = 0
    for i in range(desde, desde + n):
        text, code = board.run_argv(
            ["--db", db_path, "claim", f"t{i}", f"a{i}",
             "--bytes-arranque", "100"])
        if code == 0:
            ok += 1
        elif "limites.max_concurrencia" in text:
            limite += 1
        else:
            otros += 1
    cola.put((ok, limite, otros))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = harness.tempdir(self, prefix="g03-")
        self.db = os.path.join(self.dir, "board.db")

    def B(self, *args, ok=True):
        text, code = board.run_argv(["--db", self.db, *args])
        if ok:
            self.assertEqual(code, 0, f"{args}: {text}")
            return json.loads(text)
        self.assertNotEqual(code, 0, f"{args}: {text}")
        return text

    def init(self, limites=None, level="estandar"):
        args = ["init", "--objective", "objetivo real g03",
                "--mode", "arreglar", "--level", level]
        if limites is not None:
            args.append("--limites=" + json.dumps(limites))
        out = self.B(*args)
        self.B("agent", "lider", "--role", "lider")
        for n in ("a", "b", "c"):
            self.B("agent", n, "--role", "agente")
        return out

    def task(self, tid, depends=None):
        args = ["task", tid, "--title", f"tarea {tid} real"]
        if depends:
            args.append("--depends=" + depends)
        return self.B(*args)

    def sql(self, q, params=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(q, params).fetchall()
            con.commit()
            return rows
        finally:
            con.close()


class LimitesTest(Base):
    def test_defecto_seguro_por_nivel_activo(self):
        out = self.init()
        lim = out["limites"]
        self.assertTrue(lim["activo"])
        self.assertEqual(lim["origen"], "defecto")
        self.assertEqual(lim, {**lim, **board.limites_defecto(
            "estandar")})
        self.assertEqual(self.B("limites")["limites"], lim)
        self.assertEqual(self.B("report")["limites"], lim)
        # Expres: defecto mas estrecho.
        db2 = os.path.join(self.dir, "expres.db")
        text, code = board.run_argv(
            ["--db", db2, "init", "--objective", "objetivo expres",
             "--mode", "arreglar", "--level", "expres"])
        self.assertEqual(code, 0, text)
        lim2 = json.loads(text)["limites"]
        self.assertLess(lim2["max_agentes_intento"],
                        lim["max_agentes_intento"])
        self.assertLess(lim2["max_concurrencia"],
                        lim["max_concurrencia"])

    def test_concurrencia_e_intentos_con_follow_up(self):
        self.init({"max_concurrencia": 1,
                   "max_agentes_intento": 2})
        self.task("t1"); self.task("t2"); self.task("t3")
        c1 = self.B("claim", "t1", "a", "--bytes-arranque", "100")
        self.assertTrue(c1["intento_id"])
        err = self.B("claim", "t2", "b", ok=False)
        self.assertIn("limites.max_concurrencia=1", err)
        self.B("task-status", "t1", "failed", "--by", "a",
               "--evidence", "frente fallido, se reintenta",
               "--lease-token", c1["lease_token"])
        # Follow-up del mismo agente: cuenta como intento nuevo.
        self.B("claim", "t2", "a", "--follow-up")
        uso = self.B("limites")["limites"]["uso"]
        self.assertEqual(uso["intentos"], 2)
        self.assertEqual(uso["vivos"], 1)
        err = self.B("claim", "t3", "b", ok=False)
        self.assertIn("limites.max_agentes_intento=2", err)
        self.sql("UPDATE task_attempts SET ended_at=reserved_at")
        self.sql("UPDATE tasks SET status='pending',owner=NULL,"
                 "lease_token=NULL WHERE id='t2'")
        err = self.B("claim", "t3", "b", ok=False)
        self.assertIn("limites.max_agentes_intento=2", err)

    def test_reserva_token_un_uso_sin_doble_conteo(self):
        self.init({"max_concurrencia": 1,
                   "max_agentes_intento": 5})
        self.task("t1"); self.task("t2")
        r = self.B("reserva-intento", "a", "--task", "t1",
                   "--bytes-arranque", "500", "--by", "lider")
        self.assertEqual(
            self.B("limites")["limites"]["uso"]["vivos"], 1)
        # La reserva ya ocupa la concurrencia.
        self.assertIn("max_concurrencia",
                      self.B("claim", "t2", "b", ok=False))
        # Token ajeno / tarea distinta no casa.
        self.assertIn("no casa", self.B(
            "claim", "t1", "b", "--reserva-token",
            r["reserva_token"], ok=False))
        c = self.B("claim", "t1", "a", "--reserva-token",
                   r["reserva_token"])
        self.assertEqual(c["intento_id"], r["intento_id"])
        uso = self.B("limites")["limites"]["uso"]
        self.assertEqual(uso["intentos"], 1)  # sin doble conteo
        self.assertEqual(uso["bytes_arranque_total_declarado"], 500)
        # Segundo uso del token: rechazado.
        self.assertIn("ya consumido", self.B(
            "claim", "t2", "a", "--reserva-token",
            r["reserva_token"], ok=False))

    def test_rondas_y_bytes(self):
        self.init({"max_rondas": 2,
                   "max_bytes_arranque_agente": 1000,
                   "max_bytes_arranque_total": 1500,
                   "max_agentes_intento": 10,
                   "max_concurrencia": 10})
        self.task("t1"); self.task("t2"); self.task("t3")
        self.assertIn("max_bytes_arranque_agente", self.B(
            "claim", "t1", "a", "--bytes-arranque", "1001",
            ok=False))
        self.B("claim", "t1", "a", "--bytes-arranque", "1000",
               "--ronda", "2")
        self.assertEqual(
            self.B("limites")["limites"]["ronda_actual"], 2)
        self.assertIn("max_rondas", self.B(
            "claim", "t2", "b", "--ronda", "3", ok=False))
        self.assertIn("max_bytes_arranque_total", self.B(
            "claim", "t2", "b", "--bytes-arranque", "501",
            ok=False))
        self.B("claim", "t2", "b", "--bytes-arranque", "500")

    def test_minutos_pared_agente_y_run(self):
        self.init({"max_minutos_pared_agente": 60,
                   "max_minutos_pared_run": 120})
        self.task("t1"); self.task("t2")
        c = self.B("claim", "t1", "a")
        self.assertTrue(c["deadline_intento"])
        pasado = (datetime.now(timezone.utc)
                  - timedelta(minutes=1)).isoformat()
        self.sql("UPDATE task_attempts SET deadline_at=?",
                 (pasado,))
        hb = self.B("heartbeat", "a", "--token", c["lease_token"])
        self.assertEqual(hb["leases_renewed"], 0)
        self.assertIn("t1", hb["expired_tasks"])
        self.assertIn("max_minutos_pared_agente", self.B(
            "claim", "t1", "a", "--lease-token", c["lease_token"],
            ok=False))
        # Run pasado su deadline: no nacen intentos nuevos.
        viejo = (datetime.now(timezone.utc)
                 - timedelta(minutes=121)).isoformat()
        self.sql("UPDATE run SET created_at=?", (viejo,))
        self.assertIn("max_minutos_pared_run",
                      self.B("claim", "t2", "b", ok=False))

    def test_ampliar_solo_con_approval_registrada(self):
        self.init({"max_concurrencia": 1})
        self.task("t1"); self.task("t2")
        self.B("claim", "t1", "a")
        self.assertIn("max_concurrencia",
                      self.B("claim", "t2", "b", ok=False))
        self.assertIn("sin approval registrada", self.B(
            "limites-ampliar", "max_concurrencia", "2",
            "--by", "lider", ok=False))
        exp = (datetime.now(timezone.utc)
               + timedelta(days=1)).isoformat()
        meta = {"scope": "limites:max_concurrencia:2",
                "hash": "a1b2c3d4e5f6", "expires": exp}
        # Approval de no-lider no vale.
        self.assertIn("solo lider", self.B(
            "publish", "a", "approval", "ampliar concurrencia",
            "--meta", json.dumps(meta), ok=False))
        self.B("publish", "lider", "approval",
               "ampliar concurrencia a dos",
               "--meta", json.dumps(meta))
        out = self.B("limites-ampliar", "max_concurrencia", "2",
                     "--by", "lider")
        self.assertEqual(out["antes"], 1)
        self.assertEqual(out["despues"], 2)
        self.assertEqual(
            out["limites"]["ampliaciones"][0]["approval_seq"],
            out["approval_seq"])
        self.B("claim", "t2", "b")
        # La misma approval no se reutiliza para seguir subiendo.
        self.assertIn("sin approval registrada", self.B(
            "limites-ampliar", "max_concurrencia", "3",
            "--by", "lider", ok=False))

    def test_carrera_dos_coordinadores_100_claims_tope10(self):
        self.init({"max_concurrencia": 10,
                   "max_agentes_intento": 1000,
                   "max_bytes_arranque_total": 10000000})
        con = sqlite3.connect(self.db)
        run_id = con.execute(
            "SELECT run_id FROM run").fetchone()[0]
        ahora = board.now()
        con.executemany(
            "INSERT INTO agents(name,role,status,created_at)"
            " VALUES(?,'agente','active',?)",
            [(f"a{i}", ahora) for i in range(100)])
        con.executemany(
            "INSERT INTO tasks(id,title,status,created_at,run_id)"
            " VALUES(?,?,'pending',?,?)",
            [(f"t{i}", f"tarea {i} real", ahora, run_id)
             for i in range(100)])
        con.commit(); con.close()
        ctx = multiprocessing.get_context("fork")
        cola = ctx.Queue()
        procs = [ctx.Process(target=_carrera_worker,
                             args=(self.db, desde, 50, cola))
                 for desde in (0, 50)]
        for p in procs:
            p.start()
        resultados = [cola.get(timeout=120) for _ in procs]
        for p in procs:
            p.join(timeout=120)
            self.assertEqual(p.exitcode, 0)
        ok = sum(r[0] for r in resultados)
        limite = sum(r[1] for r in resultados)
        otros = sum(r[2] for r in resultados)
        self.assertEqual((ok, limite, otros), (10, 90, 0),
                         resultados)
        uso = self.B("limites")["limites"]["uso"]
        self.assertEqual(uso["vivos"], 10)
        self.assertEqual(uso["intentos"], 10)


class DatosV4Test(Base):
    def test_deps_ready_artifacts_indices_sin_estados_nuevos(self):
        self.init()
        self.task("t1"); self.task("t2", depends="t1")
        self.task("t3")
        self.assertEqual(
            self.sql("SELECT task_id,depends_on FROM task_deps"),
            [("t2", "t1")])
        ready = [r["task"] for r in self.B("ready")["ready"]]
        self.assertEqual(sorted(ready), ["t1", "t3"])
        self.assertEqual(board.TASK_STATUSES,
                         {"pending", "running", "blocked",
                          "review", "done", "failed"})
        ruta = os.path.join(self.dir, "informe.md")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write("evidencia real\n")
        art = self.B("artifact", "--path", ruta, "--task", "t1",
                     "--agent", "a", "--kind", "informe")
        self.assertEqual(
            art["sha256"],
            hashlib.sha256(b"evidencia real\n").hexdigest())
        self.assertIn("--sha256", self.B(
            "artifact", "--path", ruta, "--sha256", "zz",
            ok=False))
        indices = {r[0] for r in self.sql(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertTrue(
            {"idx_tasks_ready", "idx_tasks_lease",
             "idx_usage_run_agent", "idx_usage_task",
             "idx_task_deps_dep", "idx_attempts_run_vivo",
             "idx_artifacts_task", "idx_artifacts_sha"}
            <= indices, indices)
        self.assertEqual(
            self.sql("PRAGMA user_version")[0][0], 5)
        self.assertTrue(self.B("integrity")["ok"])

    def test_migracion_v3_backup_previo_y_compatible(self):
        self.init()
        self.task("t1"); self.task("t2", depends="t1")
        self.B("claim", "t1", "a")
        # Degradar a copia v3 genuina: sin tablas/indices v4.
        copia = os.path.join(self.dir, "vieja.db")
        shutil.copyfile(self.db, copia)
        con = sqlite3.connect(copia)
        for idx in ("idx_tasks_ready", "idx_tasks_lease",
                    "idx_usage_run_agent", "idx_usage_task"):
            con.execute(f"DROP INDEX IF EXISTS {idx}")
        for tabla in ("task_deps", "task_attempts", "artifacts",
                      "run_limites"):
            con.execute(f"DROP TABLE {tabla}")
        con.execute("PRAGMA user_version=3")
        con.commit(); con.close()
        for suf in ("-wal", "-shm", ".board-marker.json"):
            if os.path.exists(copia + suf):
                os.unlink(copia + suf)
        # Integrity en solo lectura: migrable, sin tocar ni
        # crear backup.
        text, code = board.run_argv(["--db", copia, "integrity"])
        self.assertEqual(code, 0, text)
        integ = json.loads(text)
        self.assertTrue(integ["ok"] and integ["migrable"])
        self.assertEqual(glob.glob(copia + ".bak-v3-*"), [])
        # Apertura RW migra con backup previo obligatorio.
        text, code = board.run_argv(
            ["--db", copia, "snapshot", "--json"])
        self.assertEqual(code, 0, text)
        backups = glob.glob(copia + ".bak-v3-*")
        self.assertEqual(len(backups), 1)
        self.assertEqual(
            oct(os.stat(backups[0]).st_mode)[-3:], "600")
        con = sqlite3.connect(backups[0])
        self.assertEqual(
            con.execute("PRAGMA user_version").fetchone()[0], 3)
        con.close()
        con = sqlite3.connect(copia)
        self.assertEqual(
            con.execute("PRAGMA user_version").fetchone()[0], 5)
        self.assertEqual(
            con.execute("SELECT task_id,depends_on"
                        " FROM task_deps").fetchall(),
            [("t2", "t1")])
        # Intento legado de la tarea viva, sin historia inventada.
        self.assertEqual(
            con.execute("SELECT task_id,agent,kind"
                        " FROM task_attempts").fetchall(),
            [("t1", "a", "legado")])
        con.close()
        # Limites legados inactivos: el run viejo no se estrangula
        # al abrir; activarlos exige approval de ampliacion.
        text, code = board.run_argv(["--db", copia, "limites"])
        lim = json.loads(text)["limites"]
        self.assertFalse(lim["activo"])
        text, code = board.run_argv(
            ["--db", copia, "claim", "t2", "b"])
        self.assertNotEqual(code, 0)  # deps sin done, no limites
        self.assertIn("dependencias", text)


class EnjambreLimitesTest(Base):
    def plan(self):
        from test_fix4_f05 import plan
        return plan()

    def test_solo_contable_sin_usd_y_legado_intacto(self):
        p = self.plan()
        for t in p["tasks"]:
            t.pop("coste_estimado_usd"); t.pop("tiempo_estimado_s")
        p["limites"] = {"max_concurrencia": 1,
                        "max_agentes_intento": 5}
        self.assertEqual(enjambre.validate(p), [])
        # Legado parcial sigue rechazado (Capy2 todo-o-nada).
        p["limites"] = {"max_agentes": 2}
        self.assertTrue(any("todo-o-nada" in e
                            for e in enjambre.validate(p)))
        p["limites"] = {"max_concurrencia": 10,
                        "max_agentes_intento": 5}
        self.assertTrue(any("max_concurrencia" in e
                            for e in enjambre.validate(p)))
        # Una sola lista de campos contables board/enjambre.
        self.assertEqual(set(board.LIMITES_CAMPOS),
                         enjambre.CLAVES_LIMITES_CONTABLES)

    def test_presupuesto_bytes_mismo_tope(self):
        p = self.plan()
        p["presupuesto_bytes"] = 90000
        p["limites"]["max_bytes_arranque_agente"] = 80000
        self.assertTrue(any("una sola fuente" in e
                            for e in enjambre.validate(p)))
        p["limites"]["max_bytes_arranque_agente"] = 90000
        self.assertEqual(enjambre.validate(p), [])
        self.assertEqual(
            enjambre.limites_contables(p)
            ["max_bytes_arranque_agente"], 90000)

    def test_launch_registra_limites_y_brief_arranque(self):
        p = self.plan()
        p["limites"].update({"max_concurrencia": 1,
                             "max_agentes_intento": 4})
        m = enjambre.launch(p, self.db,
                            os.path.join(self.dir, "briefs"))
        self.assertEqual(m["limites"], p["limites"])
        self.assertEqual(m["limites_contables"]
                         ["max_concurrencia"], 1)
        lim = self.B("limites")["limites"]
        self.assertTrue(lim["activo"])
        self.assertEqual(lim["origen"], "plan")
        self.assertEqual(lim["max_concurrencia"], 1)
        with open(m["briefs"]["a"], encoding="utf-8") as fh:
            brief = fh.read()
        self.assertIn("LIMITES (reserva atomica", brief)
        self.assertIn(
            f"ARRANQUE_BYTES={m['arranque_bytes']['a']:08d}",
            brief)
        # El agente reclama con su arranque real: cabe en el tope.
        token = None
        for linea in brief.splitlines():
            if "ENJAMBRE_AGENT_TOKEN=" in linea:
                token = linea.split(
                    "ENJAMBRE_AGENT_TOKEN=")[1].split()[0]
        text, code = board.run_argv(
            ["--db", self.db, "claim", "t1", "a",
             "--bytes-arranque", str(m["arranque_bytes"]["a"])],
            cred_env={"ENJAMBRE_AGENT_TOKEN": token})
        self.assertEqual(code, 0, text)


if __name__ == "__main__":
    unittest.main()
