#!/usr/bin/env python3
"""fix4-f04: coste/claim 784-786 + reclamo atomico Capy3.

784 lease perdido: dueno autenticado rota, lider recupera con
--recover-lease, piggyback sin identidad probada no prolonga,
heartbeat con token de agente renueva. 785 advisory coste veraz
y sin duplicar en verify con declared. 786 publish no hereda
tarea con lease caducado. Capy3: >=20 procesos CLI reales
reclamando la misma tarea a la vez: exactamente uno gana.
"""
import importlib.util, json, os, sqlite3, subprocess, sys, time
import unittest
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
spec = importlib.util.spec_from_file_location(
    "board_f04", os.path.join(os.path.dirname(__file__), "..",
                              "scripts", "board.py"))
board = importlib.util.module_from_spec(spec); spec.loader.exec_module(board)
import enjambre
sys.path.insert(0, os.path.dirname(__file__))
import harness

BOARD = os.path.join(os.path.dirname(__file__), "..", "scripts", "board.py")
VIEJO = "2026-01-01T00:00:00.000+00:00"


def corto():
    return (datetime.now(timezone.utc)
            + timedelta(minutes=1)).isoformat(timespec="milliseconds")


class Base(unittest.TestCase):
    def setUp(self):
        for k in list(os.environ):
            if k.startswith("ENJAMBRE_"):
                os.environ.pop(k)
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "x", "--mode", "auditar")
        self.lider = self.ok("agent", "lider", "--role", "lider",
                             "--mint-token")["agent_token"]
        self.ana = self.ok("agent", "ana", "--role", "impl",
                           "--mint-token")["agent_token"]
        self.beto = self.ok("agent", "beto", "--role", "impl",
                            "--mint-token")["agent_token"]

    def run_cmd(self, *a):
        return board.run_argv(["--db", self.db, *a])

    def ok(self, *a):
        text, code = self.run_cmd(*a)
        self.assertEqual(code, 0, text)
        return json.loads(text)

    def bad(self, *a):
        text, code = self.run_cmd(*a)
        self.assertNotEqual(code, 0, text)
        return text

    def sql(self, q, args=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(q, args).fetchall()
            con.commit()
            return rows
        finally:
            con.close()

    def claim(self, task, agent, token):
        self.ok("task", task, "--title", f"tarea {task}")
        return self.ok("claim", task, agent, "--agent-token", token)


class LeasePerdido784(Base):
    def test_dueno_autenticado_rota_lease_perdido(self):
        c = self.claim("t1", "ana", self.ana)
        # sin lease_token pero con token de agente: rota, no bloquea
        r = self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        self.assertTrue(r["lease_recovered"])
        self.assertNotEqual(r["lease_token"], c["lease_token"])
        # el viejo queda invalidado (fencing), el nuevo vale
        self.bad("heartbeat", "ana", "--task", "t1",
                 "--token", c["lease_token"],
                 "--agent-token", self.ana)
        hb = self.ok("heartbeat", "ana", "--task", "t1",
                     "--token", r["lease_token"],
                     "--agent-token", self.ana)
        self.assertTrue(hb["ok"])
        # con el lease vigente sigue el re-claim clasico sin rotar
        r2 = self.ok("claim", "t1", "ana",
                     "--lease-token", r["lease_token"],
                     "--agent-token", self.ana)
        self.assertEqual(r2["lease_token"], r["lease_token"])
        self.assertNotIn("lease_recovered", r2)

    def test_nombre_solo_no_rota_ni_roba(self):
        self.ok("agent", "legado", "--role", "impl")  # sin hash
        self.ok("task", "t1", "--title", "uno")
        self.ok("claim", "t1", "legado")
        # dueno por nombre en pizarra con tokens: no rota (z45)
        txt = self.bad("claim", "t1", "legado")
        self.assertIn("legado", txt)
        self.assertIn("--recover-lease", txt)
        # otro agente tampoco roba el lease vivo
        txt = self.bad("claim", "t1", "beto",
                       "--agent-token", self.beto)
        self.assertIn("ya reclamada por legado", txt)

    def test_lider_recupera_con_recover_lease_explicito(self):
        c = self.claim("t1", "ana", self.ana)
        # sin --by, con by no lider y con by-token malo: no
        self.bad("claim", "t1", "beto", "--recover-lease")
        self.bad("claim", "t1", "beto", "--by", "ana",
                 "--by-token", self.ana, "--recover-lease")
        self.bad("claim", "t1", "beto", "--by", "lider",
                 "--by-token", "malo", "--recover-lease")
        # lider autenticado transfiere sin necesitar token de beto
        r = self.ok("claim", "t1", "beto", "--by", "lider",
                    "--by-token", self.lider, "--recover-lease")
        self.assertTrue(r["lease_recovered"])
        self.assertEqual(r["previous_owner"], "ana")
        self.assertEqual(r["recovered_by"], "lider")
        self.assertNotEqual(r["lease_token"], c["lease_token"])
        # lease viejo de ana ya no sirve para cerrar
        self.bad("task-status", "t1", "done", "--by", "beto",
                 "--lease-token", c["lease_token"],
                 "--agent-token", self.beto,
                 "--evidence", "informe listo")
        self.ok("task-status", "t1", "done", "--by", "beto",
                "--lease-token", r["lease_token"],
                "--agent-token", self.beto,
                "--evidence", "informe listo",
                "--cost-unknown-reason", "runtime sin usage")

    def test_heartbeat_con_token_agente_renueva_sin_lease(self):
        self.claim("t1", "ana", self.ana)
        lease_corto = corto()
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (lease_corto,))
        hb = self.ok("heartbeat", "ana", "--agent-token", self.ana)
        self.assertTrue(hb["ok"])
        self.assertEqual(hb["leases_renewed"], 1)
        lease = self.sql("SELECT lease_expires_at FROM tasks"
                         " WHERE id='t1'")[0][0]
        self.assertGreater(lease, lease_corto)
        # caducado no resucita ni autenticado: ok false declarado
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (VIEJO,))
        hb = self.ok("heartbeat", "ana", "--agent-token", self.ana)
        self.assertFalse(hb["ok"])
        self.assertEqual(hb["expired_tasks"], ["t1"])

    def test_piggyback_sin_identidad_no_prolonga_y_ack_all_si(self):
        self.ok("agent", "legado", "--role", "impl")  # sin hash
        self.ok("task", "t1", "--title", "uno")
        self.ok("claim", "t1", "legado")
        lease_corto = corto()
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (lease_corto,))
        self.ok("publish", "legado", "note", "avance por nombre")
        lease = self.sql("SELECT lease_expires_at FROM tasks"
                         " WHERE id='t1'")[0][0]
        self.assertEqual(lease, lease_corto)
        # ack-all de agente autenticado si renueva (572 completo)
        self.claim("t2", "ana", self.ana)
        self.ok("publish", "lider", "note", "importante para ana",
                "--severity", "important", "--to", "ana",
                "--agent-token", self.lider)
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t2'",
                 (lease_corto,))
        self.ok("ack-all", "ana", "ajusto", "--include-important",
                "--agent-token", self.ana)
        lease = self.sql("SELECT lease_expires_at FROM tasks"
                         " WHERE id='t2'")[0][0]
        self.assertGreater(lease, lease_corto)


class Coste785(Base):
    def _done(self, task, agent, token, reason=None):
        c = self.claim(task, agent, token)
        args = ["task-status", task, "done", "--by", agent,
                "--lease-token", c["lease_token"],
                "--agent-token", token, "--evidence", "informe listo"]
        if reason:
            args += ["--cost-unknown-reason", reason]
        return self.ok(*args)

    def test_declared_no_duplica_advisory_en_verify(self):
        self._done("t1", "ana", self.ana,
                   reason="runtime no entrega usage")
        self._done("t2", "lider", self.lider,
                   reason="runtime no entrega usage")
        # todo declarado: next-actions no emite el advisory
        acts = [a["action"]
                for a in self.ok("next-actions")["actions"]]
        self.assertNotIn("coste-cobertura-parcial", acts)
        self.ok("agent-status", "lider", "active",
                "--agent-token", self.lider)
        self.ok("close", "--outcome", "success", "--agent", "lider",
                "--agent-token", self.lider,
                "--report-resultado", "hecho",
                "--report-evidencia", "tests",
                "--report-pendiente", "ninguno",
                "--report-coverage", "zonas revisadas a fondo",
                "--input-tokens", "1")
        v = enjambre.verify(self.db)
        coste = [a for a in v["advisories"]
                 if a["action"] == "coste-cobertura-parcial"]
        self.assertEqual(len(coste), 1, v["advisories"])
        acts = [a["action"]
                for a in self.ok("next-actions")["actions"]]
        self.assertNotIn("coste-cobertura-parcial", acts)

    def test_sin_coste_ni_motivo_detail_veraz(self):
        self._done("t1", "ana", self.ana)
        self._done("t2", "beto", self.beto,
                   reason="runtime no entrega usage")
        adv = [a for a in self.ok("next-actions")["actions"]
               if a["action"] == "coste-cobertura-parcial"]
        self.assertEqual(len(adv), 1)
        self.assertEqual(adv[0]["tasks_without_cost_or_reason"], 1)
        self.assertEqual(adv[0]["tasks_cost_unknown_declared"], 1)
        self.assertIn("1 tarea(s) done sin coste ni motivo",
                      adv[0]["detail"])
        self.assertIn("declaradas desconocidas: 1", adv[0]["detail"])


class Herencia786(Base):
    def test_publish_no_hereda_lease_caducado(self):
        self.ok("task", "t1", "--title", "uno", "--files", "src/a.py")
        self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (VIEJO,))
        ev = self.ok("publish", "ana", "note", "avance tras caducar",
                     "--agent-token", self.ana)
        self.assertIsNone(ev["task_id"])
        self.assertFalse(ev["inherited_task"])
        self.assertIn("lease caducado", ev["warning"])
        # tras re-claim con lease vivo vuelve a heredar
        self.ok("claim", "t1", "ana", "--agent-token", self.ana)
        ev = self.ok("publish", "ana", "note", "avance con lease",
                     "--agent-token", self.ana)
        self.assertEqual(ev["task_id"], "t1")
        self.assertTrue(ev["inherited_task"])


class ReclamoAtomicoCapy3(Base):
    N = 24

    def _carrera(self, task, agentes):
        """N procesos CLI reales esperando en una barrera de
        fichero y reclamando a la vez; devuelve (resultados, s)."""
        go = os.path.join(self.dir, f"go-{task}")
        procs = []
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("ENJAMBRE_")}
        for nombre, token in agentes:
            p = subprocess.Popen(
                ["/bin/sh", "-c",
                 'while [ ! -f "$0" ]; do sleep 0.01; done;'
                 ' exec "$@"', go, sys.executable, BOARD,
                 "--db", self.db, "claim", task, nombre,
                 "--agent-token", token],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=env)
            self.addCleanup(p.kill)
            procs.append(p)
        time.sleep(0.5)  # todos en la barrera
        t0 = time.monotonic()
        with open(go, "w") as fh:
            fh.write("go")
        resultados = []
        for (nombre, _), p in zip(agentes, procs):
            out, err = p.communicate(timeout=60)
            resultados.append((nombre, p.returncode, out + err))
        return resultados, time.monotonic() - t0

    def test_24_reclamantes_exactamente_uno_gana(self):
        agentes = []
        for i in range(self.N):
            nombre = f"c{i:02d}"
            tok = self.ok("agent", nombre, "--role", "impl",
                          "--mint-token")["agent_token"]
            agentes.append((nombre, tok))
        self.ok("task", "t1", "--title", "una sola tarea")
        res, dt = self._carrera("t1", agentes)
        ganadores = [(n, o) for n, rc, o in res if rc == 0]
        perdedores = [(n, o) for n, rc, o in res if rc != 0]
        self.assertEqual(len(ganadores), 1, res)
        self.assertEqual(len(perdedores), self.N - 1, res)
        ganador = ganadores[0][0]
        self.assertEqual(json.loads(ganadores[0][1])["owner"], ganador)
        for nombre, out in perdedores:
            self.assertIn(f"ya reclamada por {ganador}", out,
                          (nombre, out))
        owner, lease_token = self.sql(
            "SELECT owner,lease_token FROM tasks WHERE id='t1'")[0]
        self.assertEqual(owner, ganador)
        self.assertEqual(
            json.loads(ganadores[0][1])["lease_token"], lease_token)
        # rechazo inmediato: la carrera entera, no minutos de lock
        self.assertLess(dt, 30)
        # segunda carrera sobre lease caducado: tambien uno solo
        self.sql("UPDATE tasks SET lease_expires_at=? WHERE id='t1'",
                 (VIEJO,))
        res2, dt2 = self._carrera("t1", agentes)
        ganadores2 = [(n, o) for n, rc, o in res2 if rc == 0]
        self.assertEqual(len(ganadores2), 1, res2)
        for nombre, rc, out in res2:
            if rc != 0:
                self.assertIn(f"ya reclamada por {ganadores2[0][0]}",
                              out, (nombre, out))
        self.assertLess(dt2, 30)


if __name__ == "__main__":
    unittest.main()
