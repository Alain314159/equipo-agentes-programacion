#!/usr/bin/env python3
"""Fase g02-F1 dispatch: dispatch-plan (push por clases/perfil),
claim-next atomico claim+reserva (pull en la clase, bucle hasta
3/agente), review automatica al cerrar un fix (fresco != autor),
dispatch-intent + recover --dry-run cruzando entregables.

Incluye concurrencia claim-next con procesos CLI reales y el
simulacro de muerte del coordinador: intencion sin spawn,
entregable completo/parcial, lease caducado y pending ready, sin
perdidas ni duplicados vivos al seguir las acciones propuestas.
"""
import copy
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "scripts"))
spec = importlib.util.spec_from_file_location(
    "board_g02", os.path.join(os.path.dirname(__file__), "..",
                              "scripts", "board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
import enjambre  # noqa: E402
sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402

BOARD = os.path.join(os.path.dirname(__file__), "..", "scripts",
                     "board.py")
VIEJO = "2026-01-01T00:00:00.000+00:00"


def futuro(minutos=120):
    return (datetime.now(timezone.utc)
            + timedelta(minutes=minutos)).isoformat(
                timespec="milliseconds")


class Base(unittest.TestCase):
    def setUp(self):
        for k in list(os.environ):
            if k.startswith("ENJAMBRE_"):
                os.environ.pop(k)
        self.dir = harness.tempdir(self)
        self.db = os.path.join(self.dir, "b.db")
        self.ok("init", "--objective", "dispatch g02",
                "--mode", "auditar", "--level", "estandar")
        for nombre, rol in (("lider", "lider"), ("ana", "impl"),
                            ("beto", "impl"), ("cora", "revisora")):
            self.ok("agent", nombre, "--role", rol)

    def ok(self, *a):
        text, code = board.run_argv(["--db", self.db, *a])
        self.assertEqual(code, 0, f"{a}: {text}")
        return json.loads(text)

    def bad(self, *a):
        text, code = board.run_argv(["--db", self.db, *a])
        self.assertNotEqual(code, 0, f"{a}: {text}")
        return text

    def sql(self, q, args=()):
        con = sqlite3.connect(self.db)
        try:
            rows = con.execute(q, args).fetchall()
            con.commit()
            return rows
        finally:
            con.close()

    def tarea(self, tid, kind="write", perfil="constructor",
              files=None, meta_extra=None, depends=""):
        meta = {"kind": kind}
        if perfil:
            meta["perfil"] = perfil
        meta.update(meta_extra or {})
        args = ["task", tid, "--title", f"tarea {tid}",
                "--meta", json.dumps(meta)]
        if files:
            args += ["--files", files]
        if depends:
            args += ["--depends", depends]
        return self.ok(*args)

    def cerrar(self, tid, agente, lease):
        return self.ok("task-status", tid, "done", "--by", agente,
                       "--lease-token", lease,
                       "--evidence", "hecho y verificado en local",
                       "--cost-unknown-reason",
                       "runtime no entrega usage")


class DispatchPlan(Base):
    def test_push_por_clases_perfil_y_zonas(self):
        for i in range(7):
            self.tarea(f"w{i}", files=f"src/mod{i}.py")
        self.tarea("r0", kind="review", perfil="revisor",
                   files="src/mod0.py")
        self.tarea("suelta", kind="", perfil=None,
                   files="docs/x.md")
        self.tarea("bloqueada", files="src/z.py", depends="w0")
        plan = self.ok("dispatch-plan")
        clases = {c["clase"]: c for c in plan["clases"]}
        # 7 ready / 3 por agente = 3 a spawnear (zonas disjuntas)
        self.assertEqual(
            clases["write:constructor"]["agentes_a_spawnear"], 3)
        self.assertEqual(
            clases["write:constructor"]["ready_count"], 7)
        self.assertEqual(
            clases["write:constructor"]["bloqueadas_deps"],
            [{"task": "bloqueada", "deps": ["w0"]}])
        self.assertEqual(clases["review:revisor"]
                         ["agentes_a_spawnear"], 1)
        # sin kind/perfil no se esconde: clase visible
        self.assertIn("sin-kind", clases)
        self.assertEqual(plan["total_a_spawnear"], 5)
        self.assertIn("claim-next", clases["write:constructor"]
                      ["brief_loop"])
        # tope global recorta en orden de ready
        plan2 = self.ok("dispatch-plan", "--max-agentes", "2")
        self.assertEqual(plan2["total_a_spawnear"], 2)
        self.assertEqual(plan2["recortado_por_tope"], 3)
        # filtro por clase
        plan3 = self.ok("dispatch-plan", "--clase", "review")
        self.assertEqual([c["clase"] for c in plan3["clases"]],
                         ["review:revisor"])

    def test_zona_compartida_acota_paralelismo_y_vivos_restan(self):
        for i in range(6):
            self.tarea(f"w{i}", files="src/mismo.py")
        plan = self.ok("dispatch-plan")
        clase = plan["clases"][0]
        # misma zona: un solo agente util aunque ceil(6/3)=2
        self.assertEqual(clase["paralelismo_util"], 1)
        self.assertEqual(clase["agentes_a_spawnear"], 1)
        self.ok("claim-next", "ana", "--clase",
                "write:constructor")
        plan = self.ok("dispatch-plan")
        clase = plan["clases"][0]
        self.assertEqual(clase["vivos_en_clase"], 1)
        self.assertEqual(clase["agentes_a_spawnear"], 0)
        # el resto ready choca con la reserva viva de ana
        self.assertEqual(len(clase["zona_ocupada"]), 5)


class ClaimNext(Base):
    def test_claim_y_reserva_atomicos_salta_zona_ocupada(self):
        self.tarea("a1", files="src/a.py")
        self.tarea("a2", files="src/a.py")
        self.tarea("b1", files="src/b.py")
        r = self.ok("claim-next", "ana", "--clase",
                    "write:constructor")
        self.assertEqual(r["task"], "a1")
        self.assertEqual(r["reserved"], ["src/a.py"])
        # la reserva nacio en la misma txn, ligada a la tarea
        self.assertEqual(
            self.sql("SELECT owner,task_id FROM reservations"),
            [("ana", "a1")])
        # beto salta a2 (zona ocupada) y tira de b1
        r = self.ok("claim-next", "beto", "--clase", "write")
        self.assertEqual(r["task"], "b1")
        self.assertEqual(r["skipped"], {"zona-ocupada": 1})
        # cora: solo queda a2 con zona ocupada -> task:null limpio
        r = self.ok("claim-next", "cora", "--clase", "write")
        self.assertIsNone(r["task"])
        self.assertEqual(r["reason"], "zona-ocupada")
        # ana ocupada no acapara otra
        r = self.ok("claim-next", "ana", "--clase", "write")
        self.assertIsNone(r["task"])
        self.assertEqual(r["reason"], "agente-ocupado")
        self.assertEqual(r["tarea_viva"], "a1")

    def test_asignada_a_otro_y_robar_deps_y_sin_clase(self):
        self.tarea("m1", files="src/m.py",
                   meta_extra={"agent": "beto"})
        self.tarea("d1", files="src/d.py", depends="m1")
        r = self.ok("claim-next", "ana", "--clase", "write")
        self.assertIsNone(r["task"])
        self.assertEqual(r["skipped"].get("asignada-a-otro"), 1)
        self.assertEqual(r["skipped"].get("deps-sin-done"), 1)
        r = self.ok("claim-next", "ana", "--clase", "write",
                    "--robar")
        self.assertEqual(r["task"], "m1")
        self.assertIn("exige --clase",
                      self.bad("claim-next", "cora"))

    def test_bucle_hasta_tres_por_agente_en_codigo(self):
        for i in range(5):
            self.tarea(f"w{i}", files=f"src/m{i}.py")
        for i in range(3):
            r = self.ok("claim-next", "ana", "--clase", "write")
            self.assertEqual(r["task"], f"w{i}")
            self.cerrar(r["task"], "ana", r["lease_token"])
        r = self.ok("claim-next", "ana", "--clase", "write")
        self.assertIsNone(r["task"])
        self.assertEqual(r["reason"], "tope-tareas-agente")
        # un agente fresco sigue tirando de la cola
        r = self.ok("claim-next", "beto", "--clase", "write")
        self.assertEqual(r["task"], "w3")

    def test_concurrencia_procesos_reales_sin_duplicados(self):
        for i in range(10):
            self.tarea(f"w{i}", files=f"src/m{i}.py")
        for i in range(20):
            self.ok("agent", f"ag{i:02d}", "--role", "impl")
        procs = []
        for i in range(20):
            proc = subprocess.Popen(
                [sys.executable, BOARD, "--db", self.db,
                 "claim-next", f"ag{i:02d}", "--clase",
                 "write:constructor"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True)
            self.addCleanup(
                lambda proc=proc: proc.poll() is None
                and proc.kill())
            procs.append(proc)
        salidas = []
        for p in procs:
            out, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err + out)
            salidas.append(json.loads(out))
        ganadas = [s["task"] for s in salidas if s["task"]]
        self.assertEqual(len(ganadas), 10)
        self.assertEqual(len(set(ganadas)), 10)
        self.assertEqual(
            sum(1 for s in salidas if s["task"] is None), 10)
        # ni un duplicado vivo: 10 owners y 10 reservas distintas
        self.assertEqual(
            self.sql("SELECT COUNT(DISTINCT owner) FROM tasks"
                     " WHERE status='running'"), [(10,)])
        self.assertEqual(
            self.sql("SELECT COUNT(*) FROM reservations"), [(10,)])


class ReviewAutomatica(Base):
    def test_fix_cerrado_crea_review_y_autor_excluido(self):
        self.tarea("f1", kind="fix", files="src/a.py")
        r = self.ok("claim-next", "ana", "--clase", "fix")
        self.assertEqual(r["task"], "f1")
        cierre = self.cerrar("f1", "ana", r["lease_token"])
        review = cierre["review_task"]
        self.assertTrue(review["creada"])
        self.assertEqual(review["task"], "f1-review")
        self.assertEqual(review["exclude_agent"], "ana")
        self.assertEqual(
            self.sql("SELECT status,owner FROM tasks"
                     " WHERE id='f1-review'"), [("pending", None)])
        # el autor no la reclama ni directo ni por claim-next
        self.assertIn("autor excluido",
                      self.bad("claim", "f1-review", "ana"))
        r = self.ok("claim-next", "ana", "--clase", "review")
        self.assertIsNone(r["task"])
        self.assertEqual(r["reason"], "autor-excluido")
        # agente fresco si, con reserva de la zona del fix
        r = self.ok("claim-next", "cora", "--clase",
                    "review:constructor")
        self.assertEqual(r["task"], "f1-review")
        self.assertEqual(r["reserved"], ["src/a.py"])
        # cerrar la review no crea otra review
        cierre = self.cerrar("f1-review", "cora",
                             r["lease_token"])
        self.assertIsNone(cierre["review_task"])

    def test_sin_duplicar_review_planificada_ni_opt_out(self):
        self.tarea("f1", kind="fix", files="src/a.py")
        self.tarea("rev-plan", kind="review", perfil="revisor",
                   files="src/a.py", depends="f1",
                   meta_extra={"reviews": "f1"})
        r = self.ok("claim", "f1", "ana")
        cierre = self.cerrar("f1", "ana", r["lease_token"])
        self.assertEqual(cierre["review_task"],
                         {"task": "rev-plan", "creada": False,
                          "motivo": "ya-existe-review"})
        self.tarea("f2", kind="fix", files="src/b.py",
                   meta_extra={"auto_review": False})
        r = self.ok("claim", "f2", "ana")
        self.assertIsNone(
            self.cerrar("f2", "ana", r["lease_token"])
            ["review_task"])
        # write a secas (sin fix ni auto_review) no genera review
        self.tarea("w1", kind="write", files="src/c.py")
        r = self.ok("claim", "w1", "ana")
        self.assertIsNone(
            self.cerrar("w1", "ana", r["lease_token"])
            ["review_task"])


class RecoverSimulacro(Base):
    def test_muerte_coordinador_sin_perdidas_ni_duplicados(self):
        ent = os.path.join(self.dir, "entregables")
        os.makedirs(ent)
        # frente con entregable completo sin reportar
        self.tarea("t-completa", files="src/a.py",
                   meta_extra={"entregable": "completa.md"})
        # frente con entregable parcial
        self.tarea("t-parcial", files="src/b.py",
                   meta_extra={"entregable": "parcial.md",
                               "entregable_min_bytes": 100})
        # frente caducado sin entregable
        self.tarea("t-ausente", files="src/c.py")
        # frente vivo con lease vigente
        self.tarea("t-viva", files="src/d.py")
        # pending ready que nadie despacho
        self.tarea("t-pending", files="src/e.py")
        for tid, agente in (("t-completa", "ana"),
                            ("t-parcial", "beto"),
                            ("t-ausente", "cora"),
                            ("t-viva", "lider")):
            self.ok("claim", tid, agente)
        with open(os.path.join(ent, "completa.md"), "w") as fh:
            fh.write("informe completo del frente\n")
        with open(os.path.join(ent, "parcial.md"), "w") as fh:
            fh.write("a medias")
        self.sql("UPDATE tasks SET lease_expires_at=?"
                 " WHERE id IN ('t-completa','t-parcial',"
                 "'t-ausente')", (VIEJO,))
        # intencion sin spawn: fantasma nunca reclamada ni activa
        self.ok("agent", "fantasma", "--role", "impl",
                "--status", "planned")
        # forma canonica F0/g01 (outbox): tarea+brief-hash+
        # deliverable+deadline ISO; recover la lee del outbox
        intent = self.ok("dispatch-intent", "t-pending",
                         "--agent", "fantasma", "--by", "lider",
                         "--brief-hash", "a" * 64,
                         "--deliverable", "pendiente.md",
                         "--deadline", futuro(1))
        self.assertEqual(intent["attempt"], 1)
        # intencion con spawn vivo: ana ya trabaja, no re-despachar
        self.ok("dispatch-intent", "t-completa", "--agent", "ana",
                "--by", "lider", "--brief-hash", "b" * 64,
                "--deliverable", "completa.md",
                "--deadline", futuro(1))
        antes = (self.sql("SELECT state_version FROM run"),
                 self.sql("SELECT id,status,owner FROM tasks"
                          " ORDER BY id"),
                 self.sql("SELECT pattern,owner FROM reservations"
                          " ORDER BY pattern"))
        rec = self.ok("recover", "--dry-run",
                      "--entregables-dir", ent,
                      "--ahora", futuro(2))
        despues = (self.sql("SELECT state_version FROM run"),
                   self.sql("SELECT id,status,owner FROM tasks"
                            " ORDER BY id"),
                   self.sql("SELECT pattern,owner FROM reservations"
                            " ORDER BY pattern"))
        self.assertEqual(antes, despues, "dry-run muto la pizarra")
        por_tipo = {}
        for acc in rec["acciones"]:
            por_tipo.setdefault(acc["tipo"], []).append(acc)
        self.assertEqual(
            [a["task"] for a in por_tipo["verificar-entregable"]],
            ["t-completa"])
        self.assertEqual(
            [a["task"] for a in
             por_tipo["re-despachar-cuarentena-zona"]],
            ["t-parcial"])
        re_despacho = {a["task"]: a
                       for a in por_tipo["re-despachar"]}
        self.assertIn("t-ausente", re_despacho)
        # spawn-unknown de la intencion sin spawn
        self.assertTrue(any(
            a["agent"] == "fantasma"
            and "spawn-unknown" in a["motivo"]
            for a in por_tipo["re-despachar"]))
        self.assertEqual(
            [a["task"] for a in por_tipo["despachar"]],
            ["t-pending"])
        self.assertEqual([v["task"] for v in rec["vivas"]],
                         ["t-viva"])
        # sin perdidas: toda tarea esta viva o tiene accion
        con_accion = {a["task"] for a in rec["acciones"]
                      if a["task"]}
        todas = {r[0] for r in antes[1]}
        self.assertTrue(todas <= con_accion
                        | {v["task"] for v in rec["vivas"]})
        # El coordinador nuevo sigue las acciones: agentes frescos
        # tiran de la clase; nadie duplica un frente vivo.
        for nombre in ("nuevo1", "nuevo2", "nuevo3"):
            self.ok("agent", nombre, "--role", "impl")
        ganadas = []
        for nombre in ("nuevo1", "nuevo2", "nuevo3"):
            r = self.ok("claim-next", nombre, "--clase", "write",
                        "--robar")
            if r["task"]:
                ganadas.append(r["task"])
        self.assertEqual(len(ganadas), len(set(ganadas)))
        self.assertNotIn("t-viva", ganadas)
        owners = self.sql(
            "SELECT owner,COUNT(*) FROM tasks"
            " WHERE status IN ('running','blocked','review')"
            " AND lease_expires_at>=? GROUP BY owner",
            (board.now(),))
        self.assertTrue(all(n == 1 for _o, n in owners), owners)
        # fantasma aparece tarde: no roba lo ya reclamado
        self.ok("agent-status", "fantasma", "active")
        r = self.ok("claim-next", "fantasma", "--clase", "write",
                    "--robar")
        self.assertNotIn(r["task"], ganadas)

    def test_recover_exige_dry_run_y_cuarentena_por_intentos(self):
        self.assertIn("solo --dry-run", self.bad("recover"))
        self.tarea("t-rota", files="src/r.py",
                   meta_extra={"dispatch_attempts": 3})
        self.ok("claim", "t-rota", "ana")
        self.sql("UPDATE tasks SET lease_expires_at=?"
                 " WHERE id='t-rota'", (VIEJO,))
        rec = self.ok("recover", "--dry-run", "--ahora", futuro(2))
        cuarentena = [a for a in rec["acciones"]
                      if a["tipo"] == "cuarentena"]
        self.assertEqual([a["task"] for a in cuarentena],
                         ["t-rota"])
        self.assertIn("tope de 3 intentos",
                      cuarentena[0]["motivo"])


    def test_recover_lee_intencion_legada_note(self):
        # Forma g02 pre-integracion: note con meta.dispatch_intent
        # (sin outbox). recover debe seguir leyendola.
        self.tarea("t-legada", files="src/l.py")
        self.ok("agent", "fantasma2", "--role", "impl",
                "--status", "planned")
        self.ok("publish", "lider", "note", "intencion legada",
                "--meta", json.dumps({"dispatch_intent": {
                    "agent": "fantasma2", "task": "t-legada",
                    "clase": "write:constructor",
                    "entregable": "legada.md",
                    "deadline": futuro(1), "attempt": 1,
                    "ref": "run:t-legada:fantasma2:1"}}))
        rec = self.ok("recover", "--dry-run", "--ahora", futuro(2))
        self.assertTrue(any(
            a["agent"] == "fantasma2"
            and "spawn-unknown" in a["motivo"]
            for a in rec["acciones"]), rec)


class BriefBucle(unittest.TestCase):
    def test_brief_manda_bucle_claim_next_hasta_tres(self):
        plan = {"objective": "x", "mode": "arreglar",
                "level": "estandar",
                "agents": [{"name": "a"}, {"name": "r"}],
                "tasks": [
                    {"id": "t1", "agent": "a", "kind": "fix",
                     "files": ["src/x.py"], "dentro": "d",
                     "fuera": "f", "contrato": "c",
                     "evidencia": "e", "parada": "p"},
                    {"id": "rev", "agent": "r", "kind": "review",
                     "reviews": "t1", "depends": ["t1"],
                     "dentro": "d", "fuera": "f", "contrato": "c",
                     "evidencia": "e", "parada": "p"}]}
        d = harness.tempdir(self)
        if True:
            db = os.path.join(d, "b.db")
            out = os.path.join(d, "briefs")
            enjambre.launch(copy.deepcopy(plan), db, out)
            with open(os.path.join(out, "a.md"),
                      encoding="utf-8") as fh:
                brief = fh.read()
        self.assertIn("BUCLE DISPATCH", brief)
        self.assertIn("claim-next a --clase", brief)
        self.assertIn("hasta 3 tareas", brief)
        self.assertIn("agente fresco", brief)


if __name__ == "__main__":
    unittest.main()
