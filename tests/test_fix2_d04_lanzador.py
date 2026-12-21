"""Regresion R2 d04-lanzador: seq 401/433/483/486/516/517/518/520/522
y cierre solo coordinador. Antes: 0 tests de comando_solo_lectura y
de las puertas nuevas del lanzador (seq 527)."""
import copy
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import enjambre

BASE = {
    "objective": "objetivo real de prueba del lanzador",
    "mode": "arreglar", "level": "estandar",
    "agents": [{"name": "lider"}, {"name": "a"}],
    "tasks": [
        {"id": "coordina", "agent": "lider", "kind": "integration",
         "title": "coordinar el arreglo completo del frente",
         "dentro": "dentro real", "fuera": "fuera real",
         "contrato": "contrato real", "evidencia": "evidencia real",
         "parada": "parada real"},
        {"id": "t1", "agent": "a", "files": ["src/x.py"],
         "title": "arreglar el modulo x del proyecto",
         "dentro": "dentro real", "fuera": "fuera real",
         "contrato": "contrato real", "evidencia": "evidencia real",
         "parada": "parada real"},
    ],
}


def plan():
    return copy.deepcopy(BASE)


def briefs(p):
    with tempfile.TemporaryDirectory() as d:
        m = enjambre.launch(p, os.path.join(d, "b.db"),
                            os.path.join(d, "briefs"))
        return {n: pathlib.Path(r).read_text(encoding="utf-8")
                for n, r in m["briefs"].items()}, m, sorted(os.listdir(d))


class BriefTest(unittest.TestCase):
    def test_401_brief_manda_leer_skill_y_detail_del_modo(self):
        textos, _, _ = briefs(plan())
        for texto in textos.values():
            self.assertIn("LECTURA OBLIGATORIA", texto)
            self.assertIn(os.path.join(enjambre.PERFILES_DEFECTO,
                                       "SKILL.md"), texto)
            self.assertIn(os.path.join(enjambre.PERFILES_DEFECTO,
                                       "detail", "modo-arreglar.md"),
                          texto)

    def test_483_brief_ensena_digest_ack_all_y_meta_json(self):
        textos, _, _ = briefs(plan())
        texto = textos["a"]
        self.assertIn("inbox --digest a", texto)
        self.assertIn("ack-all a no-afecta --include-important", texto)
        self.assertIn("ack a <seq>", texto)
        self.assertIn('{"command":', texto)
        self.assertIn('"exit_code": 0', texto)
        self.assertIn("sha hex 7-64", texto)

    def test_cierre_solo_coordinador(self):
        textos, _, _ = briefs(plan())
        self.assertIn("B close --outcome success", textos["lider"])
        self.assertNotIn("B close", textos["a"])
        self.assertIn("lo hace solo el coordinador lider", textos["a"])

    def test_518_files_citados_para_shell(self):
        p = plan()
        p["tasks"][1]["files"] = ["lab/$(id>/tmp/PWNED2).py"]
        self.assertEqual(enjambre.validate(p), [])
        textos, _, _ = briefs(p)
        self.assertIn("'lab/$(id>/tmp/PWNED2).py'", textos["a"])
        self.assertIn("--files='lab/$(id>/tmp/PWNED2).py'", textos["a"])
        # Sin la version cruda como zona sustituible en shell.
        self.assertNotIn("zona de escritura lab/$(", textos["a"])


class ValidateTest(unittest.TestCase):
    def test_520_title_placeholder_espeja_board(self):
        for title in ("TODO", "x", "ok"):
            p = plan(); p["tasks"][1]["title"] = title
            self.assertTrue(any("placeholder" in e
                                for e in enjambre.validate(p)), title)

    def test_520_files_llaves_y_clase_espejan_board(self):
        for f in ("lab/{a}.py", "lab/[z-a].py"):
            p = plan(); p["tasks"][1]["files"] = [f]
            self.assertTrue(any("patron invalido" in e
                                for e in enjambre.validate(p)), f)

    def test_486_coordina_integration_sin_exec_valida(self):
        # Coordinador con perfil solo-lectura exec=no (manifiesto):
        # su integration coordina, no ejecuta en lab.
        p = plan()
        p["agents"][0]["perfil"] = "coordinador-deduplicador"
        p["mode"] = "auditar"
        self.assertEqual(enjambre.validate(p), [])
        # Otro agente con el mismo perfil e integration: sigue
        # exigiendo exec (la exencion es solo del coordinador).
        p["tasks"][1].update(kind="integration", files=["informe/x.md"])
        p["agents"][1]["perfil"] = "coordinador-deduplicador"
        self.assertTrue(any("exec" in e
                            for e in enjambre.validate(p)))

    def test_517_solape_disjunto_no_es_cuadratico(self):
        tasks = [{"id": f"t{i}", "agent": "a",
                  "files": [f"lab/z{i}/f{j}.py" for j in range(64)],
                  "title": f"tarea numero {i} del frente real",
                  "dentro": "dentro real", "fuera": "fuera real",
                  "contrato": "contrato real",
                  "evidencia": "evidencia real", "parada": "parada real"}
                 for i in range(10)]
        p = {"objective": "objetivo real de escala", "mode": "arreglar",
             "agents": [{"name": "a"}], "tasks": tasks}
        inicio = time.time()
        self.assertEqual(enjambre.validate(p), [])
        # Antes: >50 s. Margen amplio para maquina cargada.
        self.assertLess(time.time() - inicio, 20)

    def test_517_solape_real_sigue_detectado(self):
        p = plan()
        p["tasks"][0].update(kind="write", files=["lab/**"])
        p["tasks"][1]["files"] = ["lab/x.py"]
        self.assertTrue(any("zonas solapadas" in e
                            for e in enjambre.validate(p)))
        # Con dependencia entre ellas, el solape es legitimo.
        p["tasks"][1]["depends"] = ["coordina"]
        self.assertEqual(enjambre.validate(p), [])

    def test_522_presupuesto_estimado_incluye_brief_y_lectura(self):
        # Presupuesto que cubre perfil+skills (0) pero no el arranque
        # real brief+SKILL/detail: antes validaba, ahora no.
        p = plan(); p["presupuesto_bytes"] = 5000
        self.assertTrue(any("presupuesto_bytes" in e
                            for e in enjambre.validate(p)))


class LaunchTest(unittest.TestCase):
    def test_516_launch_no_deja_tmp_ni_marcador_tmp(self):
        with tempfile.TemporaryDirectory() as d:
            m = enjambre.launch(plan(), os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            # e04/575: backup automatico de launch junto a la db
            nombres = sorted(os.listdir(d))
            backups = [n for n in nombres
                       if n.startswith("b.db.bak-auto-launch-")]
            self.assertEqual(len(backups), 1, nombres)
            self.assertEqual(
                [n for n in nombres if n not in backups],
                ["b.db", "b.db.board-marker.json", "briefs"])
            # La db colocada no comparte inode con ningun temporal.
            self.assertEqual(os.stat(m["db"]).st_nlink, 1)

    def test_522_presupuesto_del_plan_es_puerta_en_launch(self):
        # validate ya lo rechaza; launch tambien y sin crear nada.
        p = plan(); p["presupuesto_bytes"] = 5000
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                enjambre.launch(p, os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            self.assertEqual(os.listdir(d), [])

    def test_522_arranque_incluye_lectura(self):
        _, m, _ = briefs(plan())
        lectura = enjambre._bytes_lectura("arreglar")
        self.assertGreater(lectura, 10000)
        for total in m["arranque_bytes"].values():
            self.assertGreater(total, lectura)


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class SoloLecturaTest(unittest.TestCase):
    def test_433_flags_de_aislamiento(self):
        with tempfile.TemporaryDirectory() as d:
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[d], red=True)
        for flag in ("--unshare-pid", "--unshare-ipc", "--unshare-uts",
                     "--cap-drop", "--tmpfs"):
            self.assertIn(flag, cmd)
        # tmpfs /tmp antes del bind escribible.
        self.assertLess(cmd.index("--tmpfs"), cmd.index("--bind"))

    def test_433_escape_proc_cerrado_y_lab_escribible(self):
        # Canary fuera de /tmp: dentro, el tmpfs privado lo oculta y
        # escribir su ruta solo toca el /tmp del sandbox.
        with tempfile.TemporaryDirectory(
                dir=os.path.expanduser("~")) as d:
            lab = os.path.join(d, "lab"); os.makedirs(lab)
            canary = os.path.join(d, "canary.txt")
            pathlib.Path(canary).write_text("canary")
            codigo = (
                "import os, tempfile\n"
                "print('pid', os.getpid())\n"
                "print('tmp', tempfile.mkstemp()[1])\n"
                f"open({os.path.join(lab, 'ok.txt')!r}, 'w').write('ok')\n"
                "try:\n"
                f"    open('/proc/1/root{canary}', 'w'); print('ESCAPE')\n"
                "except OSError as e:\n"
                "    print('proc bloqueado', e.errno)\n")
            cmd = enjambre.comando_solo_lectura(
                ["python3", "-c", codigo], escribibles=[lab],
                raiz_permitida=d, permitir_red_sin_aislar=True)
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("pid 2", r.stdout)
            self.assertIn("proc bloqueado", r.stdout)
            self.assertNotIn("ESCAPE", r.stdout)
            self.assertTrue(os.path.isfile(os.path.join(lab, "ok.txt")))
            self.assertEqual(pathlib.Path(canary).read_text(), "canary")

    def test_525_escribibles_que_anulan_la_frontera_rechazados(self):
        for malo in ("/", os.path.expanduser("~"),
                     enjambre.PERFILES_DEFECTO, tempfile.gettempdir()):
            with self.assertRaises(SystemExit, msg=malo):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[malo], red=True)

    def test_contencion_raiz_permitida(self):
        with tempfile.TemporaryDirectory() as d, \
                tempfile.TemporaryDirectory() as otro:
            lab = os.path.join(d, "lab"); os.makedirs(lab)
            with self.assertRaises(SystemExit):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[otro], red=True,
                    raiz_permitida=d)
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[lab], red=True,
                raiz_permitida=d)
            self.assertIn(lab, cmd)

    def test_argv_texto_rechazado(self):
        with self.assertRaises(SystemExit):
            enjambre.comando_solo_lectura("true", red=True)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=d, red=True)

    def test_red_fail_closed_o_declarada(self):
        # Segun la maquina: o --unshare-net funciona y va en el
        # comando, o red=False sin declarar es SystemExit (nunca un
        # comando con red creyendo que no la hay).
        with tempfile.TemporaryDirectory() as d:
            try:
                cmd = enjambre.comando_solo_lectura(
                    ["true"], escribibles=[d])
            except SystemExit as e:
                self.assertIn("fail-closed", str(e))
                cmd = enjambre.comando_solo_lectura(
                    ["true"], escribibles=[d],
                    permitir_red_sin_aislar=True)
                self.assertNotIn("--unshare-net", cmd)
            else:
                self.assertIn("--unshare-net", cmd)


if __name__ == "__main__":
    unittest.main()
