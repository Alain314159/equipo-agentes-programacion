"""Regresion R3 fix3-e05: seq 594/596/597/598/599/600/601/602/524/526/
560/564 (lanzador/bwrap) y CLI exec cableado."""
import copy
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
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


def plan_seguridad():
    return {
        "objective": "auditar el frente de seguridad real",
        "mode": "seguridad", "level": "profundo",
        "agents": [{"name": "coord",
                    "perfil": "coordinador-deduplicador"},
                   {"name": "aud", "perfil": "auditor-codigo-c"},
                   {"name": "ver",
                    "perfil": "verificador-independiente"}],
        "tasks": [
            {"id": "alc", "agent": "aud", "kind": "scope",
             "title": "alcance autorizado del frente",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"},
            {"id": "t1", "agent": "aud", "kind": "read",
             "files": ["src/x.py"], "title": "auditar el modulo x",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"},
            {"id": "rev", "agent": "ver", "kind": "review",
             "reviews": "t1", "depends": ["t1"],
             "title": "verificar el hallazgo x",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"},
            {"id": "coordina", "agent": "coord", "kind": "integration",
             "title": "coordinar el frente completo",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"}]}


def briefs(p):
    with tempfile.TemporaryDirectory() as d:
        m = enjambre.launch(p, os.path.join(d, "b.db"),
                            os.path.join(d, "briefs"))
        return {n: pathlib.Path(r).read_text(encoding="utf-8")
                for n, r in m["briefs"].items()}, m


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class AllowlistTest(unittest.TestCase):
    def test_594_escribibles_sistema_y_sensibles_rechazados(self):
        home = os.path.expanduser("~")
        for malo in ("/etc", "/usr", "/var", "/dev", "/proc", "/sys",
                     os.path.join(home, ".ssh"),
                     os.path.join(home, ".config")):
            with self.assertRaises(SystemExit, msg=malo):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[malo], red=True)

    def test_594_raiz_no_legitima_fuera_del_lab(self):
        # raiz_permitida=/ o ~ o /etc no legitima /etc ni ~/.ssh.
        home = os.path.expanduser("~")
        for raiz, escribible in (("/", "/etc"), (home, home + "/.ssh"),
                                 ("/etc", "/etc"), ("/usr", "/usr")):
            with self.assertRaises(SystemExit, msg=raiz):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[escribible], red=True,
                    raiz_permitida=raiz)

    def test_594_sin_raiz_solo_cwd_zona_o_tmp(self):
        with tempfile.TemporaryDirectory(
                dir=os.path.expanduser("~")) as d:
            lab = os.path.join(d, "lab"); os.makedirs(lab)
            # Bajo home pero fuera de cwd/tmp y sin raiz: rechazado.
            with self.assertRaises(SystemExit):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[lab], red=True)
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[lab], red=True,
                raiz_permitida=d)
            self.assertIn("--bind", cmd)

    def test_596_flags_env_y_sesion(self):
        with tempfile.TemporaryDirectory() as d:
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[d], red=True)
        for flag in ("--clearenv", "--new-session", "--unshare-pid",
                     "--unshare-ipc", "--cap-drop"):
            self.assertIn(flag, cmd)
        # Sin ro-bind de / entero: lectura acotada.
        self.assertNotIn("/", [cmd[i + 1] for i, x in enumerate(cmd)
                               if x == "--ro-bind"])

    def test_596_env_limpio_socket_y_home_inalcanzables(self):
        with tempfile.TemporaryDirectory() as zona, \
                tempfile.TemporaryDirectory() as fuera:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            secreto = os.path.join(fuera, "secreto.txt")
            pathlib.Path(secreto).write_text("canary")
            sock_ruta = os.path.join(fuera, "s.sock")
            srv = socket.socket(socket.AF_UNIX)
            srv.bind(sock_ruta); srv.listen(1)
            codigo = (
                "import os, socket\n"
                "print('env', os.environ.get('SECRETO_CANARY'))\n"
                f"print('secreto', os.path.exists({secreto!r}))\n"
                "print('shadow', os.path.exists('/etc/shadow'))\n"
                "print('ssh', os.path.exists("
                "os.path.expanduser('~/.ssh')))\n"
                "s = socket.socket(socket.AF_UNIX)\n"
                "try:\n"
                f"    s.connect({sock_ruta!r}); print('SOCKET OK')\n"
                "except OSError as e:\n"
                "    print('socket bloqueado', e.errno)\n")
            try:
                cmd = enjambre.comando_solo_lectura(
                    ["python3", "-c", codigo], escribibles=[lab],
                    raiz_permitida=zona,
                    permitir_red_sin_aislar=True)
                env = dict(os.environ, SECRETO_CANARY="xyz")
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=30, env=env)
            finally:
                srv.close()
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("env None", r.stdout)
            self.assertIn("secreto False", r.stdout)
            self.assertIn("shadow False", r.stdout)
            self.assertIn("ssh False", r.stdout)
            self.assertIn("socket bloqueado", r.stdout)
            self.assertNotIn("SOCKET OK", r.stdout)

    def test_602_hardlink_y_socket_preplantados_rechazados(self):
        with tempfile.TemporaryDirectory() as zona, \
                tempfile.TemporaryDirectory() as fuera:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            canary = os.path.join(fuera, "canary.txt")
            pathlib.Path(canary).write_text("canary")
            os.link(canary, os.path.join(lab, "enlace.txt"))
            with self.assertRaises(SystemExit) as cm:
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[lab], red=True,
                    raiz_permitida=zona)
            self.assertIn("hardlink", str(cm.exception))
            os.unlink(os.path.join(lab, "enlace.txt"))
            srv = socket.socket(socket.AF_UNIX)
            srv.bind(os.path.join(lab, "s.sock"))
            try:
                with self.assertRaises(SystemExit) as cm:
                    enjambre.comando_solo_lectura(
                        ["true"], escribibles=[lab], red=True,
                        raiz_permitida=zona)
                self.assertIn("socket", str(cm.exception))
            finally:
                srv.close()
                os.unlink(os.path.join(lab, "s.sock"))
            self.assertEqual(pathlib.Path(canary).read_text(), "canary")
            # Symlink en lab a un secreto de fuera: leerlo dentro
            # saltaria la lectura acotada.
            os.symlink(canary, os.path.join(lab, "link.txt"))
            with self.assertRaises(SystemExit) as cm:
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[lab], red=True,
                    raiz_permitida=zona)
            self.assertIn("symlink", str(cm.exception))
            os.unlink(os.path.join(lab, "link.txt"))
            # La raiz entera como escribible tampoco.
            with self.assertRaises(SystemExit):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[zona], red=True,
                    raiz_permitida=zona)

    def test_602_fd_heredado_cerrado(self):
        with tempfile.TemporaryDirectory() as zona, \
                tempfile.TemporaryDirectory() as fuera:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            canary = os.path.join(fuera, "canary.txt")
            pathlib.Path(canary).write_text("canary")
            fd = os.open(canary, os.O_WRONLY)
            os.dup2(fd, 9)
            try:
                codigo = ("import os\n"
                          "try:\n"
                          "    os.write(9, b'PWN'); print('FD OK')\n"
                          "except OSError as e:\n"
                          "    print('fd cerrado', e.errno)\n")
                cmd = enjambre.comando_solo_lectura(
                    ["python3", "-c", codigo], escribibles=[lab],
                    raiz_permitida=zona,
                    permitir_red_sin_aislar=True)
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=30, pass_fds=(9,))
            finally:
                os.close(9); os.close(fd)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("fd cerrado", r.stdout)
            self.assertEqual(pathlib.Path(canary).read_text(), "canary")


class BriefTest(unittest.TestCase):
    def test_598_b_ejecutable_literal_en_bash(self):
        textos, _ = briefs(plan())
        texto = textos["a"]
        # seq 735: B es funcion con rutas citadas, no B="...".
        m = re.search(r"enjambre_board\(\) \{.*?\}; B=enjambre_board",
                      texto)
        self.assertIsNotNone(m, texto)
        r = subprocess.run(["bash", "-c", m.group(0) + "; $B --help"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Ningun comando B pelado (sin $) en el brief.
        self.assertIsNone(re.search(
            r"(?<!\$)\bB (claim|inbox|ack|reserve|publish|cost|"
            r"task-status|close|agent|report)\b", texto))

    def test_564_lease_fuera_de_idempotency_key(self):
        textos, _ = briefs(plan())
        texto = textos["a"]
        self.assertIn("sha256sum", texto)
        self.assertNotIn("--idempotency-key <tarea>-<agente>-"
                         "<lease_token>", texto)

    @unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
    def test_597_ejemplo_bwrap_del_brief_corre_literal(self):
        textos, _ = briefs(plan_seguridad())
        texto = textos["aud"]
        self.assertIn("permitir_red_sin_aislar", texto)
        m = re.search(r"`(python3 [^`]*exec --raiz [^`]*)`", texto)
        self.assertIsNotNone(m, texto)
        ejemplo = m.group(1)
        # El brief manda anadir el flag solo si el operador lo declara;
        # en esta maquina --unshare-net no funciona (fail-closed).
        ejemplo = ejemplo.replace(
            " -- python3", " --permitir-red-sin-aislar -- python3", 1)
        with tempfile.TemporaryDirectory() as zona:
            os.makedirs(os.path.join(zona, "tests"))
            pathlib.Path(zona, "tests", "test_ok.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self): self.assertTrue(True)\n")
            r = subprocess.run(["bash", "-c", ejemplo], cwd=zona,
                               capture_output=True, text=True,
                               timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(os.path.isdir(os.path.join(zona, "lab")))
            self.assertTrue(os.path.isdir(
                os.path.join(zona, "informe")))


class ValidateTest(unittest.TestCase):
    def test_600_test_solapa_write_sin_dependencia(self):
        p = plan()
        p["tasks"].append(
            {"id": "prueba", "agent": "lider", "kind": "test",
             "files": ["src/x.py"],
             "title": "probar el modulo x del proyecto",
             "dentro": "d", "fuera": "f", "contrato": "c",
             "evidencia": "e", "parada": "p"})
        self.assertTrue(any("solapadas" in e
                            for e in enjambre.validate(p)))
        p["tasks"][2]["depends"] = ["t1"]
        self.assertEqual(enjambre.validate(p), [])

    def test_600_docs_sin_files_agente_sin_tareas_objective_todo(self):
        p = plan(); p["tasks"][1]["kind"] = "docs"
        p["tasks"][1].pop("files")
        self.assertTrue(any("docs exige files" in e
                            for e in enjambre.validate(p)))
        p = plan(); p["agents"].append({"name": "huerfano"})
        self.assertTrue(any("sin tareas" in e
                            for e in enjambre.validate(p)))
        for objetivo in ("TODO", "tbd", "Placeholder"):
            p = plan(); p["objective"] = objetivo
            self.assertTrue(any("placeholder" in e
                                for e in enjambre.validate(p)), objetivo)

    def test_524_union_no_amplia_write(self):
        self.assertTrue(enjambre.patron_contenido_union(
            "lab/[ab]/x.py", ["lab/a/**", "lab/b/**"]))
        self.assertFalse(enjambre.patron_contenido_union(
            "lab/[abc]/x.py", ["lab/a/**", "lab/b/**"]))
        p = plan()
        p["agents"][1]["permisos"] = {
            "fs": "escritura", "write": ["lab/a/**", "lab/b/**"],
            "exec": "si", "red": False, "board": "publish"}
        p["tasks"][1]["files"] = ["lab/[ab]/x.py"]
        self.assertEqual(enjambre.validate(p), [])

    def test_526_board_enforcement_coherencia(self):
        # Review con perfil board=publish: rechazado; verificador ok.
        p = plan_seguridad()
        p["agents"][2]["perfil"] = "auditor-codigo-c"
        self.assertTrue(any("board>=verdict" in e
                            for e in enjambre.validate(p)))
        self.assertEqual(enjambre.validate(plan_seguridad()), [])
        p = plan()
        p["agents"][1]["permisos"] = {"board": "lectura"}
        self.assertTrue(any("board=lectura" in e
                            for e in enjambre.validate(p)))

    def test_599_560_presupuesto_mismo_estimado_y_comunes(self):
        _, m = briefs(plan_seguridad())
        # 560: el defecto cubre el perfil de seguridad mas caro con
        # los comunes contados; sin avisos.
        self.assertEqual(m["avisos_presupuesto"], [])
        self.assertLessEqual(max(m["arranque_bytes"].values()),
                             enjambre.PRESUPUESTO_DEFECTO_BYTES)
        lectura = enjambre._bytes_lectura("seguridad",
                                           es_coordinador=True)
        solo_skill = os.path.getsize(os.path.join(
            enjambre.PERFILES_DEFECTO, "SKILL.md")) + os.path.getsize(
            os.path.join(enjambre.PERFILES_DEFECTO, "detail",
                         "modo-seguridad.md"))
        self.assertGreater(lectura, solo_skill + 15000)
        # 599: presupuesto = estimado maximo pasa en los dos;
        # estimado-1 falla en los dos con el mismo numero.
        tope = max(m["arranque_bytes"].values())
        p = plan_seguridad(); p["presupuesto_bytes"] = tope
        self.assertEqual(enjambre.validate(p), [])
        p["presupuesto_bytes"] = tope - 1
        errores = enjambre.validate(p)
        self.assertTrue(any(str(tope) in e for e in errores), errores)
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit) as cm:
                enjambre.launch(p, os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            self.assertIn(str(tope), str(cm.exception))
            self.assertEqual(os.listdir(d), [])


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class CliExecTest(unittest.TestCase):
    def _exec(self, zona, comando, extra_env=None):
        enjambre_py = os.path.join(
            os.path.dirname(enjambre.__file__), "enjambre.py")
        env = dict(os.environ, **(extra_env or {}))
        return subprocess.run(
            [sys.executable, enjambre_py, "exec", "--raiz", zona,
             "--permitir-red-sin-aislar", "--", *comando],
            capture_output=True, text=True, timeout=60, env=env)

    def test_exec_crea_lab_informe_y_propaga_codigo(self):
        with tempfile.TemporaryDirectory() as zona:
            r = self._exec(zona, ["python3", "-c",
                                  "import os,sys; "
                                  "open('lab/ok.txt','w').write('ok'); "
                                  "print(os.environ.get('CANARY')); "
                                  "sys.exit(3)"],
                           {"CANARY": "xyz"})
            self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
            self.assertIn("None", r.stdout)
            self.assertEqual(
                pathlib.Path(zona, "lab", "ok.txt").read_text(), "ok")
            self.assertTrue(os.path.isdir(os.path.join(zona,
                                                       "informe")))

    def test_exec_zona_solo_lectura(self):
        with tempfile.TemporaryDirectory() as zona:
            pathlib.Path(zona, "codigo.py").write_text("x = 1\n")
            r = self._exec(zona, ["python3", "-c",
                                  "open('codigo.py','w')"])
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(
                pathlib.Path(zona, "codigo.py").read_text(), "x = 1\n")


if __name__ == "__main__":
    unittest.main()
