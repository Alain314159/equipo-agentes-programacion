"""Regresion R4 fix4-f05: seq 733/734/735/736/737/740/741/746/760/764
(lanzador/bwrap) + topes duros Capy 2 (limites) en validate/launch."""
import copy
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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
         "parada": "parada real",
         "coste_estimado_usd": 0.1, "tiempo_estimado_s": 600},
        {"id": "t1", "agent": "a", "files": ["src/x.py"],
         "title": "arreglar el modulo x del proyecto",
         "dentro": "dentro real", "fuera": "fuera real",
         "contrato": "contrato real", "evidencia": "evidencia real",
         "parada": "parada real",
         "coste_estimado_usd": 0.2, "tiempo_estimado_s": 900},
    ],
    "limites": {"max_agentes": 2, "max_coste_usd": 0.3,
                "max_tiempo_s": 900},
}


def plan():
    return copy.deepcopy(BASE)


def plan_sin_limites():
    p = plan()
    del p["limites"]
    for t in p["tasks"]:
        t.pop("coste_estimado_usd"); t.pop("tiempo_estimado_s")
    return p


class LimitesCapy2Test(unittest.TestCase):
    def test_limites_en_la_frontera_pasan_y_se_registran(self):
        # Agentes == max, suma coste 0.1+0.2 == 0.3, tiempo == max.
        p = plan()
        self.assertEqual(enjambre.validate(p), [])
        with tempfile.TemporaryDirectory() as d:
            m = enjambre.launch(p, os.path.join(d, "b.db"),
                                os.path.join(d, "briefs"))
            self.assertEqual(m["limites"], p["limites"])
            texto = pathlib.Path(m["briefs"]["a"]).read_text(
                encoding="utf-8")
            self.assertIn("LIMITES DUROS", texto)
            self.assertIn("max_coste_usd=0.3", texto)
            self.assertIn("coste_estimado_usd: 0.2", texto)

    def test_sin_limites_plan_legado_sigue_valiendo(self):
        self.assertEqual(enjambre.validate(plan_sin_limites()), [])

    def test_topes_superados_rechazados_en_validate_y_launch(self):
        casos = []
        p = plan(); p["limites"]["max_agentes"] = 1; casos.append(p)
        p = plan(); p["limites"]["max_coste_usd"] = 0.29; casos.append(p)
        p = plan(); p["limites"]["max_tiempo_s"] = 899; casos.append(p)
        for p in casos:
            errores = enjambre.validate(p)
            self.assertTrue(any("limites." in e for e in errores),
                            errores)
            # Launch sin validate previo: tampoco despacha ni crea.
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(SystemExit) as cm:
                    enjambre.launch(p, os.path.join(d, "b.db"),
                                    os.path.join(d, "briefs"))
                self.assertIn("limites.", str(cm.exception))
                self.assertEqual(os.listdir(d), [])

    def test_bypass_tipos_ausentes_y_typos_rechazados(self):
        malos = []
        p = plan(); p["limites"] = "mucho"; malos.append(p)
        p = plan(); p["limites"] = {}; malos.append(p)
        for clave in ("max_agentes", "max_coste_usd", "max_tiempo_s"):
            p = plan(); del p["limites"][clave]; malos.append(p)
        p = plan(); p["limites"]["max_agente"] = 99; malos.append(p)
        for clave, valores in (
                ("max_agentes", (0, -1, True, "2", 2.5)),
                ("max_coste_usd", (0, -1, True, "1", math.nan,
                                   math.inf)),
                ("max_tiempo_s", (0, -5, True, "900", 1.5))):
            for valor in valores:
                p = plan(); p["limites"][clave] = valor
                malos.append(p)
        for clave, valores in (
                ("coste_estimado_usd", (-0.1, True, "0.2", math.nan,
                                        math.inf)),
                ("tiempo_estimado_s", (0, -1, True, "900", 1.5))):
            for valor in valores:
                p = plan(); p["tasks"][1][clave] = valor
                malos.append(p)
            p = plan(); del p["tasks"][1][clave]; malos.append(p)
        for p in malos:
            errores = enjambre.validate(p)
            self.assertTrue(
                any("limites" in e or "estimado" in e
                    for e in errores), (p.get("limites"), errores))

    def test_estimacion_mal_tipada_sin_limites_tambien_rechazada(self):
        p = plan_sin_limites()
        p["tasks"][0]["coste_estimado_usd"] = -1
        self.assertTrue(any("coste_estimado_usd" in e
                            for e in enjambre.validate(p)))

    def test_meta_no_suplanta_limites(self):
        p = plan()
        p["tasks"][0]["meta"] = {"limites": {"max_agentes": 99}}
        self.assertTrue(any("meta insegura" in e
                            for e in enjambre.validate(p)))


class Validate764Test(unittest.TestCase):
    def test_files_con_backslash_rechazados(self):
        p = plan_sin_limites()
        p["tasks"][1]["files"] = ["src\\..\\lab\\x.py"]
        self.assertTrue(any("backslash" in e
                            for e in enjambre.validate(p)))
        p = plan_sin_limites()
        p["agents"][1]["permisos"] = {"write": ["lab\\**"]}
        self.assertTrue(any("backslash" in e
                            for e in enjambre.validate(p)))

    def test_objective_placeholder_con_sufijo(self):
        for objetivo in ("TODO: definir el objetivo real",
                         "TBD pendiente de definir",
                         "placeholder de relleno explicativo",
                         "pendiente: definir esto",
                         "sin objetivo todavia"):
            p = plan_sin_limites(); p["objective"] = objetivo
            self.assertTrue(any("placeholder" in e
                                for e in enjambre.validate(p)),
                            objetivo)
        for objetivo in ("Todo el equipo revisa el modulo x",
                         "Pendiente revisar el informe del frente"):
            p = plan_sin_limites(); p["objective"] = objetivo
            self.assertEqual(enjambre.validate(p), [], objetivo)

    def test_agentes_solo_mayusculas_rechazados(self):
        p = plan_sin_limites()
        p["agents"][1]["name"] = "LIDER"
        p["tasks"][1]["agent"] = "LIDER"
        self.assertTrue(any("mayusculas" in e
                            for e in enjambre.validate(p)))


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class Lectura733Test(unittest.TestCase):
    def test_lectura_por_ancestro_rechazada(self):
        home = os.path.expanduser("~")
        with tempfile.TemporaryDirectory() as zona:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            for lectura in ("/home", "/tmp", "/mnt", "/media",
                            "/opt", "/srv",
                            os.path.join(home, ".local"),
                            os.path.join(home, "workspace"),
                            os.path.dirname(zona)):
                if not os.path.isdir(lectura):
                    continue
                with self.assertRaises(SystemExit, msg=lectura):
                    enjambre.comando_solo_lectura(
                        ["true"], escribibles=[lab],
                        raiz_permitida=zona, lectura=[lectura],
                        red=True)
            # Lectura dentro de un escribible: no queda escribible.
            dentro = os.path.join(lab, "sub"); os.makedirs(dentro)
            with self.assertRaises(SystemExit):
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[lab], raiz_permitida=zona,
                    lectura=[dentro], red=True)

    def test_motivos_raiz_y_lectura(self):
        repo = os.path.realpath(enjambre.PERFILES_DEFECTO)
        self.assertIsNotNone(enjambre._motivo_raiz_invalida("/tmp"))
        self.assertIsNotNone(enjambre._motivo_raiz_invalida(
            os.path.join(repo, "scripts")))
        self.assertIsNotNone(enjambre._motivo_raiz_invalida(
            os.path.join(os.path.expanduser("~"), ".local")))
        self.assertIsNotNone(enjambre._motivo_lectura_invalida(
            "/home/otro"))
        self.assertIsNone(enjambre._motivo_lectura_invalida(
            os.path.join(repo, "scripts")))

    def test_lectura_concreta_extra_aceptada(self):
        with tempfile.TemporaryDirectory() as zona, \
                tempfile.TemporaryDirectory() as otra:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[lab], raiz_permitida=zona,
                lectura=[zona, otra], red=True)
            self.assertIn(otra, cmd)


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class CliExec734Test(unittest.TestCase):
    def _exec(self, args):
        enjambre_py = os.path.join(
            os.path.dirname(enjambre.__file__), "enjambre.py")
        return subprocess.run(
            [sys.executable, enjambre_py, "exec", *args],
            capture_output=True, text=True, timeout=60)

    def test_escribible_fuera_no_crea_nada(self):
        with tempfile.TemporaryDirectory() as base:
            zona = os.path.join(base, "zona"); os.makedirs(zona)
            r = self._exec(["--raiz", zona, "--escribible",
                            "../fuera-nuevo/sub",
                            "--permitir-red-sin-aislar",
                            "--", "true"])
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(os.path.exists(
                os.path.join(base, "fuera-nuevo")))
            self.assertEqual(os.listdir(zona), [])

    def test_escribible_por_symlink_no_crea_en_destino(self):
        with tempfile.TemporaryDirectory() as base:
            zona = os.path.join(base, "zona"); os.makedirs(zona)
            fuera = os.path.join(base, "fuera"); os.makedirs(fuera)
            os.symlink(fuera, os.path.join(zona, "link"))
            r = self._exec(["--raiz", zona, "--escribible",
                            "link/sub", "--permitir-red-sin-aislar",
                            "--", "true"])
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(os.listdir(fuera), [])
            self.assertFalse(os.path.exists(
                os.path.join(zona, "lab")))

    def test_raiz_symlink_a_tmp_no_crea_lab(self):
        antes = {n: os.path.lexists(os.path.join("/tmp", n))
                 for n in ("lab", "informe")}
        with tempfile.TemporaryDirectory() as base:
            enlace = os.path.join(base, "raiz-link")
            os.symlink("/tmp", enlace)
            r = self._exec(["--raiz", enlace,
                            "--permitir-red-sin-aislar",
                            "--", "true"])
            self.assertNotEqual(r.returncode, 0)
        for nombre, existia in antes.items():
            if not existia:
                self.assertFalse(os.path.lexists(
                    os.path.join("/tmp", nombre)))

    def test_escribible_fichero_error_claro_sin_traceback(self):
        with tempfile.TemporaryDirectory() as zona:
            pathlib.Path(zona, "lab").write_text("fichero")
            r = self._exec(["--raiz", zona,
                            "--permitir-red-sin-aislar",
                            "--", "true"])
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("no es directorio", r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(zona, "informe")))

    def test_lectura_ancestro_no_crea_lab(self):
        with tempfile.TemporaryDirectory() as zona:
            r = self._exec(["--raiz", zona, "--lectura", "/home",
                            "--permitir-red-sin-aislar",
                            "--", "true"])
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(os.listdir(zona), [])


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class Env746Test(unittest.TestCase):
    def test_heredar_y_extra_peligrosos_rechazados(self):
        with tempfile.TemporaryDirectory() as zona:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            for nombre in ("mi_token", "AWS_CREDENTIAL_FILE",
                           "HOME", "PATH", "LD_PRELOAD",
                           "PYTHONPATH", "SSH_AUTH_SOCK"):
                with self.assertRaises(SystemExit, msg=nombre):
                    enjambre.comando_solo_lectura(
                        ["true"], escribibles=[lab],
                        raiz_permitida=zona, red=True,
                        heredar_env=(nombre,))
                with self.assertRaises(SystemExit, msg=nombre):
                    enjambre.comando_solo_lectura(
                        ["true"], escribibles=[lab],
                        raiz_permitida=zona, red=True,
                        env_extra={nombre: "x"})
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[lab], raiz_permitida=zona,
                red=True, env_extra={"MI_VARIABLE": "ok"})
            self.assertIn("MI_VARIABLE", cmd)


class Escaneo736737Test(unittest.TestCase):
    def test_walk_con_error_es_fail_closed(self):
        def walk_roto(real, onerror=None):
            onerror(OSError(13, "Permission denied", real + "/sub"))
            yield from ()
        with mock.patch.object(enjambre.os, "walk", walk_roto):
            with self.assertRaises(SystemExit):
                enjambre._verificar_escribible("/zona/lab")
            with self.assertRaises(SystemExit):
                enjambre._verificar_lectura("/zona")

    @unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
    def test_hardlink_en_lectura_rechazado_git_residual(self):
        with tempfile.TemporaryDirectory() as zona, \
                tempfile.TemporaryDirectory() as fuera:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            canary = os.path.join(fuera, "canary.txt")
            pathlib.Path(canary).write_text("canary")
            os.link(canary, os.path.join(zona, "enlace.txt"))
            with self.assertRaises(SystemExit) as cm:
                enjambre.comando_solo_lectura(
                    ["true"], escribibles=[lab], raiz_permitida=zona,
                    red=True)
            self.assertIn("hardlink", str(cm.exception))
            os.unlink(os.path.join(zona, "enlace.txt"))
            os.makedirs(os.path.join(zona, ".git", "objects"))
            os.link(canary, os.path.join(
                zona, ".git", "objects", "obj"))
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[lab], raiz_permitida=zona,
                red=True)
            self.assertIn("--bind", cmd)


@unittest.skipUnless(shutil.which("bwrap"), "sin bubblewrap")
class Recursos741Test(unittest.TestCase):
    def test_limites_invalidos_rechazados_y_size_en_comando(self):
        with tempfile.TemporaryDirectory() as zona:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            cmd = enjambre.comando_solo_lectura(
                ["true"], escribibles=[lab], raiz_permitida=zona,
                red=True)
            self.assertIn("--size", cmd)
            self.assertEqual(
                cmd[cmd.index("--size") + 1],
                str(enjambre.TMPFS_DEFECTO_BYTES))
            for kwargs in ({"tmpfs_bytes": 0},
                           {"limite_fichero_bytes": -1},
                           {"limite_memoria_bytes": True},
                           {"limite_fichero_bytes": "1"},
                           {"limite_cpu_s": 0}):
                with self.assertRaises(SystemExit, msg=str(kwargs)):
                    enjambre.comando_solo_lectura(
                        ["true"], escribibles=[lab],
                        raiz_permitida=zona, red=True, **kwargs)

    def test_tmpfs_fichero_y_memoria_acotados_dentro(self):
        with tempfile.TemporaryDirectory() as zona:
            lab = os.path.join(zona, "lab"); os.makedirs(lab)
            codigo = (
                "def intenta(nombre, fn):\n"
                "    try:\n"
                "        fn(); print(nombre, 'OK')\n"
                "    except (OSError, MemoryError) as e:\n"
                "        print(nombre, 'bloqueado',"
                " type(e).__name__)\n"
                "intenta('tmpfs', lambda: open('/tmp/x','wb')"
                ".write(b'x'*20*1024*1024))\n"
                "intenta('fichero', lambda: open('lab/x','wb')"
                ".write(b'x'*2*1024*1024))\n"
                "intenta('memoria', lambda: bytearray(512*1024*1024))\n")
            cmd = enjambre.comando_solo_lectura(
                ["python3", "-c", codigo], escribibles=[lab],
                raiz_permitida=zona, permitir_red_sin_aislar=True,
                tmpfs_bytes=16 * 1024 * 1024,
                limite_fichero_bytes=1024 * 1024,
                limite_memoria_bytes=256 * 1024 * 1024)
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            for nombre in ("tmpfs", "fichero", "memoria"):
                self.assertIn(f"{nombre} bloqueado", r.stdout)


class Brief735740760Test(unittest.TestCase):
    def test_b_funcion_con_ruta_especial_no_ejecuta_nada(self):
        with tempfile.TemporaryDirectory() as base:
            especial = os.path.join(
                base, "con espacio ' y $(touch PWN-r4) "
                      "y `touch PWN2-r4`")
            os.makedirs(especial)
            m = enjambre.launch(
                plan_sin_limites(), os.path.join(especial, "b.db"),
                os.path.join(base, "briefs"))
            texto = pathlib.Path(m["briefs"]["a"]).read_text(
                encoding="utf-8")
            definicion = re.search(
                r"enjambre_board\(\) \{.*?\}; B=enjambre_board",
                texto)
            self.assertIsNotNone(definicion, texto)
            r = subprocess.run(
                ["bash", "-c", definicion.group(0) + "; $B --help"],
                cwd=base, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(base, "PWN-r4")))
            self.assertFalse(os.path.exists(
                os.path.join(base, "PWN2-r4")))

    def test_brief_md_contado_a_todo_el_equipo(self):
        brief = os.path.getsize(os.path.join(
            enjambre.PERFILES_DEFECTO, "detail", "brief.md"))
        equipo = enjambre._bytes_lectura(
            "arreglar", es_coordinador=False, equipo=True)
        solo = enjambre._bytes_lectura(
            "arreglar", es_coordinador=False, equipo=False)
        self.assertEqual(equipo - solo, brief)

    def test_db_larga_no_supera_presupuesto_en_silencio(self):
        with tempfile.TemporaryDirectory() as base:
            m = enjambre.launch(
                plan_sin_limites(), os.path.join(base, "b.db"),
                os.path.join(base, "briefs"))
            tope = max(m["arranque_bytes"].values())
            p = plan_sin_limites(); p["presupuesto_bytes"] = tope
            self.assertEqual(enjambre.validate(p), [])
            larga = os.path.join(base, "d" * 220)
            os.makedirs(larga)
            with self.assertRaises(SystemExit):
                enjambre.launch(p, os.path.join(larga, "b.db"),
                                os.path.join(base, "briefs2"))
            self.assertFalse(os.path.exists(
                os.path.join(larga, "b.db")))

    def test_residuales_declarados_donde_se_lee(self):
        self.assertIn("TOCTOU", enjambre.__doc__)
        self.assertIn("stdin/stdout/stderr", enjambre.__doc__)


if __name__ == "__main__":
    unittest.main()
