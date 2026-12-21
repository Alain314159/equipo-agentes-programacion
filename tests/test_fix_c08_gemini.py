"""Fix c08 (z29 F1-F11 + z40 gemini): mocks locales, sin Gemini real."""
import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import gemini_worker as gw  # noqa: E402

MAPA = ("# Mapa del proyecto: x\n## Que es\n"
        "- [hecho] es una app — evidencia: `README.md`\n"
        "## Modulos y responsabilidades\n"
        "- [inferencia] modulo principal — evidencia: ninguna directa\n"
        "## Puntos de entrada\n"
        "- [inferencia] entrada principal — evidencia: ninguna directa\n"
        "## Flujos principales\n"
        "- [inferencia] flujo de arranque — evidencia: ninguna directa\n"
        "## Donde tocar para cambios tipicos\n"
        "- [inferencia] tocar el modulo — evidencia: ninguna directa\n"
        "## Riesgos y zonas fragiles\n"
        "- [inferencia] zona fragil — evidencia: ninguna directa\n"
        "## Autoauditoria\nsin correcciones\n"
        "## Checklist de completitud\ncubierto\n")


def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True,
                   capture_output=True, text=True, timeout=30)


def make_repo(base, name="repo", slug="publico/repo", tracking=True):
    repo = os.path.join(base, name)
    os.makedirs(repo)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@t.t")
    git(repo, "config", "user.name", "t")
    with open(os.path.join(repo, "README.md"), "w") as fh:
        fh.write("# publico HEAD\n")
    with open(os.path.join(repo, "app.py"), "w") as fh:
        fh.write("def publica():\n    pass\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "base")
    if slug:
        git(repo, "remote", "add", "origin",
            f"https://github.com/{slug}.git")
        if tracking:
            git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo


def args_base(**kw):
    base = {"timeout": 5, "model": None, "public": True,
            "allow_unverified": False, "repo": None, "out": None,
            "budget": 30000, "force": False, "verify": False}
    base.update(kw)
    return argparse.Namespace(**base)


def verificada(slug="publico/repo"):
    return {"estado": "verificada-publica", "detalle": "ok",
            "repo_github": slug, "remotos_verificados": [slug],
            "remotos_sin_verificar": []}


class OrigenTodosLosRootsTest(unittest.TestCase):
    """F1: --repo no tapa los inputs; el symlink hereda su destino."""

    def test_repo_declarado_y_segundo_input_se_verifican(self):
        with tempfile.TemporaryDirectory() as d:
            pub = make_repo(d, "pub")
            priv = make_repo(d, "priv", slug="yo/privado")
            entrada = os.path.join(priv, "datos.txt")
            with open(entrada, "w") as fh:
                fh.write("x")
            vistos = []

            def fake_verify(root, allow=False):
                vistos.append(os.path.realpath(root))
                return verificada()

            a = args_base(repo=pub)
            with mock.patch.object(gw, "verify_visibility", fake_verify):
                out = gw._origin_gate(a, "ask", [entrada])
            self.assertEqual(vistos, [os.path.realpath(pub),
                                      os.path.realpath(priv)])
            self.assertEqual(out["estado"], "verificada-publica")
            self.assertEqual(len(out["raices_verificadas"]), 2)

    def test_symlink_hereda_repo_del_destino(self):
        with tempfile.TemporaryDirectory() as d:
            pub = make_repo(d, "pub")
            priv = make_repo(d, "priv", slug="yo/privado")
            destino = os.path.join(priv, "secreto.txt")
            with open(destino, "w") as fh:
                fh.write("PRIVADO")
            enlace = os.path.join(pub, "enlace.txt")
            os.symlink(destino, enlace)
            vistos = []
            with mock.patch.object(
                    gw, "verify_visibility",
                    side_effect=lambda root, allow=False:
                    vistos.append(os.path.realpath(root))
                    or verificada()):
                gw._origin_gate(args_base(), "ask", [enlace])
            self.assertEqual(vistos, [os.path.realpath(priv)])

    def test_entrada_sin_repo_degrada_estado(self):
        with tempfile.TemporaryDirectory() as d:
            pub = make_repo(d, "pub")
            suelto = os.path.join(d, "suelto.txt")
            with open(suelto, "w") as fh:
                fh.write("x")
            err = io.StringIO()
            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    contextlib.redirect_stderr(err):
                out = gw._origin_gate(
                    args_base(repo=pub), "ask", [suelto])
            self.assertEqual(out["estado"], "verificada-parcial")
            self.assertEqual(out["entradas_sin_repo"], ["suelto.txt"])
            self.assertIn("AVISO DURO", err.getvalue())


def con_rewrite(clave, valor):
    """insteadOf/pushInsteadOf de config real (local/global) sin
    depender del git de la maquina: 766 ignora el global por
    entorno y hay wrappers que borran claves url.* del config
    local; se mockea solo la lectura de config, la reescritura
    y la puerta corren de verdad."""
    real = gw._git_config_regexp

    def fake(repo, pattern):
        if pattern.startswith("^url"):
            return [(clave.lower(), valor)]
        return real(repo, pattern)

    return mock.patch.object(gw, "_git_config_regexp",
                             side_effect=fake)


class VisibilidadEfectivaTest(unittest.TestCase):
    """F2: solo GitHub real y URL efectiva (insteadOf/pushInsteadOf)."""

    def test_parse_solo_transportes_reales(self):
        for url in ("https://github.com/o/r.git", "git://github.com/o/r",
                    "ssh://git@github.com/o/r", "git@github.com:o/r"):
            self.assertEqual(gw.parse_github_remote(url), "o/r", url)
        for url in ("github.com/o/r", "file://github.com/o/r",
                    "ftp://github.com/o/r", "http://github.com/o/r"):
            self.assertIsNone(gw.parse_github_remote(url), url)

    def _verify_con_rewrite_local(self, repo, clave, valor):
        def runner(cmd, **kw):
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"visibility": "PUBLIC",
                                    "isPrivate": False}), "")

        with con_rewrite(clave, valor):
            return gw.verify_visibility(
                repo, True, runner=runner,
                which=lambda _: "/usr/bin/gh")

    def test_insteadof_global_no_verifica_como_github(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            out = self._verify_con_rewrite_local(
                repo, "url.https://privado.invalid/.insteadOf",
                "https://github.com/")
            self.assertEqual(out["estado"], "permitida-sin-verificar")
            self.assertIn("privado.invalid",
                          out["remotos_sin_verificar"])

    def test_pushinsteadof_global_no_verifica_como_github(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            git(repo, "config", "remote.origin.pushurl",
                "https://github.com/publico/repo.git")
            out = self._verify_con_rewrite_local(
                repo, "url.https://push.invalid/.pushInsteadOf",
                "https://github.com/")
            self.assertEqual(out["estado"], "permitida-sin-verificar")
            self.assertIn("push.invalid", out["remotos_sin_verificar"])


class ProjectMapHeadTest(unittest.TestCase):
    """F3: material solo de HEAD publicado, sin working tree/symlink."""

    def test_material_solo_head(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            # Symlink rastreado a un no-rastreado dentro de la raiz.
            with open(os.path.join(repo, "interno.txt"), "w") as fh:
                fh.write("INTERNO-NO-PUBLICADO")
            os.symlink("interno.txt", os.path.join(repo, "link.md"))
            git(repo, "add", "link.md")
            git(repo, "commit", "-qm", "link")
            # Cambios locales: modificado, staged nuevo y no rastreado.
            with open(os.path.join(repo, "README.md"), "w") as fh:
                fh.write("# cambio SIN PUBLICAR\n")
            with open(os.path.join(repo, "app.py"), "a") as fh:
                fh.write("\ndef simbolo_nuevo():\n    pass\n")
            with open(os.path.join(repo, "nuevo_privado.py"), "w") as fh:
                fh.write("def staged():\n    pass\n")
            git(repo, "add", "nuevo_privado.py")
            with open(os.path.join(repo, "oculto.py"), "w") as fh:
                fh.write("def oculto():\n    pass\n")
            self.assertEqual(gw._material_rels(repo),
                             ["README.md", "app.py"])
            keys = gw.key_files(repo)
            self.assertIn("# publico HEAD", keys)
            self.assertNotIn("SIN PUBLICAR", keys)
            self.assertNotIn("INTERNO", keys)
            tree = gw.repo_tree(repo)
            for fuera in ("nuevo_privado", "oculto", "link.md",
                          "interno"):
                self.assertNotIn(fuera, tree)
            smap = gw.syntactic_map(repo, 6000)
            self.assertIn("publica", smap)
            self.assertNotIn("simbolo_nuevo", smap)
            self.assertNotIn("oculto", smap)
            self.assertIn("(1 archivos de codigo de HEAD", smap)

    def test_head_sin_publicar_bloquea_y_allow_degrada(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)   # tracking en el primer commit
            with open(os.path.join(repo, "app.py"), "a") as fh:
                fh.write("\ndef extra():\n    pass\n")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "sin publicar")
            boom = AssertionError("no debe enviar")
            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(gw, "call_gemini",
                                      side_effect=boom):
                with self.assertRaises(gw.PrivacyBlocked):
                    gw.cmd_project_map(args_base(repo=repo))
            out = io.StringIO()
            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(gw, "call_gemini",
                                      return_value=(MAPA, 0.1)), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(out):
                gw.cmd_project_map(args_base(
                    repo=repo, allow_unverified=True))
            self.assertIn("permitida-sin-verificar", out.getvalue())

    def test_sin_head_bloquea(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "vacio")
            os.mkdir(repo)
            git(repo, "init", "-q")
            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(
                        gw, "call_gemini",
                        side_effect=AssertionError("no debe enviar")):
                with self.assertRaises(gw.PrivacyBlocked):
                    gw.cmd_project_map(args_base(repo=repo))

    def test_prompt_sin_material_local(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            with open(os.path.join(repo, "README.md"), "w") as fh:
                fh.write("SIN-PUBLICAR-MARKER\n")
            capturado = {}

            def fake_call(prompt, *a, **kw):
                capturado["prompt"] = prompt
                return MAPA, 0.1

            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(gw, "call_gemini", fake_call), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                gw.cmd_project_map(args_base(repo=repo))
            self.assertIn("# publico HEAD", capturado["prompt"])
            self.assertNotIn("SIN-PUBLICAR-MARKER", capturado["prompt"])


class ReadInputTest(unittest.TestCase):
    """F5 + z40 F1: cota, regular y error limpio sin traceback."""

    def test_inexistente_y_no_regular(self):
        with self.assertRaises(gw.InputError):
            gw._read_input("/tmp/no-existe-c08.md", "prompt")
        with self.assertRaises(gw.InputError):
            gw._read_input("/dev/zero", "prompt")
        with tempfile.TemporaryDirectory() as d:
            fifo = os.path.join(d, "fifo")
            os.mkfifo(fifo)
            with self.assertRaises(gw.InputError):
                gw._read_input(fifo, "prompt")

    def test_cota_cabeza_cola_y_cola_log(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "grande.txt")
            with open(path, "w") as fh:
                fh.write("A" * 300000 + "COLA-FINAL")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                texto = gw._read_input(path, "prompt")
            self.assertLess(len(texto), gw.MAX_INPUT + 200)
            self.assertTrue(texto.endswith("COLA-FINAL"))
            self.assertIn("AVISO DURO truncado", err.getvalue())
            with contextlib.redirect_stderr(io.StringIO()):
                cola = gw._read_input(path, "log", limite=60000,
                                      cola=True)
            self.assertEqual(len(cola), 60000)
            self.assertTrue(cola.endswith("COLA-FINAL"))

    def test_cli_inexistente_rc2_sin_traceback(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(
                [sys.executable,
                 os.path.join(os.path.abspath(SCRIPTS),
                              "gemini_worker.py"),
                 "--public", "ask", "--prompt-file",
                 os.path.join(d, "no.md")],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 2)
            self.assertIn("ERROR prompt no accesible", r.stderr)
            self.assertNotIn("Traceback", r.stderr)


class ValidadoresTest(unittest.TestCase):
    """F6: citas fabricadas y secciones vacias no validan."""

    def test_diff_cabecera_dentro_de_hunk_es_contenido(self):
        diff = ("diff --git a/real.py b/real.py\n--- a/real.py\n"
                "+++ b/real.py\n@@ -1,1 +1,3 @@\n x = 1\n"
                "+++ evil.py\n+y = 2\n")
        files, lineas = gw._diff_citas(diff)
        self.assertEqual(files, {"real.py"})
        self.assertEqual(lineas["real.py"], {1, 2, 3})
        self.assertFalse(gw.validate_review(
            "[menor] evil.py:2 - problema - porque", diff)["valido"])
        self.assertTrue(gw.validate_review(
            "[menor] real.py:2 - problema - porque", diff)["valido"])

    def test_board_task_exige_contenido(self):
        self.assertFalse(gw.validate_board_task("1) 2) 3)")["valido"])
        self.assertFalse(gw.validate_board_task(
            "1) riesgos:\n2) casos borde: y\n"
            "3) sugerencia: z")["valido"])
        self.assertTrue(gw.validate_board_task(
            "1) riesgos: pierde estado\n"
            "2) casos borde: entrada vacia\n"
            "3) sugerencia: guardar estado")["valido"])
        self.assertTrue(gw.validate_board_task(
            "1) riesgos\n- pierde estado\n2) casos borde\n"
            "- entrada vacia\n3) sugerencia\n"
            "- guardar estado")["valido"])

    def test_evidencia_con_escape_no_valida(self):
        texto = MAPA.replace("`README.md`", "`../README.md`")
        self.assertFalse(
            gw.validate_project_map(texto, {"README.md"})["valido"])
        texto = MAPA.replace("`README.md`", "`./README.md`")
        self.assertTrue(
            gw.validate_project_map(texto, {"README.md"})["valido"])
        ok, _only, missing = gw.verify_cited(
            "ver `../app.py` y `app.py`", "/repo", {"app.py"},
            {"app.py": ["app.py"]})
        self.assertEqual(ok, ["app.py"])
        self.assertEqual(missing, ["../app.py"])

    def test_ask_vacio_no_valido(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "prompt.txt")
            with open(path, "w") as fh:
                fh.write("hola")
            out = io.StringIO()
            with mock.patch.object(gw, "call_gemini",
                                   return_value=("", 0.1)), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(out):
                gw.cmd_ask(args_base(prompt_file=path))
            data = json.loads(out.getvalue())
            self.assertFalse(data["validacion"]["valido"])


class TeamYOutTest(unittest.TestCase):
    """F4/F10: public al entrar, modelo propagado, --out con guarda."""

    def test_team_sin_public_no_lanza_mapeador(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            boom = AssertionError("no debe lanzar nada")
            with mock.patch.object(gw.subprocess, "run",
                                   side_effect=boom), \
                    mock.patch.object(gw, "call_gemini",
                                      side_effect=boom):
                with self.assertRaises(gw.PrivacyBlocked):
                    gw.cmd_project_map_team(
                        args_base(repo=repo, public=False))

    def test_team_propaga_modelo_y_public(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            comandos = []
            real_run = subprocess.run

            def fake_run(cmd, **kw):
                if cmd[0] == "git":
                    return real_run(cmd, timeout=kw.pop("timeout", 30),
                                    **kw)
                comandos.append(cmd)
                if "repo_map.py" in cmd[1]:
                    return subprocess.CompletedProcess(
                        cmd, 0, "# Mapa de repo: x (1 archivos)\n"
                                "- `app.py` — publica:1\n", "")
                out_path = cmd[cmd.index("--out") + 1]
                with open(out_path, "w") as fh:
                    fh.write("> Generado por Gemini, NO verificado\n\n"
                             + MAPA)
                return subprocess.CompletedProcess(cmd, 0, "{}", "")

            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(gw.subprocess, "run", fake_run), \
                    mock.patch.object(gw, "call_gemini",
                                      return_value=("SIN ERRORES",
                                                    0.1)), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                gw.cmd_project_map_team(
                    args_base(repo=repo, model="modelo-x"))
            mapeador = next(c for c in comandos
                            if "project-map" in c)
            self.assertIn("--public", mapeador)
            self.assertEqual(
                mapeador[mapeador.index("--model") + 1], "modelo-x")

    def test_out_existente_y_sensible(self):
        with tempfile.TemporaryDirectory() as d:
            repo = make_repo(d)
            out_path = os.path.join(d, "mapa.md")
            with open(out_path, "w") as fh:
                fh.write("ORIGINAL")
            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(
                        gw, "call_gemini",
                        side_effect=AssertionError("no debe enviar")):
                with self.assertRaises(gw.InputError):
                    gw.cmd_project_map(
                        args_base(repo=repo, out=out_path))
            with open(out_path) as fh:
                self.assertEqual(fh.read(), "ORIGINAL")
            with mock.patch.object(gw, "verify_visibility",
                                   return_value=verificada()), \
                    mock.patch.object(gw, "call_gemini",
                                      return_value=(MAPA, 0.1)), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                gw.cmd_project_map(args_base(
                    repo=repo, out=out_path, force=True))
            with open(out_path) as fh:
                self.assertIn("Mapa del proyecto", fh.read())
            with self.assertRaises(gw.PrivacyBlocked):
                gw.cmd_project_map(args_base(
                    repo=repo, out=os.path.join(d, ".env"),
                    force=True))


class CliYVariosTest(unittest.TestCase):
    """z40 F4 timeout/budget, F7 nombres, F8 UTF-16, F11 reintento."""

    def test_timeout_y_budget_validados(self):
        parser = gw.build_parser()
        for argv in (["--timeout", "0", "ask", "--prompt-file", "x"],
                     ["--timeout", "-5", "ask", "--prompt-file", "x"],
                     ["--timeout", "3601", "ask", "--prompt-file", "x"],
                     ["--public", "project-map", "--repo", "x",
                      "--budget", "10"],
                     ["--public", "project-map", "--repo", "x",
                      "--budget", "999999"]):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit, msg=str(argv)):
                    parser.parse_args(argv)
        a = parser.parse_args(
            ["--timeout", "3600", "--public", "ask",
             "--prompt-file", "x"])
        self.assertEqual(a.timeout, 3600)
        with mock.patch.object(
                gw.subprocess, "run",
                side_effect=AssertionError("no debe llamar")):
            with self.assertRaises(ValueError):
                gw.call_gemini("hola", timeout=0, public=True)
            with self.assertRaises(ValueError):
                gw.call_gemini("hola", timeout=10 ** 18, public=True)

    def test_rutas_sensibles_y_falsos_positivos(self):
        for nombre in ("apikey.txt", "accessToken.txt", "token.txt",
                       "passwd", "shadow", "kubeconfig", ".envrc",
                       "id_dsa", "auth.json", "wallet.dat",
                       "service-account.json", "private.txt",
                       ".docker/config.json", "terraform.tfstate"):
            self.assertTrue(
                gw._ruta_sensible("/tmp/x/" + nombre), nombre)
        for nombre in ("tokenizer.py", "auth.py", "app.py",
                       "tokens.py"):
            self.assertFalse(
                gw._ruta_sensible("/tmp/x/" + nombre), nombre)

    def test_imagen_utf16_con_secreto_bloquea(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "captura.png")
            texto = "token ghp_" + "A" * 36
            with open(path, "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
                         + texto.encode("utf-16-le"))
            with self.assertRaises(gw.PrivacyBlocked):
                gw.validate_images([path])

    def test_reintento_no_por_subcadena(self):
        llamadas = []

        def fake_run(cmd, **kw):
            llamadas.append(cmd)
            return subprocess.CompletedProcess(
                cmd, 1, "", "error 14290 y 1503")

        with mock.patch.object(gw.subprocess, "run", fake_run), \
                mock.patch.object(gw.time, "sleep") as dormir:
            with self.assertRaises(SystemExit):
                gw.call_gemini("hola", public=True)
        self.assertEqual(len(llamadas), 1)
        dormir.assert_not_called()


if __name__ == "__main__":
    unittest.main()
