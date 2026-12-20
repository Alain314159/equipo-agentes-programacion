"""Regresion auditoria 2026-12-20 seq 2,9,10,11,12,13,14 (lanzador+perfiles)."""
import copy, json, os, pathlib, sqlite3, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import enjambre

REPO = pathlib.Path(__file__).resolve().parent.parent
P = {"objective": "x", "mode": "arreglar", "level": "estandar",
     "agents": [{"name": "a"}, {"name": "r"}],
     "tasks": [
         {"id": "t1", "agent": "a", "files": ["src/x.py"], "dentro": "d",
          "fuera": "f", "contrato": "c", "evidencia": "e", "parada": "p"},
         {"id": "rev", "agent": "r", "kind": "review", "reviews": "t1",
          "depends": ["t1"], "dentro": "d", "fuera": "f", "contrato": "c",
          "evidencia": "e", "parada": "p"}]}


def plan():
    return copy.deepcopy(P)


def biblioteca(d, manifiesto=None, perfil_texto="# Perfil auditor\nMetodo.\n"):
    """Biblioteca externa minima en d: manifiesto.json + perfiles/auditor.md."""
    os.makedirs(os.path.join(d, "perfiles"), exist_ok=True)
    pathlib.Path(d, "perfiles", "auditor.md").write_text(perfil_texto)
    skill = os.path.join(d, "SKILL.md")
    pathlib.Path(skill).write_text("# Skill\n")
    man = manifiesto if manifiesto is not None else {
        "version": 2,
        "perfiles": {"auditor": {
            "archivo": "perfiles/auditor.md", "skills": ["SKILL.md"],
            "permisos": {"fs": "solo-lectura", "write": ["lab/**", "informe/**"],
                         "exec": "no", "red": False}}},
        "frentes": {}}
    pathlib.Path(d, "manifiesto.json").write_text(json.dumps(man))
    return skill


class ZonasYKinds(unittest.TestCase):
    def test_zonas_normalizadas_solapan(self):
        for otra in ("./src/x.py", "src//x.py", "src/./x.py", "SRC/X.PY",
                     "src/", "src", "src/**", "src/*.py"):
            p = plan()
            p["tasks"][1].update(kind="write", files=[otra], depends=["t1"])
            # con dependencia el solape es legitimo; sin ella debe fallar
            p["tasks"][1]["depends"] = []
            del p["tasks"][1]["reviews"]
            assert enjambre.validate(p), otra

    def test_kind_write_variantes_y_sin_files(self):
        for kind in ("fix", "Write", "EDIT", "implement"):
            p = plan()
            p["tasks"][1].update(kind=kind, files=["src/x.py"], depends=[])
            del p["tasks"][1]["reviews"]
            assert enjambre.validate(p), kind
        p = plan(); p["tasks"][0]["files"] = []
        assert any("files" in e for e in enjambre.validate(p))
        p = plan(); p["tasks"][0]["kind"] = "inventado"
        assert any("kind" in e for e in enjambre.validate(p))

    def test_review_exige_depends_transitivo_y_verify_es_review(self):
        p = plan(); p["tasks"][1]["depends"] = []
        assert any("depends" in e for e in enjambre.validate(p))
        p = plan()
        p["tasks"].append({"id": "mid", "agent": "a", "kind": "read",
                           "depends": ["t1"], "dentro": "d", "fuera": "f",
                           "contrato": "c", "evidencia": "e", "parada": "p"})
        p["tasks"][1]["depends"] = ["mid"]  # transitivo a t1: ok
        assert enjambre.validate(p) == []
        p = plan(); p["tasks"][1].update(kind="verify", agent="a")
        assert enjambre.validate(p)  # revisor=autor tambien con verify


class TiposSinCrash(unittest.TestCase):
    def test_validate_tipos_estrictos_sin_crash(self):
        casos = [None, [], "x", {}, {"objective": 3},
                 {"objective": "x\ny", "agents": [], "tasks": []},
                 {"objective": "x", "perfiles_dir": 3,
                  "agents": [{"name": "a"}], "tasks": []},
                 {"objective": "x", "agents": "a", "tasks": []},
                 {"objective": "x", "agents": [{"name": ""}], "tasks": []},
                 {"objective": "x", "agents": [{"name": "a", "perfil": ["x"]}],
                  "tasks": []},
                 {"objective": "x", "agents": [{"name": "a"}],
                  "tasks": [{"agent": "a"}]},  # sin id: antes KeyError
                 ]
        for c in casos:
            errs = enjambre.validate(c)
            assert isinstance(errs, list) and errs, c
        p = plan(); p["tasks"][0]["depends"] = "t1"  # string, no por caracteres
        assert enjambre.validate(p)
        p = plan(); p["tasks"][0]["files"] = "src/x.py"
        assert enjambre.validate(p)
        p = plan(); p["tasks"][0]["meta"] = "x"
        assert enjambre.validate(p)
        p = plan(); p["agents"] = []; p["tasks"] = []
        assert enjambre.validate(p)  # plan vacio no valida

    def test_manifiesto_tipos_version_frentes(self):
        with tempfile.TemporaryDirectory() as d:
            for man in (
                    {"version": 99, "perfiles": {"auditor": {
                        "archivo": "perfiles/auditor.md", "skills": ["SKILL.md"]}}},
                    {"version": 2, "perfiles": {"auditor": "x"}},
                    {"version": 2, "perfiles": {"auditor": {
                        "archivo": 3, "skills": ["SKILL.md"]}}},
                    {"version": 2, "perfiles": {"auditor": {
                        "archivo": "perfiles/auditor.md", "skills": []}}},
                    {"version": 2, "perfiles": {"auditor": {
                        "archivo": "perfiles/auditor.md", "skills": ["SKILL.md"],
                        "frentes": ["fantasma"]}},
                     "frentes": {"otro": "auditor"}},
                    {"version": 2, "perfiles": {"auditor": {
                        "archivo": "perfiles/auditor.md", "skills": ["SKILL.md"]}},
                     "frentes": {"f1": "no-existe"}},
            ):
                biblioteca(d, manifiesto=man)
                p = plan(); p["perfiles_dir"] = d
                p["agents"][0]["perfil"] = "auditor"
                assert enjambre.validate(p), man

    def test_perfil_vacio_y_archivo_vacio(self):
        p = plan(); p["agents"][0]["perfil"] = ""
        assert enjambre.validate(p)
        with tempfile.TemporaryDirectory() as d:
            biblioteca(d, perfil_texto="  \n")
            p = plan(); p["perfiles_dir"] = d
            p["agents"][0]["perfil"] = "auditor"
            assert any("vacio" in e for e in enjambre.validate(p))


class ContencionYSKills(unittest.TestCase):
    def test_archivo_perfil_contenido(self):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "secreto.txt").write_text("SECRETO")
            for archivo in ("../secreto.txt", "/etc/passwd",
                            os.path.join(d, "secreto.txt")):
                man = {"version": 2, "perfiles": {"auditor": {
                    "archivo": archivo, "skills": ["SKILL.md"]}}}
                biblioteca(d, manifiesto=man)
                p = plan(); p["perfiles_dir"] = d
                p["agents"][0]["perfil"] = "auditor"
                errs, texto, _ = enjambre.perfil_agente(p, p["agents"][0])
                assert errs and "SECRETO" not in texto, archivo
            # symlink que escapa
            biblioteca(d)
            os.symlink("/etc/passwd", os.path.join(d, "perfiles", "link.md"))
            man = {"version": 2, "perfiles": {"auditor": {
                "archivo": "perfiles/link.md", "skills": ["SKILL.md"]}}}
            biblioteca(d, manifiesto=man)
            p = plan(); p["perfiles_dir"] = d
            p["agents"][0]["perfil"] = "auditor"
            assert enjambre.validate(p)

    def test_skill_ruta_contenida_o_nombre_logico(self):
        with tempfile.TemporaryDirectory() as d:
            biblioteca(d)
            # skill arbitraria fuera de raices y no SKILL.md: rechazada
            p = plan(); p["perfiles_dir"] = d
            p["agents"][0]["skills"] = ["/etc/passwd"]
            assert enjambre.validate(p)
            # relativa a perfiles_dir: resuelta absoluta, no al CWD
            p = plan(); p["perfiles_dir"] = d
            p["agents"][0]["skills"] = ["SKILL.md"]
            errs, _, skills = enjambre.perfil_agente(p, p["agents"][0])
            assert errs == [] and skills == [os.path.join(d, "SKILL.md")]
            # nombre logico contra skills_dir declarado
            raiz = os.path.join(d, "skills")
            os.makedirs(os.path.join(raiz, "mi-skill"))
            pathlib.Path(raiz, "mi-skill", "SKILL.md").write_text("# S\n")
            p = plan(); p["skills_dir"] = raiz
            p["agents"][0]["skills"] = ["mi-skill"]
            errs, _, skills = enjambre.perfil_agente(p, p["agents"][0])
            assert errs == [] and skills[0].endswith("mi-skill/SKILL.md")
            p["agents"][0]["skills"] = ["no-existe-esta-skill"]
            assert enjambre.validate(p)


class PermisosSoloLectura(unittest.TestCase):
    def _plan_auditor(self, d, files):
        biblioteca(d)
        p = plan(); p["perfiles_dir"] = d
        p["agents"][0]["perfil"] = "auditor"
        p["tasks"][0]["files"] = files
        return p

    def test_write_fuera_de_permisos_rechazado(self):
        with tempfile.TemporaryDirectory() as d:
            assert enjambre.validate(self._plan_auditor(d, ["src/x.py"]))
            assert enjambre.validate(
                self._plan_auditor(d, ["lab/poc.c", "informe/nota.md"])) == []
            # kind fix tambien es escritura
            p = self._plan_auditor(d, ["src/x.py"])
            p["tasks"][0]["kind"] = "fix"
            assert enjambre.validate(p)
            # tarea read sobre la zona auditada: ok (solo lectura)
            p = self._plan_auditor(d, ["src/x.py"])
            p["tasks"][0]["kind"] = "read"
            assert enjambre.validate(p) == []

    def test_plan_estrecha_nunca_amplia(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._plan_auditor(d, ["lab/poc.c"])
            p["agents"][0]["permisos"] = {"write": ["lab/**"]}
            assert enjambre.validate(p) == []
            p = self._plan_auditor(d, ["src/x.py"])
            p["agents"][0]["permisos"] = {"write": ["src/**"]}  # amplia
            assert any("amplia" in e for e in enjambre.validate(p))
            p = self._plan_auditor(d, ["lab/poc.c"])
            p["agents"][0]["permisos"] = {"exec": "lab"}  # perfil: exec no
            assert any("amplia" in e for e in enjambre.validate(p))

    def test_sin_perfil_comportamiento_anterior(self):
        assert enjambre.validate(plan()) == []


class SeguridadPerfil(unittest.TestCase):
    def _seg(self):
        p = plan(); p.update(mode="seguridad", level="profundo")
        p["tasks"].append({"id": "alc", "agent": "a", "kind": "scope",
                           "dentro": "d", "fuera": "f", "contrato": "c",
                           "evidencia": "e", "parada": "p"})
        return p

    def test_seguridad_sin_perfil_rechazado_salvo_motivo(self):
        assert any("perfil" in e for e in enjambre.validate(self._seg()))
        p = self._seg()
        for a in p["agents"]:
            a["sin_perfil_motivo"] = "coordinador humano"
        assert enjambre.validate(p) == []


class BibliotecaEnRepo(unittest.TestCase):
    def test_manifiesto_v2_en_repo_y_defecto_relativo(self):
        man = json.loads((REPO / "manifiesto.json").read_text())
        assert man["version"] == 2
        assert len(man["perfiles"]) == 8
        for nombre, datos in man["perfiles"].items():
            assert (REPO / datos["archivo"]).is_file(), nombre
            assert datos["skills"] and all("/" not in s for s in datos["skills"])
            assert datos["permisos"]["write"] is not None
        # defecto relativo al script: sin perfiles_dir resuelve la del repo
        assert os.path.realpath(enjambre.PERFILES_DEFECTO) == str(REPO)
        p = plan(); p["agents"][0]["perfil"] = "auditor-codigo-c"
        p["tasks"][0].update(kind="read", files=["src/x.py"])
        assert enjambre.validate(p) == []


class Launch(unittest.TestCase):
    def test_launch_persiste_agent_kind_reviews_y_brief_completo(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "sub", "b.db")
            out = os.path.join(d, "briefs")
            m = enjambre.launch(plan(), db, out)
            con = sqlite3.connect(db); con.row_factory = sqlite3.Row
            t = {r["id"]: dict(r) for r in con.execute("SELECT * FROM tasks")}
            meta_rev = json.loads(t["rev"]["meta"])
            assert meta_rev["agent"] == "r" and meta_rev["kind"] == "review"
            assert meta_rev["reviews"] == "t1" and meta_rev["owner"] == "r"
            assert json.loads(t["t1"]["meta"])["agent"] == "a"
            brief = pathlib.Path(m["briefs"]["r"]).read_text()
            for campo in ("OBJETIVO:", "MODO/NIVEL:", "CONTEXTO:", "DENTRO:",
                          "FUERA:", "CONTRATO:", "RESTRICCIONES:",
                          "EVIDENCIA EXIGIDA:", "PUBLICAR:",
                          "BUZON OBLIGATORIO:", "PARADA/ESCALADO:",
                          "SUPUESTOS:", "reviews: t1", "depends: t1",
                          os.path.abspath(db)):
                assert campo in brief, campo
            assert "<skill>" not in brief
            assert os.path.join(str(REPO), "scripts", "board.py") in brief

    def test_launch_atomico_fallo_no_deja_db_ni_briefs(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "b.db"); out = os.path.join(d, "briefs")
            real = enjambre.board
            llamadas = {"n": 0}
            def board_falla(*args):
                llamadas["n"] += 1
                if llamadas["n"] == 3:
                    raise SystemExit("board rechaza")
                return real(*args)
            enjambre.board = board_falla
            try:
                with self.assertRaises(SystemExit):
                    enjambre.launch(plan(), db, out)
            finally:
                enjambre.board = real
            assert not os.path.exists(db)
            assert not os.path.exists(out) or not os.listdir(out)
            # reintento tras el fallo: la db no quedo envenenada
            enjambre.launch(plan(), db, out)
            assert os.path.exists(db)

    def test_launch_registra_permisos_y_hashes(self):
        with tempfile.TemporaryDirectory() as d:
            biblioteca(d)
            p = plan(); p["perfiles_dir"] = d
            p["agents"][0]["perfil"] = "auditor"
            p["tasks"][0].update(kind="read", files=["src/x.py"])
            db = os.path.join(d, "b.db")
            m = enjambre.launch(p, db, os.path.join(d, "briefs"))
            con = sqlite3.connect(db)
            metas = [json.loads(r[0]) for r in con.execute(
                "SELECT meta FROM events WHERE type='note'")]
            reg = [x for x in metas if x.get("perfil") == "auditor"]
            assert reg and reg[0]["permisos"]["write"] == ["lab/**", "informe/**"]
            assert len(reg[0]["sha256_manifiesto"]) == 64
            assert len(reg[0]["sha256_perfil"]) == 64
            brief = pathlib.Path(m["briefs"]["a"]).read_text()
            assert "lab/**" in brief and "no puede impedir" in brief


class Verify(unittest.TestCase):
    def _verify(self, actions, report):
        real = enjambre.board
        enjambre.board = lambda db, cmd: (
            {"actions": actions} if cmd == "next-actions" else report)
        try:
            return enjambre.verify("x.db")
        finally:
            enjambre.board = real

    REP_OK = {"outcome": "success",
              "final_report": {"resultado": "hecho", "evidencia": "tests",
                               "pendiente": "ninguno"},
              "success_criteria": {"sin_tareas_abiertas": True},
              "tasks": {"done": 2}, "unacked_important": 0,
              "cost_known": True}

    def test_verify_no_aprueba_fracasos(self):
        for actions, rep in (
                ([{"action": "important-sin-entregar"}], self.REP_OK),
                ([{"action": "coste-sin-registrar"}], self.REP_OK),
                ([{"action": "accion-desconocida"}], self.REP_OK),
                ([], {**self.REP_OK, "outcome": "failed"}),
                ([], {**self.REP_OK, "outcome": None}),
                ([], {**self.REP_OK, "final_report": {
                    "resultado": "", "evidencia": "", "pendiente": None}}),
                ([], {**self.REP_OK, "success_criteria": {"x": False}}),
                ([], "no-json"),
        ):
            assert not self._verify(actions, rep)["ok"], (actions, rep)
        assert not self._verify("no-json", self.REP_OK)["ok"]

    def test_verify_no_bloquea_avisos_legitimos(self):
        v = self._verify(
            [{"action": "impuesto-coordinacion"},
             {"action": "placement-caducado"},
             {"action": "reserva-caducada"}], self.REP_OK)
        assert v["ok"] and len(v["advisories"]) == 3


if __name__ == "__main__":
    unittest.main()
