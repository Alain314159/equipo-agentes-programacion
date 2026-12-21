"""Fase g09: perfiles de seguridad reequipados, skills exactas por
tarea (contratos/oraculos/poc-foundry/verificacion-ciega/
reporte-limpio), sin duplicar patrones-seguridad/INDICE.md ni scripts/kit_ciego.py."""
import json, os, pathlib, shutil, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import enjambre

REPO = pathlib.Path(__file__).resolve().parent.parent
MAN = json.loads((REPO / "manifiesto.json").read_text())
NUEVAS = ["contratos-evm", "oraculos-precios", "poc-foundry-fork",
          "verificacion-ciega", "reporte-limpio"]


def plan(perfil, tipo=None):
    t = {"id": "t1", "agent": "a", "kind": "audit", "files": ["src/x.py"],
         "dentro": "d", "fuera": "f", "contrato": "c", "evidencia": "e",
         "parada": "p"}
    if tipo:
        t["tipo"] = tipo
    return {"objective": "auditar objetivo real", "mode": "seguridad",
            "level": "profundo", "coordinator": "a",
            "agents": [{"name": "a", "perfil": perfil},
                       {"name": "b", "perfil": "verificador-independiente"}],
            "tasks": [t,
                      {"id": "alc", "agent": "a", "kind": "scope",
                       "dentro": "d", "fuera": "f", "contrato": "c",
                       "evidencia": "e", "parada": "p"},
                      {"id": "rev", "agent": "b", "kind": "review",
                       "reviews": "t1", "depends": ["t1"], "dentro": "d",
                       "fuera": "f", "contrato": "c", "evidencia": "e",
                       "parada": "p"}]}


def nombres_skills(info):
    return [pathlib.Path(s).parent.name for s in info["skills"]]


class SkillsPorTarea(unittest.TestCase):
    def test_todos_perfiles_y_tipos_validan(self):
        for nombre, datos in MAN["perfiles"].items():
            assert enjambre.validate(plan(nombre)) == [], nombre
            for tipo in datos.get("tareas", {}):
                assert enjambre.validate(plan(nombre, tipo)) == [], \
                    (nombre, tipo)

    def test_tipo_carga_solo_sus_skills(self):
        p = plan("reproductor-poc", "poc-foundry")
        info = enjambre.perfil_info(p, p["agents"][0])
        assert nombres_skills(info) == ["libfuzzer", "source-code-review",
                                        "poc-foundry-fork"]
        assert info["skills_tarea"] == {"poc-foundry": ["poc-foundry-fork"]}
        # sin tipo: solo base, ninguna de tarea
        p = plan("reproductor-poc")
        info = enjambre.perfil_info(p, p["agents"][0])
        assert "poc-foundry-fork" not in nombres_skills(info)
        # oraculos no arrastra contratos-evm en el verificador
        p = plan("verificador-independiente", "oraculos")
        info = enjambre.perfil_info(p, p["agents"][0])
        assert "oraculos-precios" in nombres_skills(info)
        assert "contratos-evm" not in nombres_skills(info)

    def test_tipo_ajeno_al_perfil_rechazado(self):
        errs = enjambre.validate(plan("auditor-codigo-c", "contratos"))
        assert any("no declarado en perfil auditor-codigo-c" in e
                   for e in errs), errs
        errs = enjambre.validate(plan("reproductor-poc", "Tipo Malo"))
        assert any("tipo debe ser slug" in e for e in errs), errs

    def test_base_sin_duplicar_protocolo(self):
        # enjambre-seguridad sigue en el repo pero fuera de la base:
        # el brief ya manda leer SKILL.md+detail (duplicaba arranque)
        assert (REPO / "skills/enjambre-seguridad/SKILL.md").is_file()
        for nombre, datos in MAN["perfiles"].items():
            assert "enjambre-seguridad" not in datos["skills"], nombre
            for refs in datos.get("tareas", {}).values():
                assert "enjambre-seguridad" not in refs, nombre
        assert MAN["perfiles"]["divulgacion-cve"]["skills"] == \
            ["reporte-limpio"]

    def test_skills_nuevas_cortas_y_referencian_sin_duplicar(self):
        for nombre in NUEVAS:
            ruta = REPO / "skills" / nombre / "SKILL.md"
            texto = ruta.read_text()
            assert 0 < ruta.stat().st_size < 3000, nombre
            assert f"name: {nombre}" in texto, nombre
        ciega = (REPO / "skills/verificacion-ciega/SKILL.md").read_text()
        assert "scripts/kit_ciego.py" in ciega and "patrones-seguridad/INDICE.md" in ciega
        assert "patrones-seguridad/INDICE.md" in (REPO / "skills/contratos-evm/SKILL.md").read_text()
        # ninguna skill nueva despacha a Gemini
        for nombre in NUEVAS:
            texto = (REPO / "skills" / nombre / "SKILL.md").read_text()
            assert "gemini" not in texto.lower() or \
                "sin gemini" in texto.lower(), nombre

    def test_manifiesto_tareas_invalido_rechazado(self):
        with tempfile.TemporaryDirectory() as d:
            base = pathlib.Path(d)
            (base / "perfiles").mkdir()
            (base / "perfiles/auditor.md").write_text("# Auditor\nMetodo.\n")
            (base / "SKILL.md").write_text("# Skill\n")
            man = {"version": 2, "frentes": {}, "perfiles": {"auditor": {
                "archivo": "perfiles/auditor.md", "skills": ["SKILL.md"],
                "tareas": {"Contratos": ["SKILL.md", "SKILL.md"]},
                "permisos": {"fs": "solo-lectura",
                             "write": ["lab/**", "informe/**"],
                             "exec": "no", "red": False}}}}
            (base / "manifiesto.json").write_text(json.dumps(man))
            _, errs = enjambre.cargar_manifiesto(d)
            assert any("tipo de tarea invalido" in e for e in errs), errs
            assert any("duplicadas" in e for e in errs), errs

    def test_presupuesto_cuenta_skills_de_tarea(self):
        p = plan("reproductor-poc")
        info = enjambre.perfil_info(p, p["agents"][0])
        base = enjambre._estimado_arranque(p, p["agents"][0], info, "a")
        p2 = plan("reproductor-poc", "poc-foundry")
        info2 = enjambre.perfil_info(p2, p2["agents"][0])
        con_tipo = enjambre._estimado_arranque(p2, p2["agents"][0], info2, "a")
        assert con_tipo > base
        p2["presupuesto_bytes"] = base
        assert any("supera presupuesto_bytes" in e
                   for e in enjambre.validate(p2))

    def test_brief_y_launch_llevan_tipo(self):
        p = plan("reproductor-poc", "poc-foundry")
        info = enjambre.perfil_info(p, p["agents"][0])
        brief = enjambre._brief(p, p["agents"][0], info, "/tmp/x/board.db",
                                "a", agent_token="t" * 43)
        assert "tipo: poc-foundry" in brief
        assert "poc-foundry -> poc-foundry-fork" in brief
        with tempfile.TemporaryDirectory() as d:
            enjambre.launch(p, os.path.join(d, "board.db"),
                            os.path.join(d, "briefs"))
            texto = pathlib.Path(d, "briefs", "a.md").read_text()
            assert "poc-foundry-fork" in texto

    def test_clon_limpio_valida_todos(self):
        # Copia sin .git, HOME vacio, sin ENJAMBRE_SKILLS_DIR: cada
        # perfil y cada tipo resuelve dentro del clon.
        with tempfile.TemporaryDirectory() as d:
            clon = pathlib.Path(d, "clon")
            shutil.copytree(REPO, clon, ignore=shutil.ignore_patterns(
                ".git", "__pycache__", ".ruff_cache"))
            codigo = (
                "import json,sys; sys.path.insert(0,'scripts');"
                "import enjambre;"
                "man=json.load(open('manifiesto.json'));"
                "sys.path.insert(0,'tests');"
                "from test_fase_g09 import plan;"
                "fallos=[];"
                "\nfor nombre,datos in man['perfiles'].items():"
                "\n for tipo in [None]+list(datos.get('tareas',{})):"
                "\n  e=enjambre.validate(plan(nombre,tipo))"
                "\n  fallos += [(nombre,tipo,e)] if e else []"
                "\nprint(json.dumps(fallos)); sys.exit(1 if fallos else 0)")
            env = {k: v for k, v in os.environ.items()
                   if k != "ENJAMBRE_SKILLS_DIR"}
            env["HOME"] = d
            r = subprocess.run([sys.executable, "-c", codigo], cwd=clon,
                               env=env, capture_output=True, text=True,
                               timeout=120)
            assert r.returncode == 0, (r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
