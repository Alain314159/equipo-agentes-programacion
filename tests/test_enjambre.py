import sys,os,json,pathlib,tempfile,unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","scripts"))
import enjambre
P={"objective":"x","mode":"arreglar","level":"estandar","agents":[{"name":"a"},{"name":"r"}],"tasks":[{"id":"t1","agent":"a","files":["x.py"],"dentro":"d","fuera":"f","contrato":"c","evidencia":"e","parada":"p"},{"id":"rev","agent":"r","kind":"review","reviews":"t1","depends":["t1"],"dentro":"d","fuera":"f","contrato":"c","evidencia":"e","parada":"p"}]}
class EnjambreTest(unittest.TestCase):
 def test_validate_ok(self): assert enjambre.validate(P)==[]
 def test_revisor_autor(self):
  p=json.loads(json.dumps(P)); p["tasks"][1]["agent"]="a"; assert enjambre.validate(p)
 def test_zonas(self):
  p=json.loads(json.dumps(P)); p["tasks"][1].update(kind="write",files=["x.py"],depends=[]); assert enjambre.validate(p)
 def test_launch_verify(self):
  with tempfile.TemporaryDirectory() as d:
   m=enjambre.launch(P,os.path.join(d,"b.db"),os.path.join(d,"briefs"))
   assert os.path.exists(m["briefs"]["a"])
   assert "blockers" in enjambre.verify(m["db"])
 def test_seguridad_exige_scope_y_review(self):
  p=json.loads(json.dumps(P)); p.update(mode="seguridad",level="profundo")
  assert any("scope" in e for e in enjambre.validate(p))
  p["tasks"].append({"id":"alc","agent":"a","kind":"scope","dentro":"d","fuera":"f","contrato":"c","evidencia":"e","parada":"p"})
  assert enjambre.validate(p)  # seguridad sin perfil: rechazado (seq 11)
  for a in p["agents"]: a["sin_perfil_motivo"]="excepcion registrada"
  # c07: el motivo ya no basta para escribir; sin perfil el defecto
  # en seguridad es solo-lectura (write=[]) y t1 escribe x.py.
  assert any("fuera de permisos.write" in e for e in enjambre.validate(p))
  p["agents"][0]["permisos"]={"write":["x.py"]}  # via declarada en el plan
  assert enjambre.validate(p)==[]
  p["level"]="expres"; assert enjambre.validate(p)
 def test_crear_exige_phase0_y_review_exige_reviews(self):
  p=json.loads(json.dumps(P)); p["mode"]="crear"; assert enjambre.validate(p)
  p["tasks"][0]["kind"]="phase0"; assert enjambre.validate(p)==[]
  p=json.loads(json.dumps(P)); del p["tasks"][1]["reviews"]; assert enjambre.validate(p)
 def test_launch_orden_dependencias_y_db_nueva(self):
  p=json.loads(json.dumps(P)); p["tasks"]=list(reversed(p["tasks"]))
  with tempfile.TemporaryDirectory() as d:
   m=enjambre.launch(p,os.path.join(d,"b.db"),os.path.join(d,"briefs"))
   assert "claim" in open(m["briefs"]["a"]).read()
   try:
    enjambre.launch(p,m["db"],os.path.join(d,"briefs2")); assert False
   except SystemExit: pass
 def _plan_con_perfiles(self,d):
  os.makedirs(os.path.join(d,"perfiles"))
  pathlib.Path(d,"perfiles","auditor.md").write_text("# Perfil auditor\nMetodo: trazar entrada hasta sink.\n")
  skill=os.path.join(d,"skill.md"); pathlib.Path(skill).write_text("# Skill\n")
  pathlib.Path(d,"manifiesto.json").write_text(json.dumps({"perfiles":{"auditor":{"archivo":"perfiles/auditor.md","skills":[skill]}}}))
  p=json.loads(json.dumps(P)); p["perfiles_dir"]=d; p["agents"][0]["perfil"]="auditor"; return p,skill
 def test_perfil_valido_y_brief_inyecta_perfil_y_skills(self):
  with tempfile.TemporaryDirectory() as d:
   p,skill=self._plan_con_perfiles(d)
   assert enjambre.validate(p)==[]
   m=enjambre.launch(p,os.path.join(d,"b.db"),os.path.join(d,"briefs"))
   brief=pathlib.Path(m["briefs"]["a"]).read_text()
   assert "Perfil de agente: auditor" in brief and skill in brief and "trazar entrada hasta sink" in brief
   assert "Perfil de agente" not in pathlib.Path(m["briefs"]["r"]).read_text()
 def test_perfil_inexistente_rechazado(self):
  with tempfile.TemporaryDirectory() as d:
   p,_=self._plan_con_perfiles(d); p["agents"][0]["perfil"]="no-existe"
   assert any("perfil inexistente" in e for e in enjambre.validate(p))
 def test_skill_inexistente_rechazada(self):
  p=json.loads(json.dumps(P)); p["agents"][0]["skills"]=["~/no-existe-jamas/SKILL.md"]
  assert any("skill inexistente" in e for e in enjambre.validate(p))
  with tempfile.TemporaryDirectory() as d:
   p,_=self._plan_con_perfiles(d)
   man=json.loads(pathlib.Path(d,"manifiesto.json").read_text()); man["perfiles"]["auditor"]["skills"]=["~/no-existe-jamas/SKILL.md"]
   pathlib.Path(d,"manifiesto.json").write_text(json.dumps(man))
   assert any("skill inexistente" in e for e in enjambre.validate(p))
 def test_sin_perfil_comportamiento_anterior(self):
  assert enjambre.validate(P)==[]
  assert enjambre.perfil_agente(P,{"name":"a"})==([],"",[])
if __name__=="__main__": unittest.main()
