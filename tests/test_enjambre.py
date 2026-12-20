import sys,os,json,tempfile,unittest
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
if __name__=="__main__": unittest.main()
