import sys,os,json,tempfile
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","scripts"))
import enjambre
P={"objective":"x","mode":"arreglar","level":"estandar","agents":[{"name":"a"},{"name":"r"}],"tasks":[{"id":"t1","agent":"a","files":["x.py"],"dentro":"d","fuera":"f","contrato":"c","evidencia":"e","parada":"p"},{"id":"rev","agent":"r","kind":"review","reviews":"t1","depends":["t1"],"dentro":"d","fuera":"f","contrato":"c","evidencia":"e","parada":"p"}]}
def test_validate_ok(): assert enjambre.validate(P)==[]
def test_revisor_autor():
 p=json.loads(json.dumps(P)); p["tasks"][1]["agent"]="a"; assert enjambre.validate(p)
def test_zonas():
 p=json.loads(json.dumps(P)); p["tasks"][1].update(kind="write",files=["x.py"],depends=[]); assert enjambre.validate(p)
def test_launch_verify():
 with tempfile.TemporaryDirectory() as d:
  m=enjambre.launch(P,os.path.join(d,"b.db"),os.path.join(d,"briefs"))
  assert os.path.exists(m["briefs"]["a"])
  assert "blockers" in enjambre.verify(m["db"])
