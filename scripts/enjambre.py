#!/usr/bin/env python3
"""Lanzador Enjambre: plan validado -> pizarra montada -> briefs -> verify.
Secuencia reproducible en código; juicio en agentes."""
import argparse, json, os, subprocess, sys
BOARD=os.path.join(os.path.dirname(os.path.abspath(__file__)),"board.py")
def board(db,*args):
 r=subprocess.run([sys.executable,BOARD,"--db",db,*args],capture_output=True,text=True)
 if r.returncode: raise SystemExit(f"board {' '.join(args)}: {r.stderr or r.stdout}")
 try: return json.loads(r.stdout)
 except: return r.stdout
def validate(p):
 errs=[]
 if not p.get("objective"): errs.append("objective obligatorio")
 if p.get("level")=="expres" and len(p.get("tasks",[]))>1: errs.append("exprés con equipo: va solo")
 agents={a["name"] for a in p.get("agents",[])}
 if len(agents)!=len(p.get("agents",[])): errs.append("agentes duplicados")
 ids=[t["id"] for t in p.get("tasks",[])]
 if len(set(ids))!=len(ids): errs.append("tareas duplicadas")
 for t in p.get("tasks",[]):
  if t.get("agent") not in agents: errs.append(f"{t['id']}: agente desconocido")
  for f in ("dentro","fuera","contrato","evidencia","parada"):
   if not str(t.get(f,"")).strip(): errs.append(f"{t['id']}: falta {f}")
  for d in t.get("depends",[]):
   if d not in ids: errs.append(f"{t['id']}: dependencia {d} inexistente")
  if t.get("kind")=="review" and t.get("reviews"):
   rev=next((x for x in p["tasks"] if x["id"]==t["reviews"]),None)
   if rev and rev["agent"]==t["agent"]: errs.append(f"{t['id']}: revisor=autor")
 # zonas escritura solapadas sin dependencia
 w=[t for t in p.get("tasks",[]) if t.get("kind","write")=="write"]
 for i,a in enumerate(w):
  for b in w[i+1:]:
   if set(a.get("files",[]))&set(b.get("files",[])) and a["id"] not in b.get("depends",[]) and b["id"] not in a.get("depends",[]):
    errs.append(f"zonas solapadas {a['id']}/{b['id']}")
 # ciclos
 graph={t["id"]:t.get("depends",[]) for t in p.get("tasks",[])}
 seen=set()
 def dfs(n,path):
  if n in path: errs.append("ciclo dependencias"); return
  if n in seen: return
  seen.add(n)
  for d in graph.get(n,[]): dfs(d,path+[n])
 for n in graph: dfs(n,[])
 return errs
def launch(p,db,out):
 errs=validate(p)
 if errs: raise SystemExit("\n".join(errs))
 os.makedirs(out,exist_ok=True)
 board(db,"init","--objective",p["objective"],"--mode",p.get("mode","crear"),"--level",p.get("level","estandar"),"--acceptance",p.get("acceptance",""))
 for a in p["agents"]:
  topics=",".join(sorted({t["id"] for t in p["tasks"] if t["agent"]==a["name"]}))
  files=",".join(sorted({f for t in p["tasks"] if t["agent"]==a["name"] for f in t.get("files",[])}))
  args=["agent",a["name"],"--role",a.get("role","agente")]
  if topics: args+=["--topics",topics]
  if files: args+=["--files",files]
  board(db,*args)
 for t in p["tasks"]:
  args=["task",t["id"],"--title",t.get("title",t["id"]),"--detail",json.dumps({k:t.get(k) for k in ("dentro","fuera","contrato","evidencia","parada")},ensure_ascii=False)]
  if t.get("depends"): args+=["--depends",",".join(t["depends"])]
  if t.get("files"): args+=["--files",",".join(t["files"])]
  board(db,*args)
 briefs={}
 for a in p["agents"]:
  mine=[t for t in p["tasks"] if t["agent"]==a["name"]]
  txt=f"# Brief {a['name']}\nObjetivo: {p['objective']}\nPizarra: {db}\n\nAl empezar y antes de entregar: inbox {a['name']}; ack cada important/critical.\nPublica al descubrir, no al terminar.\nAl cerrar, el coordinador deja el informe final EN LA PIZARRA: board close --outcome success --report-resultado '<hecho>' --report-evidencia '<tests/CI>' --report-pendiente '<falta o ninguno>' --agent <coordinador>. Sin informe la pizarra bloquea el success; el mensaje final del agente no sustituye al informe.\n"
  for t in mine: txt+=f"\n## {t['id']}\nDentro: {t['dentro']}\nFuera: {t['fuera']}\nContrato: {t['contrato']}\nEvidencia: {t['evidencia']}\nParada: {t['parada']}\n"
  path=os.path.join(out,a["name"]+".md"); open(path,"w").write(txt); briefs[a["name"]]=path
 return {"db":db,"briefs":briefs,"agents":len(p["agents"]),"tasks":len(p["tasks"])}
def verify(db):
 na=board(db,"next-actions"); rep=board(db,"report")
 blockers=[]
 if isinstance(na,dict) and na.get("actions"): blockers+=na["actions"]
 if isinstance(rep,dict):
  if not rep.get("outcome"): blockers.append({"action":"sin-cierre","detail":"run sin cerrar: falta close con informe final"})
  elif rep.get("outcome")=="success" and not rep.get("final_report"):
   blockers.append({"action":"sin-informe-final","detail":"success sin final-report en la pizarra"})
 return {"ok":not blockers,"blockers":blockers,"report":rep}
if __name__=="__main__":
 ap=argparse.ArgumentParser(); ap.add_argument("cmd",choices=["validate","launch","verify"]); ap.add_argument("plan",nargs="?"); ap.add_argument("--db"); ap.add_argument("--out",default="briefs"); a=ap.parse_args()
 if a.cmd=="verify": print(json.dumps(verify(a.db),ensure_ascii=False,indent=1)); sys.exit(0 if verify(a.db)["ok"] else 1)
 p=json.load(open(a.plan))
 if a.cmd=="validate":
  e=validate(p); print(json.dumps({"ok":not e,"errors":e},ensure_ascii=False)); sys.exit(1 if e else 0)
 print(json.dumps(launch(p,a.db,a.out),ensure_ascii=False,indent=1))
