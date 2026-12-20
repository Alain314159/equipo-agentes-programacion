#!/usr/bin/env python3
"""Lanzador Enjambre: plan validado -> pizarra montada -> briefs -> verify.
Secuencia reproducible en código; juicio en agentes."""
import argparse, json, os, subprocess, sys
BOARD=os.path.join(os.path.dirname(os.path.abspath(__file__)),"board.py")
PERFILES_DEFECTO=os.path.expanduser("~/workspace/buscar-fallos-linux/agentes-seguridad")
def perfil_agente(p,a_):
 # (errores, texto_perfil, skills) para campos opcionales perfil/skills del agente.
 # Sin perfil ni skills devuelve ([],"",[]) y el plan se comporta como antes.
 errs=[]; texto=""; skills=[]
 extra=a_.get("skills",[])
 if extra is None: extra=[]
 if not isinstance(extra,list) or not all(isinstance(s,str) for s in extra):
  errs.append(f"agente {a_.get('name')}: skills debe ser lista de rutas"); extra=[]
 skills+=extra
 if a_.get("perfil"):
  base=os.path.expanduser(p.get("perfiles_dir") or PERFILES_DEFECTO)
  man=os.path.join(base,"manifiesto.json")
  if not os.path.isfile(man):
   errs.append(f"agente {a_.get('name')}: perfil {a_['perfil']} sin manifiesto en {base} (define perfiles_dir en el plan)")
  else:
   try:
    with open(man,encoding="utf-8") as fh: perfiles=json.load(fh).get("perfiles",{})
   except Exception as e: perfiles={}; errs.append(f"manifiesto de perfiles invalido en {man}: {e}")
   datos=perfiles.get(a_["perfil"])
   if datos is None and not errs:
    errs.append(f"agente {a_.get('name')}: perfil inexistente {a_['perfil']} (validos: {', '.join(sorted(perfiles))})")
   elif datos is not None:
    archivo=os.path.join(base,datos.get("archivo",""))
    if not os.path.isfile(archivo): errs.append(f"agente {a_.get('name')}: archivo de perfil no encontrado {archivo}")
    else:
     with open(archivo,encoding="utf-8") as fh: texto=fh.read().strip()
    skills=list(datos.get("skills",[]))+skills
 for s in skills:
  if not os.path.isfile(os.path.expanduser(s)): errs.append(f"agente {a_.get('name')}: skill inexistente {s}")
 return errs,texto,list(dict.fromkeys(skills))
def board(db,*args):
 r=subprocess.run([sys.executable,BOARD,"--db",db,*args],capture_output=True,text=True)
 if r.returncode: raise SystemExit(f"board {' '.join(args)}: {r.stderr or r.stdout}")
 try: return json.loads(r.stdout)
 except: return r.stdout
def validate(p):
 errs=[]
 if not p.get("objective"): errs.append("objective obligatorio")
 if p.get("mode","crear") not in {"arreglar","crear","auditar","refactorizar","optimizar","investigar","desplegar","seguridad","datos","campana"}: errs.append("mode invalido")
 if p.get("level","estandar") not in {"expres","estandar","profundo"}: errs.append("level invalido")
 if p.get("level")=="expres" and len(p.get("tasks",[]))>1: errs.append("exprés con equipo: va solo")
 if p.get("mode","crear")=="crear" and not any(t.get("kind")=="phase0" or (t.get("meta") or {}).get("phase0") for t in p.get("tasks",[])): errs.append("crear exige tarea kind=phase0 (sin phase0 la pizarra bloquea claim)")
 for a_ in p.get("agents",[]):
  if "/" in a_.get("name","") or ".." in a_.get("name",""): errs.append(f"agente {a_.get('name')}: nombre inseguro")
  errs+=perfil_agente(p,a_)[0]
 if p.get("mode")=="seguridad":
  if p.get("level")=="expres": errs.append("seguridad nunca es expres")
  kinds={t.get("kind") for t in p.get("tasks",[])}
  if "scope" not in kinds: errs.append("seguridad exige tarea kind=scope (alcance autorizado antes de tocar nada)")
  if "review" not in kinds: errs.append("seguridad exige tarea kind=review (verificacion/PoC independiente)")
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
  if t.get("kind")=="review" and not t.get("reviews"): errs.append(f"{t['id']}: review exige reviews")
  if t.get("kind")=="review" and t.get("reviews") and t["reviews"] not in ids: errs.append(f"{t['id']}: reviews inexistente")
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
 if os.path.exists(db) and os.path.getsize(db)>0: raise SystemExit(f"db ya existe: {db} (usa una nueva por run; reusar envenena puertas)")
 os.makedirs(out,exist_ok=True)
 board(db,"init","--objective",p["objective"],"--mode",p.get("mode","crear"),"--level",p.get("level","estandar"),"--acceptance",p.get("acceptance",""))
 for a in p["agents"]:
  topics=",".join(sorted({t["id"] for t in p["tasks"] if t["agent"]==a["name"]}))
  files=",".join(sorted({f for t in p["tasks"] if t["agent"]==a["name"] for f in t.get("files",[])}))
  args=["agent",a["name"],"--role",a.get("role") or a.get("perfil") or "agente"]
  if topics: args+=["--topics",topics]
  if files: args+=["--files",files]
  board(db,*args)
 ordered=[]; done=set(); rest=list(p["tasks"])
 while rest:
  ready=[t for t in rest if all(d in done for d in t.get("depends",[]))]
  if not ready: raise SystemExit("ciclo dependencias")
  for t in ready: ordered.append(t); done.add(t["id"]); rest.remove(t)
 for t in ordered:
  args=["task",t["id"],"--title",t.get("title",t["id"]),"--detail",json.dumps({k:t.get(k) for k in ("dentro","fuera","contrato","evidencia","parada")},ensure_ascii=False)]
  if t.get("depends"): args+=["--depends",",".join(t["depends"])]
  if t.get("files"): args+=["--files",",".join(t["files"])]
  meta=dict(t.get("meta") or {})
  if t.get("kind")=="phase0": meta["phase0"]=True
  if meta: args+=["--meta",json.dumps(meta)]
  board(db,*args)
 briefs={}
 for a in p["agents"]:
  mine=[t for t in p["tasks"] if t["agent"]==a["name"]]
  seg="Modo SEGURIDAD: sin evento security-scope no se toca nada; PoC segura (safe_poc=true) reproducida por agente distinto del autor; disclosure sent/no-finding antes de cerrar success.\n" if p.get("mode")=="seguridad" else ""
  coord=p.get("coordinator") or (p["agents"][0]["name"] if p.get("agents") else "lider")
  _,texto_perfil,skills_agente=perfil_agente(p,a)
  bloque=""
  if a.get("perfil") or skills_agente:
   bloque=f"\nPerfil de agente: {a.get('perfil','(sin perfil, solo skills)')}\nEres un agente especializado, no generico. Antes de empezar, lee enteras estas skills y aplica su metodo a tu frente:\n"+"\n".join(f"- `{s}`" for s in skills_agente)+"\n"
   if texto_perfil: bloque+=f"\n{texto_perfil}\n"
  txt=f"# Brief {a['name']}\nObjetivo: {p['objective']}\nPizarra: {db}\n{seg}{bloque}\nAl empezar y antes de entregar: inbox {a['name']}; ack cada important/critical.\nPublica al descubrir, no al terminar.\nComandos: B=python3 <skill>/scripts/board.py --db {db}; reclama B claim <tarea> <tu-nombre> (guarda lease_token); evidencia B publish <tu-nombre> test-result resumen --meta command/exit_code/sha; termina B task-status <tarea> done --evidence texto --by <tu-nombre> --lease-token <token>. Coordinador: {coord}. Cierre: B close --outcome success --report-resultado hecho --report-evidencia tests --report-pendiente ninguno --agent {coord} --cost-unknown-reason motivo. Sin informe/ack/coste no hay success.\n"
  for t in mine: txt+=f"\n## {t['id']}\nDentro: {t['dentro']}\nFuera: {t['fuera']}\nContrato: {t['contrato']}\nEvidencia: {t['evidencia']}\nParada: {t['parada']}\n"
  path=os.path.join(out,a["name"]+".md"); open(path,"w").write(txt); briefs[a["name"]]=path
 return {"db":db,"briefs":briefs,"agents":len(p["agents"]),"tasks":len(p["tasks"])}
ADVISORY={"coste-sin-registrar","important-sin-entregar"}
def verify(db):
 na=board(db,"next-actions"); rep=board(db,"report")
 blockers=[]
 if isinstance(na,dict) and na.get("actions"): blockers+=[x for x in na["actions"] if x.get("action") not in ADVISORY]
 if isinstance(rep,dict):
  if rep.get("outcome")!="success": blockers.append({"action":"sin-cierre-success","detail":f"outcome={rep.get('outcome')}: falta close success con informe final"})
  elif rep.get("outcome")=="success" and not rep.get("final_report"):
   blockers.append({"action":"sin-informe-final","detail":"success sin final-report en la pizarra"})
 return {"ok":not blockers,"blockers":blockers,"report":rep}
if __name__=="__main__":
 ap=argparse.ArgumentParser(); ap.add_argument("cmd",choices=["validate","launch","verify"]); ap.add_argument("plan",nargs="?"); ap.add_argument("--db"); ap.add_argument("--out",default="briefs"); a=ap.parse_args()
 if a.cmd=="verify":
  v=verify(a.db); print(json.dumps(v,ensure_ascii=False,indent=1)); sys.exit(0 if v["ok"] else 1)
 p=json.load(open(a.plan))
 if a.cmd=="validate":
  e=validate(p); print(json.dumps({"ok":not e,"errors":e},ensure_ascii=False)); sys.exit(1 if e else 0)
 print(json.dumps(launch(p,a.db,a.out),ensure_ascii=False,indent=1))
