<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Pizarra: uso y comandos

Solo si hay >=2 frentes. Hechos, no pensamientos; severidad disciplinada
(critical interrumpe, important cambia trabajo ajeno, resto info).
`important` sin destino/zona (`--to`/`--topics`/`--files`, incl.
heredados) degrada a `info` sin ack; `critical` intacto. Antes de
spawnear, `dispatch-intent` registra la intencion (outbox).

**Identidad: token por agente (residual mismo uid).** El nombre es
una etiqueta, no una credencial; la credencial es el token que
`launch` acuna (solo su sha256 en `agents.token_hash`, token solo en
su brief 0600; el coordinador nace lider aunque su perfil sea
no-lider: rotar/ingerir/cerrar exigen lider). A mano: `agent
<nombre> --role <rol> --mint-token` (una vez, a su brief 0600) o
`--token-hash <sha256 hex>`; acunar sobre legado exige `--by
<lider>`. Con hash, actuar como el agente
(publish/verdict/ack/claim/task-status/agent-status/cost/reserve/
release/heartbeat/inbox/context/close) exige `--agent-token` o
`ENJAMBRE_AGENT_TOKEN`; legado sin hash igual. Rotacion solo lider
(no-lider no rota ni ingiere): `ENJAMBRE_BY_TOKEN=<token-lider> B agent <nombre>
--role <rol> --rotate-token --by <lider>`; auto-rotacion solo lider
con su token vigente. Manual: coordinador con `--mint-token`
registra a cada agente con `--by <lider>` + `ENJAMBRE_BY_TOKEN`
(entrega una vez, solo para su prompt); sin token sale en
`next-actions` (`agente-sin-token`). Residual: mismo uid lee
briefs/db; integridad de proceso, no frontera OS.
Re-registro: `warning`; cambiar a otro exige `--by` lider.
`lease_token`/`token_hash` nunca en salidas.

Publicar al descubrir. Un archivo, un dueno (caliente: unico).
Conflicto semantico no lo caza git: puerta tras cada integracion =
contrato + suite sobre el **arbol fusionado exacto**, **SHA**
registrado como `test-result`; si cambia, se repite. Integracion
serial. Planificados/terminados no reciben entregas; namespaces
por problema, tema comun solo para solapes.

| Comando | Cuando |
|---|---|
| `init --mode --level [--force-new]` / `close --outcome` | enrutado y cierre; init no pisa run activo/cerrado, tras close no se muta; activo/cerrado: `init --force-new --agent <lider> --reason '<motivo>'` + `ENJAMBRE_AGENT_TOKEN` del lider si hay tokens (planned no firma), reactiva a todo `done` (`agents_reactivated`, planned sigue: re-marcar con agent-status); close deja backup auto (rotacion 3), linea en `runs.jsonl` y roster a `done` (`agents_reconciled_done`/`agents_still_active`); fallo de backup se declara sin deshacer el cierre; auditar sin findings: `close --report-coverage '<zonas>'` con el informe (o `meta.coverage`; check `cobertura_o_findings`); re-cierre solo `close --force --reason '<motivo>' --agent <lider>`; no-success con trabajo vivo exige `--agent <lider>` + `--reason` (anonimo solo sin trabajo vivo) |
| `ENJAMBRE_BY_TOKEN=<token-lider> agent <nombre> --role <rol> [--mint-token\|--token-hash <sha256>\|--rotate-token --by <lider>]` / `agent-status <nombre> planned\|active\|done [--by <lider>]` | registrar y cambiar estado (done = sin entregas nuevas; reactivar recupera backfill); token e identidad arriba |
| `task/claim/task-status` | montar/repartir; claim/reclaim sellan `assigned_at` (liberar NULL); `agent --family` nace `muse`; `dispatch-plan` push por clases kind:perfil (cuantos spawnear), `claim-next <agente> --clase kind[:perfil]` pull atomico claim+reserva, bucle hasta 3/agente o task:null; review automatica al cerrar un fix (fresco != autor); `recover --dry-run` cruza entregables sin mutar (lee outbox y note legada) |
| `dispatch-intent <tarea> --agent X --by <lider> --brief-path <f>\|--brief-hash <sha> --deliverable <ruta> --deadline <ISO> [--attempt N] [--zone Z] [--coordinator-epoch N]` | intencion ANTES del spawn: outbox+evento (forma canonica), clave `run:task:attempt` idempotente (otro payload=error), epoch monotono (zombie rechazado), lider autenticado si hay tokens; no spawnea/asigna |
| `parte` | <=12 lineas, cifra con fuente; coste sin usage desconocido, nunca cero; pegar en «como vas» |
| `limites`/`reserva-intento`/`limites-ampliar`/`ready`/`artifact` | topes F1; ampliar con approval |
| `publish lider mode-change --meta {from,to,reason}` | reclasificacion; solo lider/coordinador, `from` = vigente, seguridad nunca expres, puertas de modos visitados siguen al cerrar |
| `publish finding --meta {...}` / `verdict` | pipeline de auditoria |
| `publish protocol --meta {question,threshold,decision,queries,inclusion,exclusion,cutoff,stop_rule}` | protocolo completo pre-registrado antes de question/claim/source (investigar profundo) |
| `publish placement --meta {url,channel,disclosure,status}` / `redemption --meta {delta\|count,wave}` | registro maestro (URL normalizada; warning solo lo resuelve placement de la misma URL, volver a published exige `meta.correction`) y canjes; `snapshot --campaign` |
| `publish security-scope/poc/disclosure --meta {...}` | modo seguridad: alcance autorizado, PoC segura independiente, divulgacion/CVE; `snapshot --security` |
| `publish` (`--namespace`, `--expect-version`, `--supersedes`) | hechos, decisiones, contratos |
| `dedup-candidates [--status proposed\|vigentes\|todos] [--band todas\|sugerir\|cola] [--repo R]` / `dedup --canonical X --dup Y --by <lider> --reason R` / `undedup --dup Y --by <lider>` | dedup sugerido en lote (huella file_canon+symbol+mechanism+ids+tokens, J>=0.30 sugerir, 0.15-0.30 cola con proximidad; al publicar `dedup_candidates`/`possible_duplicates` avisan sin bloquear); fusion solo coordinador autenticado: Y `status=duplicate` + `duplicate_of`, X acumula `variants[]` y severidad maxima, reversible y resucita si X cae rechazado; duplicate fuera de cola de verdict/vigentes y no cuenta como rejected |
| `verdict`/`reject` / `answer` | verdict solo finding/claim (confirmed exige `--evidence`, nunca el autor); reject solo retirables, resto supersedes; answer nunca auto ni a rechazada |
| `inbox [--digest]` / `ack` / `ack-all [--include-important]` / `wait` | buzon; ack solo important/critical; `ack-all` sin `--include-important` solo info, con el flag tambien important/critical |
| `context [--delta] [--namespace]` | paquete minimo por referencias; delta al reentrar |
| `reserve <agente> --files <rutas> [--task <id>] [--ttl-min N]` / `release [--task <id>]` (credencial `ENJAMBRE_LEASE_TOKEN=<lease>` o `--by <lider>` con `ENJAMBRE_BY_TOKEN`, por entorno) | dueno unico por zona; liberar reservas de tarea viva exige fencing: lease vigente de esa tarea o `--by` lider ajeno autenticado; por nombre sin eso se rechaza |
| `heartbeat <agente> [--token <lease>]` / `reclaim [--by <agente>] [--task <id>]` / `next-actions` | alquiler 15 min: heartbeat sin `--token` no renueva, `ok:false` (mira `ok`); reclaim sin `--task`, todas las caducadas |
| `snapshot [--findings\|--audit\|--research\|--attempts\|--zones\|--campaign\|--security]` / `watch` / `report` / `cost` | estado por vista, vigilancia (`watch` tras reemplazo: `board-replaced`, reemite desde seq 0), metricas y coste |
| `backup <ruta> [--force] --by <lider>` / `restore <ruta> --yes --by <lider>` / `integrity` | copia/restauracion validadas (destino existente `--force`, nunca la propia db; restore `--yes`, 0600) e integridad (sale 1 si no ok); con tokens lider autenticado |
| `publish delivery/approval/approval-request/incident --meta {...}` | desplegar: ver approval estructurada abajo y `detail/modo-desplegar.md` |
| `publish measurement/attempt --meta {...}` / `parity-result --meta {...}` / `phase0 --meta {...}` | puertas de optimizar/datos, refactorizar y crear: formato exacto en el detail de cada modo |
| `cost <tarea\|-> --idempotency-key K [--force]` / `close --input-tokens ...` | `cost` = **incremento** (reintento seguro con `--idempotency-key`, unica por run; sin clave, duplicado exacto en 120 s tampoco cuenta, `--force` para gasto legitimo identico); `close --input-tokens` declara el **total**. Autoria: `--agent <dueno>` (con su token), ingesta `--by <lider>` (`ENJAMBRE_BY_TOKEN` si tiene hash) o `ENJAMBRE_LEASE_TOKEN=<lease>` (vale tras done); ajeno o sin `--agent` con dueno se rechaza, no se atribuye en silencio |
| `ENJAMBRE_BY_TOKEN=<token-lider> enjambre.py --db <db> --by <lider> ingest-usage uso.jsonl` | usage real del runtime (filas {agent,task,provider,model,input,output,session}, idempotente por session); orden real de argumentos, `--by` lider. `task-status done --cost-unknown-reason '<motivo>'`; `report.cost_coverage` + aviso `coste-cobertura-parcial`; sin usage de la fuente, coste desconocido declarado y no se inventa; fila historica provider=gemini de run viejo se ingiere como registro |
| `serve --socket` / `--socket` / `batch` | muchos agentes sin arranque por comando; socket muerto se borra a mano (indistinguible de bind sin listen); credencial por peticion, no del entorno |
| `remember '<texto>' [--by <agente>] [--path <ruta>]` | leccion a memoria; con tokens autor autenticado, ruta ajena solo lider, 0600  Destilada F3 (`--tipo/--proyecto/--files/--commit [--supersede]`, `memoria-buscar --query`): JSONL con evidencia o no nace, FTS5/BM25, `context` top-k <=1500 con umbral/silencio y degradacion por cambio de files; texto cercado |
| `scripts/board_mcp.py` (MCP stdio) | paridad casi completa (`board_<comando>`); excluidos `serve`/`batch`/`watch` |

**Approval estructurada, nunca prosa.** `meta.scope`:
`deploy:<artefacto>`, `retest_exception:<seq>`, `parity_exempt:<tarea>`,
`zone_change:<tarea>:<origen>-><destino|->`, o token generico sin
espacios (solo salda su request). Canonico: sin bordes, prefijo en minusculas
(` Deploy:app `=`deploy:app`). Toda `approval`:
`meta.hash` hex 7-64 no trivial (rechazado en todo scope) y
`meta.expires` ISO, maximo 730 dias (request: mismo tope si viene).
Solo de lider (`author_lead`; `retest_exception` tambien del
verificador), sin caducar, posterior al objeto y atada a su huella.
El hash se conserva tal cual; la huella va en
`_board.approval_object` y es la que casa. Request pendiente
bloquea desplegar hasta approval valida o su `expires`.

`done`: en codigo exige `test-result` ligado (command, exit_code=0,
sha fresco del dueno); en auditar/investigar/campana/seguridad,
evidencia textual o evento ligado. Coste: `task-status done
--cost-unknown-reason '<motivo>'` si no hay usage (nunca inventar);
el coordinador ingiere con ingest-usage/`cost` + lease token.

**Puertas genericas de `close success` (cualquier modo):**
`sin_tareas_abiertas` + puertas por artefacto pendiente (solo
si existe; un subfrente de otro modo no lava su pendiente): `hypothesis_con_experiment`,
`contract_sin_breaking_pendiente`, `integration_resuelta`,
`findings_sin_verdict`, `preguntas_sin_responder`,
`claims_sin_fuentes`, `placements_pendientes`,
`incidentes_abiertos`, `approval_request_pendiente`,
`paridad_pendiente`, `mediciones_sin_par`, `seguridad_pendiente`.
En profundo, `integracion_profunda` (arreglar/crear/refactorizar):
done solapadas exigen `integration` merged con `merged_sha` de un
`test-result` verde y autor ajeno a los duenos solapados.

Contexto: brief + `B context`; rutas:lineas, nunca volcados. Retorno 1-2k tokens.
