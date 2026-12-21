<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Pizarra: uso y comandos

Transporte canonico: CLI `board.py` (internos: `scripts/dedup.py`,
`scripts/memoria.py`, `scripts/kit_ciego.py`, `scripts/evidencia.py`
los invocan board/enjambre, no el agente a mano); `serve`/`batch` para muchos
agentes en una maquina; MCP (`board_mcp.py`) para clientes MCP.
Solo si hay >=2 frentes. Hechos, no pensamientos; severidad
(critical interrumpe, important cambia trabajo ajeno, resto info).
`important` sin destino/zona (`--to`/`--topics`/`--files`, incl.
heredados) degrada a `info` sin ack; `critical` intacto.

**Identidad: token por agente (residual mismo uid).** El nombre es
una etiqueta, no una credencial; la credencial es el token que
`launch` acuna (solo sha256 en `agents.token_hash`, token en su
brief 0600; el coordinador nace lider aunque su perfil sea no-lider:
rotar/ingerir/cerrar exigen lider). A mano: `agent <nombre> --role
<rol> --mint-token` o `--token-hash <sha256 hex>`; acunar sobre
legado exige `--by <lider>`. Con hash, actuar como el agente
(publish/verdict/ack/claim/task-status/agent-status/cost/reserve/
release/heartbeat/inbox/context/close) exige `--agent-token` o
`ENJAMBRE_AGENT_TOKEN`; legado sin hash igual. Rotacion solo lider: `ENJAMBRE_BY_TOKEN=<token-lider> B agent <nombre>
--role <rol> --rotate-token --by <lider>`; auto-rotacion solo lider
con su token vigente. Sin token sale en `next-actions` (`agente-sin-token`).
Residual: mismo uid lee briefs/db; integridad de proceso, no OS.
Re-registro: `warning`; cambiar a otro exige `--by` lider.
`lease_token`/`token_hash` nunca en salidas.

Publicar al descubrir. Un archivo, un dueno.
Conflicto semantico no lo caza git: tras cada integracion,
contrato + suite sobre el **arbol fusionado exacto**, **SHA** como
`test-result`; si cambia, se repite. Integracion serial.
Planificados/terminados no reciben entregas; namespaces por
problema, tema comun solo para solapes.

| Comando | Cuando |
|---|---|
| `init --mode --level [--force-new]` / `close --outcome` | init no pisa run activo/cerrado; tras close no se muta; `init --force-new --agent <lider> --reason '<motivo>'` (+token lider; planned no firma) reactiva `done` (`agents_reactivated`); close deja `bak-auto-close` (launch `bak-auto-launch`, rotacion 3), linea en `runs.jsonl`, roster a `done` (`agents_reconciled_done`); fallo de backup se declara; auditar sin findings: `close --report-coverage '<zonas>'` (o `meta.coverage`, check `cobertura_o_findings`); re-cierre solo `close --force --reason '<motivo>' --agent <lider>`; no-success con trabajo vivo exige `--agent <lider>` + `--reason` |
| `ENJAMBRE_BY_TOKEN=<token-lider> agent <nombre> --role <rol> [--mint-token\|--token-hash <sha256>\|--rotate-token --by <lider>]` / `agent-status <nombre> planned\|active\|done [--by <lider>]` | registrar y cambiar estado (done = sin entregas nuevas; reactivar recupera backfill); token e identidad arriba |
| `task/claim/task-status` | montar/repartir; claim/reclaim sellan `assigned_at`; `agent --family` nace `muse`; `dispatch-plan` push kind:perfil, `claim-next <agente> --clase kind[:perfil]` pull atomico (claim+zona+intento), bucle hasta 3 o task:null; review automatica al cerrar fix (fresco != autor); `recover --dry-run` sin mutar (outbox+note legada) |
| `dispatch-intent <tarea> --agent X --by <lider> --brief-path <f>\|--brief-hash <sha> --deliverable <ruta> --deadline <ISO> [--attempt N] [--zone Z] [--coordinator-epoch N]` | intencion ANTES del spawn: outbox+evento canonico, clave `run:task:attempt` idempotente (otro payload=error), epoch monotono (zombie rechazado), lider autenticado si hay tokens; no spawnea |
| `parte` | <=12 lineas, cifra con fuente; coste sin usage desconocido, nunca cero |
| `limites`/`reserva-intento`/`limites-ampliar`/`ready`/`artifact` | topes contables F1 (reserva atomica); ampliar solo con approval `limites:<campo>:<valor>` |
| `publish lider mode-change --meta {from,to,reason}` | reclasificacion; solo lider/coordinador, `from`=vigente, seguridad nunca expres |
| `publish finding --meta {...}` / `verdict` | pipeline de auditoria |
| `publish protocol --meta {question,threshold,decision,queries,inclusion,exclusion,cutoff,stop_rule}` | protocolo pre-registrado antes de question/claim/source |
| `publish placement --meta {url,channel,disclosure,status}` / `redemption --meta {delta\|count,wave}` | registro maestro (URL normalizada; warning solo lo resuelve placement de la misma URL; volver a published: `meta.correction`); `snapshot --campaign` |
| `publish security-scope/poc/disclosure --meta {...}` | seguridad: alcance, PoC independiente, divulgacion/CVE; `snapshot --security` |
| `publish` (`--namespace`, `--expect-version`, `--supersedes`) | hechos, decisiones, contratos |
| `dedup-candidates [--status proposed\|vigentes\|todos] [--band todas\|sugerir\|cola]` / `dedup --canonical X --dup Y --by <lider> --reason R` / `undedup --dup Y --by <lider>` | dedup en lote (huella file_canon+symbol+mechanism+ids+tokens, J>=0.30, 0.15-0.30 cola; avisa sin bloquear); fusion solo coordinador: Y `status=duplicate`+`duplicate_of`, X acumula `variants[]`/severidad maxima, reversible; duplicate fuera de verdict/vigentes |
| `verdict`/`reject` / `answer` | verdict solo finding/claim (confirmed exige `--evidence`, nunca autor); reject solo retirables; answer nunca auto ni a rechazada |
| `inbox [--digest]` / `ack` / `ack-all [--include-important]` / `wait` | buzon; ack solo important/critical; `ack-all` sin flag solo info, con `--include-important` tambien important/critical |
| `context [--delta] [--namespace]` | paquete minimo por referencias; delta al reentrar |
| `reserve <agente> --files <rutas> [--task <id>] [--ttl-min N]` / `release [--task <id>]` (credencial `ENJAMBRE_LEASE_TOKEN=<lease>` o `--by <lider>` con `ENJAMBRE_BY_TOKEN`, por entorno) | dueno unico por zona; liberar reservas de tarea viva exige fencing: lease vigente de esa tarea o `--by` lider ajeno autenticado; por nombre sin eso se rechaza |
| `heartbeat <agente> [--token <lease>]` / `reclaim [--by <agente>] [--task <id>]` / `next-actions` | alquiler 15 min: heartbeat sin `--token` no renueva, `ok:false` (mira `ok`); reclaim sin `--task`, todas las caducadas |
| `snapshot [--findings\|--audit\|--research\|--attempts\|--zones\|--campaign\|--security]` / `watch` / `report` / `cost` | estado por vista, `watch` (tras reemplazo `board-replaced`, reemite seq 0), metricas/coste |
| `finding-a-tarea <seq> [--id X] [--files zona]` / `runs --dir <dir>` | handoff auditar->arreglar enlazado (finding confirmado); registro longitudinal: agrega `runs.jsonl` bajo un directorio, solo lectura |
| `backup <ruta> [--force] --by <lider>` / `restore <ruta> --yes --by <lider>` / `integrity` | copia/restauracion validadas (existente `--force`, nunca la propia db; restore `--yes`, 0600), integridad (sale 1 si no ok); con tokens, lider autenticado |
| `publish delivery/approval/approval-request/incident --meta {...}` | desplegar: ver approval estructurada abajo y `detail/modo-desplegar.md` |
| `publish measurement/attempt --meta {...}` / `parity-result --meta {...}` / `phase0 --meta {...}` | puertas de modo: formato en su detail |
| `cost <tarea\|-> --idempotency-key K [--force]` / `close --input-tokens ...` | `cost` = **incremento** (`--idempotency-key` unica por run; sin clave, duplicado exacto en 120 s no cuenta; `--force` gasto identico legitimo); `close --input-tokens` = **total**. Autoria: `--agent <dueno>`, ingesta `--by <lider>` o lease token (vale tras done); ajeno se rechaza, no se atribuye en silencio |
| `ENJAMBRE_BY_TOKEN=<token-lider> enjambre.py --db <db> --by <lider> ingest-usage uso.jsonl` | usage real del runtime (filas {agent,task,provider,model,input,output,session}, idempotente por session); orden real de argumentos, `--by` lider. `task-status done --cost-unknown-reason '<motivo>'`; `report.cost_coverage` + aviso `coste-cobertura-parcial`; sin usage de la fuente, coste desconocido declarado y no se inventa; fila historica provider=gemini de run viejo se ingiere como registro |
| `serve --socket` / `--socket` / `batch` | muchos agentes sin arranque por comando; socket muerto se borra a mano; credencial por peticion |
| `remember '<texto>' [--by <agente>] [--path <ruta>]` | leccion a memoria (autor autenticado si hay tokens, 0600). Destilada F3 (`--tipo/--proyecto/--files/--commit [--supersede]`, `memoria-buscar --query`): JSONL con evidencia o no nace, FTS5/BM25, `context` top-k <=1500, silencio bajo umbral, degradacion por files; texto cercado |
| `scripts/board_mcp.py` (MCP stdio) | paridad casi completa; excluidos `serve`/`batch`/`watch` |

**Approval estructurada, nunca prosa.** `meta.scope`:
`deploy:<artefacto>`, `retest_exception:<seq>`, `parity_exempt:<tarea>`,
`zone_change:<tarea>:<origen>-><destino|->`, o token generico sin
espacios. Canonico: sin bordes, prefijo minusculas (` Deploy:app `
=`deploy:app`). Toda `approval`: `meta.hash` hex 7-64 no trivial y
`meta.expires` ISO, maximo 730 dias. Solo de lider (`author_lead`;
`retest_exception` tambien verificador), sin caducar, posterior al
objeto y atada a su huella. El hash se conserva tal cual; la huella
en `_board.approval_object` es la que casa. Request pendiente
bloquea desplegar hasta approval valida o su `expires`.

`done`: en codigo exige `test-result` ligado (exit_code=0, sha
fresco del dueno); en auditar/investigar/campana/seguridad,
evidencia textual o evento ligado. Sin usage: `task-status done
--cost-unknown-reason '<motivo>'` (nunca inventar).

**Puertas genericas de `close success` (cualquier modo):**
`sin_tareas_abiertas` + puertas por artefacto pendiente (solo
si existe; un subfrente de otro modo no lava su pendiente): `hypothesis_con_experiment`,
`contract_sin_breaking_pendiente`, `integration_resuelta`,
`findings_sin_verdict`, `preguntas_sin_responder`,
`claims_sin_fuentes`, `placements_pendientes`,
`incidentes_abiertos`, `approval_request_pendiente`,
`paridad_pendiente`, `mediciones_sin_par`, `seguridad_pendiente`.
En profundo, `integracion_profunda`: done solapadas exigen
`integration` merged (`merged_sha` de test-result verde, autor
ajeno a los duenos).

Contexto: brief + `B context`; rutas:lineas, nunca volcados.
