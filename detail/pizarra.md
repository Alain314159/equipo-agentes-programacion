<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Pizarra: uso y comandos

Solo si hay >=2 frentes. Hechos, no pensamientos; severidad disciplinada
(critical interrumpe, important cambia trabajo ajeno, resto info).

**Identidad: token por agente (residual mismo uid).** El nombre es
una etiqueta, no una credencial; la credencial es el token por
agente: `launch` lo acuna, guarda solo su sha256
(`agents.token_hash`) y lo entrega solo en el brief 0600 de ese
agente; el coordinador nace lider en la pizarra aunque su
perfil/rol sea no-lider (rotar/ingerir/cerrar exigen lider). A
mano: `agent <nombre> --role <rol> --mint-token` (token una sola
vez, a su brief 0600) o `--token-hash <sha256 hex>`; acunar sobre
legado sin hash exige `--by <lider>`. Con hash, actuar como el
agente (publish/verdict/ack/claim/task-status/agent-status/cost/
reserve/release/heartbeat/inbox/context/close) exige
`--agent-token <token>` o `ENJAMBRE_AGENT_TOKEN`; legado sin hash
sigue igual. Rotacion solo lider —un coordinador no-lider no rota
ni ingiere—: `ENJAMBRE_BY_TOKEN=<token-lider> agent <nombre>
--role <rol> --rotate-token --by <lider>` (sin esa credencial,
con hash, falla); auto-rotacion solo lider con su token vigente.
Manual: coordinador con `--mint-token` registra a cada agente
con `--by <lider>` y `ENJAMBRE_BY_TOKEN` (entrega una vez); sin
token sale en `next-actions` (`agente-sin-token`). Residual:
mismo uid lee briefs/db; integridad de proceso, no frontera OS. Re-registro/promocion quedan avisados
(`warning`); cambiar a otro exige `--by` lider autenticado. El
`lease_token` nunca se revela por nombre ni `token_hash` en salidas.

Publicar al descubrir. Un archivo, un dueno; archivo caliente
(lockfile, migraciones) con dueno unico. Conflicto semantico no lo
caza git: puerta tras cada integracion = tests de contrato + suite
sobre el **arbol fusionado exacto**, **SHA fusionado** registrado
como `test-result`; si cambia, se repite. Integracion serial.
Planificados/terminados no reciben
entregas; namespaces por problema, tema comun solo para solapes.

| Comando | Cuando |
|---|---|
| `init --mode --level [--force-new]` / `close --outcome` | enrutado/cierre; init no pisa run activo/cerrado; auditar sin findings: `close --report-coverage '<zonas>'` con el informe (o `meta.coverage`; check `cobertura_o_findings`); re-cierre solo `close --force --reason '<motivo>' --agent <lider>`; no-success con trabajo vivo exige `--agent <lider>` + `--reason` (anonimo solo sin trabajo vivo) |
| `ENJAMBRE_BY_TOKEN=<token-lider> agent <nombre> --role <rol> [--mint-token\|--token-hash <sha256>\|--rotate-token --by <lider>]` / `agent-status <nombre> planned\|active\|done [--by <lider>]` | registrar y cambiar estado (done = sin entregas nuevas; reactivar recupera backfill); token e identidad arriba |
| `task/claim/task-status` | montar trabajo y repartir |
| `publish lider mode-change --meta {from,to,reason}` | reclasificacion registrada; solo lider/coordinador, `from` = modo/nivel vigente, seguridad nunca expres, las puertas con pendientes de los modos visitados siguen evaluandose al cerrar |
| `publish finding --meta {...}` / `verdict` | pipeline de auditoria |
| `publish protocol --meta {question,threshold,decision,queries,inclusion,exclusion,cutoff,stop_rule}` | protocolo completo pre-registrado antes de question/claim/source (investigar profundo) |
| `publish placement --meta {url,channel,disclosure,status}` / `redemption --meta {delta|count,wave}` | registro maestro (URL normalizada; warning solo se resuelve con placement de la misma URL, volver a published exige `meta.correction`) y canjes de campana; `snapshot --campaign` |
| `publish security-scope/poc/disclosure --meta {...}` | modo seguridad: alcance autorizado, PoC segura independiente, divulgacion/CVE; `snapshot --security` |
| `publish` (`--namespace`, `--expect-version`, `--supersedes`) | hechos, decisiones, contratos |
| `verdict`/`reject` / `answer` | verdict solo finding/claim (confirmed exige `--evidence`, nunca el autor, identidad sin caso/espacios); reject solo tipos retirables, el resto se corrige con supersedes del mismo tipo; answer nunca auto-respuesta ni a pregunta rechazada |
| `inbox [--digest]` / `ack` / `ack-all [--include-important]` / `wait` | buzon; ack solo important/critical; `ack-all` sin `--include-important` solo info, con el flag tambien important/critical |
| `context [--delta] [--namespace]` | paquete minimo por referencias; delta al reentrar |
| `reserve` / `release [--task <id>]` (credencial `ENJAMBRE_LEASE_TOKEN=<lease>` o `--by <lider>` con `ENJAMBRE_BY_TOKEN`, por entorno) | dueno unico por zona; liberar reservas de tarea viva exige fencing: lease vigente de esa tarea o `--by` lider ajeno autenticado; por nombre sin eso se rechaza |
| `heartbeat <agente> [--token <lease>]` / `reclaim [--by <agente>] [--task <id>]` / `next-actions` | alquiler (15 min): heartbeat sin `--token` de claim con tarea viva no renueva nada y devuelve `ok:false` con warning (exit 0: mira `ok`, no el exit); `reclaim` sin `--task` recupera todas las caducadas, con `--task` solo esa |
| `snapshot [--findings\|--audit\|--research\|--attempts\|--zones\|--campaign\|--security]` / `watch` / `report` / `cost` | estado por vista, vigilancia, metricas y coste |
| `backup <ruta> [--force] --by <lider>` / `restore <ruta> --yes --by <lider>` / `integrity` | copia/restauracion validadas antes de tocar destino (existente solo `--force`); con tokens exigen lider autenticado (manda el destino; legado como antes) |
| `publish delivery/approval/approval-request/incident --meta {...}` | desplegar: ver approval estructurada abajo y `detail/modo-desplegar.md` |
| `publish measurement/attempt --meta {...}` / `parity-result --meta {...}` / `phase0 --meta {...}` | puertas de optimizar/datos, refactorizar y crear: formato exacto en el detail de cada modo |
| `cost <tarea\|-> --idempotency-key K [--force]` / `close --input-tokens ...` | `cost` = **incremento** (reintento seguro con `--idempotency-key`, unica por run; sin clave, duplicado exacto en 120 s tampoco cuenta, `--force` para gasto legitimo identico); `close --input-tokens` declara el **total**. Autoria: `--agent <dueno>` (con su token), ingesta `--by <lider>` (`ENJAMBRE_BY_TOKEN` si tiene hash) o `ENJAMBRE_LEASE_TOKEN=<lease>` (vale tras done); ajeno o sin `--agent` con dueno se rechaza, no se atribuye en silencio |
| `ENJAMBRE_BY_TOKEN=<token-lider> enjambre.py --db <db> --by <lider> ingest-usage uso.jsonl` | usage real del runtime (filas {agent,task,provider,model,input,output,session}, idempotente por session); orden real de argumentos, `--by` lider. `task-status done --cost-unknown-reason '<motivo>'`; `report.cost_coverage` + aviso `coste-cobertura-parcial`; Gemini sin `usageMetadata` -> `usage=null`, no se inventa |
| `serve --socket` / `--socket` / `batch` | sin arranque por comando; credencial por peticion, no del entorno servidor |
| `remember` | leccion a memoria; con tokens autor autenticado, ruta ajena solo lider, 0600 |
| `scripts/board_mcp.py` (MCP stdio) | paridad casi completa con el CLI (`board_<comando>`); excluidos `serve`/`batch`/`watch` (daemon/streaming, no peticion-respuesta) |

**Approval estructurada, nunca prosa.** `approval`/
`approval-request` exigen `meta.scope`: `deploy:<artefacto>`,
`retest_exception:<seq>`, `parity_exempt:<tarea>`,
`zone_change:<tarea>:<origen>-><destino|->`, o token generico sin
espacios (solo salda una request del mismo token; no satisface
puertas de modo). Scope canonico al publicar: sin espacios de
borde, prefijo estructurado en minusculas (` Deploy:app ` =
`deploy:app` con su puerta, no token generico; el resto conserva
su caso) y guardado canonico. Toda `approval`: `meta.hash` hex
7-64 no trivial (`aaaaaaa`/`0000000` rechazados en todo scope,
tambien parity/retest/zone) y `meta.expires` ISO valida, maximo
730 dias desde hoy (request: si viene, mismo tope). Solo cuenta de
lider al publicarla (sello `author_lead`; `retest_exception`
tambien del verificador independiente), sin caducar, posterior al
objeto (que debe existir ya) y atada a su huella: si el objeto
cambia, deja de casar. El `meta.hash` declarado se conserva tal
cual; la huella va en el sello `_board.approval_object` y es la
que casa. En `deploy:` el declarado casa ademas la delivery.
Una `approval-request` pendiente bloquea el cierre de desplegar hasta
que una approval valida del mismo scope la salda (o su `expires`
pasa). Las approvals legadas en prosa dejaron de satisfacer puertas.

`done` de tarea: en modos con codigo exige `test-result` ligado a la
tarea (command, exit_code=0, sha, fresco y del dueno) antes de cerrar;
en auditar/investigar/campana/seguridad no se fuerza ese sha: cierra con
evidencia textual real o evento ligado. Coste por tarea:
`task-status done --cost-unknown-reason '<motivo>'` si el runtime no
entrega usage (nunca inventar tokens); el coordinador lo ingiere
despues con ingest-usage/`cost` con `ENJAMBRE_LEASE_TOKEN`.

**Puertas genericas de `close success` (cualquier modo):**
`sin_tareas_abiertas` (ninguna pending/running/blocked/review/
failed) + puertas por artefacto pendiente —solo si el artefacto
existe, bloquean hasta resolverlo, un subfrente de otro modo no
lava su pendiente—: `hypothesis_con_experiment`,
`contract_sin_breaking_pendiente`, `integration_resuelta`,
`findings_sin_verdict`, `preguntas_sin_responder`,
`claims_sin_fuentes`, `placements_pendientes`,
`incidentes_abiertos`, `approval_request_pendiente`,
`paridad_pendiente`, `mediciones_sin_par`, `seguridad_pendiente`.
En profundo, `integracion_profunda` (arreglar/crear/refactorizar):
done solapadas exigen `integration` merged con `merged_sha` de un
`test-result` verde y autor ajeno a los duenos solapados.

Contexto por agente: brief completo (plantilla de arriba) + salida de
`B context`. Rutas y lineas, nunca volcados. Retorno con tope
1.000-2.000 tokens salvo que el brief diga otro.
