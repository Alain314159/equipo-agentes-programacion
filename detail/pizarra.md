<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Pizarra: uso y comandos

Solo si hay >=2 frentes. Hechos, no pensamientos; severidad disciplinada
(critical interrumpe, important cambia trabajo ajeno, resto info).

**Identidad: token por agente si lo tiene; sin token, el
nombre es etiqueta, no una credencial.**
Launch acuña token por agente (brief 0600, `ENJAMBRE_AGENT_TOKEN`);
en el camino manual el coordinador se registra con `--mint-token`
y registra a cada agente con `--by <lider> --by-token <token>`
(acuña y entrega una vez, solo para su prompt). Board exige el
token si el agente tiene hash; legado sin hash sigue como antes
y sale en `next-actions` como `agente-sin-token`. Residual: la
pizarra es local y quien
tenga shell/CLI con el mismo uid puede actuar con cualquier nombre
registrado. Las puertas de lider/independencia/ack son integridad de
proceso frente a agentes que usan la CLI, no seguridad frente a un
actor local decidido; «la pizarra lo bloquea» significa eso, no una
garantia criptografica. Mitigaciones: re-registro con cambio de
rol/estado y promocion a lider quedan avisados (`warning`) en la
salida, y si se pasa `--by` en `agent`/`agent-status`, un cambio sobre
otro agente o una promocion exige que `--by` sea lider (sin `--by` no
se exige: pasalo siempre que actues sobre otro). El `lease_token`
nunca se revela por nombre (re-claim/context no lo imprimen): guardalo
del `claim` que lo devolvio.

Publicar al descubrir, antes de seguir. Un archivo, un dueno; archivo
caliente (lockfile, migraciones, tipos compartidos) con dueno unico u
oleada previa. Conflicto semantico no lo caza git (dos ramas verdes por separado pueden
romperse juntas: misma funcion con supuestos distintos, migraciones que
chocan, flags incompatibles). Puerta obligatoria tras cada integracion:
tests de contrato + suite dirigida sobre el **arbol fusionado exacto**,
registrando el **SHA del arbol fusionado** que paso (no el de cada rama)
en la pizarra como `test-result` con evidencia; si el SHA cambia, la
puerta se repite. Sin ese registro no se integra la siguiente zona.
`check_branches.py` antes de integrar; integracion serial aunque CI
corra en paralelo. Agentes planificados/terminados no reciben entregas;
lider no se suscribe a todo. Namespaces por problema; tema comun solo
para solapes reales (leccion triple: 191 -> 13 entregas).

| Comando | Cuando |
|---|---|
| `init --mode --level [--force-new]` / `close --outcome` | registrar enrutado y cierre; init no pisa run activo/cerrado, tras close no se muta |
| `agent <nombre> --role <rol> [--by <lider>]` / `agent-status <nombre> planned\|active\|done [--by <lider>]` | registrar y cambiar estado (done = sin entregas nuevas; reactivar recupera backfill); `--by` ver identidad arriba |
| `task/claim/task-status` | montar trabajo y repartir |
| `publish lider mode-change --meta {from,to,reason}` | reclasificacion registrada; solo lider/coordinador, `from` = modo/nivel vigente, seguridad nunca expres, las puertas con pendientes de los modos visitados siguen evaluandose al cerrar |
| `publish finding --meta {...}` / `verdict` | pipeline de auditoria |
| `publish protocol --meta {question,threshold,decision,queries,inclusion,exclusion,cutoff,stop_rule}` | protocolo completo pre-registrado antes de question/claim/source (investigar profundo) |
| `publish placement --meta {url,channel,disclosure,status}` / `redemption --meta {delta|count,wave}` | registro maestro (URL normalizada; warning solo se resuelve con placement de la misma URL, volver a published exige `meta.correction`) y canjes de campana; `snapshot --campaign` |
| `publish security-scope/poc/disclosure --meta {...}` | modo seguridad: alcance autorizado, PoC segura independiente, divulgacion/CVE; `snapshot --security` |
| `publish` (`--namespace`, `--expect-version`, `--supersedes`) | hechos, decisiones, contratos |
| `verdict`/`reject` / `answer` | verdict solo finding/claim (confirmed exige `--evidence`, nunca el autor, identidad sin caso/espacios); reject solo tipos retirables, el resto se corrige con supersedes del mismo tipo; answer nunca auto-respuesta ni a pregunta rechazada |
| `inbox [--digest]` / `ack` / `ack-all` / `wait` | buzon; ack solo important/critical |
| `context [--delta] [--namespace]` | paquete minimo por referencias; delta al reentrar |
| `reserve/release` | dueno unico por zona |
| `heartbeat` / `reclaim [--by <agente>] [--task <id>]` / `next-actions` | alquiler (15 min), agentes caidos, que pide accion; `reclaim` sin `--task` recupera todas las caducadas, con `--task` solo esa (selectivo, no toca las demas) |
| `snapshot [--findings\|--audit\|--research\|--attempts\|--zones\|--campaign\|--security]` / `watch` / `report` / `cost` | estado por vista, vigilancia, metricas y coste |
| `backup <ruta> [--force]` / `restore <ruta> --yes` / `integrity` | copia validada de la pizarra (no respalda una corrupta; destino existente exige `--force`, nunca la propia db/sidecars), restauracion validada en temporal antes de tocar el destino (exige `--yes`; funciona tambien sobre destino corrupto/ausente) y chequeo de integridad (sale 1 si no ok) |
| `publish delivery/approval/approval-request/incident --meta {...}` | desplegar: ver approval estructurada abajo y `detail/modo-desplegar.md` |
| `publish measurement/attempt --meta {...}` / `parity-result --meta {...}` / `phase0 --meta {...}` | puertas de optimizar/datos, refactorizar y crear: formato exacto en el detail de cada modo |
| `cost <tarea\|-> --idempotency-key K [--force]` / `close --input-tokens ...` | `cost` registra un **incremento**, no el total: reintento seguro con la misma `--idempotency-key` (unica por run, sin caducidad; repetirla no cuenta dos veces); sin clave, un duplicado exacto en 120 s se trata como reintento y tampoco cuenta (`--force` o clave distinta para un gasto legitimo identico); `close --input-tokens/--output-tokens` declara el **total** del run |
| `serve --socket` / `--socket` / `batch` | muchos agentes sin arranque por comando |
| `remember` | leccion a memoria del proyecto |
| `scripts/board_mcp.py` (MCP stdio) | paridad casi completa con el CLI (`board_<comando>`); excluidos `serve`/`batch`/`watch` (daemon/streaming, no peticion-respuesta) |

**Approval estructurada, nunca prosa.** `approval` y
`approval-request` exigen `meta.scope` estructurado (sin espacios;
la prosa libre no publica): `deploy:<artefacto>`,
`retest_exception:<seq>`, `parity_exempt:<tarea>`,
`zone_change:<tarea>:<origen>-><destino|->`, o un token generico sin
espacios (solo salda una `approval-request` del mismo token; no
satisface ninguna puerta de modo). Toda `approval` lleva ademas
`meta.hash` (hex 7-64 no trivial) y `meta.expires` (fecha ISO), y solo
cuenta si es de un lider al publicarla (sello `author_lead`; excepcion
disenada: `retest_exception` tambien vale del verificador
independiente), sin caducar y posterior al objeto que aprueba: el
objeto debe existir ya (finding, tarea, zona declarada o `delivery`
vigente del artefacto) y la pizarra ata la approval a su huella — si
el objeto cambia (otra delivery con otro sha, otra zona), deja de
casar. En scopes de objeto (`retest_exception`/`parity_exempt`/
`zone_change`) el `hash` registrado es esa huella, no el declarado;
en `deploy:` el declarado debe casar con el sha/hash de la delivery.
Una `approval-request` pendiente bloquea el cierre de desplegar hasta
que una approval valida del mismo scope la salda (o su `expires`
pasa). Las approvals legadas en prosa dejaron de satisfacer puertas.

`done` de tarea: en modos con codigo exige `test-result` ligado a la
tarea (command, exit_code=0, sha, fresco y del dueno) antes de cerrar;
en auditar/investigar/campana/seguridad no se fuerza ese sha: cierra con
evidencia textual real o evento ligado.

Contexto por agente: brief completo (plantilla de arriba) + salida de
`B context`. Rutas y lineas, nunca volcados. Retorno con tope
1.000-2.000 tokens salvo que el brief diga otro.
