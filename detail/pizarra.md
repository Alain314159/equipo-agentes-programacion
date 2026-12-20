<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Pizarra: uso y comandos

Solo si hay >=2 frentes. Hechos, no pensamientos; severidad disciplinada
(critical interrumpe, important cambia trabajo ajeno, resto info).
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
| `agent/task/claim/task-status` | montar trabajo y repartir |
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
| `heartbeat` / `reclaim` / `next-actions` | alquiler, agentes caidos, que pide accion |
| `snapshot` / `watch` / `report` / `cost` | estado, vigilancia, metricas y coste |
| `cost <tarea\|-> --idempotency-key K [--force]` / `close --input-tokens ...` | `cost` registra un **incremento** (reintento seguro con la misma clave; `--force` para un gasto legitimo identico); `close` declara el **total** del run |
| `serve --socket` / `--socket` / `batch` | muchos agentes sin arranque por comando |
| `remember` | leccion a memoria del proyecto |
| `scripts/board_mcp.py` (MCP stdio) | paridad casi completa con el CLI (`board_<comando>`); excluidos `serve`/`batch`/`watch` (daemon/streaming, no peticion-respuesta) |

`done` de tarea: en modos con codigo exige `test-result` ligado a la
tarea (command, exit_code=0, sha, fresco y del dueno) antes de cerrar;
en auditar/investigar/campana/seguridad no se fuerza ese sha: cierra con
evidencia textual real o evento ligado.

Contexto por agente: brief completo (plantilla de arriba) + salida de
`B context`. Rutas y lineas, nunca volcados. Retorno con tope
1.000-2.000 tokens salvo que el brief diga otro.
