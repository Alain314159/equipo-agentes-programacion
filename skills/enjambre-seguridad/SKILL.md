---
name: enjambre-seguridad
description: Extracto de Enjambre para agentes de seguridad/auditoría: modo seguridad, pipeline de hallazgos, pizarra, brief, perfiles/permisos y puertas de cierre. La skill completa vive en la raíz del repo equipo-programacion (núcleo + el detail del modo, carga progresiva); este extracto junta seguridad+auditar+pizarra+brief en un solo fichero para el agente de perfil, sin cargar el resto de modos. Si diverge de la raíz, manda la raíz (SKILL.md + detail/).
---

# Enjambre — extracto seguridad/auditar

Principio: agente solo fuerte por defecto; equipo solo en frentes
independientes. Agentes = los que hagan falta según frentes reales tras
explorar, nunca número fijo; reportar cuántos por fase y por qué.
Herramienta: `scripts/board.py` (SQLite, stdlib). `B` =
`python3 <repo>/scripts/board.py --db <trabajo>/board.db`, donde
`<repo>` es la raíz del repo equipo-programacion —no esta carpeta del
extracto (`skills/enjambre-seguridad/`), que no contiene `scripts/`—.
**Identidad: token por agente (residual mismo uid)**: el nombre es
una etiqueta, no una credencial; la credencial es el token por
agente que `launch` acuña (solo su sha256 en la pizarra, token solo
en su brief 0600; el coordinador nace líder en la pizarra aunque su
perfil sea no-líder). Con hash, actuar como el agente exige
`--agent-token` o `ENJAMBRE_AGENT_TOKEN`; legado sin hash igual. A
mano: `--mint-token`/`--token-hash <sha256>`; rotación solo líder,
`ENJAMBRE_BY_TOKEN=<token-lider> agent <nombre> --role <rol>
--rotate-token --by <lider>` (no-líder no rota ni ingiere).
Residual: mismo uid puede leer briefs ajenos/db; integridad de
proceso, no frontera OS (`detail/pizarra.md` del repo).
Crear: `B init --objective ... --mode seguridad|auditar --level profundo`.
Cerrar: `B close --outcome success|failed|dissolved|abandoned --reason ...`
con `--report-resultado/--report-evidencia/--report-pendiente` y coste
(`close --input-tokens/--output-tokens` declara el total del run, o
`--cost-unknown-reason`, nunca ambos, cero no es conocido; `cost`
durante el trabajo registra un incremento con `--idempotency-key`,
reintento seguro —sin clave, duplicado exacto en 120 s tampoco cuenta
salvo `--force`—). Sin informe no hay success: `--agent <coordinador>`; `final-report` solo líder vigente no rechazado (`B report`); ack puerta cierre. Auditar sin findings: `close --report-coverage '<zonas>'` con el informe (o `meta.coverage`; check `cobertura_o_findings`), no cierra vacuo. Sin responder: leer pizarra; sin informe/cierre=NO terminado.
Tras close no se muta; run nuevo sobre activo solo
`init --force-new --agent <lider> --reason '<motivo>'` con
`ENJAMBRE_AGENT_TOKEN` del líder en el entorno si hay tokens
(reactiva a todo agente `done`, `agents_reactivated`; `planned`
sigue `planned`: re-marcar con `agent-status` quien deba seguir
retirado); re-cierre
solo `close --force --reason '<motivo>' --agent <lider>` y close
no-success con trabajo vivo exige `--agent <lider>` + `--reason`.
Coste por tarea: `task-status done --cost-unknown-reason '<motivo>'`
si el runtime no entrega usage; el coordinador ingiere el real con
`ENJAMBRE_BY_TOKEN=<token-lider> enjambre.py --db <db> --by <lider> ingest-usage uso.jsonl`
(idempotente por session). Autoría de `cost`: `--agent <dueno>`
(con su token), `--by <lider>` o `ENJAMBRE_LEASE_TOKEN=<lease>`
(vale tras done; credenciales por entorno, nunca en argv); ajeno/sin `--agent` con dueño se rechaza. `report` da
`cost_coverage` + aviso `coste-cobertura-parcial`; sin usage de
la fuente, coste desconocido declarado y no se inventa ningun
numero. Puertas genéricas
en cualquier modo: `sin_tareas_abiertas` + artefacto pendiente
(hypothesis/contract/integration/findings/questions/claims/
placements/incidents/approval-request/paridad/mediciones/
seguridad) bloquean success; `integracion_profunda` también en
arreglar/crear/refactorizar profundo con done solapadas.

## Modo seguridad (buscar fallos / divulgación)

Nivel profundo por defecto; expres rechazado en código. Sin autorización
clara no se empieza; fuera de alcance se reporta, no se persigue.
Laboratorio local propio; nada de sistemas ajenos sin programa/permiso.
Antes de gastar horas, priorizar programas por probabilidad de cobro
(`scripts/priorizacion_cobro.py`, filtros duros del operador) y leer
`patrones-seguridad/INDICE.md` (solo plantillas cuyas señales casen;
una plantilla no confirma nada).

1. **Alcance antes de tocar nada** (puerta en código): evento
   `security-scope` con `target, version, authorization, lab,
   out_of_scope, disclosure_contact, stop_rules`, antes del primer
   finding. Sin él: finding rechazado, `next-actions`=
   `seguridad-sin-alcance`, cierre bloquea.
2. **Auditoría por frentes** (superficie privilegiada primero: setuid,
   demonios root, parsers de entrada no confiable, fronteras). Cada
   candidato = `finding` falsable (location/scenario/evidence/fix/check),
   nadie se autoverifica con su nombre.
3. **Laboratorio**: versión exacta fijada, entorno desechable, sin red
   salvo necesidad escrita. Fuzzing/SAST = capas, no veredicto.
4. **PoC segura independiente** (puerta): evento `poc` enlazado al finding
   con `command, environment, impact, result=reproduced, safe_poc=true`
   (prueba acotada, sin daño ni exfiltración real),
   reproducida por **otro agente** distinto del autor. Confirmado sin PoC
   independiente = sin cierre. Regla del operador: sin prueba real no se divulga.
5. **Variantes**: tras confirmar, buscar la clase entera antes de divulgar.
6. **Divulgación** (puerta): evento `disclosure` con `channel, status`
   en draft|sent|acknowledged|cve-assigned|published|no-finding;
   `cve-assigned` exige `cve` formato CVE-AAAA-NNNN; `embargo_until` ISO.
   Cierre success exige alcance + verdicts + PoC independiente por
   confirmado + disclosure sent o posterior que cubra cada confirmado
   tras su PoC (`--reply-to <finding>` o `meta.findings:[seq...]`).
   Sin hallazgo: `no-finding` con `meta.coverage`. Nunca enviar sin el
   sí explícito del usuario; borrador siempre primero.
7. **Informe**: alcance, cobertura y no-cubierto, hallazgo
   condición-criterio-causa-efecto-recomendación, PoC, contacto, fechas.
   `snapshot --security` y `report.security` son la fuente de verdad.

Severidad por impacto demostrado con prerrequisitos reales.

## Pipeline auditar (bruto → canónico → veredicto → prioridad → retest)

- **Inventario determinista**: syft, OSV (KEV/EPSS+alcance), endoflife 180d, outdated, Semgrep/CodeQL, Gitleaks, Trivy/SHA, axe/Lighthouse, cobertura/mutación, SPDX.

- **Bruto**: `publish <autor> finding "<título>" --meta
  '{"location":"ruta:línea","scenario":"...","evidence":"...",
  "fix":"...","check":"..."}'` (nace proposed).
- **Canónico**: deduplicar por causa raíz en lote (`dedup-candidates`
  sugiere, nunca fusiona solo); solo el coordinador fusiona con
  `dedup --canonical X --dup Y --by <lider> --reason "..."` (Y queda
  `status=duplicate`, reversible con `undedup`; nunca `reject` para
  duplicados, contamina la precisión); meta numérica 0-10
  `impact/risk/exposure/effort` (si viene; `"impact":"media"` se
  rechaza) y `bucket` en `hacer-ya|planificar|vigilar|no-hacer`.
- **Veredicto**: verificador independiente (nunca el autor, la pizarra lo
  bloquea): `B verdict <seq> --by <verificador> --status
  confirmed|uncertain|rejected --final-severity critica|alta|media|baja
  --reason "..." --evidence "..."`. Solo confirmed al informe principal;
  uncertain aparte con qué lo resolvería. Sin reproducción ejecutada,
  máximo incierto. Tres puertas: alcanzabilidad, explotabilidad con
  prerrequisitos reales, impacto calibrado.
- **Prioridad**: impacto×riesgo×exposición/esfuerzo → bucket
  hacer-ya/planificar/vigilar/no-hacer; `snapshot --findings` ordena
  por bucket+puntuación, paso y dueño.
- **Retest**: tras arreglo, repetir el `check` y publicar enlazado:
  `test-result` verde con `meta.retest_of: <seq>`, de agente distinto
  del autor y posterior al verdict; o excepción en el meta del
  finding (`retest_exception` + `retest_exception_expires` futura) Y
  `approval` estructurada de líder/verificador (nunca el autor) con
  `scope:"retest_exception:<seq>"`, `hash` y `expires` ISO. La
  approval es siempre estructurada, nunca prosa (`deploy:<artefacto>`,
  `parity_exempt:<tarea>`, `zone_change:<tarea>:<origen>-><destino>`
  o token sin espacios; scope canónico —` Deploy:app ` =
  `deploy:app`—, `expires` máximo 730 días, `hash` hex 7-64 no
  trivial en todo scope y se conserva tal cual, la huella del objeto
  va en el sello; solo cuenta de líder sin caducar y atada a su
  objeto). Cierre auditar: sin findings pending/uncertain, confirmados
  con retest/excepción y cobertura o findings decididos
  (`--report-coverage` si no hay findings).
- **Búsqueda negativa**: «sin hallazgos» solo con herramienta, consulta
  exacta, alcance, resultado cero y límites registrados.
- **Estricta** (profundo/defecto seguridad): alcance/criterio antes de
  leer (commit, dentro/fuera, ASVS/MASVS/CWE, cobertura; defecto en
  muestra=clase entera). Threat model: activos, fronteras,
  STRIDE/frontera, matriz authz endpoint×requerida×aplicada. Taint
  source→sanitizer→sink archivo:línea completo (para ESE sink, 2º
  orden) o no es inyección. Puntos ciegos: lógica negocio
  (saltar/repetir/reordenar, cliente), authz tenants (2 cuentas/rol,
  IDOR CRUD/export), TOCTOU/idempotencia,
  fail-open/parciales, migraciones viejo/nuevo, secretos historial
  (revocar>limpiar), deps transitivas/install scripts, config
  efectiva/permisos, terceros, backups. Disposición
  VP/FP/riesgo-aceptado-caducidad/no-aplica; desestimar=camino roto
  probado; sin repro máx incierto; variantes tras confirmado.
  Precisión confirmados/descartados (>80%=prompt/dimensión mal);
  no-cubierto declarado; recall ~50%, no certifica ausencia.

## Pizarra: comandos

| Comando | Cuándo |
|---|---|
| `init --mode --level [--force-new]` / `close --outcome` | enrutado y cierre |
| `agent [--mint-token\|--rotate-token --by <lider>]` (`ENJAMBRE_BY_TOKEN` en entorno) / `agent-status <nombre> planned\|active\|done [--by]` | registrar/estado y token (identidad arriba) |
| `task/claim/task-status` | montar y repartir |
| `publish finding --meta {...}` / `verdict` | pipeline auditoría |
| `verdict`/`reject`/`answer` | verdict solo finding/claim, confirmed=`--evidence`, nunca autor; reject solo retirables (resto supersedes); answer nunca auto/rechazada |
| `publish security-scope/poc/disclosure --meta {...}` | modo seguridad |
| `publish` (`--namespace`, `--supersedes`) | hechos, decisiones |
| `inbox [--digest]` / `ack` / `ack-all [--include-important]` / `wait` | buzón; ack-all sin el flag solo info, con él también important/critical |
| `context [--delta] [--namespace]` | paquete mínimo por referencias |
| `reserve` / `release [--task] [--by <lider>]` (`ENJAMBRE_LEASE_TOKEN` en entorno) | dueño único; liberar tarea viva exige lease vigente o líder (fencing) |
| `heartbeat` (`ENJAMBRE_LEASE_TOKEN` en entorno) / `reclaim [--by] [--task <id>]` / `next-actions` | alquiler; heartbeat sin token con tarea viva = `ok:false`, no renueva; caídos (todas, o solo `--task`) |
| `snapshot [--findings\|--security\|…]` / `watch` / `report` / `cost --idempotency-key` | estado y métricas; `watch` tras reemplazo emite `board-replaced` y reemite desde seq 0 |
| `backup <ruta> [--force]` / `restore <ruta> --yes` / `integrity` | copia validada, restauración validada antes de tocar destino (aprieta a 0600), chequeo (sale 1 si corrupta); `close` deja `<db>.bak-auto-close-<ts>-<hex>` y `launch` `<db>.bak-auto-launch-<ts>-<hex>` (rotación 3), `close` añade línea a `runs.jsonl` junto a la db y reconcilia roster a `done` (`agents_reconciled_done`) |
| `serve --socket` / `--socket` / `batch` | muchos agentes; socket muerto se borra a mano (indistinguible de bind sin listen) |
| `remember '<texto>' [--by <agente>] [--path <ruta>]` | lección a memoria del proyecto |
| `scripts/board_mcp.py` | MCP stdio, paridad casi completa |

Hechos, no pensamientos; severidad disciplinada (critical interrumpe,
important cambia ajeno, resto info). Un archivo, un dueño.
`done` auditar/seguridad: sin sha, evidencia/evento.
Integración serial con puerta sobre árbol fusionado exacto (SHA en
`test-result`). Contexto por agente: brief + `B context`, rutas:líneas,
nunca volcados. Retorno 1.000–2.000 tokens salvo brief contrario.

## Brief (plantilla, rellenar entera; vacío = «ninguno»)

```text
OBJETIVO: <entregable comprobable>
MODO/NIVEL: <modo>/<nivel> porque <señal>; reclasificar si <disparador>
CONTEXTO: <rutas:líneas, commits; nunca volcados>
DENTRO: <alcance>   FUERA: <no-objetivos>
CONTRATO: entrada <...> -> salida <formato y tope>
RESTRICCIONES: <zona, no tocar X, privacidad, presupuesto>
EVIDENCIA EXIGIDA: <test/comando/fuente>
PUBLICAR: al descubrir lo que afecte a otros
BUZÓN: `inbox <tu-nombre>` al empezar y antes de entregar, ack de
  important/critical (no-afecta|ajusto|bloqueado); sin ack cierre bloquea
PARADA/ESCALADO: <cuándo parar y a quién>
SUPUESTOS: <cada supuesto y cómo se invalida>
```

## Perfil y skills por agente

Plan del lanzador: agente puede llevar `perfil` y/o `skills`. Biblioteca
en el repo: `manifiesto.json` (v2) + `perfiles/` + snapshot `skills/`.
Manifiesto declara permisos por perfil (`fs` solo-lectura/lab/escritura,
`write` rutas escribibles, `exec`, `red`, `board`); el plan estrecha con
`permisos`, nunca amplía. `validate` rechaza perfil/skill inexistente,
tarea que escribe fuera de `permisos.write`, role que sobrescribe el
perfil, review sin reviews o revisor=autor. Matriz kind→capacidades:
escriben en su zona (cabe en `permisos.write`)
`write/docs/integration/deploy/campaign/phase0`; leen sin escribir en
su zona `read/audit/review/scope/research/test`; `exec>=lab` para
`test/integration`, `exec=si` para `deploy`; `red=true` para
`deploy/campaign`; `board: lectura` con tareas es error;
`solo-lectura`/`lab` solo escriben en `lab/**` e `informe/**`. En
seguridad, agente sin perfil se rechaza salvo `sin_perfil_motivo`
registrado, y sin `permisos` declarados recibe solo-lectura por
defecto (`write: []`, `exec: no`, `red: false`) con aviso: declarar
`permisos` es la vía para escribir. Esquema completo del plan
(`objective/agents/tasks`, `coordinator`, `presupuesto_bytes`
—explícito es puerta, el defecto 81920 solo avisa—, campos de
tarea) en `detail/brief.md` del repo. `launch` persiste
perfil/permisos y publica registro con hashes; el brief inyecta perfil,
skills, método, restricciones y permisos. Límite honesto: validate no
impide escritura de un agente con shell y mismo uid; eso exige frontera
del sistema operativo. Donde haya bubblewrap,
`python3 scripts/enjambre.py exec --raiz "$PWD" -- <comando>` (o
`enjambre.comando_solo_lectura(argv, escribibles=[...],
raiz_permitida=...)`: lectura acotada —solo `/usr`, `/etc`
declarado y la zona en solo-lectura; el home no existe dentro—,
solo esos directorios escribibles, entorno limpio; sin red, y si
`--unshare-net` no funciona falla cerrado salvo
`--permitir-red-sin-aislar` declarado con aviso). Opciones de
`exec` (antes del `--`; relativas contra `--raiz`):
`--escribible <dir>` repetible (defecto: crea `lab/` e `informe/`;
debe caer dentro de `--raiz`, fuera se rechaza), `--lectura <dir>`
repetible (extra en solo-lectura), `--red`, `--env K=V` y
`--heredar-env <nombre>` repetibles (entorno limpio; secreto no se
hereda). Residuales: socket dentro de la zona declarada
alcanzable y la zona legible incluye su `.git`. Es esa frontera para
procesos lanzados envueltos; sin bwrap se declara, no se simula. Una skill en la biblioteca no mejora a nadie si
su brief no se la mete.

Nunca asumir credenciales/permisos/alcance/datos personales/público.
Revisor externo (GLM)/`--public`: solo público/autorizado (`gh`,
privado bloquea); nunca credenciales/datos/privado. Gemini
retirado (orden 2026-12-20, todo Muse): pedirlo se rechaza.
