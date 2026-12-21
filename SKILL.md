---
name: equipo-programacion
description: Enjambre: sistema de programacion por modos (arreglar, crear, auditar, refactorizar, optimizar, investigar, desplegar, seguridad/CVE, datos/ML, campana) con pizarra, briefs y verificacion. Use for programming, audit, research, security or referral-campaign work; not for trivial one-line answers.
---

# Enjambre — sistema de programacion por modos

Objetivo: Muse mas productivo y rapido, gastando los menos tokens
posible. Principio rector: **agente solo fuerte por defecto; equipo solo
donde el trabajo se descompone en frentes independientes** (lectura en
paralelo siempre; escritura solo en zonas disjuntas con contrato).
El numero de agentes es **los que hagan falta segun los frentes reales**
que aparezcan al explorar, nunca un numero fijo ni una plantilla.
Reportar al usuario cuantos agentes van en cada fase y por que, despues
de explorar, no antes.

Herramienta: `scripts/board.py` (SQLite, stdlib). `<skill>` = carpeta
de esta skill; `B` = `python3 <skill>/scripts/board.py --db
<trabajo>/board.db`; memoria en `<trabajo>/memoria/<proyecto>.md` o
donde el proyecto la guarde. Crear: `B init --objective ... --mode
<modo> --level <nivel>`; cerrar: `B close --outcome
success|failed|dissolved|abandoned --reason ...` (errores
antes/despues si se contaron). Success exige en codigo: ningun
important/critical sin ack y coste registrado (`cost` = **incremento**
con `--idempotency-key`, reintento seguro; sin clave, duplicado
exacto en 120 s tampoco cuenta salvo `--force`; `close
--input-tokens N --output-tokens N` declara el **total**) o
desconocido explicito (`--cost-unknown-reason '<motivo>'`). Sin
registro no hay metrica.
**Identidad: token por agente (residual mismo uid)**: el nombre es
una etiqueta, no una credencial; la credencial es el token que
`launch` acuna por agente (solo su sha256 en la pizarra, token solo
en su brief 0600; con hash, actuar como el exige `--agent-token` o
`ENJAMBRE_AGENT_TOKEN`, legado sin hash igual). Mismo uid puede leer
briefs ajenos/db: integridad de proceso, no frontera OS
(`detail/pizarra.md`). Las puertas de cierre
de cada modo (eventos exactos que exige `close success`:
`phase0`, `measurement`, `parity-result`, `delivery`+`approval
deploy:<artefacto>`...) viven en el detail del modo; la approval es
estructurada, nunca prosa (`detail/pizarra.md`). Siempre: `sin_tareas_abiertas` y las
puertas por artefacto pendiente (lista en `detail/pizarra.md`)
bloquean success en cualquier modo; `integracion_profunda` tambien
en arreglar/crear/refactorizar profundo con done solapadas.
**Informe final en la pizarra, no en el mensaje**: success exige
`--report-resultado '<hecho>' --report-evidencia '<tests/CI/enlaces>'
--report-pendiente '<falta o ninguno>' --agent <coordinador>`
(evento `final-report`: solo lider/coordinador, vigente, no
rechazado; en `B report`). Auditar sin findings no cierra vacuo:
`close ... --report-coverage '<zonas>'` o `meta.coverage` (check
`cobertura_o_findings`). Coste cero no es conocido: tokens/usd >0 o
motivo desconocido, nunca ambos. El agente no inventa sus tokens:
cierra con `task-status done --cost-unknown-reason
'runtime no entrega usage'` y el coordinador ingiere el usage
real con `ENJAMBRE_BY_TOKEN=<token-lider> enjambre.py --db <db>
--by <lider> ingest-usage uso.jsonl` (idempotente por session;
`--by` lider: un coordinador no-lider no ingiere ni rota, en
`launch` nace lider). Autoria de `cost`: `--agent <dueno>` (con
su token), `--by <lider>` o `ENJAMBRE_LEASE_TOKEN=<lease>`
(vale tras done; credenciales por entorno, nunca en argv); sin
`--agent` no se atribuye al dueno en silencio. `B report`:
`cost_coverage` y aviso `coste-cobertura-parcial`; sin usage de
la fuente no se inventa ningun numero (fuente sin JSONL = coste
desconocido declarado; un coste historico con provider=gemini
de un run viejo se sigue leyendo en report, es registro, no
despacho). Rotacion solo lider:
`ENJAMBRE_BY_TOKEN=<token-lider> B agent <nombre> --role <rol>
--rotate-token --by <lider>`. Crear/promover lider habiendo
lider, acuñar sobre legado, `init --force-new` (activo/cerrado) y
`backup`/`restore`: lider autenticado; bootstrap sin tokens. Colision
anti-alias legitima: approval `independence:<norm_a>:<norm_b>`
del lider. Manual sin launch: coordinador con `--mint-token`
registra a cada agente con `--by <lider>` (acuña su token, una
sola vez en esa salida); sin token avisa y sale en
`next-actions` (`agente-sin-token`). Liveness: publish/ack
renuevan heartbeat/lease; agente nuevo no hereda important ya
ack-eados.
Tras `close` no se muta: run nuevo (activo o cerrado) solo con
`init --force-new --agent <lider> --reason '<motivo>'` +
`ENJAMBRE_AGENT_TOKEN` del lider en el entorno si hay tokens
(reactiva a todo `done`, `agents_reactivated`; `planned` sigue:
re-marcar con `agent-status` quien deba seguir retirado);
re-cierre solo `close --force
--reason '<motivo>' --agent <lider>`, con historial y sin
duplicar coste; `close` no-success con trabajo vivo tambien exige
`--agent <lider>` + `--reason`. Sin informe ni cierre, el
trabajo NO esta terminado: se reanuda o se relanza solo el
cierre, nunca se da por bueno. El brief y `enjambre.py verify`
ya lo fuerzan en codigo. `close` deja
`<db>.bak-auto-close-<ts>-<hex>` (launch: `bak-auto-launch`;
rotacion 3 ultimos `.bak-auto-*`), linea en `runs.jsonl` junto a
la db y roster reconciliado a `done` (`agents_reconciled_done`).
Frontera OS (bubblewrap): `enjambre.py exec --raiz "$PWD"
[--escribible <dir>]... [--lectura <dir>]... [--red]
[--env K=V]... [--heredar-env <nombre>]...
[--permitir-red-sin-aislar] -- <comando>` (escribible dentro de
`--raiz` o se rechaza; defecto `lab/`+`informe/`; residual:
socket en la zona declarada alcanzable, `.git` legible;
`detail/brief.md`). `presupuesto_bytes` explicito es puerta en
validate/launch; el defecto 81920 solo avisa. Limites contables
F1 en el mismo bloque `limites` (intentos/follow-ups,
concurrencia, rondas, minutos pared, bytes arranque; defecto
por nivel en pizarra): reserva atomica en claim, ampliar solo
con approval `limites:<campo>:<valor>`; sin USD ficticio.

## Enrutado: funcion de decision modo + nivel

Clasificar antes de trabajar, con senales ya disponibles y sondas
baratas; anunciar en una linea modo, nivel y por que. La funcion, en
orden de precedencia (gana la primera que aplica al entregable):

1. Produccion caida/degradada o dano en curso -> **desplegar/incidente**
   (mitigar antes que diagnosticar; el arreglo viene despues).
2. Entregable = respuesta o decision, sin tocar el sistema ->
   **investigar**; si el objeto es un sistema existente y el entregable
   son hallazgos verificados sobre el -> **auditar**.
3. Entregable = placements de una oferta/codigo/enlace en canales de
   terceros y canjes medidos -> **campana**, aunque cree assets o
   investigue canales por el camino (subfrentes, no el modo). Solo
   decidir donde publicar = investigar; solo construir el asset = crear;
   publicar lo propio (release, web propia) = desplegar.
4. Comportamiento observado != esperado, con esperado enunciable ->
   **arreglar**. Si el esperado no existe todavia, no es bug: es crear.
5. Comportamiento identico, cambia la estructura -> **refactorizar**.
6. Un numero que siente el usuario debe mejorar -> **optimizar**.
7. Capacidad nueva -> **crear**. Salida a produccion/externo o paso
   irreversible como entregable -> **desplegar**.
8. Probar que un sistema resiste ataque o buscar fallos para divulgar -> **seguridad**;
   el entregable es un modelo/dataset/pipeline de datos -> **datos/ML**.

| Senal observable | Apunta a | Sonda barata que discrimina |
|---|---|---|
| error, regresion, "antes funcionaba", test rojo | arreglar | correr el test/repro minimo; `git log` de la zona |
| "anadir", "que pueda", pantalla/flujo nuevo | crear | buscar precedente analogo (`rg`, mapa de repo) |
| "revisa", "esta bien?", deuda, CVE, EOL | auditar | inventario determinista de una dimension |
| "migrar", "renombrar", "extraer", misma conducta | refactorizar | ¿hay red de caracterizacion? |
| lento, p95, tamano, arranque | optimizar | una medicion repetida del numero |
| "que conviene", comparar, no se sabe | investigar | ¿una fuente primaria lo cierra? |
| publicar, desplegar, release, caido | desplegar | estado del pipeline/entorno |
| explotar, pentest, bypass, CTF, buscar fallos, CVE | seguridad | alcance y autorizacion escritos |
| entrenar, dataset, precision, deriva | datos/ML | baseline trivial y split honesto |
| invitacion, referidos, placements, canjes, publicar en terceros | campana | ¿placement + medicion, o solo decision/asset? terminos/blacklist escritos |

Sondas baratas: minutos, no fases — `git status/log`, `rg` acotado,
mapa de repo, test que ya existe, archivo que la senal nombra,
busqueda de fuente primaria. Se para en cuanto una discrimina; si
dos no, aplicar el default y que la primera fase discrimine.

**Default fail-safe ante ambiguedad: nivel estandar, nunca expres.**
Expres exige las cuatro a la vez: reversible, radio pequeno, causa o
diseno conocidos y verificacion determinista disponible; si alguna es
dudosa, no es expres. Profundo si hay alguna: produccion, datos que se
pueden perder/corromper, seguridad, irreversibilidad, dinero. Modo
ambiguo entre dos: elegir el de entregable mas cercano y registrar el
otro como reclasificacion probable; nunca quedarse sin modo.

Escala de proceso por nivel (el modo dice el tipo, el nivel el cuanto):
- **Expres**: 1 agente, sin pizarra, sin opciones ni revision salvo
  riesgo; verificacion automatica y entrega. Minutos, no fases.
- **Estandar**: fases del modo, pizarra solo si >=2 frentes, revision
  independiente por riesgo, registro de modo/nivel y cierre.
- **Profundo**: todo lo estandar + alcance/criterio escritos antes de
  leer, verificador independiente obligatorio, puerta de evidencia,
  aprobacion humana solo en irreversible/externo, retest o seguimiento.

El modo es **hipotesis revisable**: al ver un disparador, cambiar
heredando lo hecho. Bug que exige diseno -> crear; feature mecanica
-> arreglar/expres; dano en curso -> incidente; optimizar revela bug
-> arreglar; investigar concluye "hay que construirlo" -> crear;
refactorizar descubre bug -> arreglar ese frente; canales -> campana;
campana necesita asset -> crear como subfrente; warning en campana:
parada dura de ese canal; modo pequeno -> solo. Pegajoso: escalado,
no oscilar hasta que una verificacion pase.

**Registrar el mal-enrutado, siempre**: con pizarra, `B publish
lider mode-change "<de> -> <a>: <evidencia>" --severity important
--to <afectados> (sin destino/zona degrada a info)
--meta '{"from":"<de>","to":"<a>/<nivel>","reason":"..."}'`;
sin pizarra, linea en el informe final (+ memoria si es reutilizable).
La metrica inicial vs final alimenta el triaje.

## Nucleo comun (solo lo que el modo necesite)

- **Pizarra de hechos** si hay >=2 frentes: publicar al descubrir,
  suscripciones por namespace/archivo, ack solo important/critical
  (important sin destino/zona degrada a info; critical intacto),
  supersedes/reject, reservas, contratos verificados, puerta de
  evidencia, watcher. Antes de cada spawn, `dispatch-intent`
  registra intencion (outbox run:task:attempt, hash brief,
  entregable, deadline, epoch); «como vas» = `board.py parte` (<=12 lineas, fuentes; coste desconocido, no cero).
  Sin frentes independientes no hay pizarra.
- **Memoria de proyecto**: indice corto cargado, larga buscable en
  Markdown (decisiones/motivo/rechazadas, lecciones) y estado
  recomputado del repo, nunca guardado como verdad. Si se recupera
  mirando el repo, no se guarda. Fecha, vigente/sustituida, evidencia;
  reconciliar al escribir, nunca append-only.
- **Verificacion automatica antes que revision IA**: compilar/tipos ->
  lint -> tests dirigidos -> tests de contrato -> screenshot si hay UI ->
  CI completo -> solo entonces revision IA por riesgo. Evidencia exacta
  de que corrio y que no; verde de compilacion no prueba dispositivo real.
- **Segunda mirada con agentes Muse** (orden 2026-12-20:
  Gemini retirado, todo lo hace Muse; pedirlo en pr_review se
  rechaza): mapas, casos borde, clasificacion de CI, triaje,
  revision visual, segunda opinion de diff, con agente
  ciego/fresco segun el riesgo. Unico externo opcional: GLM en
  `scripts/pr_review.py` como red de hallazgos (solo, nunca
  verde; ver `detail/verificacion.md`).
- **Metricas de coste por exito**: pared y tiempo-agente, tokens
  por agente, errores antes/despues, ruido de coordinacion.
  Si el equipo no multiplica segun los datos, ese modo pasa a solo;
  coordinar >~15-20% sin cazar errores: disolver.

## Carga progresiva: lee solo tu modo

Este fichero es el **nucleo**: enrutado, nucleo comun y reglas duras.
El protocolo completo no se ha recortado, vive en `detail/`; cargarlo
entero en cada tarea quemaba decenas de KB (tokens ~bytes/4)
aunque el modo usara una fraccion. Tras clasificar modo+nivel (arriba), lee **entero
solo** el detail de tu modo antes de trabajar; no leas los demas modos
salvo reclasificacion (entonces lee el nuevo y hereda lo hecho):

| Modo | Detail a leer tras enrutar |
|---|---|
| arreglar | `detail/modo-arreglar.md` |
| crear | `detail/modo-crear.md` |
| auditar | `detail/modo-auditar.md` |
| refactorizar | `detail/modo-refactorizar.md` |
| optimizar | `detail/modo-optimizar.md` |
| investigar | `detail/modo-investigar.md` |
| desplegar | `detail/modo-desplegar.md` |
| seguridad | `detail/modo-seguridad.md` (perfiles: extracto `skills/enjambre-seguridad/SKILL.md`) |
| datos/ML | `detail/modo-datos.md` |
| campana | `detail/modo-campana.md` |

Details comunes si aplican: equipo (>=2 frentes) -> `detail/brief.md`
y `detail/pizarra.md`; verificar -> `detail/verificacion.md`.
Expres solo no carga brief ni pizarra. Si un
detail contradice el nucleo, manda el detail en procedimiento y el
nucleo en enrutado/reglas.

## Reglas duras

- Agentes que hagan falta segun frentes reales; reportar cuantos y por que.
- Paralelizar lectura; escritura solo en zonas disjuntas con contrato.
- Un archivo, un dueno; nadie edita fuera de su zona sin publicar antes
  el cambio de interfaz (critical, ack de consumidores).
- El revisor nunca implemento esa tarea; nadie rechaza un hallazgo
  importante en silencio: decide el lider y queda con motivo.
- Verificacion automatica antes que revision IA; evidencia exacta.
- Compilar en verde no prueba dispositivo real: decirlo.
- Dos rondas sin converger: abandonar via o aparcar frente, no pulir.
- Si el equipo no aporta, disolverlo y terminar solo. La metrica manda.
- Seguridad por capacidad: escritura solo en worktree del frente,
  credenciales fuera de alcance, aprobacion solo en irreversible/externo.
- Tras entregar PR: vigilancia post-entrega, avisar solo si respuesta,
  conflicto, CI rojo, merge o cierre.
- Ambiguedad nunca baja a expres: default estandar; mal-enrutado se
  registra con su evidencia, no se disimula.
- "No existe" exige busqueda negativa registrada; mitigado no es
  corregido; datos corrompidos se reparan aparte o no esta cerrado.
- Integracion sin puerta sobre arbol fusionado con SHA registrado no
  cuenta como integrada. `--public` solo con codigo realmente publico.
- Campana: disclosure junto al codigo y registro maestro siempre;
  primer warning para ese canal; nada de autorreferido, cuentas falsas,
  spam ni DM frio; se miden canjes por ola, no enlaces.
- Investigar: citas solo recuperadas y verificadas en existencia y
  soporte; se cuentan raices de independencia, no enlaces; profundo sin
  protocolo pre-registrado no cierra.

## Detail Files

- `detail/modo-<modo>.md` — procedimiento completo de cada modo
  (tabla de carga progresiva arriba); `detail/brief.md`,
  `detail/pizarra.md`, `detail/verificacion.md`
  — details comunes segun apliquen.
- `README.md` — uso rapido ejecutable y piezas del repo.
- `manifiesto.json` + `perfiles/` + `skills/` — biblioteca de perfiles
  y skills snapshot (ver `detail/brief.md` y README).
- `scripts/board.py`, `scripts/enjambre.py` — pizarra y lanzador.
