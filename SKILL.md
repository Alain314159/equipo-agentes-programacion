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

Herramienta: `scripts/board.py` (SQLite, solo biblioteca estandar).
`<skill>` = carpeta de esta skill; pizarra por trabajo en una carpeta de
trabajo elegida (`<trabajo>/board.db`), memoria de proyecto en
`<trabajo>/memoria/<proyecto>.md` o donde el proyecto ya la guarde.
`B` = `python3 <skill>/scripts/board.py --db <trabajo>/board.db`.
Al crearla: `B init --objective ... --mode <modo> --level <nivel>`; al
cerrar: `B close --outcome success|failed|dissolved|abandoned --reason ...`
con errores antes/despues si se contaron. Cierre success exige en
codigo: ningun important/critical sin ack y coste registrado
(`close --input-tokens N --output-tokens N` lo captura en el propio
cierre, o `cost` durante el trabajo: `cost` registra un **incremento**
con `--idempotency-key` (reintento seguro, no cuenta dos veces; sin
clave, duplicado exacto en 120 s tampoco cuenta salvo `--force`),
mientras `close --input-tokens` declara el **total** del run) o
desconocido explicito con `--cost-unknown-reason '<motivo>'`. Sin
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
**Informe final en la pizarra, no en el mensaje del agente** (fallo real
2026-12-19: coordinadores terminaron sin dar reporte dos veces): el
cierre success exige ademas `--report-resultado '<hecho>'
--report-evidencia '<tests/CI/enlaces>' --report-pendiente '<falta o
ninguno>' --agent <coordinador>`; la pizarra lo guarda como evento
`final-report` (solo lider/coordinador, vigente y no rechazado;
uno ajeno/rechazado/temprano no cuenta) y lo expone en `B report`
(`final_report`). Auditar sin findings no cierra vacuo: exige
cobertura con `close ... --report-coverage '<zonas>'` (con el
informe) o `meta.coverage` (check `cobertura_o_findings`). Coste cero no es coste conocido: tokens/usd >0 o
motivo desconocido, nunca ambos. Coste automatico: el agente no
conoce sus tokens y no los inventa; cierra con
`task-status done --cost-unknown-reason 'runtime no entrega usage'`
si hace falta y el coordinador ingiere el usage real con
`enjambre.py --db <db> --by <lider> [--by-token <token-lider>] ingest-usage uso.jsonl`
(filas {agent,task,provider,model,input,output,session},
idempotente por session; `--by` lider: un coordinador no-lider no
ingiere ni rota, en `launch` nace lider en la pizarra). Autoria de
`cost`: `--agent <dueno>` (con su token), `--by <lider>` (con
`ENJAMBRE_BY_TOKEN` en el entorno) o `ENJAMBRE_LEASE_TOKEN=<lease>`
en el entorno (vale tras done; credenciales por entorno, nunca en
argv); sin `--agent` no se atribuye al dueno en silencio.
`B report`: `cost_coverage` y aviso `coste-cobertura-parcial`;
Gemini sin `usageMetadata` -> `usage=null`, no se inventa.
Rotacion (solo lider, con su token en el entorno):
`B agent <nombre> --role <rol> --rotate-token --by <lider>`.
Crear/promover lider habiendo lider, acuñar sobre agente legado
e `init --force-new` sobre run activo exigen lider autenticado
con su token; el primer lider es bootstrap solo en pizarra sin
tokens (launch registra al coordinador primero). Nombres
legitimos que colisionan en el anti-alias (dara/clara) solo
cuentan independientes con approval del lider
`independence:<norm_a>:<norm_b>`.
Camino manual sin launch: el coordinador se registra con
`--mint-token` y registra a cada agente con
`B agent <nombre> --role <rol> --by <lider>` (con
`ENJAMBRE_BY_TOKEN` en el entorno; la pizarra acuña el token del
agente y lo entrega una sola vez en esa salida: pasarlo solo en
su prompt); agente nuevo sin token avisa al registrar y sale en
`next-actions` (`agente-sin-token`). Fuente de coste: el
conector Gemini externo imprime solo texto y descarta
`usageMetadata` (fuera del repo; `gemini_worker` ya lo parsea si
recibe el JSON) y Muse no expone exportador de usage al
coordinador: sin JSONL de la fuente el coste es desconocido
declarado con motivo, nunca inventado. Liveness: publish/ack
renuevan heartbeat y lease de la tarea viva; agente nuevo no
hereda important historicos ya ack-eados (solo critical o
important sin ack de nadie).
Tras `close` no se muta la pizarra
(publish/task/agent/cost/claim/ack... rechazados): run nuevo solo con
`init --force-new` explicito (init nunca pisa un run activo/cerrado;
re-cierre solo `close --force --reason '<motivo>' --agent <lider>`
(sin lider falla, mismo outcome incluido), con historial y sin
duplicar coste; `close` no-success con trabajo vivo tambien exige
`--agent <lider>` + `--reason`; anonimo solo sin trabajo vivo). Si un agente
termina sin responder, el padre lee el informe de la pizarra; si no hay
informe ni cierre, el trabajo NO esta terminado: se reanuda o se relanza
solo el cierre, nunca se da por bueno ni se repite el trabajo. El brief
de cada agente y `enjambre.py verify` ya lo fuerzan en codigo.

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
| codigo de invitacion, referidos, placements, canjes, publicar en directorios/foros de terceros | campana | ¿entregable = placement + medicion, o solo decision/asset? terminos del programa y blacklist ya escritos |

Sondas baratas: minutos, no fases — `git status/log`, `rg` acotado,
mapa de repo, correr el test que ya existe, leer el archivo que la
senal nombra, una busqueda de fuente primaria. Se para en cuanto una
sonda discrimina; si dos sondas no discriminan, no seguir sondeando:
aplicar el default y que la primera fase del modo discrimine.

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

El modo es **hipotesis revisable**, no contrato. Disparadores de
reclasificacion (al verlos, cambiar heredando lo hecho, sin rehacer
artefactos): el bug exige decision de diseno -> crear; la feature
resulta mecanica -> arreglar/expres; la auditoria encuentra dano en
curso -> incidente; optimizar revela bug de correccion -> arreglar;
investigar concluye "hay que construirlo" -> crear; refactorizar
descubre que la conducta actual es un bug -> arreglar ese frente;
investigar canales concluye "a publicar" -> campana; campana necesita
un asset nuevo -> crear como subfrente sin cambiar el modo principal;
warning en campana no reclasifica: para ese canal (parada dura);
cualquier modo resulta pequeno -> solo y directo. Pegajoso: una vez
escalado no oscilar hasta que una verificacion pase.

**Registrar el mal-enrutado, siempre**: con pizarra,
`B publish lider mode-change "<de> -> <a>: <evidencia>" --severity
important --meta '{"from":"<de>","to":"<a>/<nivel>","reason":"..."}'`
(el run refleja el modo vigente); sin pizarra, una linea en el informe
final y, si la leccion es reutilizable, en memoria de proyecto. La
metrica modo inicial vs final alimenta el triaje: un disparador que se
repite se convierte en senal de la tabla.

## Nucleo comun (solo lo que el modo necesite)

- **Pizarra de hechos** si hay >=2 frentes: publicacion instantanea al
  descubrir, suscripciones precisas por namespace/archivo, ack solo de
  important/critical, supersedes/reject, reservas de zona, contratos
  como decisiones verificadas, puerta de evidencia, watcher del lider.
  Sin frentes independientes no hay pizarra: coordinar lo secuencial resta.
- **Memoria de proyecto** en tres capas: indice corto siempre cargado,
  memoria larga buscable en Markdown (decisiones con motivo y opciones
  rechazadas, lecciones, callejones), y estado recomputado del repo
  (mapa, versiones) generado por trabajo, nunca guardado como verdad.
  Prueba de admision: si se puede recuperar mirando el repo, no se guarda.
  Entradas con fecha, estado vigente/sustituida y evidencia; reconciliar
  al escribir, nunca append-only.
- **Verificacion automatica antes que revision IA**: compilar/tipos ->
  lint -> tests dirigidos -> tests de contrato -> screenshot si hay UI ->
  CI completo -> solo entonces revision IA por riesgo. Evidencia exacta
  de que corrio y que no; verde de compilacion no prueba dispositivo real.
- **Gemini gratis como segunda mirada** (ver `detail/gemini.md`): mapas,
  casos borde, clasificacion de CI, triaje, revision visual, segunda
  opinion de diff. Sale bien a la primera con autoauditoria en el prompt
  o no se delega; si >30% hay que rehacerlo, dejar de delegar eso.
- **Metricas de coste por exito**: tiempo de pared y tiempo-agente
  sumado, tokens Muse vs Gemini, errores cazados antes/despues,
  ruido de coordinacion. Si en un modo el equipo no multiplica segun
  los datos, ese modo pasa a solo por defecto. Presupuesto de proceso:
  si coordinar supera ~15-20% del coste sin cazar errores, disolver.

## Carga progresiva: lee solo tu modo

Este fichero es el **nucleo**: enrutado, nucleo comun y reglas duras.
El protocolo completo no se ha recortado, vive en `detail/`; cargarlo
entero en cada tarea quemaba ~58 KB (~14,8k tokens) aunque el modo
usara una fraccion. Tras clasificar modo+nivel (arriba), lee **entero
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

Details comunes, solo cuando apliquen: delegar o montar equipo
(>=2 frentes) -> `detail/brief.md` (plantilla, perfil/skills,
ambiguedad, busqueda negativa) y `detail/pizarra.md` (comandos y
puerta de integracion); verificar o revisar -> `detail/verificacion.md`;
delegar en Gemini -> `detail/gemini.md`. Expres de un agente no carga
brief ni pizarra. Si un detail contradice este nucleo, manda el detail
del modo para su procedimiento y el nucleo para enrutado/reglas.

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
  `detail/pizarra.md`, `detail/verificacion.md`, `detail/gemini.md`
  — details comunes segun apliquen.
- `README.md` — uso rapido ejecutable y piezas del repo.
- `manifiesto.json` + `perfiles/` + `skills/` — biblioteca de perfiles
  y skills snapshot (ver `detail/brief.md` y README).
- `scripts/board.py`, `scripts/enjambre.py` — pizarra y lanzador.
