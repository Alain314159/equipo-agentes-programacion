---
name: equipo-programacion
description: Equipo de agentes de programacion con memoria compartida y sincronizacion instantanea por eventos. Use when a programming task is large, parallelizable, risky, or spans several modules/issues, and when coordinating implementer, explorer, reviewer and QA subagents. Shared board with tasks, dependencies, instant discovery alerts to affected agents, acknowledgements, file reservations, independent review and evidence gates.
---

# Equipo de programacion con memoria compartida

Objetivo: programar mas rapido y con menos errores que un agente solo, sin
perder contexto. Hechos comunes en la pizarra, mente privada por agente.
Ningun descubrimiento espera a una ronda: se publica en el momento y se
empuja a los agentes afectados.

Herramienta: `scripts/board.py` (SQLite, solo biblioteca estandar).
Cada trabajo tiene su pizarra en `~/workspace/equipo-programacion/<slug>/board.db`
y su memoria de proyecto en `~/workspace/equipo-programacion/memoria/<proyecto>.md`.
En los comandos siguientes, `B` = `python3 ~/workspace/custom-skills/equipo-programacion/scripts/board.py --db <ruta-board.db>`.

## Cuando usar equipo (y cuando no) — regla de entrada dura

La evidencia es clara: los equipos ganan en trabajo descomponible y
pierden en trabajo secuencial acoplado. Antes de montar equipo, responde:

1. ¿Hay al menos **dos frentes independientes** de verdad (exploracion en
   modulos distintos, varios issues, hipotesis rivales, revision
   independiente con valor)? Si no, trabaja **solo**.
2. ¿El trabajo es sobre todo **secuencial** (cada paso depende de la
   decision anterior, un solo archivo, una sola causa)? Solo.
3. ¿La tarea es pequena (<1 h de un agente)? Solo, aunque sea divisible:
   coordinar cuesta mas que hacerla.

El objetivo es terminar lo antes posible sin perder calidad, y el numero
de agentes escala con el trabajo, no es fijo:

- **Exploracion: escala libre.** Leer no crea conflictos, asi que tantos
  exploradores como frentes independientes haya (modulos, superficies,
  hipotesis rivales, documentacion externa). En un trabajo grande pueden
  ser 5, 8 o mas; en uno mediano, 2-3. Cada uno con frente y
  suscripciones precisas para no duplicar lectura.
- **Implementacion: escala con limite real.** Tantos implementadores como
  zonas de archivos disjuntas con contrato cerrado existan. Si el trabajo
  toca un solo modulo acoplado, uno solo escribe aunque haya diez
  exploradores: dos escritores en la misma zona no van el doble de
  rapido, van mas lento corrigiendose. El limite no es un numero, es el
  numero de zonas independientes.
- **Revision: escala por frentes.** Un revisor por zona grande o un
  revisor del conjunto si el diff es manejable; nunca quien implemento.

**Paralelizar la lectura siempre; la escritura, hasta donde las zonas
disjuntas y los contratos lo permitan.**

## Roles

- **Lider** (el agente principal): disena, reparte, vigila la pizarra,
  empuja avisos, integra y entrega.
- **Explorador** (solo lectura): localiza codigo, causas y riesgos.
- **Implementador**: una tarea, una zona de archivos, una rama aislada.
- **Revisor independiente**: no implemento; ve tarea, diff y evidencia.
  Solo juzga lo que las maquinas no pueden: logica, alcance, diseno.
- **QA/integrador**: une ramas de una en una y corre tests tras cada union.

## Protocolo

1. **Especificacion y reproduccion primero.** Antes de explorar, la
   aceptacion queda como requisitos numerados y comprobables mas
   no-objetivos explicitos; cada requisito tendra al menos un test o una
   comprobacion nombrada, y el revisor verificara contra esa lista, no
   contra el recuerdo del chat. Si es un bug: primero reproduccion
   minima y determinista (test que falla por la razon reportada); sin
   reproduccion no hay correccion, solo hipotesis. Los tests que definen
   el comportamiento se escriben antes o a la vez que el codigo, nunca
   se ajustan despues para que el codigo pase.
2. **Arranque con memoria.** `B init --objective ... --repo ...
   --acceptance ... --memory ~/workspace/equipo-programacion/memoria/<proyecto>.md`.
   La memoria del proyecto (lo aprendido en trabajos anteriores) entra
   sola en los paquetes de contexto: nadie re-explora lo ya sabido.
   Registra agentes con suscripciones precisas (`--topics`, `--files`);
   los que aun no trabajan, `--status planned` (no reciben avisos hasta
   reclamar su tarea). El lider no se suscribe a todo: vigila con
   `B watch --important-only` en segundo plano y recibe dirigidos.
   Si la pizarra lleva varios problemas a la vez, cada problema tiene su
   **namespace** (`--namespace issue315` en tareas y eventos): las
   suscripciones y el contexto se acotan por namespace y solo se cruza
   lo que de verdad se solapa, con un tema comun para esos solapes.
3. **Opciones antes de decidir.** Tras explorar y antes de repartir, el
   lider pone sobre la mesa las opciones reales de enfoque que la
   exploracion revelo (patron existente a copiar, punto de
   interceptacion, alcance, ubicacion), con ventajas, costes y riesgos de
   cada una, y elige una publicando la decision y el por que en la
   pizarra. Si hay enfoques rivales con futuro incierto, agentes
   distintos pueden defender cada opcion o prototipar la parte dudosa en
   paralelo. Proporcionalidad: si la exploracion muestra un unico patron
   obvio del propio codigo, la fase dura un minuto y se sigue; si hay
   varias vias con consecuencias, merece investigacion propia (codigo,
   documentacion, como lo resolvieron otros proyectos). Nunca se reparte
   implementacion sin haber elegido enfoque.
4. **Contratos antes de repartir.** Cada tarea lleva en `--detail` su
   contrato cerrado: entradas, salidas, comportamiento exacto en los
   casos borde y, cuando se pueda, el test que lo prueba. Una decision
   ambigua ("desempate: disco, album, titulo") obliga a adivinar y crea
   el error que luego caza la revision; el contrato lo evita gratis.
   Publica las interfaces entre modulos como `decision` verificada.
   Crea tareas con dependencias y zona de archivos; cada implementador
   reserva su zona (`B reserve`) y trabaja en rama o worktree propio.
   Decisiones y contratos que otros ya estan usando se publican con
   compare-and-set: `B publish ... --expect-version <version-leida>`;
   si la pizarra cambio desde que leiste, la publicacion falla sin
   escribir y hay que releer antes de decidir, nunca pisar en silencio.
5. **Paquete de contexto minimo, por referencias.** A cada agente: su
   tarea y contrato, la salida de `B context <agente> --task <id>`
   (incluye memoria del proyecto y ultimos eventos que le afectan),
   limites de lo que no tocar y la regla de publicacion instantanea.
   Rutas y lineas, nunca contenido volcado ni historiales enteros.
   Respuesta con tope duro: estado, resumen, archivos, checks, riesgos
   (objetivo 1.000-2.000 tokens); el detalle va a un archivo.
6. **Publicacion instantanea (regla central).** En cuanto un agente
   descubra algo que pueda afectar a otro, lo publica ANTES de seguir:
   `B publish <agente> discovery|blocker|interface-change|decision|test-result
   "<resumen>" --severity info|important|critical
   --confidence suspected|verified --topics ... --files ... --evidence ...`
   - `critical`: invalida trabajo ajeno en curso; el lider interrumpe al
     afectado antes de que continue.
   - `important`: cambia el trabajo de otro o le ahorra un error.
   - `info`: todo lo demas. Inflar severidades satura buzones.
   Sospecha y hecho se distinguen (`--confidence`). Una decision que
   reemplaza a otra va con `--supersedes <seq>`. Cada evento tiene
   estado: `proposed` (sospecha), `verified` (verificado) o `rejected`;
   un hallazgo que resulta falso se rechaza con
   `B reject <seq> --by <agente> --reason "..."` y deja de entrar en los
   contextos, para que el error no siga circulando. Las dudas se
   publican como `question` y se responden enlazadas con
   `B answer <seq> <agente> "<texto>"`; las preguntas sin respuesta
   quedan visibles en el snapshot hasta que alguien las cierra.
7. **Buzon, espera y confirmacion.** Cada agente revisa `B inbox` antes
   de cada tanda de ediciones, tras cada test importante y antes de
   entregar; confirma con `B ack <agente> <seq> no-afecta|ajusto|bloqueado`
   (o `ack-all` tras leer el contexto). Con muchos avisos, primero
   `B inbox <agente> --digest` (conteos por severidad y resumenes
   importantes/criticos) y solo bajar al detalle si algo le afecta.
   Para reentrar en el trabajo sin releer todo, `B context <agente>
   --delta` devuelve solo lo nuevo desde la ultima vez que miro y
   actualiza su marca; el contexto completo es para la primera entrada
   o tras una ausencia larga. Para empuje real, el agente puede dejar
   `B wait <agente> --seconds 600` en segundo plano: al llegar un aviso
   importante/critico el comando termina y lo despierta con el aviso.
   La pizarra impide cerrar tareas con avisos sin confirmar o sin evidencia.
8. **Vigilancia del lider y criterio de abandono.** Sigue
   `B watch --important-only`; al ver una entrega importante/critica la
   empuja al afectado con mensaje directo (interrumpe si es critica).
   El controlador determinista es `B next-actions`: lista lo que pide
   accion (revision pendiente, tarea caducada, pregunta abierta,
   bloqueada, importante sin confirmar >10 min); el lider lo consulta
   entre fases en vez de reconstruir el estado de cabeza. Las tareas
   reclamadas tienen alquiler de 15 min que el latido del dueno renueva
   (`B heartbeat <agente>`); si caduca, `B reclaim` lista y recupera
   las tareas de agentes caidos para reasignarlas sin bloquear al resto.
   Agente atascado sin eventos ni progreso, o enfoque que no converge
   tras dos rondas de correccion: se abandona esa via y se replantea
   (reduce la tarea, cambia el reparto, otra opcion de la fase 3 o
   hazlo solo). Abandonar pronto una via mala es mas rapido que
   pulirla.
9. **Verificacion automatica antes que revision.** Tests, lint y
   compilacion locales primero, siempre que el entorno lo permita
   (Android: `source ~/workspace/tools/android-env.sh` da JDK 21 + SDK;
   ojo, la red de la VM bloquea la descarga de dependencias de Gradle,
   asi que sin cache previa la verificacion completa es el CI del fork).
   La evidencia de entrega dice que se corrio y que no, sin inventar.
   El implementador publica `delivery` y marca la tarea `review`.
10. **Revision independiente, por riesgo.** Contexto fresco: requisitos,
   contrato, diff, evidencia automatica; verifica requisito a requisito.
   Revisores especialistas solo cuando el riesgo lo pide (seguridad,
   accesibilidad, rendimiento, datos), no por ceremonia. Hallazgos como
   eventos; los importantes vuelven como tarea de correccion que depende
   de la implementacion, NO de la revision (circulo). Segunda revision
   solo si hubo hallazgos importantes o la correccion toca logica; si la
   primera aprueba limpia, no se repite. Nada se integra con hallazgos
   importantes/criticos abiertos.
11. **Integracion.** Una rama cada vez, tests tras cada union.
12. **Cierre con metricas y memoria.** `B report` (duracion total y por
    tarea, eventos y confirmaciones por agente, hallazgos importantes,
    latencia de confirmacion de agentes activos) y comparacion honesta
    contra trabajar solo: tiempo, errores cazados, trabajo rehecho. Guarda lo aprendido del proyecto con
    `B remember "<leccion>"` y los fallos del propio sistema en esta skill.
    Al usuario: que se hizo, que se comprobo, que no (p. ej. sin
    dispositivo real) y que queda abierto. Tras entregar (PR abierto),
    queda vigilancia de respuestas del mantenedor/CI: avisar solo si hay
    respuesta, conflicto, rojo, merge o cierre.

## Escala: muchos agentes

El coste por comando es arrancar Python, no SQLite. Con pocos agentes
no importa; con decenas publicando a la vez, usa el proceso residente:

- `B serve --socket <ruta>`: pizarra residente en un socket unix; cada
  peticion es una linea JSON `{"argv": [...]}` y responde la salida.
- Cliente: `board.py --socket <ruta> --db <db> <comando> ...`, misma
  sintaxis, sin arranque por comando.
- `B batch`: lee lineas JSON de stdin y las ejecuta en un solo proceso;
  para rafagas de comandos del lider (crear agentes/tareas en bloque).

Internamente la pizarra escribe con `BEGIN IMMEDIATE` y
`synchronous=NORMAL` (WAL): muchos escritores sin errores de bloqueo,
a cambio de poder perder el ultimo segundo de eventos si la maquina se
apaga de golpe. Las suscripciones viven en tablas normalizadas
(`agent_topics`, `agent_files`) y el enrutado filtra candidatos por SQL
antes de aplicar los glob en memoria.

## Comandos de la pizarra (resumen)

| Comando | Cuando |
|---|---|
| `init/agent/task/claim/task-status` | montar el trabajo y repartir |
| `publish` (`--namespace`, `--expect-version`, `--supersedes`) | publicar hechos, decisiones y contratos |
| `reject <seq> --by --reason` | hallazgo falso: fuera de contextos |
| `answer <seq> <agente> "<texto>"` | responder una pregunta enlazada |
| `inbox [--digest]` / `ack` / `ack-all` / `wait` | buzon y confirmaciones |
| `context [--delta] [--namespace]` | paquete minimo; delta al reentrar |
| `reserve/release` | dueno unico por zona de archivos |
| `heartbeat` / `reclaim` | alquiler de tareas y agentes caidos |
| `next-actions` | controlador: que pide accion ahora |
| `snapshot` / `watch` / `report` | estado, vigilancia y metricas |
| `serve --socket` / `--socket` / `batch` | muchos agentes, sin arranque por comando |
| `remember` | leccion a la memoria del proyecto |

## Reglas duras

- Un archivo, un dueno a la vez. Conflicto de reserva = replantear reparto.
- Nadie edita fuera de su zona sin publicar antes el cambio de interfaz.
- El revisor nunca es quien implemento esa tarea.
- Compilar en verde no prueba que funcione en dispositivo real: decirlo.
- Si el equipo no aporta, disuelvelo y termina solo. La metrica manda.

## Lecciones de la prueba triple (2026-12-17, PixelPlayerOSS #315/#319/#334)

- Suscripciones por problema, no globales: con temas genericos
  (contrato/cola/textos) todos recibieron todo (188 entregas, 91
  importantes sin confirmar de agentes ya terminados). Temas por issue
  (issue315, issue319...) + un tema comun solo para solapes reales.
- Agente que cierra su ultima tarea pasa a `done` y deja de recibir
  entregas (implementado en board.py con test).
- El vigilante es de un solo aviso: al saltar, relanzarlo si quedan
  frentes activos, o el resto de la prueba queda sin vigilancia.
- Tests no compilados en local fallan por imports (io.mockk.any):
  antes del CI, revisar imports nuevos contra patrones del repo.
- CI de ramas independientes en paralelo; la integracion y los PR en
  serie. Serializar el CI solo protege cuando las ramas se tocan.
- Un frente en rojo no detiene a los demas: aislar, corregir y
  relanzar solo ese frente.

## Adopciones gratis (2026-12-17)

- Mapa de repo antes de explorar: `scripts/repo_map.py <ruta>` (6000
  caracteres, PageRank sintactico). Orienta, no prueba.
- Busqueda en memoria: `scripts/memory_search.py "consulta"` (FTS5/BM25).
- Choques entre ramas antes de integrar:
  `scripts/check_branches.py <repo> <base> <rama...>` (merge-tree).
- Coste por tarea: `B cost <task> --input-tokens N --output-tokens N
  [--usd X]`; `B report` trae totales OpenTelemetry GenAI.
- CI de verificacion: cache Gradle + jobs paralelos tests/lint/build.
- Greptile como segundo revisor donde este instalado; no sustituye al
  revisor independiente (no conoce requisitos ni no-objetivos).
- Tecnologias revisadas: quedarse SQLite/Python/socket/worktrees/
  GitHub Actions/ripgrep; cambiar solo con agentes en varias maquinas.

## Requisitos EARS y contract tests

Requisitos en formato EARS (una frase, un comportamiento comprobable):

- Ubicuo: "El sistema debe <comportamiento>."
- Por evento: "Cuando <disparador>, el sistema debe <respuesta>."
  Ej.: "Cuando el usuario toca una cancion de los resultados, la cola
  debe ser la playlist completa anclada en la tocada."
- Por estado: "Mientras <estado>, el sistema debe <comportamiento>."
  Ej.: "Mientras la busqueda este activa, reordenar debe estar
  desactivado."
- Condicional: "Si <condicion>, entonces el sistema debe <respuesta>."
  Ej.: "Si ninguna entrada de la copia resuelve, entonces los
  favoritos existentes deben conservarse."
- Opcional: "Donde <funcion este presente>, el sistema debe ..."

Cada requisito numerado (REQ1, REQ2...) mapea a un test o comprobacion
concreta; sin mapeo, no entra en el contrato.

Contract tests entre frentes: obligatorios cuando dos frentes comparten
interfaz (una funcion, un formato, un evento de pizarra). Quien consume
la interfaz escribe el test contra el contrato publicado, antes o a la
vez que el productor implementa; el test vive en la zona del consumidor
o en una carpeta comun acordada, nunca solo en la del productor. Si el
contract test falla, no se integra: o el productor cumple el contrato o
el lider publica un contrato nuevo que sustituye al anterior y ambos
frentes ajustan. Cambiar la interfaz sin actualizar el contract test es
un hallazgo importante de revision.

## Cuando usar MCP y Robolectric

- MCP: interfaz tipada de la pizarra para agentes externos o de otro
  runtime (`scripts/board_mcp.py`, stdio). Agentes propios siguen con
  CLI/socket; MCP no sustituye a la pizarra, la expone.
- Robolectric/Paparazzi: verificar interfaz Android sin telefono ni
  emulador en la rama de verificacion del fork. Solo si el proyecto ya
  los trae o la prueba en el fork demuestra que son rapidos y estables;
  no anadir dependencias a un PR upstream solo para verificar.

## Gemini como segundo par de ojos

`scripts/gemini_worker.py` usa el conector Gemini existente (la clave
vive en el conector, nunca en codigo ni argumentos). Modos: `review
--diff-file F`, `ask --prompt-file F`, `board-task --db DB --task ID`,
`project-map --repo RUTA [--out ARCHIVO] [--budget N] [--verify]`,
`visual-review --image F [--image F2] [--prompt-file F]` (capturas UI
como imagen base64 inline via conector; caza texto cortado, solapes,
contraste bajo en screenshots de Paparazzi/Robolectric sin telefono).

**Primer mapa del proyecto: lo crea Gemini.** Al entrar en un repo
nuevo (o sin memoria de proyecto), antes de lanzar exploradores:
`gemini_worker.py project-map --repo <ruta> --out <mapa.md>` genera el
mapa sintactico con `repo_map.py`, le suma arbol de directorios y
archivos clave, y Gemini devuelve el mapa en markdown (que es,
modulos, puntos de entrada, flujos, donde tocar, riesgos) con cabecera
"Generado por Gemini, NO verificado" y fecha. Ese mapa es el contexto
inicial de los exploradores, que lo **verifican contra el codigo** y
publican correcciones en la pizarra; ninguna afirmacion del mapa se usa
como hecho sin verificar. Ahorra la exploracion a ciegas sin convertir
a Gemini en fuente de verdad.

Mitigacion de errores del mapa (automatica, en el propio modo):
- Puntos de entrada reales detectados antes de preguntar (activity
  MAIN/LAUNCHER del AndroidManifest, main/index/app, package.json) y
  pasados a Gemini como hechos obligatorios: no puede omitirlos.
- Cada afirmacion marcada [hecho] (con ruta citada) o [inferencia];
  la seccion de riesgos es siempre [inferencia] salvo evidencia citada.
- Verificacion automatica al final del mapa: rutas citadas existentes,
  existentes solo por nombre y NO encontradas (errores del mapa).
- `--verify`: segunda pasada donde Gemini corrige solo lo no
  sustentado (rutas inexistentes, hechos sin cita, entradas omitidas)
  y se reverifican las rutas del mapa corregido.

Cuando usarlo:
- Primer mapa del proyecto al arrancar en un repo nuevo (arriba).
- Segundo revisor barato de un diff, ademas del revisor Muse.
- Casos borde antes de cerrar el contrato (`edge-cases`): devuelve
  casos por gravedad y requisitos EARS propuestos; el lider acepta
  los que entren como REQ/test y descarta el resto.
- Clasificar un CI rojo (`ci-classify`): tipo, job, linea culpable
  citada del log y siguiente paso; un agente Muse confirma antes
  de tocar codigo.
- Triaje de issues (`issue-triage`) con el mapa del proyecto:
  tipo, modulo probable, duplicado probable, necesita dispositivo.
  Solo etiquetas propuestas, nunca prioridad ni cierre.
- Revision visual de capturas UI (`visual-review`) antes de integrar.
- Tareas simples de texto: resumir, clasificar, redactar borradores.
- Contexto muy largo (Gemini admite ~1M tokens): leer un log o un
  archivo enorme y devolver lo relevante.

Cuando NO:
- Decisiones del equipo: las toma el lider con hechos verificados.
- Codigo sin revisar: Gemini no edita ni cierra tareas; su salida entra
  en la pizarra como `suspected` y un agente Muse la comprueba.
- Datos privados o credenciales en el prompt: sale a Google.

Limites: free tier con rate limits (429 = esperar y reintentar una
vez); entrada truncada a 100k caracteres; timeout por llamada.

## Robolectric (adoptado 2026-12-17)

Verificacion UI Android sin emulador ni telefono, en rama verify del fork:
Robolectric 4.18.1 + compose ui-test-junit4 como testImplementation,
isIncludeAndroidResources=true, tests con @Config(sdk=[36]) (en SDK 37
la inyeccion de entrada de Espresso falla). Probado en PixelPlayerOSS:
1867 tests verdes, job unit tests 4m12s con cache. Paparazzi descartado
por ahora: para AGP 9 solo alpha. No anadir dependencias a un PR
upstream solo para verificar; van en la rama del fork.
