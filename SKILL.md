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
   reemplaza a otra va con `--supersedes <seq>`.
7. **Buzon, espera y confirmacion.** Cada agente revisa `B inbox` antes
   de cada tanda de ediciones, tras cada test importante y antes de
   entregar; confirma con `B ack <agente> <seq> no-afecta|ajusto|bloqueado`
   (o `ack-all` tras leer el contexto). Para empuje real, el agente puede
   dejar `B wait <agente> --seconds 600` en segundo plano: al llegar un
   aviso importante/critico el comando termina y lo despierta con el aviso.
   La pizarra impide cerrar tareas con avisos sin confirmar o sin evidencia.
8. **Vigilancia del lider y criterio de abandono.** Sigue
   `B watch --important-only`; al ver una entrega importante/critica la
   empuja al afectado con mensaje directo (interrumpe si es critica).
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
12. **Cierre con metricas y memoria.** `B report` (duracion, tareas,
    eventos, hallazgos importantes, latencia de confirmacion de agentes
    activos) y comparacion honesta contra trabajar solo: tiempo, errores
    cazados, trabajo rehecho. Guarda lo aprendido del proyecto con
    `B remember "<leccion>"` y los fallos del propio sistema en esta skill.
    Al usuario: que se hizo, que se comprobo, que no (p. ej. sin
    dispositivo real) y que queda abierto. Tras entregar (PR abierto),
    queda vigilancia de respuestas del mantenedor/CI: avisar solo si hay
    respuesta, conflicto, rojo, merge o cierre.

## Reglas duras

- Un archivo, un dueno a la vez. Conflicto de reserva = replantear reparto.
- Nadie edita fuera de su zona sin publicar antes el cambio de interfaz.
- El revisor nunca es quien implemento esa tarea.
- Compilar en verde no prueba que funcione en dispositivo real: decirlo.
- Si el equipo no aporta, disuelvelo y termina solo. La metrica manda.
