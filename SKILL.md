---
name: equipo-programacion
description: Sistema de programacion por modos (arreglar, crear, auditar, refactorizar, optimizar, investigar, desplegar) sobre un nucleo comun de pizarra con sincronizacion instantanea, memoria de proyecto, verificacion automatica y metricas. Agentes segun frentes reales, nunca numero fijo; agente solo por defecto, equipo solo donde descompone. Use for any programming task: fix bugs, build features or projects, audit code/technology, refactor/migrate, optimize performance, research options, deploy/operate.
---

# Sistema de programacion por modos

Objetivo: Muse mas productivo y rapido, gastando los menos tokens
posible. Principio rector: **agente solo fuerte por defecto; equipo solo
donde el trabajo se descompone en frentes independientes** (lectura en
paralelo siempre; escritura solo en zonas disjuntas con contrato).
El numero de agentes es **los que hagan falta segun los frentes reales**
que aparezcan al explorar, nunca un numero fijo ni una plantilla.
Reportar al usuario cuantos agentes van en cada fase y por que, despues
de explorar, no antes.

Herramienta: `scripts/board.py` (SQLite, solo biblioteca estandar).
Pizarra por trabajo en `~/workspace/equipo-programacion/<slug>/board.db`,
memoria de proyecto en `~/workspace/equipo-programacion/memoria/<proyecto>.md`.
`B` = `python3 ~/workspace/custom-skills/equipo-programacion/scripts/board.py --db <board.db>`.

## Enrutado: modo + nivel de ceremonia

Antes de trabajar, clasificar con senales ya disponibles (triaje casi
gratuito, sin llamada especial): objetivo, incertidumbre (¿causa o
diseno conocidos?), descomponibilidad (¿frentes independientes o cadena
secuencial?), riesgo (datos, seguridad, produccion, irreversibilidad) y
verificacion disponible (¿test o medicion que decide exito?).
Anunciar en una linea el modo elegido y por que.

El modo es **hipotesis revisable**, no contrato: si la evidencia lo
desmiente (un bug conocido exige decision de diseno; una feature resulta
mecanica), se cambia de modo heredando lo hecho, sin rehacer artefactos.
Pegajoso: una vez escalado no oscilar hasta que una verificacion pase.
Salida de emergencia: cualquier modo baja a "solo y directo" si el
trabajo resulta pequeno.

Nivel de ceremonia ortogonal al modo: **expres** (pequeno, reversible,
verificable), **estandar**, **profundo** (riesgo, produccion, datos).
El modo dice el tipo de trabajo; el nivel, cuanto proceso.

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
- **Gemini gratis como segunda mirada** (ver seccion Gemini): mapas,
  casos borde, clasificacion de CI, triaje, revision visual, segunda
  opinion de diff. Sale bien a la primera con autoauditoria en el prompt
  o no se delega; si >30% hay que rehacerlo, dejar de delegar eso.
- **Metricas de coste por exito**: tiempo de pared y tiempo-agente
  sumado, tokens Muse vs Gemini, errores cazados antes/despues,
  ruido de coordinacion. Si en un modo el equipo no multiplica segun
  los datos, ese modo pasa a solo por defecto. Presupuesto de proceso:
  si coordinar supera ~15-20% del coste sin cazar errores, disolver.

## Modo ARREGLAR

Dos submodos. En ninguno escriben dos agentes el mismo bug.

**Causa conocida/localizada, reproducible: 1 agente, 5 pasos, sin
pizarra ni ceremonia.**
1. Reproducir: test/script minimo que falla hoy (rojo antes, verde despues).
2. Localizar causa raiz leyendo solo lo necesario.
3. Arreglo minimo en la causa, no en el sintoma; nada fuera de alcance.
4. Verificar: reproduccion pasa + tests del modulo + lint/build.
5. Entregar: commit/PR con causa, arreglo y verificacion; el test queda
   como regresion.
Fuera: especificacion, opciones, contratos, reservas, revision por defecto.
Revisor fresco solo si riesgo (datos, seguridad, interfaz compartida,
concurrencia) o diff no pequeno. Gemini segunda opinion opcional.

**Causa desconocida o intermitente: 1 escritor + diagnostico cientifico.**
Sin reproduccion no hay arreglo; sin explicacion no se toca codigo.
Capturar sintoma exacto; reproducir y cuantificar tasa de fallo;
minimizar (delta debugging); hipotesis rivales con prediccion y
experimento mas barato que las refute; biseccion en tiempo
(`git bisect run`), entrada y pila/config; instrumentar donde hay
ceguera. Causa raiz = explica todos los sintomas y predice como
hacerlo aparecer/desaparecer. Equipo solo de lectura si no reproduce,
la causa no aparece o el rastro cruza modulos: cada explorador defiende
una hipotesis; uno solo arregla. Dos intentos sin converger: parar y
replantear hipotesis, no parchear. Varios bugs independientes a la vez:
equipo completo, un namespace por bug.

## Modo CREAR

El riesgo no es falta de codigo, es coherencia: decisiones implicitas
incompatibles entre escritores paralelos. Primero un hilo crea la
coherencia; despues escala el equipo por zonas reales.

**Fase 0 — analizar lo que hay, tipo auditoria, antes de especificar.**
- Proyecto existente, acotado a la feature: que ya existe que se
  reutiliza (no crear lo que ya esta; si se crea parecido, justificar);
  feature analoga mas cercana como precedente a copiar con rutas (el
  codigo cercano manda sobre cualquier instruccion); convenciones
  vigentes y lista explicita de no-copiar legacy, con regla escrita de
  prioridad donde la feature se aparte; deuda que afecta a esta feature
  (hotspots churn x complejidad) y su decision; vigencia de tecnologias
  de la zona. Salida: paquete de contexto corto para cada implementador.
- Proyecto desde cero, fase 0 hacia fuera: soluciones completas
  existentes, piezas dificiles con libreria/servicio probado, plantillas
  solo oficiales o muy mantenidas (una plantilla vieja es deuda del dia
  uno). Decision construir/comprar/fork **por pieza** con licencia,
  mantenimiento y coste total; se construye lo que diferencia. Stack
  solo con vigencia verificada (EOL, releases), nada en declive; ADR
  corto por eleccion.
La lectura de fase 0 paraleliza libre; exploradores segun frentes reales.
Primer mapa del proyecto lo crea Gemini y los exploradores lo verifican.

Despues: especificacion informada (requisitos numerados comprobables,
EARS, no-objetivos, cada requisito mapeado a test) -> opciones con
rivales solo si queda incertidumbre real (prototipo solo si un spike
barato resuelve la duda) -> contratos cerrados entre zonas (tipos,
entradas/salidas, casos borde, tests de contrato del consumidor) ->
**esqueleto vertical en un solo hilo** (rebanada mas fina que atraviesa
las capas y funciona; fija estructura, nombres y patrones) -> zonas
paralelas disjuntas con worktree y reserva -> verificacion ejecutable ->
revision independiente al cerrar feature/zona, por riesgo -> integracion
en serie, tests tras cada merge.
No escala si: modulo unico acoplado, especificacion negociandose,
trabajo pequeno, o la coherencia visual es el producto (un hilo decide
estilo, los demas siguen).

## Modo AUDITAR

Producto: informe priorizado de hallazgos **verificados**, no codigo.
Riesgo principal: inventar. No se implementa nada auditando; lo aprobado
pasa a arreglar/crear/refactorizar.

1. **Inventario determinista antes que IA** (gratis): SBOM (syft),
   OSV-Scanner para CVE (priorizar por explotacion real KEV/EPSS y
   alcanzabilidad, no solo CVSS), endoflife.date para vigencia (aviso a
   180 dias), outdated por ecosistema, Semgrep/CodeQL, Gitleaks, Trivy
   si hay contenedores (fijar por SHA), axe-core/Lighthouse si hay web,
   cobertura y mutacion acotada para tests, licencias SPDX.
   Dependabot o Renovate, uno, no ambos.
2. **Frentes en paralelo solo en dimensiones que el proyecto tenga**:
   tecnologias y vigencia; alternativas y reinvencion (codigo propio que
   una libreria probada ya hace; tabla de comparacion justa: encaje,
   mantenimiento, seguridad, licencia, coste total 3 anos, salida;
   coste de migracion estimado; "mas moderno" no es evidencia; el
   "no cambiar" tambien se registra); arquitectura/deuda (donde duele
   cambiar: churn x complejidad); seguridad alcanzable; rendimiento
   medido; accesibilidad; tests; datos e infraestructura.
3. **Hallazgo falsable obligatorio**: archivo:linea o dependencia@version,
   escenario concreto de fallo o coste, evidencia (salida de herramienta,
   version y fecha, enlace oficial), arreglo propuesto y como se
   comprobaria. Sin eso no entra. Lista de no-reportar: estilo de linter,
   preferencias sin impacto.
4. **Verificacion adversarial**: verificador independiente intenta
   refutar cada hallazgo; veredicto confirmado/incierto/descartado;
   severidad final la pone el verificador. Solo confirmado entra al
   informe principal.
5. **Priorizacion** impacto x riesgo x exposicion / esfuerzo:
   hacer ya / planificar / vigilar / no hacer, con siguiente paso concreto.
Exito = hallazgos confirmados sin falsos positivos que se convierten en
decisiones, no longitud del informe.

### Auditoria estricta (nivel profundo, y por defecto en seguridad)

Evidencia: ningun metodo solo caza todo (7 SAST juntos perdieron 70,9%
de CVE reales; fuzzing y SAST apenas se solapan; auditor IA sin filtro
~80% falsos positivos). Rigor = capas que fallan distinto.
0. **Alcance y criterio escritos antes de leer**: commit exacto,
   dentro/fuera, criterio nombrado (ASVS nivel, MASVS en movil, CWE) y
   cobertura declarada por dimension (exhaustivo automatizado / manual
   dirigido / muestreado con regla: un defecto en la muestra = buscar
   la clase en todo). "Sin hallazgos" sin alcance no dice nada.
1. **Threat model ligero antes de repartir frentes**: activos,
   fronteras de confianza, STRIDE por frontera, matriz de autorizacion
   (endpoint x auth requerida x aplicada) si hay endpoints. Decide
   donde va el tiempo manual.
2. **Taint nombrado**: mapa de entradas; source->sanitizer->sink con
   cadena archivo:linea completa o no es hallazgo de inyeccion.
   Sanitizador correcto para ESE sink. Incluir segundo orden (dato
   guardado que vuelve).
3. **Puntos ciegos obligatorios** (lo que las auditorias pierden):
   logica de negocio (saltar/repetir/reordenar pasos, valores del
   cliente), autorizacion entre usuarios/tenants (dos cuentas por rol,
   IDOR en lectura/escritura/borrado/export), concurrencia TOCTOU e
   idempotencia, fail-open y escrituras parciales, migraciones
   viejo/nuevo conviviendo, secretos en historial completo (revocar
   antes que limpiar), dependencias transitivas e install scripts,
   configuracion efectiva desplegada y permisos reales, terceros con
   acceso, backups nunca restaurados.
4. **Tres puertas del verificador**: alcanzabilidad, explotabilidad
   con prerrequisitos reales, impacto calibrado en este sistema.
   Disposicion cerrada: verdadero positivo / falso positivo / riesgo
   aceptado con caducidad / no aplica; desestimar exige camino roto
   probado, no duda. Hallazgo de comportamiento sin reproduccion
   ejecutada = maximo incierto, nunca confirmado. Gemini como critico
   cruzado solo sobre confirmados.
5. **Variantes**: tras cada confirmado, buscar la clase entera en todo
   el codigo antes de cerrar (metodo Project Zero). Causa raiz, no
   instancia.
6. **Informe comprobable + retest**: alcance, metodologia, hallazgos
   condicion-criterio-causa-efecto-recomendacion, dueno y fecha por
   hallazgo; la auditoria termina verificando arreglos o excepcion con
   caducidad, no en el informe. Precision propia registrada
   (confirmados/descartados); frente que descarta >80% tiene mal el
   prompt o la dimension. Declarar no cubierto siempre; recall real
   ~50% en el mejor caso: reduce riesgo, no certifica ausencia.

## Modo REFACTORIZAR / MIGRAR

Contrato: **comportamiento identico**. Dos mitades medidas por separado:
la migracion ocurrio (lo viejo desaparecio) y el comportamiento se
conservo. Nunca reescritura libre de un agente.
1. Inventario y mapa de dependencias; orden hojas -> raiz.
2. Red de tests de caracterizacion **antes** de cambiar, bloqueada
   durante la migracion (quien migra no la edita).
3. Costura antes que cambio: branch by abstraction / strangler / flag;
   datos con expand-contract, nunca destructivo en un paso.
4. Codemod determinista primero (OpenRewrite, ast-grep, libcst) para lo
   mecanico; probado en zona piloto, bucle receta -> fallos -> receta.
5. Cola semantica: agentes por zonas disjuntas del grafo, contrato =
   caracterizacion verde + lo viejo eliminado en su zona.
6. Paridad y despliegue gradual si hay produccion; rollback por zona y
   por flag disenado antes.
7. Retirada de lo viejo y auditoria final: grep de que no queda uso.
Zona que no converge en dos rondas se aparca; las demas siguen.

## Modo OPTIMIZAR

Secuencial por naturaleza; sin medicion no hay modo.
Definir el numero que siente el usuario (p95/p99, LCP/INP, arranque,
tamano) y presupuesto -> baseline repetido >=3 veces con entorno anotado
-> calibrar ruido A/A (la dispersion es la diferencia minima reclamable)
-> perfilar para localizar el cuello (Amdahl pone el techo; primero
configuracion, luego codigo, luego arquitectura) -> **un cambio por
iteracion**, remedido en mismas condiciones, mediana con dispersion ->
conservar o revertir con registro de intentos -> guardia anti-regresion
en CI (presupuestos de cantidad deterministas como error; de tiempo
como aviso). 1 escritor en el bucle; lectura de perfiles en paralelo si;
prototipos rivales medidos en serie, nunca benchmarks simultaneos.
En VM/CI compartidos solo reclamar ganancias grandes o metricas
deterministas (bytes, consultas); pocos % no son demostrables ahi.

## Modo INVESTIGAR

Donde el equipo mas gana: lectura descomponible, sintesis en serie.
Pregunta cerrada antes de lanzar: pregunta principal, subpreguntas
numeradas, decision que habilita, criterios de fuentes, fecha de corte,
formato de salida y regla de parada. Un explorador por frente
independiente; encargos con objetivo, formato, fuentes y limites (sin
eso duplican y dejan huecos). Exploracion ancha -> estrecha; retorno
comprimido con evidencia, fuente, fecha y confianza, tope duro.
Sintesis en serie por el lider: consenso independiente = confianza alta;
contradiccion se reporta, no se promedia; hueco = segunda ronda dirigida.
Verificacion de fuentes como paso separado: afirmacion clave enlaza a
fuente primaria abierta; cadenas de citas cuentan como una evidencia;
buscar evidencia en contra. Parar por saturacion + contradicciones
identificadas + la siguiente busqueda no cambiaria la decision.
Pregunta de un dato = 1 agente, sin ceremonia.

## Modo DESPLEGAR / OPERAR

Artefacto: sistema vivo; verificacion: smoke/SLO/rollback; riesgo:
produccion e irreversibilidad. Pipeline, entornos, despliegue gradual
con criterios escritos de avance/retroceso, observabilidad, release
(versionado, changelog, notas) como subcaso con plantilla.
**Incidente**: mitigar antes de diagnosticar (rollback o flag primero),
comunicar, diagnosticar despues, postmortem con leccion a memoria.
Aprobacion humana solo en irreversible o salida externa; el resto
asincrono con resumen y evidencia.

Subcasos con plantilla, no modos: documentar (Diataxis, ejemplos
ejecutados en CI; va en el mismo PR que el cambio), revisar PR ajeno
(auditar acotado al diff: hace lo que dice, radio de impacto, casos
borde, evidencia), descubrimiento de producto (investigar con entregable
decision si/no), cumplimiento/licencias (auditar).
Cadencias que disparan modos, no modos: mantenimiento continuo
(Dependabot/Renovate, escaneos) y triaje de entrada.

## Pizarra: uso y comandos

Solo si hay >=2 frentes. Hechos, no pensamientos; severidad disciplinada
(critical interrumpe, important cambia trabajo ajeno, resto info).
Publicar al descubrir, antes de seguir. Un archivo, un dueno; archivo
caliente (lockfile, migraciones, tipos compartidos) con dueno unico u
oleada previa. Conflicto semantico no lo caza git: contratos previos,
tests de contrato y tests sobre arbol fusionado tras cada integracion.
`check_branches.py` antes de integrar; integracion serial aunque CI
corra en paralelo. Agentes planificados/terminados no reciben entregas;
lider no se suscribe a todo. Namespaces por problema; tema comun solo
para solapes reales (leccion triple: 191 -> 13 entregas).

| Comando | Cuando |
|---|---|
| `init/agent/task/claim/task-status` | montar trabajo y repartir |
| `publish` (`--namespace`, `--expect-version`, `--supersedes`) | hechos, decisiones, contratos |
| `reject` / `answer` | hallazgo falso fuera; responder pregunta enlazada |
| `inbox [--digest]` / `ack` / `ack-all` / `wait` | buzon; ack solo important/critical |
| `context [--delta] [--namespace]` | paquete minimo por referencias; delta al reentrar |
| `reserve/release` | dueno unico por zona |
| `heartbeat` / `reclaim` / `next-actions` | alquiler, agentes caidos, que pide accion |
| `snapshot` / `watch` / `report` / `cost` | estado, vigilancia, metricas y coste |
| `serve --socket` / `--socket` / `batch` | muchos agentes sin arranque por comando |
| `remember` | leccion a memoria del proyecto |

Contexto por agente: tarea y contrato, salida de `B context`, limites,
regla de publicacion instantanea. Rutas y lineas, nunca volcados.
Retorno con tope 1.000-2.000 tokens. Briefs con plantilla fija y orden
canonico (estable primero, volatil al final) para cache de contexto.

## Verificacion y herramientas adoptadas

- Mapa de repo antes de explorar: `scripts/repo_map.py <ruta>`
  (PageRank sintactico, presupuesto duro). Orienta, no prueba.
- Busqueda en memoria: `scripts/memory_search.py "consulta"` (FTS5/BM25).
- Choques entre ramas: `scripts/check_branches.py` (merge-tree).
- CI verificacion: cache Gradle + jobs paralelos tests/lint/build,
  fail-fast; lint fuera del camino critico o acotado al diff.
- Robolectric 4.18.1 en rama verify del fork, SDK fijado 36: UI Android
  sin emulador ni telefono. Roborazzi para screenshots (estable sobre
  Robolectric, AGP 9); Paparazzi descartado (solo alpha). No anadir
  dependencias a PR upstream solo para verificar.
- Greptile como segundo revisor donde este instalado; no sustituye al
  revisor independiente (no conoce requisitos ni no-objetivos).
- Property-based solo donde hay ley enunciable; mutation acotado a diff
  o nocturno, nunca por commit; cobertura como puerta global nunca.
- Imports nuevos contrastados con patrones del repo antes de CI.
- Fallo de CI se clasifica antes de reintentar (Gemini ci-classify);
  un frente rojo no para a los demas.
- Tecnologias del nucleo: SQLite/Python/socket unix/worktrees/GitHub
  Actions/ripgrep; cambiar solo con agentes en varias maquinas.

## Gemini como segundo par de ojos

`scripts/gemini_worker.py` usa el conector Gemini existente (clave en el
conector, nunca en codigo ni argumentos). Modos: `review`, `ask`,
`board-task`, `project-map [--verify]`, `project-map-team`,
`edge-cases`, `ci-classify`, `issue-triage`, `visual-review`.
Primer mapa del proyecto lo crea Gemini con cabecera "NO verificado";
exploradores lo verifican contra el codigo. Mitigaciones automaticas:
puntos de entrada reales inyectados como hechos, [hecho]/[inferencia]/
[no consta] por afirmacion, verificacion de rutas citadas, autoauditoria
interna en el prompt (inventario cerrado, borrador, comprobar, borrar lo
no apoyado, checklist), salida estructurada corta, validacion
determinista al recibir. Lo que propone entra como sospechado; solo un
test, herramienta o el lider lo convierte en verificado.
No delegar: decisiones, veredicto final de seguridad, codigo sin revisar,
datos privados o credenciales (sale a Google; free tier puede usarse
para mejorar productos). Limites: 429 = esperar y reintentar una vez;
pocas llamadas grandes mejor que muchas pequenas; dos cuentas alternan
cuando la segunda clave sea valida.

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
