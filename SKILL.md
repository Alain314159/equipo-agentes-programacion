---
name: equipo-programacion
description: Enjambre (nombre elegido por Alain el 2026-12-17; cuando diga «Enjambre» se refiere a esta herramienta). Sistema de programacion por modos (arreglar, crear, auditar, refactorizar, optimizar, investigar, desplegar, seguridad (buscar fallos, CVE, divulgacion responsable), datos/ML, campana) sobre un nucleo comun de pizarra con sincronizacion instantanea, memoria de proyecto, verificacion automatica y metricas. Agentes segun frentes reales, nunca numero fijo; agente solo por defecto, equipo solo donde descompone. Use for any programming task: fix bugs, build features or projects, audit code/technology, refactor/migrate, optimize performance, research options, deploy/operate, offensive security testing, data/ML work, and for distribution/referral campaigns (invite codes, placements in third-party channels, redemption measurement).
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
cierre, o `cost` durante el trabajo) o desconocido explicito con
`--cost-unknown-reason '<motivo>'`. Sin registro no hay metrica.
**Informe final en la pizarra, no en el mensaje del agente** (fallo real
2026-12-19: coordinadores terminaron sin dar reporte dos veces): el
cierre success exige ademas `--report-resultado '<hecho>'
--report-evidencia '<tests/CI/enlaces>' --report-pendiente '<falta o
ninguno>' --agent <coordinador>`; la pizarra lo guarda como evento
`final-report` (solo lider/coordinador, vigente y no rechazado;
uno ajeno/rechazado/temprano no cuenta) y lo expone en `B report`
(`final_report`). Coste cero no es coste conocido: tokens/usd >0 o
motivo desconocido, nunca ambos. Tras `close` no se muta la pizarra
(publish/task/agent/cost/claim/ack... rechazados): run nuevo solo con
`init --force-new` explicito (init nunca pisa un run activo/cerrado;
re-cierre solo `close --force --reason`, con historial y sin duplicar
coste). Si un agente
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
- **Gemini gratis como segunda mirada** (ver seccion Gemini): mapas,
  casos borde, clasificacion de CI, triaje, revision visual, segunda
  opinion de diff. Sale bien a la primera con autoauditoria en el prompt
  o no se delega; si >30% hay que rehacerlo, dejar de delegar eso.
- **Metricas de coste por exito**: tiempo de pared y tiempo-agente
  sumado, tokens Muse vs Gemini, errores cazados antes/despues,
  ruido de coordinacion. Si en un modo el equipo no multiplica segun
  los datos, ese modo pasa a solo por defecto. Presupuesto de proceso:
  si coordinar supera ~15-20% del coste sin cazar errores, disolver.

## Brief, ambiguedad y busqueda negativa

Brief con plantilla fija y orden canonico (estable primero, volatil al
final, para cache de contexto). Plantilla real, rellenar entera; un
campo vacio se escribe "ninguno", no se omite:

```text
OBJETIVO: <entregable en una frase, comprobable>
MODO/NIVEL: <modo>/<nivel> porque <senal>; reclasificar si <disparador>
CONTEXTO: <rutas:lineas, commits, enlaces; nunca volcados de codigo>
DENTRO: <alcance exacto>   FUERA: <no-objetivos explicitos>
CONTRATO: entrada <...> -> salida <formato y tope de tokens>
RESTRICCIONES: <zona de archivos, no tocar X, privacidad, presupuesto>
EVIDENCIA EXIGIDA: <test/comando/fuente que prueba el resultado>
PUBLICAR: al descubrir lo que afecte a otros
BUZON OBLIGATORIO: al empezar y antes de entregar, `inbox <tu-nombre>` y
  ack de cada important/critical (no-afecta|ajusto|bloqueado); sin ack
  el cierre success queda bloqueado en codigo
PARADA/ESCALADO: <cuando parar, aparcar o pedir decision, y a quien>
SUPUESTOS: <cada supuesto asumido y como se invalida>
```

**Perfil y skills por agente (opcional, aditivo).** Un agente del plan del
lanzador puede llevar `perfil` y/o `skills` extra (nombre logico o ruta
contenida en las raices de skills). La biblioteca vive **dentro del repo**:
`manifiesto.json` (v2) + `perfiles/` en la raiz, resuelta relativa al
script; `perfiles_dir` del plan es solo un override. Perfiles de seguridad:
superficie privilegiada, codigo C, historial CVE, fuzzing, verificador,
PoC, divulgacion, coordinador. El manifiesto v2 declara permisos por
perfil (`fs` solo-lectura/lab/escritura, `write` con las rutas escribibles,
`exec`, `red`, `board`); el plan puede estrecharlos con `permisos` en el
agente, nunca ampliarlos. `validate` rechaza perfil/archivo/skill
inexistente, tarea `write` fuera de `permisos.write`, `role` que
sobrescribe el perfil y tarea `review` sin `reviews`, con revisor = autor
o sin `depends` transitivo hasta la tarea revisada. En modo seguridad,
agente sin perfil se rechaza salvo `sin_perfil_motivo` explicito, que
queda registrado. `launch` persiste agent/kind/reviews/perfil/permisos en
la tarea y publica el registro del agente (perfil, permisos,
`sin_perfil_motivo`, hashes sha256 de perfil/manifiesto/skills); el brief
inyecta perfil, skills a leer enteras, metodo, restricciones y permisos,
y el rol en la pizarra es el perfil. Sin `perfil`/`skills`, el plan y el
brief se comportan como antes (fuera de seguridad). **Limite honesto**:
validate+registro no impide una escritura en el sistema de archivos de un
agente con shell y el mismo uid; prevenirla exige frontera del sistema
operativo (montaje solo-lectura, uid distinto o sandbox). Una skill en la
biblioteca no mejora a un agente si su brief no se la mete.

Protocolo de ambiguedad, preguntar vs asumir. **Preguntar** (una
pregunta, con opciones y recomendacion) si la respuesta cambia el
entregable y es preferencia del usuario, o si el paso es irreversible,
toca produccion/datos/seguridad/dinero, o cuesta deshacer mas que
preguntar. **Asumir y seguir** si es reversible, hay convencion del
repo que lo decide, o el coste de equivocarse es un reintento barato.
Nunca asumir: credenciales, permisos, alcance de seguridad, datos
personales, ni que algo es publico (ver privacidad). Todo supuesto se
registra en el brief y, con pizarra, como `decision` con el supuesto,
la alternativa descartada y el disparador que lo invalida; un supuesto
que resulta falso se supersede, no se borra.

**Evidencia de busqueda negativa**: "no existe / no hay precedente /
sin variantes" solo vale con la busqueda registrada: herramienta y
consulta exacta (terminos y variantes), alcance (rutas, refs, fecha),
resultado cero y limites (generado, dinamico, privado, otro idioma).
Sin eso se dice "no encontrado en <alcance>", que es otra afirmacion.
Aplica a precedente, variantes de un bug, fuentes y hallazgos.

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

**Estados intermedios y salidas** (un bug no solo termina "arreglado";
cada estado se publica con siguiente accion y dueno, ninguno queda en
silencio): reportado -> reproducido | no-reproducido -> causa localizada
| hipotesis viva -> mitigado -> corregido -> verificado -> cerrado.
Salidas validas, cada una con su evidencia:
- **Corregido**: causa raiz + test de regresion rojo->verde + variantes
  buscadas (la clase entera: mismo patron en otros call sites/versiones,
  con busqueda negativa registrada si no hay mas).
- **Mitigado, no corregido**: workaround/flag/rollback que corta el
  dano; se registra como tal con dueno, fecha de caducidad y condicion
  de reapertura. Mitigar no cierra el bug ni cuenta como arreglo.
- **Datos reparados**: si el bug corrompio datos, el arreglo de codigo
  no basta; reparacion aparte con dry-run, conteo antes/despues,
  script idempotente y reversible, y verificacion de que no quedan
  filas afectadas. Sin esto, salida incompleta aunque el codigo este bien.
- **No reproducido**: evidencia de busqueda negativa (entorno, pasos,
  tasa intentada) y que dato lo reabriria; no se cierra como falso.
- **No es bug / duplicado / bloqueado externo / riesgo aceptado**:
  con la especificacion citada, el original enlazado, el bloqueo y su
  dueno, o la aceptacion con caducidad, respectivamente.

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
- **Hibrido (lo habitual): fase 0 en doble direccion a la vez.** Sistema
  existente + pieza nueva (subsistema, servicio, libreria grande, stack
  nuevo en una zona): hacia dentro, lo que el existente impone
  (convenciones, puntos de integracion, datos que ya existen, precedente
  de integracion); hacia fuera, lo que la pieza impone (su modelo, sus
  limites, su vigencia). Las dos lecturas se encuentran en la frontera:
  ahi se decide el contrato y si hace falta capa adaptadora/anticorrupcion
  para que el modelo externo no contamine el propio. Hibrido tambien es
  desde-cero con datos legacy que migrar, y existente con zona reescrita.
  No especificar la feature hasta que ambas direcciones esten leidas;
  especificar solo desde dentro reinventa la pieza, solo desde fuera
  rompe las convenciones.
- Proyecto desde cero, fase 0 hacia fuera: soluciones completas
  existentes, piezas dificiles con libreria/servicio probado, plantillas
  solo oficiales o muy mantenidas (una plantilla vieja es deuda del dia
  uno). Decision construir/comprar/fork **por pieza** con licencia,
  mantenimiento y coste total; se construye lo que diferencia. Stack
  solo con vigencia verificada (EOL, releases), nada en declive; ADR
  corto por eleccion.
La lectura de fase 0 paraleliza libre; exploradores segun frentes reales.
Primer mapa del proyecto lo crea Gemini y los exploradores lo verifican.

Metodo de fase 0 (precedente, hotspot, vigencia), con registro:
- **Precedente**: buscar 2-3 analogos y puntuar cercania funcional,
  actividad reciente, tests y dueno; elegir uno primario a copiar con
  rutas y lista de no-copiar. Sin analogos, busqueda negativa registrada
  y se disena desde las convenciones, diciendolo.
- **Hotspot**: churn (`git log` 6-12 meses) x complejidad (tamano/
  anidamiento como proxy) x arreglos de bugs, solo en la zona de la
  feature. Decision explicita por hotspot tocado: evitar, tocar minimo
  o refactorizar antes como frente propio; nunca refactorizar de paso.
- **Vigencia**: EOL, releases y soporte de seguridad verificados en
  fuente oficial, con **fecha de verificacion y fecha de caducidad**
  del dato: la menor entre EOL menos 180 dias y +6 meses (+3 en zonas
  que se mueven rapido). Caducado = reverificar antes de reutilizar la
  afirmacion; el dato vive en memoria/ADR con su fuente, no en la cabeza.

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

**Pipeline en la pizarra** (bruto -> canonico -> veredicto -> prioridad
-> retest; la pizarra es el registro, no un informe paralelo):
- **Bruto**: cada candidato entra como `publish <autor> finding
  "<titulo>" --meta '{"location":"ruta:linea","scenario":"...",
  "evidence":"...","fix":"...","check":"..."}'` (nace `proposed`,
  nadie se autoverifica). Lo que no cumple el formato no entra.
- **Canonico**: deduplicar por causa raiz, no por sintoma: variantes de
  la misma clase se fusionan en un hallazgo canonico y los demas se
  retiran con `reject --reason "duplicado de #<seq>"`; severidad
  propuesta y dimension en el meta (`impact/risk/exposure/effort`,
  `bucket`).
- **Veredicto**: verificador independiente (nunca el autor; la pizarra
  lo bloquea) con `B verdict <seq> --by <verificador> --status
  confirmed|uncertain|rejected --final-severity critica|alta|media|baja
  --reason "..." --evidence "..."`. Solo `confirmed` entra al informe
  principal; `uncertain` va aparte con que lo resolveria.
- **Prioridad**: `B snapshot --findings` da confirmados ordenados por
  bucket (hacer-ya/planificar/vigilar/no-hacer) y puntuacion; el informe
  sale de ahi, no de memoria. Siguiente paso y dueno por hallazgo.
- **Retest**: tras el arreglo, el verificador repite el `check` del
  hallazgo y publica el resultado enlazado; sin retest verde o excepcion
  con caducidad, la auditoria no se cierra.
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
Riesgo principal: confirmar lo que ya se creia con ecos de una sola
raiz y citas que nadie abrio. El metodo de abajo es el antidoto;
escala por nivel al final de la seccion. Un explorador por frente
independiente; encargos con objetivo, formato, fuentes y limites (sin
eso duplican y dejan huecos); exploracion ancha -> estrecha; retorno
comprimido con evidencia, fuente, fecha y confianza, tope duro.

**Protocolo pre-registrado, antes de buscar.** Pregunta principal,
subpreguntas numeradas, decision que habilita, **umbral** (que magnitud/
direccion/certeza cambiaria la decision), **regla de decision** (si X ->
A, si Y -> B, si incierto -> que), criterios de inclusion/exclusion de
fuentes, fecha de corte, formato de salida, presupuesto y regla de
parada. En profundo se registra en la pizarra antes de la primera
busqueda: `publish lider protocol "..." --meta '{"question":"...",
"threshold":"...","decision":"...","queries":[...],
"inclusion":[...],"exclusion":[...],"cutoff":"YYYY-MM-DD",
"stop_rule":"..."}'` (completo o no entra; en profundo va ANTES de la
primera question/claim/source, puerta en codigo) y el cierre success
profundo lo exige. Cambiar el protocolo tras ver resultados =
enmienda con `--supersedes` + `amendment_reason`/`amendment_date`,
nunca reescribir el original ni un segundo protocolo coexistiendo;
lo exploratorio se etiqueta exploratorio. Sin umbral fijado antes,
cualquier resultado "convence": eso no es investigar, es ilustrar.

**Busqueda reproducible (PRISMA-S).** Cada busqueda se registra para que
otro la repita: fuente/base, fecha, query exacta, filtros y limites,
resultados devueltos, cribados, incluidos y excluidos con motivo
(flujo de numeros, no impresiones). Variantes: sinonimos, terminos
tecnicos y de usuario, otro idioma si la literatura vive ahi, nombres
anteriores. "No hay evidencia de X" solo vale con ese registro
(busqueda negativa); sin el, se dice "no encontrado en <alcance>".

**Queries simetricas en contra.** Por cada query a favor, su pareja en
contra con el mismo esfuerzo y las mismas fuentes: beneficios/limites,
funciona/falla, criticas, alternativas, quien lo abandono y por que.
Buscar la refutacion deliberadamente, no esperar a que aparezca. Si la
busqueda en contra es mas floja que la de a favor, la conclusion esta
sesgada por construccion y se dice.

**Cribado.** Titulo/resumen -> texto completo, contra los criterios del
protocolo, con excluidos y motivo. En profundo, **cribado duplicado**:
dos cribadores independientes (ninguno ve el veredicto del otro hasta
terminar), desacuerdos resueltos por el criterio escrito o un tercero,
acuerdo registrado; si el volumen obliga a muestrear, la regla de
muestreo se declara antes y el limite queda en el informe. Estandar: un
cribador + verificador sobre una muestra declarada.

**Citas solo recuperadas, verificadas en existencia y soporte.** Solo
se cita lo abierto y leido de verdad: nada de memoria del modelo, nada
de cita de segunda mano sin abrir el original (si solo se accede al
resumen, se cita como resumen). Verificacion en dos pasos: **existencia**
(autor/titulo/fecha/DOI o URL resuelven, no retractado, version y fecha
de acceso anotadas) y **soporte** (la fuente dice eso, en esa pagina/
seccion, con esa magnitud y esas condiciones; no solo trata del tema).
Cita que no soporta = fuera, o claim rebajado a lo que si soporta.
Afirmacion clave enlaza a fuente primaria abierta; cadenas de citas
cuentan como la raiz, no como N evidencias.

**Contar raices de independencia, no enlaces.** Independencia = raiz de
datos, autoria y financiacion: diez articulos citando el mismo estudio
son **una** raiz; dos estudios del mismo equipo con los mismos datos,
una raiz; un blog y el paper que resume, una raiz. En la pizarra,
`source --reply-to <claim>` con `url/date/primary/independence_group`
donde el grupo es la raiz; `snapshot --research` cuenta grupos, no
fuentes. Claim clave con una sola raiz se declara como tal y su certeza
no pasa de baja, por muchos enlaces que lo repitan.

**Hipotesis rivales (ACH).** Listar las hipotesis que explican lo
observado, incluida la nula y la incomoda, antes de concluir. Matriz
evidencia x hipotesis (consistente / inconsistente / diagnostica):
se busca la evidencia que **discrimina** entre rivales, no la que
confirma la favorita. Conclusion = hipotesis menos refutada, con que
evidencia la tumbaria. Una sola hipotesis sin rival no es analisis, es
defensa.

**Certeza GRADE-lite por claim.** Alta/media/baja/muy baja segun:
diseno y numero de raices, consistencia entre raices, precision (rango,
no solo punto), directitud (aplica a nuestro contexto o es prestado),
riesgo de sesgo e intereses, actualidad. Se baja por una sola raiz,
conflicto de interes, evidencia indirecta o imprecisa, resultados que
se contradicen sin explicacion. Sintesis en serie por el lider, tabla
claim -> evidencia (raices) -> certeza -> que la invalidaria;
contradiccion entre raices se reporta, no se promedia; consenso de ecos
no es consenso independiente.

**Parada por saturacion sobre raices.** Se para cuando una ronda entera
(queries nuevas, fuentes nuevas) no anade **raiz independiente nueva**
ni claim que cambie la decision segun el umbral del protocolo, y las
contradicciones estan resueltas o identificadas como hueco. Repetir
ecos no es saturacion ni es evidencia. O presupuesto agotado,
diciendolo con lo que quedo sin cubrir.

**Cierre auditable.** El informe permite rehacer el camino: protocolo
(y enmiendas), flujo de busqueda con numeros, incluidos/excluidos con
motivo, matriz ACH, certeza por claim, huecos con su busqueda negativa,
limitaciones y fecha de corte. En la pizarra: subpreguntas `question`,
afirmaciones `claim` enlazadas a su subpregunta, fuentes `source`,
protocolo `protocol`; `snapshot --research` muestra protocolo,
cobertura y raices reales. Lo no resuelto se declara hueco, no se
rellena con prosa segura.

Escala por nivel: **expres** = 1 agente, 1-3 fuentes primarias abiertas,
pregunta y umbral en el brief, respuesta con fecha; **estandar** =
protocolo breve registrado, queries simetricas, verificacion de soporte
separada, un explorador por frente real, sintesis del lider;
**profundo** = todo lo anterior + protocolo en pizarra (puerta de
cierre), cribado duplicado, ACH, GRADE-lite y cierre auditable completo.
Pregunta de un dato = 1 agente, en cualquier nivel.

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

## Modo SEGURIDAD (buscar fallos / divulgacion responsable)

Entregable: fallo **demostrado** en alcance autorizado y divulgado
responsablemente (CVE si aplica), o busqueda negativa honesta. Nivel
profundo por defecto; **expres rechazado en codigo** (`init --mode
seguridad --level expres` falla). Sin autorizacion clara no se empieza;
fuera de alcance se reporta y no se persigue. Nada de sistemas ajenos
sin programa/permiso escrito: laboratorio local propio siempre que el
objetivo sea codigo abierto o copia autorizada.

1. **Alcance antes de tocar nada** (puerta en codigo): evento
   `security-scope` con `target, version, authorization, lab,
   out_of_scope, disclosure_contact, stop_rules`. Sin el, publicar un
   `finding` se rechaza, `next-actions` marca `seguridad-sin-alcance` y
   el cierre success bloquea.
2. **Auditoria de codigo** por frentes reales (superficie privilegiada
   primero: setuid, demonios root, parsers de entrada no confiable,
   fronteras de confianza). Inventario determinista + lectura manual
   dirigida; cada candidato entra como `finding` falsable
   (location/scenario/evidence/fix/check), nadie se autoverifica.
3. **Laboratorio local**: version exacta fijada (commit/paquete),
   entorno reproducible y desechable, sin red salvo necesidad escrita.
   Fuzzing/SAST como capas que fallan distinto, no como veredicto.
4. **PoC segura e independiente** (puerta en codigo): evento `poc`
   enlazado al finding con `command, environment, impact,
   result=reproduced, safe_poc=true` — prueba acotada del impacto, sin
   dano ni exfiltracion real. Debe reproducirla **otro agente** distinto
   del autor del finding; la PoC propia no cuenta. Verdict confirmado
   sin PoC independiente = `poc-independiente-pendiente`, sin cierre.
5. **Variantes**: tras confirmar, buscar la clase entera en el codigo
   (causa raiz, no instancia) antes de divulgar.
6. **Divulgacion responsable** (puerta en codigo): evento `disclosure`
   con `channel, status` en draft|sent|acknowledged|cve-assigned|
   published|no-finding; `cve-assigned` exige `cve` con formato
   CVE-AAAA-NNNN; `embargo_until` ISO si hay embargo. Cierre success
   exige alcance + findings con verdict + PoC independiente por
   confirmado + disclosure en sent o posterior QUE CUBRA cada
   confirmado tras su PoC (enlaza con `--reply-to <finding>` o
   `meta.findings:[seq...]`; una generica previa no cubre
   confirmados posteriores). Sin hallazgo: cierre solo declarando
   `no-finding` con `meta.coverage` (superficies/metodos buscados)
   en la disclosure o en el informe final; nunca se inventa un
   fallo para cerrar. El scope va antes del primer finding y el
   finding puede declarar `meta.target` dentro del alcance.
7. **Informe**: alcance, cobertura (que se miro y que no), hallazgo
   condicion-criterio-causa-efecto-recomendacion, PoC, contacto y
   fechas de divulgacion, CVE si se asigna. `snapshot --security` y
   `report.security` son la fuente de verdad del estado.

Severidad por impacto demostrado con prerrequisitos reales, no por la
tecnica. Reportes de IA sin reproducir no se envian: la reproduccion
independiente es la puerta, no un tramite.

## Modo DATOS / ML (breve)

Entregable: un numero honesto, no un modelo bonito. Definir metrica y
decision que habilita -> baseline trivial (regla/media/modelo simple)
antes que nada -> split que respeta el futuro (tiempo/grupo, sin fuga:
nada de estadisticas calculadas con el test) -> un cambio por iteracion
medido contra el baseline, como optimizar -> error analizado por
segmentos, no solo media -> deriva y caducidad del dato/modelo con
fecha de revision. Datos personales: minimo necesario, fuera de
servicios externos sin autorizacion (ver privacidad). Sin baseline ni
split honesto, cualquier mejora es sospechada, no verificada.

## Modo CAMPANA (distribucion / referidos)

Entregable: placements verificados en canales de terceros y **canjes
medidos**, no enlaces publicados. Exito = canjes atribuibles por ola sin
dano a la cuenta ni a la comunidad; publicar mucho con cero canjes es
actividad, no resultado. Lectura de canales en paralelo; **un solo
publicador por canal/cuenta a la vez** (nunca dos agentes publicando en
el mismo canal: candado por canal, publicacion en serie). Campana
siempre lleva pizarra/registro maestro, tambien en expres: el nivel
reduce ceremonia, nunca registro, disclosure ni baseline. Estandar por
defecto; profundo si cuenta principal, dinero, codigo escaso o muchos
canales, con verificador independiente de reglas/disclosure/privacidad
antes de cada ola.

**Fase 0 — baseline, terminos, reglas y blacklist, antes de publicar.**
Leer los terminos del programa en fuente oficial: elegibilidad, ventana
de canje, limite de usos, caducidad del codigo, que cuenta como canje y
que esta prohibido (autorreferido, incentivo, donde se puede compartir).
Reglas de cada canal candidato: autopromocion permitida o no, disclosure
exigido, frecuencia, formato, donde va el codigo/enlace. **Blacklist
escrita**: canales vetados por el usuario, comunidades donde ya hubo
retirada o warning, propiedades propias si estan excluidas, canales que
exigen datos personales o pago para publicar. **Baseline registrado**:
canjes y usos restantes antes de empezar, con fecha/hora y fuente (la
pantalla oficial del programa); sin baseline no hay delta atribuible.
Codigo caducado o agotado no se distribuye. Si los terminos prohiben
esta distribucion, no se publica: se reporta y se para.

**Assets: valor primero, disclosure junto al codigo.** Cada asset vale
sin el codigo (tutorial, guia, comparativa, lista, respuesta real a una
pregunta real); si quitando el codigo no queda nada util, no se publica
ahi. **Disclosure visible junto al codigo/enlace, antes de usarlo**, no
enterrado al final: texto claro del beneficio mutuo ("si usas mi codigo,
ambos recibimos X", adaptado a lo que los terminos garantizan, sin
prometer mas). Variantes por canal y audiencia: la copia identica masiva
es spam para la comunidad y para los filtros. **Privacidad: primer
nombre como maximo** en todo lo publico; nada de apellidos, email,
direccion, fecha de nacimiento ni datos de cuenta, tampoco en metadatos,
nombres de archivo o parametros del enlace. Revisar el asset entero
antes de publicar, no solo el parrafo del codigo.

**Olas escalonadas por tiers, una variable por ola.** Tier 1: mayor
encaje y menor riesgo (directorios de referidos, comunidades donde la
autopromocion esta permitida y el tema encaja). Tier 2: encaje medio.
Tier 3: canales amplios de menor encaje, solo si las olas previas no
dieron warning y dieron alguna senal. Escalonar tambien en tiempo:
respetar la frecuencia de cada canal, no todo el mismo dia a la misma
hora. **Una variable por ola** (canal, o asset, o audiencia, o horario;
no todo a la vez) o no se puede atribuir el resultado. Antes de cada ola
se escribe: hipotesis, placements previstos, ventana de medicion y
umbral para seguir/cambiar/parar. Escalar por volumen con cero canjes y
cero senal no es una ola, es ruido: cambiar la variable o parar.

**Registro maestro de placements.** Cada placement entra en la pizarra
al publicar, no de memoria al final, y se verifica en vivo (la URL abre
y el disclosure se ve junto al codigo):
`publish <autor> placement "..." --meta '{"url":"https://...",
"channel":"...","disclosure":"<texto exacto publicado>",
"status":"published","wave":1,"tier":1,"expires":"YYYY-MM-DD"}'`
(`expires`, `wave`, `tier`, `asset` opcionales; `status` en
planned|published|pending|removed|expired|warning). Cambio de estado =
nuevo evento `placement` de la misma URL (el ultimo manda; el historial
queda). El registro es la fuente de verdad si el codigo cambia: de ahi
sale la lista completa de sitios a actualizar o retirar.
`snapshot --campaign` da placements vigentes, warnings, caducados y
canjes por ola.

**Medicion: canjes por ola, no enlaces.** `publish <autor> redemption
"..." --meta '{"delta":<canjes nuevos>,"wave":<ola>}'` o `{"count":
<total acumulado observado>}` (exactamente uno), medido en la ventana
definida para la ola y comparado contra baseline y ola anterior.
Enlaces, vistas y clics son diagnostico, no resultado. Atribucion
honesta: canje que no se puede ligar a una ola se registra sin ola, no
se reparte a ojo; correlacion temporal no prueba que canal fue. La
decision de cada ola (seguir, cambiar variable, parar) se toma con
canjes, no con placements.

**Vigilancia de caducidades.** Cada placement con `expires` (pool o
directorio que caduca, post que se archiva, ventana del codigo) se
vigila: `next-actions` marca `placement-caducado`. Renovar solo si el
canal sigue rindiendo y las reglas vigentes lo permiten; si no,
retirar y actualizar el registro. Si el codigo cambia o se agota, se
actualizan o retiran **todos** los placements del registro maestro, no
los que uno recuerde. Cadencia de vigilancia proporcional a la ventana
de canje; avisar solo si hay canje, warning o caducidad que exija accion.

**Parada dura ante warning.** Primer warning, retirada o bloqueo en un
canal: **parar ese canal de inmediato**, registrar el placement con
`status":"warning"`, no republicar una variante ni usar otra cuenta
para esquivarlo. Warning sobre la cuenta o el programa = parada total
de la campana hasta decision del usuario. Resolver = retirar o corregir
segun la regla infringida y registrar el nuevo estado de la misma URL;
apelacion solo por la via oficial si existe. Con warning sin resolver
no hay cierre success (puerta en codigo) y `next-actions` lo marca
`placement-warning` hasta resolverlo.

**Cierre.** Codigo agotado (usos restantes 0) o ventana cerrada:
retirar o actualizar los placements donde se pueda, marcar
removed/expired, e informar canjes por ola, coste, canales que rindieron
y los que no, warnings y como se resolvieron, placements que quedan
vivos y su caducidad. Tambien se cierra por saturacion (olas sin canjes
ni senal) o por parada, diciendolo. Cierre success en la pizarra exige
placements con disclosure, al menos un `published` real (un `planned`/
`pending` no cuenta como publicado), sin warning ni caducado sin
resolver y sin regresion de canjes.

**Prohibido siempre, en cualquier nivel:** autorreferido (canjear el
propio codigo, tambien con cuentas controladas), cuentas falsas, spam
(copia masiva, frecuencia contra las reglas, publicar donde no encaja),
DM frio o mensajes no solicitados, comprar canjes/codigos/cuentas,
incentivar contra los terminos, ocultar o enterrar el disclosure,
esquivar un ban o warning con otra cuenta. Si un canal solo funciona
haciendo eso, ese canal queda fuera de la campana.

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
- **Privacidad y `--public`**: `--public` es una atestacion del llamador
  de que el codigo puede salir a servicios externos (Google/Z.ai), no un
  interruptor de conveniencia, y donde se puede comprobar no basta sola:
  las herramientas verifican la visibilidad de los remotos con `gh`
  antes de enviar (detalle por herramienta abajo). Solo se pasa si el
  repo es publico de verdad o el dueno autorizo esa salida para ese
  codigo; ante la duda, no se pasa y se usa revision propia. Nunca
  salen credenciales, datos personales ni codigo privado, aunque el
  diff los toque de pasada: si el paquete los incluye, se para y se
  avisa. La misma regla aplica a Gemini y a cualquier revisor externo,
  con o sin flag.
- Revision pre-PR gratuita (replica de Greptile, cuya CLI local es de
  pago: el plan gratis no la incluye): `scripts/pr_review.py --repo R
  --base REF --head REF --public`. Paquete determinista (diff + unidad
  envolvente + llamadores a 1 salto + checklist de bordes), dos
  revisores gratuitos independientes (Gemini + GLM) con hallazgos JSON
  falsables, deduplicacion y refutacion cruzada; exit 2 si quedan
  P1/P2 confirmados/inciertos, exit 3 degradado (nunca "limpio").
  `verde=true` exige 2 revisores independientes distintos, refutacion
  independiente completa, revision limpia y parseable y CI verde
  verificable (`--ci-evidence`); un solo revisor o `--no-refute` nunca
  dan verde. SOLO repos publicos (el codigo sale a Google/Z.ai):
  exige `--public` y verifica con `gh` todos los remotos GitHub y que
  el commit head consta publicado en un remoto publico; privado
  bloquea siempre, no verificable con `gh` bloquea salvo
  `--allow-unverified` explicito (que nunca autoriza un privado ni un
  head sin publicar), y sin remoto GitHub o sin `gh` manda la
  atestacion y la salida lo dice sin fingir verificado. Privado =
  revision Muse/Gemini prohibida, solo revisor independiente propio. Ningun PR nuevo sin pasar este
  pipeline y corregir/refutar sus P1/P2 (orden de Alain 2026-12-17).
  Greptile en el PR queda como segunda red donde este instalado:
  esperar su revision antes de dar el PR por terminado.
  Leccion 2026-12-17: Greptile cazo P1 que la revision propia no vio
  (recreacion de actividad, landscape sin scroll, shuffle que saltaba
  el filtro, fuente grande); ese checklist vive en pr_review.py.
  Backtest ciego 2026-12-17 (PR #355-361, 11 hallazgos Greptile):
  5/11 por corrida, union de dos corridas 6/11, falsos positivos
  por encima de 3; GLM gratuito caido (429/timeout en las 7) y
  Gemini 3 Flash Preview con cuota RPM/TPM que degrada a modelo
  debil (exit 3, nunca "limpio"). NO cumple aun >=8/11: es red
  adicional, no sustituye revision independiente ni Greptile en PR.
- Property-based solo donde hay ley enunciable; mutation acotado a diff
  o nocturno, nunca por commit; cobertura como puerta global nunca.
- Imports nuevos contrastados con patrones del repo antes de CI.
- Fallo de CI se clasifica antes de reintentar (Gemini ci-classify);
  un frente rojo no para a los demas.
- Tecnologias del nucleo: SQLite/Python/socket unix/worktrees/GitHub
  Actions/ripgrep; cambiar solo con agentes en varias maquinas.
- LangGraph/CrewAI y similares: **robar patrones, no adoptar**. Valen
  sus ideas (grafo de estados explicito, checkpoints, roles con tarea y
  salida tipadas, reintentos acotados) y ya viven aqui como modos,
  pizarra y briefs; no vale pagar su runtime, sus dependencias ni su
  modelo de estado opaco para lo que SQLite + procesos ya resuelven.
  Reconsiderar solo si los agentes corren en varias maquinas o el grafo
  deja de caber en los modos.

## Gemini como segundo par de ojos

`scripts/gemini_worker.py` usa el conector Gemini existente (clave en el
conector, nunca en codigo ni argumentos). Modos: `review`, `ask`,
`board-task`, `project-map [--verify]`, `project-map-team`,
`edge-cases`, `ci-classify`, `issue-triage`, `visual-review`. Todos
exigen `--public` explicito y verifican la visibilidad de todos los
remotos con `gh` antes de enviar: privado bloquea siempre; sin
remotos, remoto no-GitHub o sin `gh` es no verificable y bloquea salvo
`--allow-unverified` explicito (que nunca autoriza un privado).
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
