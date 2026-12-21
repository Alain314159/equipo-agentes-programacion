<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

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
Primer mapa del proyecto lo crea un agente Muse y los exploradores lo verifican.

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

**Puerta de cierre en codigo** (check `phase0`): sin evento `phase0`
vigente no se reclama trabajo de implementacion (`claim` se rechaza
salvo la tarea marcada `meta.phase0=true`), no se cierra tarea y
`close --outcome success` bloquea. El plan del lanzador lo exige
antes: tarea `kind: phase0` (o `meta.phase0`) o `validate` falla.
Formato: `publish <autor> phase0 "..." --meta
'{"scope":"<alcance real>","decision":"<decision real>","options":["<opcion A>","<opcion B>"],"kind":"existente|desde-cero|hibrido","reuse":["<que se reutiliza>"]}'`
— `options` >=2 opciones distintas de verdad, `reuse` opcional,
placeholders rechazados. Es el registro de la fase 0 de arriba
(precedente/hotspot/vigencia), no un tramite aparte: publicarlo al
terminar el analisis, antes de especificar.
En nivel profundo, si dos tareas `done` solapan archivos, se exige
ademas `integration` merged cuyo `merged_sha` case un `test-result`
verde y cuyo autor no sea ninguno de los duenos solapados (check
`integracion_profunda`, igual que en arreglar/refactorizar).
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
