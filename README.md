# Equipo de agentes de programación con memoria compartida

Sistema para que varios agentes de IA programen como un equipo sin perder
contexto: hechos comunes en una pizarra compartida, mente privada por
agente y sincronización instantánea de descubrimientos.

La idea central: **compartir hechos, no pensamientos**. Una mente común
total crea ruido, distracción y contagio de errores; en cambio, cada
agente trabaja con su propio contexto y publica en la pizarra, en el
momento en que lo descubre, todo lo que pueda afectar a otro. La pizarra
entrega el aviso solo a los agentes suscritos a ese tema o esos archivos.

## Piezas

- `SKILL.md` — el protocolo completo: cuándo usar equipo y cuándo no,
  roles, contratos antes de repartir, publicación instantánea,
  verificación automática antes que revisión, cierre con métricas.
- `scripts/board.py` — la pizarra: SQLite (WAL) con solo biblioteca
  estándar de Python. Tareas con dependencias y alquiler con caducidad
  (`heartbeat`/`reclaim`), agentes con suscripciones normalizadas,
  eventos con severidad, confianza y estado
  (propuesto/verificado/rechazado, `reject`), decisiones con
  compare-and-set (`publish --expect-version`), preguntas con respuesta
  enlazada (`answer`), namespaces por problema en una misma pizarra,
  entregas con confirmación obligatoria y resumen de buzón
  (`inbox --digest`), contexto por diferencia (`context --delta`),
  controlador determinista (`next-actions`), reserva de archivos,
  decisiones que se superan, memoria de proyecto entre trabajos,
  espera bloqueante de avisos (`wait`), vigilante de eventos (`watch`),
  métricas por tarea y agente (`report`) y modo residente para muchos
  agentes (`serve --socket`, cliente `--socket`, `batch`).
- `tests/` — tests de la pizarra.

## Uso rápido

```bash
B="python3 scripts/board.py --db ~/equipo/mi-trabajo/board.db"
$B init --objective "Arreglar X" --repo "org/repo" \
        --acceptance "tests en verde" --memory ~/equipo/memoria/repo.md
$B agent lider --role lead
$B agent explorador --role explorer --topics ui,db
$B agent implementador --role impl --topics ui --status planned
$B task explora --title "Localizar la causa" --files 'src/ui/*'
$B task implementa --title "Implementar" --depends explora
$B claim explora explorador
$B publish explorador discovery "La causa está en X" \
   --severity important --confidence verified --topics ui \
   --evidence "src/ui/X.kt:42"
$B inbox implementador
$B snapshot
$B report
```

Con varios problemas en la misma pizarra, cada uno lleva su namespace
(`task`/`publish --namespace issue315`, `context --namespace issue315`).
Al reentrar, `context <agente> --delta` da solo lo nuevo; con muchos
avisos, `inbox <agente> --digest` resume antes de bajar al detalle.
`next-actions` dice qué pide acción ahora (revisión pendiente, tarea
caducada, pregunta abierta, bloqueada, aviso importante sin confirmar).
Un hallazgo falso se retira con `reject <seq> --by <agente> --reason
"..."`; una pregunta se responde con `answer <seq> <agente> "..."`.
Decisiones que otros ya usan van con `publish --expect-version <n>`
para no pisar cambios ajenos. Si un agente cae, su alquiler de tarea
caduca a los 15 min sin latido y `reclaim` la recupera.

Con decenas de agentes, el coste es arrancar Python por comando: usa
el proceso residente (`serve --socket <ruta>` y cliente
`board.py --socket <ruta> --db <db> <comando>`) o `batch` para ráfagas
de comandos en un solo proceso.

## Reglas que hacen que funcione

1. Equipo solo si hay al menos dos frentes independientes; el trabajo
   secuencial acoplado lo hace un agente solo.
2. Paralelizar la lectura, escribir en un solo hilo.
3. Contratos cerrados antes de repartir: casos borde escritos, no adivinados.
4. Publicar cada descubrimiento al momento; confirmar cada aviso.
5. Verificación automática (tests, lint, compilación) antes que revisión
   con IA; el revisor independiente juzga lo que las máquinas no pueden.
6. Contexto mínimo por referencias y respuestas con tope.
7. Cierre con métricas y comparación honesta contra trabajar solo.
8. Memoria de proyecto entre trabajos: nadie re-explora lo ya sabido.

## Estado

Probado en trabajo real (PixelPlayerOSS #336, #318 y la prueba triple
#315/#319/#334 en paralelo con pizarra única): exploradores en paralelo,
implementadores por zonas disjuntas y revisores independientes que
cazaron errores antes de integrar; un frente en rojo no detuvo a los
demás. Las lecciones de cada prueba se incorporan al protocolo y a la
pizarra, preparada también para muchos agentes (namespaces, delta,
digest, alquiler de tareas, proceso residente).

Limitación honesta: con subagentes normales no hay telepatía dentro del
pensamiento de cada agente; la sincronización es publicación inmediata en
la pizarra, entrega a los afectados y confirmación en su siguiente paso
(o interrupción si es crítico).
