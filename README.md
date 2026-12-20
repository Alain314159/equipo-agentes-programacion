# Enjambre — equipo de agentes de programación por modos

Sistema para que varios agentes de IA programen como un equipo sin perder
contexto: un núcleo común (pizarra de hechos con sincronización
instantánea, memoria de proyecto, verificación automática, métricas) y
modos según el tipo de trabajo — arreglar, crear, auditar, refactorizar,
optimizar, investigar, desplegar, seguridad (buscar fallos, CVE, divulgacion responsable), datos/ML y
campaña (distribución/referidos) — con nivel de ceremonia
exprés/estándar/profundo.

La idea central: **compartir hechos, no pensamientos**. Una mente común
total crea ruido, distracción y contagio de errores; cada agente trabaja
con su propio contexto y publica en la pizarra, en el momento en que lo
descubre, todo lo que pueda afectar a otro. La pizarra entrega el aviso
solo a los agentes suscritos a ese tema o esos archivos. Y la regla que
lo gobierna todo: **agente solo fuerte por defecto; equipo solo donde el
trabajo se descompone en frentes independientes**, con los agentes que
hagan falta según los frentes reales, nunca un número fijo.

## Piezas

- `SKILL.md` — el protocolo completo: función de decisión de enrutado
  (señales, sondas baratas, default estándar ante ambigüedad,
  reclasificación registrada), brief y protocolo de ambigüedad, cada
  modo con sus estados y salidas, pipeline de auditoría, puerta de
  integración sobre árbol fusionado y reglas duras.
- `scripts/board.py` — la pizarra: SQLite (WAL), solo biblioteca
  estándar de Python. Modo/nivel y cierre registrados, tareas con
  dependencias y alquiler con caducidad (`heartbeat`/`reclaim`),
  suscripciones por tema/archivo, eventos tipados y validados
  (`finding`, `claim`, `source`, `hypothesis`, `measurement`,
  `mode-change`, `placement`, `redemption`, `protocol`…), veredicto
  independiente (`verdict`, nadie se autoverifica), decisiones con
  compare-and-set
  (`publish --expect-version`), namespaces por problema, buzón con
  resumen (`inbox --digest`), contexto por diferencia
  (`context --delta`), controlador determinista (`next-actions`),
  reservas de zona, memoria de proyecto, espera bloqueante (`wait`),
  vigilante (`watch`), métricas y coste (`report`, `cost`) y proceso
  residente para muchos agentes (`serve --socket`, `batch`).
- `scripts/repo_map.py`, `scripts/memory_search.py`,
  `scripts/check_branches.py`, `scripts/board_mcp.py` — mapa de repo,
  búsqueda en memoria, choques entre ramas y acceso MCP a la pizarra.
- `scripts/gemini_worker.py`, `scripts/pr_review.py` — segunda mirada
  con modelos externos gratuitos. Opcionales: necesitan claves/conector
  propios y solo deben ver código público (ver privacidad en `SKILL.md`;
  `--public` es una atestación, no un interruptor).
- `tests/` — tests de la pizarra y herramientas (solo biblioteca
  estándar, `unittest`).

## Uso rápido (máquina limpia)

Requisitos: Python 3.10 o superior. Sin dependencias que instalar.

```bash
git clone <url-de-este-repo> enjambre
cd enjambre
python3 -m unittest discover -s tests   # comprobar que todo pasa

mkdir -p work/demo
B="python3 scripts/board.py --db work/demo/board.db"
$B init --objective "Arreglar X" --mode arreglar --level estandar \
        --acceptance "tests en verde"
$B agent lider --role lead
$B agent explorador --role explorer --topics ui,db
$B agent implementador --role impl --topics ui
$B task explora --title "Localizar la causa" --files 'src/ui/*'
$B task implementa --title "Implementar" --depends explora
$B claim explora explorador
$B publish explorador discovery "La causa está en X" \
   --severity important --confidence verified --topics ui \
   --evidence "src/ui/X.kt:42"
$B inbox implementador
$B next-actions
$B snapshot
$B report
$B close --outcome success --reason "arreglado y verificado"
```

Todas las rutas son relativas a la raíz del repo; la pizarra puede vivir
donde quieras (`--db <ruta>`), una por trabajo. Con varios problemas en
la misma pizarra, cada uno lleva su namespace
(`task`/`publish --namespace issue315`, `context --namespace issue315`).
Al reentrar, `context <agente> --delta` da solo lo nuevo. Un hallazgo
falso se retira con `reject <seq> --by <agente> --reason "..."`; una
pregunta se responde con `answer <seq> <agente> "..."`; un cambio de
modo se registra con `publish <agente> mode-change "..." --meta
'{"from":"arreglar","to":"crear/estandar","reason":"..."}'`. Si un
agente cae, su alquiler de tarea caduca a los 15 min sin latido y
`reclaim` la recupera. Con decenas de agentes, el coste es arrancar
Python por comando: usa el proceso residente (`serve --socket <ruta>` y
cliente `board.py --socket <ruta> --db <db> <comando>`) o `batch`.

Auditoría sobre la pizarra (bruto → canónico → veredicto → prioridad →
retest, detalle en `SKILL.md`):

```bash
$B publish auditor finding "Título del hallazgo" --meta \
  '{"location":"src/X.kt:42","scenario":"pasos que fallan",
    "evidence":"salida de la herramienta","fix":"arreglo",
    "check":"cómo se comprueba","bucket":"hacer-ya"}'
$B verdict <seq> --by verificador --status confirmed \
   --final-severity alta --reason "reproducido" --evidence "..."
$B snapshot --findings
```

Investigación profunda con protocolo pre-registrado (la pizarra bloquea
el cierre `success` en nivel profundo sin él) y campaña de distribución
con registro maestro de placements y canjes por ola (detalle en
`SKILL.md`):

```bash
$B init --objective "¿Conviene X?" --mode investigar --level profundo
$B publish lider protocol "protocolo" --meta \
  '{"question":"¿X mejora Y?","threshold":"mejora >=10% en 2 raíces",
    "decision":"si se cumple, adoptar; si no, quedarse"}'
$B snapshot --research

$B init --objective "Distribuir código de invitación" --mode campana
$B publish lider placement "directorio" --meta \
  '{"url":"https://ejemplo.org/p/1","channel":"directorio",
    "disclosure":"Si usas mi código, ambos recibimos crédito.",
    "status":"published","wave":1,"tier":1,"expires":"2027-01-31"}'
$B publish lider redemption "canjes ola 1" --meta '{"delta":3,"wave":1}'
$B snapshot --campaign   # placements, warnings, caducados, canjes/ola
$B next-actions          # placement-warning = parada dura de ese canal
```

## Reglas que hacen que funcione

1. Equipo solo si hay al menos dos frentes independientes; lo secuencial
   acoplado lo hace un agente solo.
2. Paralelizar la lectura; escribir solo en zonas disjuntas con contrato.
3. Ante ambigüedad, nivel estándar, nunca exprés; el mal-enrutado se
   registra con su evidencia.
4. Publicar cada descubrimiento al momento; confirmar cada aviso
   importante.
5. Verificación automática antes que revisión con IA; el revisor
   independiente juzga lo que las máquinas no pueden, y nadie se
   autoverifica.
6. Integrar en serie con puerta de tests sobre el árbol fusionado y su
   SHA registrado.
7. Cierre con métricas y comparación honesta contra trabajar solo.
8. En campaña: disclosure junto al código y registro maestro siempre;
   primer warning para ese canal; nada de autorreferido, cuentas falsas,
   spam ni DM frío; se miden canjes por ola, no enlaces.
9. En investigación: protocolo pre-registrado en profundo, citas solo
   recuperadas y verificadas en existencia y soporte, y se cuentan
   raíces de independencia, no enlaces.

## Estado (honesto)

Probado en trabajo real de programación (arreglos e issues en paralelo
con pizarra única, auditorías con verificadores independientes que
cazaron errores antes de integrar; un frente en rojo no detuvo a los
demás) y las lecciones se incorporan al protocolo. El núcleo
(`board.py`) tiene tests y CI; el protocolo (`SKILL.md`) es un documento
vivo, no una especificación cerrada.

Limitaciones conocidas: con subagentes normales no hay telepatía dentro
del pensamiento de cada agente — la sincronización es publicación
inmediata, entrega a los afectados y confirmación en su siguiente paso
(o interrupción si es crítico). La pizarra es SQLite en una máquina;
agentes en varias máquinas necesitarían otra capa. Las métricas solo
existen si el líder registra modo, coste y cierre: la herramienta lo
permite, la disciplina la pone quien la usa. Los revisores externos
(Gemini/GLM) son opcionales, con cuotas gratuitas que degradan, y nunca
deben ver código privado. No está publicado en PyPI: se usa desde el
repo, tal cual.

## Licencia

[MIT](LICENSE).
