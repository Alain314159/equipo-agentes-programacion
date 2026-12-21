# Enjambre — equipo de agentes de programación por modos

Sistema para que varios agentes de IA programen como un equipo sin perder
contexto: un núcleo común (pizarra de hechos con publicación
inmediata, memoria de proyecto, verificación automática, métricas) y
modos según el tipo de trabajo — arreglar, crear, auditar, refactorizar,
optimizar, investigar, desplegar, seguridad (buscar fallos, CVE,
divulgación responsable), datos/ML y campaña (distribución/referidos)
— con nivel de ceremonia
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

- `SKILL.md` + `detail/` — el protocolo completo con carga
  progresiva: `SKILL.md` es el núcleo corto (función de decisión de
  enrutado: señales, sondas baratas, default estándar ante ambigüedad,
  reclasificación registrada; núcleo común y reglas duras) y tras
  enrutar se lee solo el detail del modo (`detail/modo-<modo>.md`,
  con sus estados y salidas) más, si aplican, `detail/brief.md`,
  `detail/pizarra.md` y `detail/verificacion.md`. No hace falta
  cargar los demás modos.
- `scripts/board.py` — la pizarra: SQLite (WAL), solo biblioteca
  estándar de Python. Modo/nivel y cierre registrados, tareas con
  dependencias y alquiler con caducidad (`heartbeat`/`reclaim`),
  suscripciones por tema/archivo, eventos tipados y validados
  (`finding`, `claim`, `source`, `hypothesis`, `measurement`,
  `mode-change`, `placement`, `redemption`, `protocol`, `phase0`,
  `parity-result`, `delivery`, `approval` estructurada —scope
  `deploy:<artefacto>` y similares, nunca prosa—, `incident`…),
  puertas de cierre por modo (el evento exacto que exige cada
  `close success` está en `detail/modo-<modo>.md`), veredicto
  independiente entre agentes que usan la CLI (`verdict`), decisiones con
  compare-and-set
  (`publish --expect-version`), namespaces por problema, buzón con
  resumen (`inbox --digest`), contexto por diferencia
  (`context --delta`), controlador determinista (`next-actions`),
  reservas de zona, memoria de proyecto, espera bloqueante (`wait`),
  vigilante (`watch`), métricas y coste idempotente (`report`, `cost`
  registra un incremento con `--idempotency-key`; `close` declara el
  total), copia/restauración/integridad (`backup`, `restore --yes`,
  `integrity`) y proceso residente para muchos agentes
  (`serve --socket`, `batch`). **Identidad: token por agente
  (residual mismo uid)**: el nombre de agente es una etiqueta, no una
  credencial; la credencial es el token por agente que `launch`
  acuña, del que la pizarra guarda solo su sha256 y que viaja solo
  en el brief 0600 de ese agente (el coordinador del plan nace
  líder en la pizarra aunque su perfil/rol sea no-líder). Si el
  agente tiene hash, actuar como él exige `--agent-token <token>` o
  `ENJAMBRE_AGENT_TOKEN`; legado sin hash sigue igual. A mano se
  acuña con `agent <nombre> --role <rol> --mint-token` (o
  `--token-hash <sha256 hex>`), y la rotación es solo del líder:
  `ENJAMBRE_BY_TOKEN=<token-lider> agent <nombre> --role <rol>
  --rotate-token --by <lider>` (sin esa credencial en el entorno,
  si el líder tiene hash, falla; un coordinador no-líder no rota ni ingiere usage).
  En pizarra con tokens, `backup`/`restore` e `init --force-new`
  (run activo o cerrado) exigen líder autenticado, `remember`
  exige autor autenticado y ningún campo de escritura acepta
  secretos ni el token/lease de un agente. Residual: con shell y el mismo uid se pueden leer briefs ajenos o
  la db; es integridad de proceso frente a agentes que usan la CLI,
  no frontera del sistema operativo (detalle en
  `detail/pizarra.md`). F0 (instrumentación): antes de spawnear
  cada agente, el coordinador registra la intención con
  `dispatch-intent <tarea> --agent <nombre> --by <líder>
  --brief-path <brief>|--brief-hash <sha256> --deliverable <ruta>
  --deadline <ISO> [--attempt N] [--zone <zona>]
  [--coordinator-epoch N]` — outbox + evento en una transacción,
  clave de idempotencia `run:task:attempt` (repetir no duplica;
  reusar la clave con otro payload es error), epoch de coordinador
  monótono (menor que el vigente = zombie rechazado), líder
  autenticado si hay tokens; no spawnea ni asigna owner (`claim`
  sella `tasks.assigned_at`). `important` sin destinatario ni zona
  (`--to`/`--topics`/`--files`, incluidos los heredados de la tarea
  viva) se degrada a `info` con aviso y sin deuda de ack;
  `critical` sin zona sigue broadcast. `agent --family` nace
  `muse` (todo Muse). `board.py parte` imprime el parte humano en
  ≤12 líneas con la fuente de cada cifra; el coste sin filas
  `usage` es «desconocido», nunca cero.
- `scripts/enjambre.py` — el lanzador: plan JSON validado
  (`validate`: zonas de escritura disjuntas o con dependencia, revisor
  distinto del autor con `depends` transitivo hasta la tarea revisada,
  ciclos, phase0 en crear, scope+review en seguridad) → pizarra
  montada y un brief por agente (`launch`) → comprobación de cierre
  (`verify`: sale 1 hasta que hay `close success` con informe y sin
  bloqueos). Cada agente del plan puede llevar `perfil` y/o `skills`:
  la biblioteca vive en el propio repo (`manifiesto.json` v2 +
  `perfiles/` en la raíz; `perfiles_dir` del plan es un override) y su
  texto, skills y permisos se inyectan en el brief; sin perfil, el
  brief es el de siempre (en seguridad, sin perfil se rechaza salvo
  `sin_perfil_motivo` explícito). Ejemplo ejecutable más abajo.
- `scripts/memoria.py` — memoria destilada con evidencia o silencio
  (JSONL + FTS5/BM25 local, inyeccion top-k <=1500 con umbral,
  supersede y degradacion por cambio de ficheros desde el commit).
- `scripts/repo_map.py`, `scripts/board_mcp.py` — mapa de repo y
  acceso MCP a la pizarra (paridad casi completa con el CLI;
  excluidos `serve`/`batch`/`watch`, que son daemon/streaming).
- `scripts/_escaner.py` — escáner de secretos/PII, fuente única:
  lo importan `pr_review.py`, `kit_ciego.py` y el `publish` de
  `board.py` (summary/detail/evidence/meta con secreto se rechazan
  sin imprimir el valor; sigue detectando claves de cualquier
  proveedor, incluidas las de Google/Gemini como secreto). La carpeta `scripts/` viaja junta; un
  script suelto sin su hermano `_escaner.py` no es un modo soportado.
  Residuales: mnemonic sin wordlist BIP39 embebida (forma + paradas;
  una lista de vocabulario de 12 palabras minúsculas sin paradas
  puede bloquear) y TOTP base32 pelado exige dígito y ≥8 caracteres
  distintos (sin dígitos y sin etiqueta puede pasar).
- `scripts/pr_review.py` — paquete determinista de revisión pre-PR
  (diff + unidad envolvente + llamadores + checklist) y un revisor
  externo gratuito opcional (GLM). Orden 2026-12-20: Gemini
  retirado, todo lo demás lo hace Muse; `--reviewers gemini` se
  rechaza antes de construir el paquete o llamar a ningún modelo.
  Solo debe ver código público (ver privacidad en
  `detail/verificacion.md`; `--public` es una atestación, no un
  interruptor, y la visibilidad de los remotos se verifica con
  `gh` antes de enviar: sin remoto GitHub o sin `gh` manda la
  atestación y la salida lo dice; privado bloquea siempre). El
  verde exige 2 revisores independientes y refutación
  independiente, así que con GLM solo nunca hay verde (exit 3
  degradado declarado): es red de hallazgos, y la segunda mirada
  la pone un agente Muse independiente, que puede consumir el
  mismo paquete con `--dry-run`.
- `scripts/kit_ciego.py` — kit de reproducción congelado
  (prueba+control, sha256, lista blanca sin notas del buscador)
  para que otro agente Muse ciego verifique un finding; la
  independencia es la ceguera + kit + control, no otra familia
  de modelos.
- `manifiesto.json`, `perfiles/`, `skills/` — biblioteca de perfiles
  de agente y skills snapshot versionadas en el repo (ver «Perfiles de
  agente en el plan» más abajo, con ejemplo ejecutable).
- `tests/` — tests de la pizarra y herramientas (solo biblioteca
  estándar, `unittest`).

## Uso rápido (máquina limpia)

Requisitos: **Python 3.10–3.13** (la matriz probada en CI; 3.14+ sin
probar), **git y bash**. Sin dependencias
que instalar: se usa desde el repo, tal cual (no hay paquete que
instalar; ver Estado). Los bloques de abajo son `bash` de verdad —el
patrón `B="python3 scripts/board.py ..."` seguido de `$B ...` se apoya
en el word-splitting de bash/sh y en zsh (shell por defecto en macOS)
falla—, así que ejecútalos con bash aunque tu shell interactiva sea
otra. Los ejemplos crean `work/` en la raíz: es desechable y está en
`.gitignore`, no se commitea. La suite entera no es una comprobación rápida: ~800 tests y
varios minutos (en la integración R3, ~467 s en la máquina de
trabajo; solo el smoke de docs tardó ~224 s en la re-auditoría R4).
Comprobación rápida antes de la suite entera:
`python3 -m unittest discover -s tests -p 'test_auditoria_docs.py'`
(el smoke que ejecuta estos bloques tal cual). Opciones de
`ci_local.py`: `--lint-only` (solo ruff), `--tests-only` (solo
suite, con timings), `--no-install` (no instalar ruff si falta:
falla el lint), `--shard i/n` y `--list-shard i/n` (reparto de la
suite por archivo, como CI), `--python-version X.Y` y
`--docs-python X.Y` (el smoke de docs corre solo en esa pata de la
matriz). Ruff va fijado (`ruff==0.17.8` en `ci_local.py`, sin hashes
y fuera de Dependabot —que solo cubre `github-actions`—: se
actualiza a mano subiendo la versión fijada).

```bash
git clone https://github.com/Alain314159/equipo-agentes-programacion.git enjambre
cd enjambre
python3 ci_local.py   # lint + suite igual que CI (ruff fijado en venv local si falta)
```

El bloque siguiente es ejecutable tal cual desde la raíz del repo y
termina en `close --outcome success` (exit 0). Fíjate en lo que la
pizarra exige a quien usa la CLI (token por agente e integridad de proceso,
ver identidad arriba): el `lease_token` que devuelve
`claim` para cerrar cada tarea, un `test-result` verificado ligado a
la tarea antes de su `done`, el `ack` de cada aviso importante, el
coste registrado (o `--cost-unknown-reason` en el cierre) y el
informe final (`--report-*` con `--agent`).

```bash
rm -rf work/demo && mkdir -p work/demo
B="python3 scripts/board.py --db work/demo/board.db"
campo() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
SHA=$(git rev-parse HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)
$B init --objective "Arreglar X" --mode arreglar --level estandar \
        --acceptance "tests en verde"
$B agent lider --role lead
$B agent explorador --role explorer --topics ui,db
$B agent implementador --role impl --topics ui
$B task explora --title "Localizar la causa" --files 'src/ui/*'
$B task implementa --title "Implementar" --depends explora
TOKEN=$($B claim explora explorador | campo lease_token)
SEQ=$($B publish explorador discovery "La causa está en X" \
   --severity important --confidence verified --topics ui \
   --evidence "src/ui/X.kt:42" | campo seq)
$B inbox implementador
$B ack implementador "$SEQ" ajusto
$B publish explorador test-result "causa reproducida" --task explora \
   --confidence verified \
   --meta "{\"command\":\"grep -n causa src/ui/X.kt\",\"exit_code\":0,\"sha\":\"$SHA\"}"
ENJAMBRE_LEASE_TOKEN="$TOKEN" $B task-status explora done \
   --evidence "causa localizada en src/ui/X.kt:42" --by explorador
TOKEN=$($B claim implementa implementador | campo lease_token)
$B publish implementador test-result "suite verde" --task implementa \
   --confidence verified \
   --meta "{\"command\":\"python3 -m unittest discover -s tests\",\"exit_code\":0,\"sha\":\"$SHA\"}"
$B cost implementa --agent implementador \
   --input-tokens 12000 --output-tokens 3000 --provider ejemplo \
   --idempotency-key implementa-final
ENJAMBRE_LEASE_TOKEN="$TOKEN" $B task-status implementa done \
   --evidence "tests en verde" --by implementador
$B next-actions
$B snapshot
$B report
$B close --outcome success --reason "arreglado y verificado" \
   --agent lider --report-resultado "X arreglado" \
   --report-evidencia "tests en verde (test-result publicado)" \
   --report-pendiente "ninguno"
```

Todas las rutas son relativas a la raíz del repo; la pizarra puede vivir
donde quieras (`--db <ruta>`), una por trabajo. Con varios problemas en
la misma pizarra, cada uno lleva su namespace
(`task`/`publish --namespace issue315`, `context --namespace issue315`).
Al reentrar, `context <agente> --delta` da solo lo nuevo. Un hallazgo
falso se retira con `reject <seq> --by <agente> --reason "..."`; una
pregunta se responde con `answer <seq> <agente> "..."`; un cambio de
modo lo registra solo el líder/coordinador, con un motivo real (un
placeholder se rechaza): `publish lider mode-change "arreglar ->
crear/estandar" --meta '{"from":"arreglar","to":"crear/estandar",
"reason":"el frente resulto ser capacidad nueva, no un bug"}'`. Si un
agente cae, su alquiler de tarea caduca a los 15 min sin latido y
`reclaim [--by <agente>]` recupera todas las tareas con alquiler
caducado; `reclaim --task <id>` recupera solo esa, sin tocar las
demás. El `cost` de arriba registra un incremento con clave de
idempotencia (repetir el mismo comando no cuenta dos veces; sin
clave, un duplicado exacto en 120 s tampoco, salvo `--force`),
mientras los tokens de `close` declaran el total del run. Con decenas
de agentes, el coste es arrancar
Python por comando: usa el proceso residente (`board.py --db <db> serve
--socket <ruta>` y cliente `board.py --socket <ruta> <comando>`, sin
`--db`: la db es la servida y el daemon lo rechaza) o `batch`.
La credencial viaja por petición (el cliente socket presenta la
exportada en su entorno); el entorno del proceso servidor no
autentica a quien se conecta.

Coste, cierre y puertas que no se ven en el demo: el agente no conoce
sus tokens y no los inventa —cierra su tarea con
`task-status done --cost-unknown-reason 'runtime no entrega usage'` si
hace falta— y el coordinador ingiere el usage real del runtime con
`ENJAMBRE_BY_TOKEN=<token-lider> python3 scripts/enjambre.py --db <db> --by <lider> ingest-usage uso.jsonl`
(ese es el orden real de argumentos; filas
`{agent,task,provider,model,input,output,session}`, idempotente por
`session`, `--by` debe ser líder). Autoría de `cost`: sobre tarea con
dueño exige `--agent <dueno>` (con su token si tiene hash), o ingesta
`--by <lider>`, o `ENJAMBRE_LEASE_TOKEN=<lease>` en el entorno
(credenciales nunca en argv; vale tras `done`); un
`cost` ajeno o sin `--agent` se rechaza, no se atribuye al dueño en
silencio. `report` expone `cost_coverage` (% de tareas done/agentes
con usage) y `next-actions` avisa `coste-cobertura-parcial` si falta;
residual declarado: sin usage de la fuente, coste desconocido
declarado y no se inventa un número (un coste histórico con
provider=gemini de un run viejo
se sigue leyendo en `report`: registro, no despacho). Cierre:
auditar sin findings no cierra vacuo, exige cobertura con
`close ... --report-coverage '<zonas revisadas>'` junto al informe
completo (o `meta.coverage` en final-report/disclosure no-finding;
check `cobertura_o_findings`);
el re-cierre es solo `close --force --reason '<motivo>' --agent
<lider>` (sin líder falla, también con el mismo outcome) y un
`close` no-success con trabajo vivo (tareas abiertas/failed o acks
pendientes) también exige `--agent <lider>` con `--reason`
(anónimo solo sin trabajo vivo). En cualquier modo bloquean además
`sin_tareas_abiertas` y las puertas por artefacto pendiente
(hypothesis/contract/integration/findings/questions/claims/
placements/incidents/approval-request/paridad/mediciones/seguridad;
lista de checks en `detail/pizarra.md`), y en nivel profundo
`integracion_profunda` aplica a arreglar, crear y refactorizar con
tareas done solapadas. Approval estructurada: el scope se canoniza
(` Deploy:app ` = `deploy:app`), `expires` admite máximo 730 días,
el `hash` declarado debe ser hex 7-64 no trivial en todo scope y se
conserva tal cual (la huella del objeto va en el sello de la
pizarra). Y en la tabla de comandos: `ack-all` sin
`--include-important` solo confirma info; liberar reservas de una
tarea viva (`release`) exige `ENJAMBRE_LEASE_TOKEN` vigente o `--by`
líder; `heartbeat` sin `--token` de claim con tarea viva devuelve
`ok:false` sin renovar nada. Run nuevo sobre uno activo:
`init --force-new --agent <lider> --reason '<motivo>'` con
`ENJAMBRE_AGENT_TOKEN` del líder en el entorno si la pizarra tiene
tokens (líder `planned` no vale; sobre run cerrado no se exige esa
firma) y **reactiva a todo agente `done`** del roster
(`agents_reactivated`; `planned` sigue `planned`): quien deba
seguir retirado se re-marca con
`agent-status <nombre> planned|active|done [--by <lider>]` (token
propio, o `--by` líder con `ENJAMBRE_BY_TOKEN`; `done` con tareas
vivas avisa). Zona: `reserve <agente> --files <rutas> [--task <id>]
[--ttl-min N]`; memoria: `remember '<texto>' [--by <agente>]
[--path <ruta>]`. Efectos secundarios de cierre/lanzamiento:
`close` deja backup automático
`<db>.bak-auto-close-<ts>-<hex>` y `launch`
`<db>.bak-auto-launch-<ts>-<hex>` (rotación: se conservan los 3
últimos `.bak-auto-*` de esa db), `close` añade una línea por
cierre (re-cierre incluido) a `runs.jsonl` junto a la db y
reconcilia el roster a `done` (`agents_reconciled_done`; con tareas
vivas quedan `active`, `agents_still_active`); si el backup o el
registro fallan se declaran (`backup_error`/`longitudinal_error`)
sin deshacer el cierre.

Auditoría sobre la pizarra (bruto → canónico → veredicto → prioridad →
retest, detalle en `detail/modo-auditar.md`). Auditor y verificador se registran
antes de publicar, y el `seq` del hallazgo es el que devuelve
`publish`, no un número a mano. Si el finding lleva dimensión, es
numérica: `meta.impact`/`risk`/`exposure`/`effort` 0-10
(`"impact":"media"` se rechaza) y `meta.bucket` en
`hacer-ya|planificar|vigilar|no-hacer`:

```bash
rm -rf work/auditoria && mkdir -p work/auditoria
B="python3 scripts/board.py --db work/auditoria/board.db"
campo() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
$B init --objective "Auditar X" --mode auditar --level estandar
$B agent auditor --role auditor
$B agent verificador --role verificador
SEQ=$($B publish auditor finding "Título del hallazgo" --meta \
  '{"location":"src/X.kt:42","scenario":"pasos que fallan",
    "evidence":"salida de la herramienta","fix":"arreglo",
    "check":"cómo se comprueba","bucket":"hacer-ya"}' | campo seq)
$B verdict "$SEQ" --by verificador --status confirmed \
   --final-severity alta --reason "reproducido" --evidence "salida reproducida"
$B snapshot --findings
```

Lanzador (`scripts/enjambre.py`): en vez de montar la pizarra a mano,
un plan JSON validado genera pizarra y briefs. Ejecutable tal cual;
`verify` sale 1 (y lo dice) hasta que el trabajo cierra en `success`:

```bash
rm -rf work/lanzador && mkdir -p work/lanzador
cat > work/lanzador/plan.json <<'JSON'
{"objective": "Arreglar X", "mode": "arreglar", "level": "estandar",
 "acceptance": "tests en verde",
 "agents": [{"name": "impl", "role": "impl"},
            {"name": "revisor", "role": "reviewer"}],
 "tasks": [
  {"id": "implementa", "agent": "impl", "files": ["src/ui/*"],
   "dentro": "src/ui", "fuera": "el resto del repo",
   "contrato": "la API de ui no cambia", "evidencia": "tests en verde",
   "parada": "si el fallo no se reproduce, parar y publicar"},
  {"id": "revisa", "agent": "revisor", "kind": "review",
   "reviews": "implementa", "depends": ["implementa"],
   "dentro": "diff de implementa", "fuera": "escribir código",
   "contrato": "veredicto independiente", "evidencia": "verdict en pizarra",
   "parada": "si no hay evidencia, verdict uncertain"}]}
JSON
python3 scripts/enjambre.py validate work/lanzador/plan.json
python3 scripts/enjambre.py launch work/lanzador/plan.json \
        --db work/lanzador/board.db --out work/lanzador/briefs
python3 scripts/enjambre.py verify --db work/lanzador/board.db \
  || echo "verify sale 1: aún no hay close success con informe"
```

Ejemplo ejecutable con `perfil` (la biblioteca viaja en el repo, así
que funciona en un clon limpio con `HOME` vacío): con perfil se omite
`role` —el perfil manda y un `role` que lo sobrescribe se rechaza— y
el nombre sale de `manifiesto.json` (perfiles disponibles:
`auditor-superficie-privilegiada`, `auditor-codigo-c`,
`auditor-historial-cve`, `fuzzing-laboratorio`,
`verificador-independiente`, `reproductor-poc`, `divulgacion-cve`,
`coordinador-deduplicador`):

```bash
rm -rf work/perfil && mkdir -p work/perfil
cat > work/perfil/plan.json <<'JSON'
{"objective": "Auditar X", "mode": "auditar", "level": "estandar",
 "acceptance": "hallazgos con verdict independiente",
 "agents": [{"name": "auditor", "perfil": "auditor-superficie-privilegiada"},
            {"name": "verificador", "perfil": "verificador-independiente"}],
 "tasks": [
  {"id": "audita", "agent": "auditor", "kind": "audit",
   "files": ["informe/**"],
   "dentro": "superficie privilegiada de X", "fuera": "escribir codigo",
   "contrato": "findings con location/scenario/evidence/fix/check",
   "evidencia": "repro o cadena de codigo por hallazgo",
   "parada": "sin alcance escrito, parar y publicar"},
  {"id": "verifica", "agent": "verificador", "kind": "review",
   "reviews": "audita", "depends": ["audita"],
   "dentro": "findings de audita", "fuera": "escribir codigo",
   "contrato": "verdict independiente por hallazgo",
   "evidencia": "reproduccion propia o refutacion con evidencia",
   "parada": "si no se puede reproducir, verdict uncertain"}]}
JSON
python3 scripts/enjambre.py validate work/perfil/plan.json
python3 scripts/enjambre.py launch work/perfil/plan.json \
        --db work/perfil/board.db --out work/perfil/briefs
grep -l "verificador-independiente" work/perfil/briefs/verificador.md
```

Esquema del plan (resumen; la fuente canónica es
`detail/brief.md`, «Esquema del plan»): objeto JSON con `objective`
obligatorio (una línea), `agents` y `tasks` no vacías, y opcionales
`mode` (defecto `crear`), `level` (defecto `estandar`), `acceptance`,
`coordinator` (un agente del plan; defecto el primero),
`presupuesto_bytes` (entero positivo: bytes de arranque por agente;
explícito es puerta en `validate` y `launch`, el defecto 81920 solo
avisa; es el mismo tope que `limites.max_bytes_arranque_agente`),
`limites` (topes duros: legado Capy2
`max_agentes`/`max_coste_usd`/`max_tiempo_s` todo-o-nada si viene, y/o
contables F1 `max_agentes_intento`/`max_concurrencia`/`max_rondas`/
`max_minutos_pared_agente`/`max_minutos_pared_run`/
`max_bytes_arranque_agente`/`max_bytes_arranque_total` impuestos en la
reserva atómica de la pizarra, con defecto seguro por nivel si faltan),
`perfiles_dir` y `skills_dir`. Cada agente: `name`
obligatorio y opcionales `role`, `perfil`, `skills`, `permisos`,
`sin_perfil_motivo`. Cada tarea: `id`, `agent` y los textos
`dentro`/`fuera`/`contrato`/`evidencia`/`parada` obligatorios, y
opcionales `kind` (defecto `write`; alias `fix|edit|implement|code` =
`write`, `verify` = `review`), `title`, `files`, `depends`, `reviews`
(exigido en `kind: review`) y `meta`. Claves desconocidas se rechazan.
Crear exige tarea `kind: phase0`; seguridad, tareas `kind: scope` y
`kind: review`; exprés con equipo se rechaza. `launch` toma el lock
`<db>.launch-lock` y nunca sobrescribe briefs/db: un lock huérfano
tras `kill -9` se borra a mano tras comprobar que no hay otro launch
vivo.

Perfiles de agente en el plan: cada agente puede llevar `perfil`
(nombre) y/o `skills` (nombres lógicos o rutas contenidas en las
raíces de skills). La biblioteca vive dentro del repo:
`manifiesto.json` (v2), `perfiles/` y `skills/` en la raíz, resueltos
relativos al script, así que un plan compartido con un perfil de la
biblioteca funciona en otra máquina sin definir nada (clon limpio,
`HOME` vacío): las skills referenciadas por el manifiesto viajan en el
repo como snapshot versionado en `skills/<nombre>/SKILL.md` (copia
congelada de la skill de origen; actualizarla es copiar de nuevo y
versionar el cambio; el snapshot es solo el `SKILL.md`, así que una
skill que referencia `references/`, `workflows/` o `scripts/` propios
necesita su instalación de origen para esos archivos — el brief lleva
el texto, no esos adjuntos), y `equipo-programacion` resuelve a la
`SKILL.md` de la raíz del repo, sin copiarse, salvo que una raíz
declarada traiga su propio `equipo-programacion/SKILL.md`, que manda
como override. Las raíces de resolución de un nombre lógico, en
orden, son: `skills_dir` del plan (texto o lista),
`ENJAMBRE_SKILLS_DIR` (rutas separadas por `:`), `skills/` del repo,
el padre del repo y `~/workspace/custom-skills`; declarar
`skills_dir`/`ENJAMBRE_SKILLS_DIR` es el override para usar otras
copias. Las raíces declaradas relativas —y `perfiles_dir` relativo—
se resuelven contra el directorio del archivo del plan, nunca contra
el CWD (por API con dict, contra la raíz del repo), y una raíz
declarada inexistente o que no sea directorio es error de
`validate`, sin caída silenciosa al snapshot del repo. Una skill por
ruta debe quedar contenida, tras resolver symlinks, en
`perfiles_dir` o en alguna raíz: ruta absoluta, traversal o symlink
que salga se rechaza aunque el archivo se llame `SKILL.md` (para usar
una copia externa se declara la raíz que la contiene).
`perfiles_dir` del plan es solo un override de la biblioteca, y esa
carpeta debe contener un `manifiesto.json` con la forma
`{"version": 2, "perfiles": {"<nombre>": {"archivo": "<ruta relativa>", "skills": ["<nombre>", ...], "permisos": {"fs": "solo-lectura|lab|escritura", "write": ["<ruta>", ...], "exec": "no|lab|si", "red": false, "board": "publish"}}}}`.
El manifiesto v2 exige `permisos` por perfil: sin permisos es error
de esquema, en cualquier modo (omitirlos no desactiva la puerta en
silencio). Una biblioteca v1 legada (sin `version` o `version: 1`)
sin permisos nunca pasa en silencio: en modo seguridad se aplica
solo-lectura por defecto (`write: []`, toda tarea `write` se rechaza)
y fuera de seguridad se conserva el comportamiento legado sin puerta
del manifiesto, en ambos casos con aviso en el brief y en el
registro de la pizarra. El texto, las skills y los permisos del
perfil se inyectan en el brief de ese agente; `validate` falla si el
perfil o alguna skill no existen, si una tarea `write` cae fuera de
`permisos.write`, o si el plan intenta ampliar los permisos del
perfil (solo puede estrecharlos). En modo seguridad, un agente sin
perfil se rechaza salvo `sin_perfil_motivo` explícito (una línea, sin
caracteres de control ni separadores Unicode de línea/párrafo
U+2028/U+2029/U+0085, máximo 200 caracteres; `objective` y el
`title` de tarea rechazan lo mismo),
que queda registrado, y ese agente sin perfil y sin `permisos`
declarados recibe solo-lectura por defecto (`write: []`, `exec: no`,
`red: false`) con aviso: declarar `permisos` en el agente es la vía
para que pueda escribir. La matriz kind→capacidades que aplica
`validate` contra los permisos efectivos: escriben en su zona (debe
caber en `permisos.write`) `write`/`docs`/`integration`/`deploy`/
`campaign`/`phase0`; leen sin escribir en su zona
`read`/`audit`/`review`/`scope`/`research`/`test`; exigen
`exec >= lab` `test` e `integration` y `exec = si` `deploy`; exigen
`red: true` `deploy` y `campaign`; `board: lectura` con tareas es
error; y `fs` `solo-lectura`/`lab` solo escriben en `lab/**` e
`informe/**`. `launch` persiste
agent/kind/reviews/perfil/permisos en la pizarra, con los hashes
sha256 de perfil, manifiesto y skills, y rechaza si un brief destino
ya existe en `--out` (nunca sobrescribe ni borra briefs de un run
anterior: `--out` nuevo por run, como la db). Límite honesto: esa
puerta es validate+registro; la pizarra no puede impedir una
escritura en el sistema de archivos de un agente con shell y el
mismo uid — prevenirla exige frontera del sistema operativo. Donde
exista bubblewrap, el repo trae esa frontera:
`python3 scripts/enjambre.py exec --raiz "$PWD" -- python3 -m unittest discover -s tests`
(o `enjambre.comando_solo_lectura(argv, escribibles=[...],
raiz_permitida=...)`) envuelve el comando con lectura acotada
(solo `/usr`, ficheros declarados de `/etc`, la zona en
solo-lectura y los escribibles declarados por allowlist de raíz;
el home no existe dentro), entorno limpio y `--new-session`
(sin red: si `--unshare-net` no funciona ahí falla cerrado salvo
`--permitir-red-sin-aislar` declarado con aviso; nunca se simula
un aislamiento que no existe). Opciones de `exec` (antes del `--`;
rutas relativas contra `--raiz`): `--escribible <dir>` repetible
(defecto: crea `lab/` e `informe/` en la raíz; **debe caer dentro
de `--raiz`** —allowlist: fuera, la raíz entera o symlink se
rechaza—), `--lectura <dir>` repetible (directorios extra en
solo-lectura; la raíz ya va en solo-lectura), `--red` (permite
red), `--env K=V` repetible y `--heredar-env <nombre>` repetible
(el entorno nace limpio con allowlist; nombres que parecen secreto
no se heredan). Residuales: un socket dentro de la zona/lectura
declarada sigue alcanzable y la zona legible incluye su `.git`.
Solo protege
los procesos lanzados envueltos; sin bubblewrap se declara, no se
simula. Sin `perfil` ni
`skills`, el brief es el genérico de siempre.

Investigación profunda con protocolo pre-registrado (completo y antes
de la primera question/claim/source; la pizarra bloquea el cierre
`success` en nivel profundo sin él) y campaña de distribución con
registro maestro de placements y canjes por ola (el cierre `success`
exige al menos un placement `published` real, no solo planificado;
detalle en `detail/modo-investigar.md` y `detail/modo-campana.md`),
cada una en su pizarra:

```bash
rm -rf work/investigar && mkdir -p work/investigar
B="python3 scripts/board.py --db work/investigar/board.db"
$B init --objective "¿Conviene X?" --mode investigar --level profundo
$B agent lider --role lead
$B publish lider protocol "protocolo" --meta \
  '{"question":"¿X mejora Y?","threshold":"mejora >=10% en 2 raíces",
    "decision":"si se cumple, adoptar; si no, quedarse",
    "queries":["X beneficios","X límites"],"inclusion":["fuentes primarias"],
    "exclusion":["blogs comerciales no verificados"],"cutoff":"2027-01-31",
    "stop_rule":"saturación de raíces independientes"}'
$B snapshot --research

rm -rf work/campana && mkdir -p work/campana
B="python3 scripts/board.py --db work/campana/board.db"
$B init --objective "Distribuir código de invitación" --mode campana
$B agent lider --role lead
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
(`board.py`) tiene tests y CI; el protocolo (`SKILL.md` + `detail/`) es un documento
vivo, no una especificación cerrada.

CI (`.github/workflows/test.yml`) corre en push a `main` y en cada
pull request, pero el repo no tiene branch protection ni rulesets en
GitHub: un run rojo no bloquea por sí solo un merge ni un push directo
a `main`. Activarlo es un ajuste de GitHub del dueño, no algo que el
repo pueda imponer desde dentro.

Limitaciones conocidas: con subagentes normales no hay telepatía dentro
del pensamiento de cada agente — la sincronización es publicación
inmediata, entrega a los afectados y confirmación en su siguiente paso
(o interrupción si es crítico). La pizarra es SQLite en una máquina;
agentes en varias máquinas necesitarían otra capa. Las métricas solo
existen si el líder registra modo, coste y cierre: la herramienta lo
permite, la disciplina la pone quien la usa. El revisor externo
(GLM) es opcional, con cuota gratuita que degrada, y nunca debe
ver código privado; Gemini está retirado (orden 2026-12-20,
todo Muse) y pedirlo se rechaza. No está publicado en PyPI ni es un paquete instalable: se usa desde
el repo, tal cual (`python3 scripts/board.py ...`). No hay
`pyproject.toml` a propósito, para que `pip install .` falle con
un error claro en vez de instalar un paquete vacío en silencio.

## Licencia

[MIT](LICENSE).
