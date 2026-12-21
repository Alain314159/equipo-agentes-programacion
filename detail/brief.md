<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Brief, ambiguedad y busqueda negativa

Brief con plantilla fija y orden canonico (estable primero, volatil al
final, para cache). Rellenar entera; campo vacio = "ninguno", no omitir:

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

`launch` acuna un token por agente: solo su sha256 entra en la
pizarra y el token viaja solo en el brief 0600 de ese agente
(`ENJAMBRE_AGENT_TOKEN`); el coordinador nace lider en la pizarra
aunque su perfil/rol sea no-lider. Detalle en `detail/pizarra.md`.

**Perfil y skills por agente (opcional, aditivo).** Un agente puede
llevar `perfil` y/o `skills` extra (nombre logico o ruta contenida en
las raices de skills). Biblioteca **dentro del repo**: `manifiesto.json`
(v2) + `perfiles/`, relativa al script; `perfiles_dir` es solo override.
Perfiles de seguridad: superficie privilegiada, codigo C, historial CVE,
fuzzing, verificador, PoC, divulgacion, coordinador. El manifiesto v2
declara permisos por perfil (`fs` solo-lectura/lab/escritura, `write`,
`exec`, `red`, `board`); el plan los estrecha con `permisos`, nunca los
amplia. `validate` rechaza perfil/archivo/skill inexistente, escritura
fuera de `permisos.write` (matriz abajo), `role` que sobrescribe el
perfil y `review` sin `reviews`, con revisor = autor o sin `depends`
transitivo hasta la revisada. En seguridad, sin perfil se rechaza salvo
`sin_perfil_motivo` explicito registrado; ese agente sin `permisos`
recibe **solo-lectura por defecto** (`fs: solo-lectura`, `write: []`,
`exec: no`, `red: false`, `board: publish`) con aviso: declarar
`permisos` es la via para escribir (igual perfil v1 sin permisos en
seguridad; fuera, v1 conserva lo legado con aviso; v2 sin `permisos`
es error de esquema siempre).

**Matriz kind -> capacidades** (la aplica `validate` a todo kind con
`files`, contra los permisos efectivos; sin permisos —legado fuera de
seguridad— no hay puerta). Escriben en su zona, que debe caber en
`permisos.write`: `write`, `docs`, `integration`, `deploy`,
`campaign`, `phase0`. Leen su zona y no escriben en ella: `read`,
`audit`, `review`, `scope`, `research`, `test`. Exigen
`permisos.exec` minimo: `test` e `integration` >= `lab`, `deploy` =
`si`. Exigen `permisos.red: true`: `deploy`, `campaign`.
`permisos.board: lectura` con tareas es error (el brief manda
claim/publish/done). Coherencia fs/write: `solo-lectura` y `lab` solo
escriben en `lab/**` e `informe/**`. Alias: `fix|edit|implement|
implementation|code` = `write`, `verify` = `review`; ausente = `write`.
**Skills por tarea:** `tareas:{tipo:[skills]}` +
`tipo` en la tarea = base + solo ese tipo; tipo ajeno: error.
`launch` persiste agent/kind/reviews/perfil/permisos y publica el
registro (sha256 de perfil/manifiesto/skills); el brief inyecta
perfil, skills, metodo, restricciones y permisos. Sin
`perfil`/`skills`, como antes (fuera de seguridad). **Limite honesto**:
validate+registro no impide escribir con shell y mismo uid;
prevenirlo exige frontera OS. Esa frontera existe donde haya bubblewrap:
`python3 scripts/enjambre.py exec --raiz "$PWD" -- <comando>` (o
`enjambre.comando_solo_lectura(argv, escribibles=[...],
raiz_permitida=...)` en `scripts/enjambre.py`) devuelve el comando
envuelto con lectura acotada (solo `/usr`, ficheros declarados de
`/etc`, `/dev`+`/proc` minimos, `/tmp` privado, zona en
solo-lectura y escribibles por allowlist de raiz, lectura por
ancestro rechazada; el home no existe dentro), `/tmp` acotado y
rlimits de fichero/memoria (lab sin cuota total: residual),
entorno limpio, `--new-session` y
`--die-with-parent`, sin red: si `--unshare-net` no funciona en
esa maquina falla cerrado, salvo `--permitir-red-sin-aislar`
declarado con aviso; nunca se simula un aislamiento que no
existe). Opciones de `exec` (antes del `--`; relativas contra
`--raiz`): `--escribible <dir>` repetible (defecto: crea `lab/` e
`informe/`; debe caer dentro de `--raiz`, fuera/raiz entera/symlink
se rechaza), `--lectura <dir>` repetible (extra en solo-lectura; la
raiz ya va), `--red`, `--env K=V` y `--heredar-env <nombre>`
repetibles (entorno limpio con allowlist; secreto no se hereda).
Residuales: socket dentro de la zona/lectura declarada alcanzable
y la zona legible incluye su `.git`. El brief lo anuncia a
agentes `solo-lectura`/`lab` cuando `bwrap` existe. Sin bubblewrap,
`comando_solo_lectura` falla claro: se declara, no se simula. Y solo
protege procesos envueltos asi; shell sin envolver sigue escribiendo.

Ambiguedad: **preguntar** (una pregunta, opciones y recomendacion)
si cambia el entregable y es preferencia, o es irreversible /
produccion / datos / seguridad / dinero. **Asumir y seguir** si es
reversible, hay convencion del repo o el error cuesta un reintento.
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

**Esquema del plan** (`scripts/enjambre.py validate|launch <plan.json>`;
claves desconocidas se rechazan —un typo no desactiva una puerta—;
fuente canonica, el README solo la resume):

Plan (objeto JSON):
- `objective` obligatorio: texto de una linea, <=4096, sin controles
  ni separadores Unicode de linea/parrafo.
- `agents` y `tasks`: listas no vacias (abajo).
- `mode`: `arreglar|crear|auditar|refactorizar|optimizar|investigar|desplegar|seguridad|datos|campana`
  (defecto `crear` si falta; declararlo siempre). `level`:
  `expres|estandar|profundo` (defecto `estandar`; `expres` con >1
  agente o >1 tarea se rechaza —va solo— y seguridad nunca es expres).
- `acceptance` opcional: una linea, <=4096. `coordinator` opcional:
  nombre de un agente del plan (defecto: el primer agente; es quien
  cierra y firma el informe).
- `presupuesto_bytes` opcional: entero positivo, bytes de arranque
  por agente (brief+skills+SKILL/detail; tokens ~bytes/4). Si viene
  en el plan es puerta en `validate` y en `launch`; sin el, el
  defecto 81920 solo avisa en brief/registro.
- `limites` opcional, topes mismo bloque: legado Capy2
  todo-o-nada `{max_agentes, max_coste_usd, max_tiempo_s}` si
  viene alguna clave suya (estimaciones por tarea obligatorias),
  y/o contables F1 `{max_agentes_intento, max_concurrencia,
  max_rondas, max_minutos_pared_*, max_bytes_arranque_*}`
  enteros >0 (solo-contable
  sin USD ficticio; `presupuesto_bytes` = bytes/agente, si
  vienen los dos coinciden). Sin contables, defecto seguro
  por nivel activo en pizarra al launch, impuesto en la
  reserva atomica de claim; ampliar solo con approval
  `limites:<campo>:<valor>` registrada.
- `perfiles_dir` / `skills_dir` opcionales: override de la biblioteca
  (ver arriba; relativos resuelven contra el directorio del plan).

Agente: `name` obligatorio (seguro, <=64, unico). Opcionales: `role`
(una linea; con `perfil` debe coincidir o se omite, el perfil manda),
`perfil`, `skills`, `permisos` (estrecha los del perfil, nunca
amplia; sin perfil en seguridad, es la via para escribir, arriba) y
`sin_perfil_motivo` (una linea, <=200; obligatorio en seguridad sin
perfil).

Tarea: obligatorios `id` (seguro, <=64, unico), `agent` (del plan) y
los cinco textos de una linea (<=8192) `dentro`, `fuera`, `contrato`,
`evidencia`, `parada`. Opcionales: `mode` (subfrente de otro modo: su detail entra en la
lectura obligatoria del agente, union con el del plan; alias
`datos/ML` = `datos` en plan y tarea), `kind` (matriz arriba; defecto
`write`), `title` (una linea, <=4096), `files` (lista de rutas
relativas a la zona, <=64; `write` exige zona), `depends` (lista de
ids existentes, sin ciclos ni auto-dependencia; zonas de escritura
solapadas exigen dependencia entre las tareas), `tipo` (slug, arriba), `reviews` (exigido en
`kind: review`: id de la tarea revisada, revisor != autor y `depends`
transitivo hasta ella) y `meta` (objeto JSON, <=60000 bytes; p. ej.
`{"phase0": true}` en crear, `{"zone": "..."}` en refactorizar).
Exigencias por modo en `validate`: crear pide tarea `kind: phase0`
(o `meta.phase0`); seguridad pide tareas `kind: scope` y
`kind: review`. `launch` ademas toma un lock `<db>.launch-lock`
(O_EXCL) durante todo el lanzamiento y nunca sobrescribe briefs ni
db existentes: si un launch muere con `kill -9` y deja el lock
huerfano, hay que borrarlo a mano tras comprobar que no hay otro
launch vivo. `launch` deja backup automatico
  `<db>.bak-auto-launch-<ts>-<hex>` (rotacion: 3 ultimos
  `.bak-auto-*` de esa db; fallo declarado en `backup_error`, no
  deshace el launch).
