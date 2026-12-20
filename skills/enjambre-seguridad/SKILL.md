---
name: enjambre-seguridad
description: Extracto de Enjambre para agentes de seguridad/auditoría: modo seguridad, pipeline de hallazgos, pizarra, brief, perfiles/permisos y puertas de cierre. La skill completa vive en la raíz del repo equipo-programacion; este extracto es lo que carga un agente de perfil para no gastar ~14.800 tokens.
---

# Enjambre — extracto seguridad/auditar

Principio: agente solo fuerte por defecto; equipo solo en frentes
independientes. Agentes = los que hagan falta según frentes reales tras
explorar, nunca número fijo; reportar cuántos por fase y por qué.
Herramienta: `scripts/board.py` (SQLite, stdlib). `B` =
`python3 <skill>/scripts/board.py --db <trabajo>/board.db`.
Crear: `B init --objective ... --mode seguridad|auditar --level profundo`.
Cerrar: `B close --outcome success|failed|dissolved|abandoned --reason ...`
con `--report-resultado/--report-evidencia/--report-pendiente` y coste
(`--input-tokens/--output-tokens` o `--cost-unknown-reason`, nunca ambos,
cero no es conocido). Sin informe no hay success: `--agent <coordinador>`; `final-report` solo líder vigente no rechazado (`B report`); ack puerta cierre. Sin responder: leer pizarra; sin informe/cierre=NO terminado.
Tras close no se muta; run nuevo solo `init --force-new`.

## Modo seguridad (buscar fallos / divulgación)

Nivel profundo por defecto; expres rechazado en código. Sin autorización
clara no se empieza; fuera de alcance se reporta, no se persigue.
Laboratorio local propio; nada de sistemas ajenos sin programa/permiso.

1. **Alcance antes de tocar nada** (puerta en código): evento
   `security-scope` con `target, version, authorization, lab,
   out_of_scope, disclosure_contact, stop_rules`, antes del primer
   finding. Sin él: finding rechazado, `next-actions`=
   `seguridad-sin-alcance`, cierre bloquea.
2. **Auditoría por frentes** (superficie privilegiada primero: setuid,
   demonios root, parsers de entrada no confiable, fronteras). Cada
   candidato = `finding` falsable (location/scenario/evidence/fix/check),
   nadie se autoverifica.
3. **Laboratorio**: versión exacta fijada, entorno desechable, sin red
   salvo necesidad escrita. Fuzzing/SAST = capas, no veredicto.
4. **PoC segura independiente** (puerta): evento `poc` enlazado al finding
   con `command, environment, impact, result=reproduced, safe_poc=true`
   (prueba acotada, sin daño ni exfiltración real),
   reproducida por **otro agente** distinto del autor. Confirmado sin PoC
   independiente = sin cierre. Regla de Alain: sin prueba real no se divulga.
5. **Variantes**: tras confirmar, buscar la clase entera antes de divulgar.
6. **Divulgación** (puerta): evento `disclosure` con `channel, status`
   en draft|sent|acknowledged|cve-assigned|published|no-finding;
   `cve-assigned` exige `cve` formato CVE-AAAA-NNNN; `embargo_until` ISO.
   Cierre success exige alcance + verdicts + PoC independiente por
   confirmado + disclosure sent o posterior que cubra cada confirmado
   tras su PoC (`--reply-to <finding>` o `meta.findings:[seq...]`).
   Sin hallazgo: `no-finding` con `meta.coverage`. Nunca enviar sin el
   sí explícito del usuario; borrador siempre primero.
7. **Informe**: alcance, cobertura y no-cubierto, hallazgo
   condición-criterio-causa-efecto-recomendación, PoC, contacto, fechas.
   `snapshot --security` y `report.security` son la fuente de verdad.

Severidad por impacto demostrado con prerrequisitos reales.

## Pipeline auditar (bruto → canónico → veredicto → prioridad → retest)

- **Inventario determinista**: syft, OSV (KEV/EPSS+alcance), endoflife 180d, outdated, Semgrep/CodeQL, Gitleaks, Trivy/SHA, axe/Lighthouse, cobertura/mutación, SPDX.

- **Bruto**: `publish <autor> finding "<título>" --meta
  '{"location":"ruta:línea","scenario":"...","evidence":"...",
  "fix":"...","check":"..."}'` (nace proposed).
- **Canónico**: deduplicar por causa raíz; duplicados se retiran con
  `reject --reason "duplicado de #<seq>"`; meta `impact/risk/exposure/effort`, `bucket`.
- **Veredicto**: verificador independiente (nunca el autor, la pizarra lo
  bloquea): `B verdict <seq> --by <verificador> --status
  confirmed|uncertain|rejected --final-severity critica|alta|media|baja
  --reason "..." --evidence "..."`. Solo confirmed al informe principal;
  uncertain aparte con qué lo resolvería. Sin reproducción ejecutada,
  máximo incierto. Tres puertas: alcanzabilidad, explotabilidad con
  prerrequisitos reales, impacto calibrado.
- **Prioridad**: impacto×riesgo×exposición/esfuerzo → bucket
  hacer-ya/planificar/vigilar/no-hacer; `snapshot --findings` ordena
  por bucket+puntuación, paso y dueño.
- **Retest**: tras arreglo, repetir el `check` y publicar enlazado.
- **Búsqueda negativa**: «sin hallazgos» solo con herramienta, consulta
  exacta, alcance, resultado cero y límites registrados.
- **Estricta** (profundo/defecto seguridad): alcance/criterio antes de
  leer (commit, dentro/fuera, ASVS/MASVS/CWE, cobertura; defecto en
  muestra=clase entera). Threat model: activos, fronteras,
  STRIDE/frontera, matriz authz endpoint×requerida×aplicada. Taint
  source→sanitizer→sink archivo:línea completo (para ESE sink, 2º
  orden) o no es inyección. Puntos ciegos: lógica negocio
  (saltar/repetir/reordenar, cliente), authz tenants (2 cuentas/rol,
  IDOR CRUD/export), TOCTOU/idempotencia,
  fail-open/parciales, migraciones viejo/nuevo, secretos historial
  (revocar>limpiar), deps transitivas/install scripts, config
  efectiva/permisos, terceros, backups. Disposición
  VP/FP/riesgo-aceptado-caducidad/no-aplica; desestimar=camino roto
  probado; sin repro máx incierto; variantes tras confirmado.
  Precisión confirmados/descartados (>80%=prompt/dimensión mal);
  no-cubierto declarado; recall ~50%, no certifica ausencia.

## Pizarra: comandos

| Comando | Cuándo |
|---|---|
| `init --mode --level [--force-new]` / `close --outcome` | enrutado y cierre |
| `agent/task/claim/task-status` | montar y repartir |
| `publish finding --meta {...}` / `verdict` | pipeline auditoría |
| `verdict`/`reject`/`answer` | verdict solo finding/claim, confirmed=`--evidence`, nunca autor; reject solo retirables (resto supersedes); answer nunca auto/rechazada |
| `publish security-scope/poc/disclosure --meta {...}` | modo seguridad |
| `publish` (`--namespace`, `--supersedes`) | hechos, decisiones |
| `inbox [--digest]` / `ack` / `ack-all` / `wait` | buzón; ack solo important/critical |
| `context [--delta] [--namespace]` | paquete mínimo por referencias |
| `reserve/release` | dueño único por zona |
| `heartbeat` / `reclaim` / `next-actions` | alquiler, caídos, acciones |
| `snapshot` / `watch` / `report` / `cost` | estado y métricas |
| `serve --socket` / `--socket` / `batch` | muchos agentes |
| `scripts/board_mcp.py` | MCP stdio, paridad casi completa |

Hechos, no pensamientos; severidad disciplinada (critical interrumpe,
important cambia ajeno, resto info). Un archivo, un dueño.
`done` auditar/seguridad: sin sha, evidencia/evento.
Integración serial con puerta sobre árbol fusionado exacto (SHA en
`test-result`). Contexto por agente: brief + `B context`, rutas:líneas,
nunca volcados. Retorno 1.000–2.000 tokens salvo brief contrario.

## Brief (plantilla, rellenar entera; vacío = «ninguno»)

```text
OBJETIVO: <entregable comprobable>
MODO/NIVEL: <modo>/<nivel> porque <señal>; reclasificar si <disparador>
CONTEXTO: <rutas:líneas, commits; nunca volcados>
DENTRO: <alcance>   FUERA: <no-objetivos>
CONTRATO: entrada <...> -> salida <formato y tope>
RESTRICCIONES: <zona, no tocar X, privacidad, presupuesto>
EVIDENCIA EXIGIDA: <test/comando/fuente>
PUBLICAR: al descubrir lo que afecte a otros
BUZÓN: `inbox <tu-nombre>` al empezar y antes de entregar, ack de
  important/critical (no-afecta|ajusto|bloqueado); sin ack cierre bloquea
PARADA/ESCALADO: <cuándo parar y a quién>
SUPUESTOS: <cada supuesto y cómo se invalida>
```

## Perfil y skills por agente

Plan del lanzador: agente puede llevar `perfil` y/o `skills`. Biblioteca
en el repo: `manifiesto.json` (v2) + `perfiles/` + snapshot `skills/`.
Manifiesto declara permisos por perfil (`fs` solo-lectura/lab/escritura,
`write` rutas escribibles, `exec`, `red`, `board`); el plan estrecha con
`permisos`, nunca amplía. `validate` rechaza perfil/skill inexistente,
tarea write fuera de `permisos.write`, role que sobrescribe el perfil,
review sin reviews o revisor=autor. En seguridad, agente sin perfil se
rechaza salvo `sin_perfil_motivo` registrado. `launch` persiste
perfil/permisos y publica registro con hashes; el brief inyecta perfil,
skills, método, restricciones y permisos. Límite honesto: validate no
impide escritura de un agente con shell y mismo uid; eso exige frontera
del sistema operativo. Una skill en la biblioteca no mejora a nadie si
su brief no se la mete.

Nunca asumir credenciales/permisos/alcance/datos personales/público.
Gemini/`--public`: solo público/autorizado (`gh`, privado bloquea);
nunca credenciales/datos/privado.
