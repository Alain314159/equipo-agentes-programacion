---
name: bug-report
description: "Reporte de bug estructurado desde descripción, o analizar código buscando bugs. Reproducción, severidad."
argument-hint: "[description] | analyze [path] | verify [BUG-ID] | close [BUG-ID]"
---

# Bug report

> Snapshot: solo este archivo vendorizado; `hooks/`, `.claude/docs/`, `/bug-triage`, `/hotfix` son del origen, no están aquí. Ruta `production/qa/bugs/` y categorías de juego: defaults suyos, confirmar los del proyecto actual. Solo borradores; causa en motor/plugin/vendor: borrador en Notes y parar, nunca issue/PR en su repo.

Automatización: `modes.automation` (`project.local.yaml`→`project.yaml`→`collaborative`); preguntas/escrituras según `.claude/docs/automation-modes.md` (collaborative pregunta, guided mayor, autonomous registra/sigue; `automation_always_ask` siempre).

## Modos
Sin keyword: descripción; `analyze [path]`; `verify [BUG-ID]`; `close [BUG-ID]`. Sin argumento: pedir descripción.
Descripción: qué/cuándo/reproducción/esperado + Grep/Glob relacionados. Analyze: null refs, off-by-one, races, edge cases, fugas, estados; un reporte/bug con disparador y arreglo.

## Plantilla
```markdown
# Bug Report
**Title**: [...] **ID**: BUG-[NNNN] **Status**: Open **Reported**: [fecha]
**Severity**: [S1-Critical/S2-High/S3-Medium/S4-Low]
**Priority**: [P1-Fix this sprint/P2-Fix soon/P3-Backlog/P4-Won't fix]
**Reporter**: [nombre dado o `—`; nunca email/ID sesión]
- **Category**: [Gameplay/UI/Audio/Visual/Performance/Crash/Network]
- **System**: [cuyo código cambia; otros en Related systems]
- **Frequency**: [Always/Often >50%/Sometimes 10-50%/Rare <10%] **Regression**: [Yes/No/Unknown]
- **Build**: [versión/commit] **Platform**: [...] **Scene/Level**: [...] **Game State**: [...]
**Preconditions**: [...]
1. [paso exacto] 2. [...] 3. [...]
**Expected**: [...] **Actual**: [...]
- **Likely affected files**: [...] **Related systems**: [...] **Possible root cause**: [...]
- **Evidence** (logs/visual): [...] **Related Issues**: [...] **Notes**: [...]
```
Encabezados: `## Summary/Classification/Environment/Reproduction Steps` (`**Expected Result**`/`**Actual Result**`)`/Technical Context/Evidence/Related Issues/Notes`.
S/P las parsea `/bug-triage` (`P4`=riesgo aceptado); cambiarlas exige tocar esa skill.

## Guardar
ID: Glob `BUG-*.md`, máximo+1 a 4 dígitos (`BUG-0001` si ninguno); varios=consecutivos. Pedir permiso nombrando archivo(s) («May I write this to `production/qa/bugs/BUG-[NNNN].md`?»): sí→escribir creando el directorio si falta, **COMPLETE**; no→**BLOCKED**.

## Verify
Localizar por número (Glob `BUG-*.md`, cualquier padding/slug); ninguno→«No bug [BUG-ID]…» **BLOCKED**.
1. Grep/Glob: ¿sigue la ruta causa raíz como descrita? Anotar cambio (solo eso nunca es pass).
2. Test relacionado (`tests/`, `Assets/Tests/`, `Source/<Module>/Private/Tests/`) con `commands.test` de `project.yaml` acotado; nunca runner de memoria (gdUnit4 cuelga sin `--remote-debug tcp://127.0.0.1:0`). Sin clave: no corrió, nombrarla.
3. Grep de nuevas apariciones del patrón causante (regresión).
4. Sin test o Visual/UI: preguntar si jugó la reproducción en build con arreglo y cuál: `[No longer occurs]`/`[Still occurs]`/`[Not played yet]`. Subagente sin AskUserQuestion: pregunta+opciones, sin veredicto.
**VERIFIED FIXED**→Status `Verified Fixed` (test pasó y/o confirmación en build nombrada), **STILL PRESENT**→Status `Still Present` (→Open, `/hotfix`), **CANNOT VERIFY**→Status `Cannot Verify` (no jugado: nombrar qué falta). Permiso: «May I update `production/qa/bugs/[bug file]` to set Status: Verified Fixed / Still Present / Cannot Verify?»; con Status, línea `**Verified by**: [test file(s)] — ran and passed` o `**Verified by**: [user], manual, build [X]`.

## Close
Solo con `Verified Fixed`; si no, parar exacto: «Bug [ID] must be Verified Fixed before it can be closed. Run `/bug-report verify [BUG-ID]` first.» Mostrar registro, pedir permiso, sin sí no se escribe:
```markdown
## Closure Record
**Closed**: [fecha] **Resolution**: Fixed — [qué cambió]
**Fix commit / PR**: [...] **Verified by**: [línea de verify]
**Closed by**: [usuario] **Regression test**: [path o "Manual verification"]
**Status**: Closed
```
`**Status**: Closed` también arriba; si está en `bug-triage-*.md` abierto, avisar refrescar. Nunca cerrar sin verificar. S1/S2: `/hotfix`; arreglo confirmado: verify→close.
