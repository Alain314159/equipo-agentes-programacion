---
name: semgrep
description: Semgrep security scan: detect languages, select rulesets, explicit plan approval, run via scripts/run-scans.sh (scans.json), merge SARIF. Modes run-all / important-only. Pro cross-file taint if available. No-gate: /static-analysis:semgrep-scan.
allowed-tools: Bash Read Glob AskUserQuestion TaskCreate TaskList TaskUpdate
---
# Semgrep Security Scan
> Snapshot: solo este fichero; `references/`/`workflows/scan-workflow.md`/`scripts/run-scans.sh`/`scripts/merge_sarif.py` fuera del repo: resolver del original. Sin runner no escribir a mano sus comandos: reportar ausente.
## Principios
1. Siempre `--metrics=off` (`--config auto` también llama a casa).
2. **Puerta paso 3**: pedir escaneo ≠ aprobar plan; presentar rulesets/target/motor/modo y esperar sí explícito.
3. Terceros obligatorios si casa lenguaje: Trail of Bits, 0xdea, Decurity.
4. `run-scans.sh` genera comandos de la lista aprobada (`--metrics=off`/`--include`/`--exclude` del output/paralelo en código): ni a mano (perdería esas tres) ni tras su fallo (exit≠0 = nada OK: reportar, parar).
5. Comprobar Pro antes (taint cross-file; OSS no cruza ficheros; Pro `-j 1`).
6. Reportar no-corrido de `scans.json`: `failed`/`skipped`/`coveredNothing`; `partial`=corrió con algunas reglas sin compilar; `oversized`=ficheros >`--max-target-bytes`, ningún ruleset los abrió.
No: binarios; CI existente; reglas custom → `semgrep-rule-creator`.
## Salida/Pro/modos
Resuelto una vez al inicio paso 1, antes de crear ficheros (no «luego»):
```bash
if [ -n "$USER_SPECIFIED_DIR" ]; then OUTPUT_DIR="$USER_SPECIFIED_DIR"; else BASE="static_analysis_semgrep"; N=1; while [ -e "${BASE}_${N}" ]; do N=$((N+1)); done; OUTPUT_DIR="${BASE}_${N}"; fi
mkdir -p "$OUTPUT_DIR/raw" "$OUTPUT_DIR/results"
``` Dentro: `rulesets.json`, `scans.json`, `raw/<lang>-<ruleset>.{json,sarif}` (cross-language `all-*` una vez), `results/results.sarif`; limpiar `repos/` al final.
```bash
semgrep --version
if PRO_ERR=$(semgrep --pro --validate --metrics=off --config p/default 2>&1); then echo "Pro available";
else echo "OSS only"; echo "  reason: $(printf '%s' "$PRO_ERR" | tail -n 3)"; fi
```
**Run all**: todo. **Important only**: `--severity WARNING --severity ERROR` + post-filtro JSON `category=security`, `confidence/impact∈{MEDIUM,HIGH}` (`references/scan-modes.md`; rulesets: `references/rulesets.md`).
## Flujo (5 tareas blockedBy; paso 3 completo solo tras sí real)
1. Salida, lenguajes+conteos con Glob (no Bash), Pro. 2. Modo elegido por el usuario+rulesets con terceros. 3. Plan exacto, aprobación (AskUserQuestion), `rulesets.json` intacto al runner. 4. `run-scans.sh`: clona terceros en `repos/`, comando/ruleset (lenguaje `--include=*.py`; cross `p/security-audit`/`p/secrets`/terceros sin filtro), lotes `--jobs`, exit/proceso, `scans.json`; sin subagentes. 5. Post-filtro, fusión, informe severidad/categoría + no-corrido, borrar `repos/`.
```bash
uv run --no-project {baseDir}/scripts/merge_sarif.py "$OUTPUT_DIR/raw" "$OUTPUT_DIR/results/results.sarif" --scans "$OUTPUT_DIR/scans.json"
# important-only tras post-filtro: añadir --important
```
`--scans` excluye `.failed` (SARIF a medias rompería fusión; excluidos a stdout→informe). `--important` conserva lo del filtro JSON por `(rule,file,line)`; sin él SARIF sin filtrar. Sin puerta: `/static-analysis:semgrep-scan {"target": "/abs/path", "mode": "run-all"}` (JSON no prosa; invocar=opt-in, no para a aprobar rulesets; read-only sobre target: sin `--autofix`, toda escritura en `OUTPUT_DIR`, y registra igualmente `rulesets.json`/`scans.json`).
## Trampas
Aprobación supuesta/añadir rulesets · paso 3 sin sí · solo defaults · `--config auto` · a mano · ocultar failed · saltar Pro · URL GitHub (clonar antes) · target relativo · salida tarde · no limpiar.
## Cierre
- [ ] Salida resuelta paso 1 y todo generado dentro de `OUTPUT_DIR`; lenguajes+conteos/Pro/modo elegido por usuario/terceros; aprobación; `rulesets.json` intacto; runner exit 0 + `scans.json`
- [ ] `failed`/`skipped`/`partial`/`coveredNothing`/`oversized` vacíos o en informe; `--metrics=off` todo
- [ ] `raw/` completo; `results/results.sarif` existe y es JSON válido; important filtrado antes de `--important`; resumen severidad/categoría; `repos/` borrado de `OUTPUT_DIR`
