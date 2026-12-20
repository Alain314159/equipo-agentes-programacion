---
name: codeql
description: "CodeQL SAST dataflow/taint (Python, JS/TS, Go, Java/Kotlin, C/C++, C#, Ruby, Swift); run-all/important-only, extensiones. Patrón rápido: semgrep."
allowed-tools: Bash Read Write Edit Glob Grep AskUserQuestion TaskCreate TaskList TaskUpdate TaskGet
---

# CodeQL (extracto)

> Snapshot: solo este fichero vendored; `references/ workflows/ scripts/` del original o dilo, sin inventar.

## Método
1. Verifica `codeql`/`jq`/`uv` en PATH antes de construir; si falta, para (`gh extension install github/gh-codeql`+`gh codeql install-stub`, `brew install --cask codeql`, bundle). `codeql --version`.
2. `$OUTPUT_DIR` una vez, antes de workflows; nada en cwd. Exacto (solo path usuario en `USER_SPECIFIED_DIR`):
```bash
USER_SPECIFIED_DIR="${USER_SPECIFIED_DIR:-}"
if [ -n "$USER_SPECIFIED_DIR" ]; then OUTPUT_DIR="$USER_SPECIFIED_DIR"; else BASE="static_analysis_codeql"; N=1; while [ -e "${BASE}_${N}" ]; do N=$((N+1)); done; OUTPUT_DIR="${BASE}_${N}"; fi
mkdir -p "$OUTPUT_DIR"
```
Árbol: `$OUTPUT_DIR/{rulesets.txt,codeql.db/,build.log,codeql-config.yml(exclusiones interpretados),diagnostics/,extensions/,raw/{results.sarif,run-all.qls|important-only.qls},results/results.sarif(filtrado important-only|copiado run-all)}`.
3. BDs por marcador `codeql-database.yml` (todas; nunca asumas `codeql.db`), exacto en el Bash que selecciona:
```bash
if ! DB_LIST=$("{baseDir}/scripts/find_databases.sh" "${OUTPUT_DIR:-.}" .); then echo "ERROR: database discovery failed" >&2; exit 1; fi # sustitución captura exit; < <(...) lo pierde: fallo≠«sin BD»
FOUND_DBS=(); while IFS= read -r db; do [ -n "$db" ] || continue; FOUND_DBS+=("$db"); done <<<"$DB_LIST"
echo "Found ${#FOUND_DBS[@]} existing database(s)"
for db in "${FOUND_DBS[@]}"; do CODEQL_LANG=$(codeql resolve database --format=json -- "$db" 2>/dev/null | jq -r '.languages[0]'); CREATED=$(grep '^creationMetadata:' -A5 "$db/codeql-database.yml" 2>/dev/null | grep 'creationTime' | awk '{print $2}'); echo "$db — language: $CODEQL_LANG, created: $CREATED"; done
```
BD sin elección del usuario: `AskUserQuestion` «Existing CodeQL Databases» path+idioma+creationTime (máx 4: 3 recientes+nueva, resto en texto); elegida→`OUTPUT_DIR`=padre, `DB_NAME`=path, extensiones→análisis; nueva/sin BD→resolver `OUTPUT_DIR`, build→extensiones→análisis. Desatendido: `/static-analysis:codeql-build {"target":"/abs","lang":"cpp"}`; `no-method-succeeded`/`built-below-threshold`≠éxito.
4. Build `workflows/build-database.md`: escalera+`references/build-fixes.md` entre peldaños. Compila≠extrae (cache: nada y «éxito»): `{baseDir}/scripts/check_db_quality.py` tras cada build, extraídos vs fuentes. Scripts: `source {baseDir}/scripts/build_log.sh` antes de build (`log_step`/`run_logged`); `find_databases.sh` solo BDs que `codeql resolve database` acepta (filtra build fallido), 1/línea; `generate_suite.sh` escribe `.qls` y verifica queries≠0; `verify_query_suite.py` falla suite→0.
5. Extensiones (`workflows/create-data-extensions.md`/`references/extension-yaml-format.md`): wrappers BD/request/shell no cubiertos (Django/Spring/Express), o salto justificado.
6. Análisis: nunca packs sueltos ni suite por defecto (`defaultSuiteFile` filtra→cero); `.qls` con `generate_suite.sh`. Run-all=`security-and-quality`+`security-experimental` (1ª excluye `experimental/`); important-only=alta precisión; Trail of Bits/Community además de `security-extended`. Packs→`rulesets.txt`.

## Trampas
- Cada Bash=shell nuevo: reestablece vars/arrays/funciones en el bloque. Función perdida→`run_logged` 127=método fallido→`--build-mode=none` sin CodeQL; array perdido→pierde `--threat-model`/`--model-packs`; escalar+`set -u` aborta.
- `build-mode=none` compilados: incompleto, último recurso. macOS arm 137=`arm64e`/`arm64`: toolchain arm64/Rosetta antes.
- Cero≠seguro: `check_db_quality.py`+`verify_query_suite.py` exit 0 (este a mano solo suite reutilizada/editada), dilo.

- `references/`: `macos-arm64e-workaround.md`·`build-fixes.md`·`quality-assessment.md`·`extension-yaml-format.md`·`sarif-processing.md`·`diagnostic-query-templates.md`·`important-only-suite.md`·`run-all-suite.md`·`ruleset-catalog.md`·`threat-models.md`·`language-details.md`·`performance-tuning.md`; workflows `build-database.md`·`create-data-extensions.md`·`run-analysis.md`.

## Checklist
- [ ] Todo en `$OUTPUT_DIR`; `build.log`; BD por marcador; calidad 0; extensiones/salto
- [ ] `.qls` explícita, verify 0, packs usados/excluidos, `rulesets.txt`; `raw/`+`results/`; cero investigado
