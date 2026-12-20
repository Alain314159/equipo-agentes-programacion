---
name: taint-trace
description: "Improve taint coverage/precision: Trailmark graphs repair native source/sink/sanitizer/propagation/type models, then run existing analyzer. Flows missed, bindings unresolved, model false positives."
allowed-tools: Read Grep Glob Bash Edit Write
---
# Taint Trace
> Snapshot: solo este fichero; `references/`/`scripts/taint_trace.sh` fuera del repo: resolver del original. Sin helper/backend = fallo setup, no conjeturar alcanzabilidad.
Trailmark = evidencia estructural; el analizador calcula flujos. Todo flujo identifica corrida y modelos usados.
## Método
1. `/trailmark:taint-trace-run` + objetivo (opc. lenguajes/backend/foco sink); desde esta skill pasar `skill_dir: "{baseDir}"`.
```bash
bash "{baseDir}/scripts/taint_trace.sh" catalog
bash "{baseDir}/scripts/taint_trace.sh" context --target <target> --languages auto --output <target>/.trailmark/taint-trace/context.json
```
2. `references/catalog.md` + solo backend elegido. Preferir config taint funcional; si no, orden catálogo + overrides. Solo capability probe superada establece modo (parsear/exit 0 no); mecanismos versión (Psalm 7) solo demostrados. Launcher `uv`, `trailmark>=0.8.0,<0.9`.
3. **Grafo**: helper comprueba `entrypoint_evidence()`/`entrypoint_candidates()`/`source_policy()`/attack-surface/diagnósticos/traversal: mantener; incompatible = fallo setup. Inspeccionar callers/callees/sin resolver/entrypoints junto a sinks/input; alcance amplio. Confirmar qué parámetro/retorno/campo lleva dato externo; callback ≠ ejecución; alcanzable ≠ tainted. Incógnitas a procedencia; diferida ≠ confirmada.
4. **Modelos**: contrato nativo mínimo p. hueco observado (docblocks > stubs/config; comentario ignorado no modela). Evidencia baseline + efecto esperado; wrapper entendido intacto. Anclar declaración/valor/contexto/supuestos/artefacto; ids de snapshot, re-vincular tras editar. Propagación por contrato, no resumen param→retorno p. conectar. Sanitizer solo su amenaza/valor (HTML ≠ SQL; booleano ≠ incondicional); si backend no distingue, omitir+registrar. Hints con evidencia, doc-only si runtime cambia valores. Merge idempotente; sin exclusiones/supresiones nuevas ni instrumentar. Separados ≠ cross-language probado.
5. **Ejecución**: baseline → modelos → enriched; sintaxis + fixtures +/-. Inspeccionar arranque (hooks ejecutan código objetivo; estático ≠ sandbox), registrar supuestos. Puerta baseline antes de tocar nada. Reconstruir contexto tras editar, conservar snapshot; hallazgos = condicionales a supuestos.
## Artefactos/informe
`<target>/.trailmark/taint-trace/`: contexto/procedencia/config/salidas/informe, snapshots, SARIF. Registrar versiones/comandos/cobertura/exclusiones/cambios. Evidencia fuera de discovery (duplicados ocultan). Warnings ≠ flujos: revisar duplicados/context merging; sin comparación, beneficio sin medir. Analizado/limitado/omitido/fallido ≠; omitido/vacío nunca "limpio".
Backends (`references/`): Psalm `psalm.md`·Pysa `pysa.md`·Clang `clang.md`·Infer `infer.md`·Joern `joern.md`·Checker `checker-framework.md`·Semgrep `semgrep.md`·OpenGrep `opengrep.md`·CodeQL `codeql.md`.
## Trampas
Subgrafo tainted = alcanzabilidad, exigir hallazgo nativo · `sanitize` de nombre ≠ seguro · parsea ≠ taint (fixtures +/-) · sin hallazgos ≠ limpio · anotar todo fabrica hallazgos · correcta ≠ mejora sin evidencia · más warnings ≠ cobertura · "solo versión" puede cargar hooks · suprimir oculta: reportar.
