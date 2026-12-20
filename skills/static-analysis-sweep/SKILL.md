---
name: static-analysis-sweep
description: Run real static analysis over a diff/repo before shipping — Semgrep, CodeQL, secret scanning, dependency CVEs — and triage findings fix-now vs noise. Before release/PR merge, in security review, or when asked to scan for vulnerabilities.
tools: Read, Write, Edit, Bash, Glob, Grep
---
# Static Analysis Sweep
Diff primero, repo después. Triar todo; nunca entregar volcado crudo del escáner.
## Herramientas
```bash
semgrep --config p/default --metrics=off --error --quiet .                     # repo
semgrep --config p/default --metrics=off --quiet --baseline-commit=origin/main  # solo diff
gitleaks detect --no-banner --redact
git log -p -S'BEGIN PRIVATE KEY' --oneline | head
npm audit --audit-level=high 2>&1 | tail -40
pip-audit 2>&1 | tail -40
codeql database create db --language=javascript --overwrite   # profundo, necesita build: release, no cada PR
codeql database analyze db <explicit-suite.qls> --format=sarif-latest --output=results.sarif
```
Herramienta ausente: decirlo y correr lo disponible, no saltar el barrido en silencio.
## Triaje (4 cubos)
- **Fix now**: alcanzable desde input no confiable con daño real: inyección query/shell, bypass authn/authz, secretos en repo, deserialización de datos usuario, traversal, SSRF a internos. Probar alcanzabilidad: entry point → ruta del dato → sink; sin traza, máximo Fix soon.
- **Fix soon**: debilidad real, radio limitado: sin rate limit, cripto débil, CORS permisivo en ruta no sensible, CVE dep sin ruta de explotación.
- **Won't fix, explicado**: patrón casa, exploit no existe aquí; razón en una línea.
- **Noise**: fixtures/generado/vendored; ignore dirigido, nunca apagar la regla global.
## Secretos
Credencial viva en árbol o historia: parar y avisar ya. Rotación primero (limpiar historia con clave válida no protege nada). Nunca imprimir el secreto completo.
## Informe
```markdown
## Scan — <scope> — <date>
Tools: <ran / unavailable>
### Fix now (n)
1. **<issue>** — `file:line`
   Path: <entry point> → <sink>
   Fix: <concrete change>
### Fix soon (n)
- <issue> — `file:line` — <why limited>
### Reviewed, not an issue (n)
- <finding> — <why it does not apply>
```
Por severidad, no por fichero. Nada real: decirlo en una línea, sin rellenar con no-problemas.
