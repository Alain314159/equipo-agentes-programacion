<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Gemini como segundo par de ojos (legado, no despachar)

Orden 2026-12-20: todo lo hace Muse; nada despacha a Gemini por
defecto. Este detail y `scripts/gemini_worker.py` quedan como
legado hasta evaluarlos en el ciclo que-sobra; el flujo nuevo usa
agentes Muse (verificador ciego en `detail/verificacion.md`).

`scripts/gemini_worker.py` usa el conector Gemini existente (clave en el
conector, nunca en codigo ni argumentos). Modos: `review`, `ask`,
`board-task`, `project-map [--verify]`, `project-map-team`,
`edge-cases`, `ci-classify`, `issue-triage`, `visual-review`. Todos
exigen `--public` explicito y verifican la visibilidad de todos los
remotos con `gh` antes de enviar: privado bloquea siempre; sin
remotos, remoto no-GitHub o sin `gh` es no verificable y bloquea salvo
`--allow-unverified` explicito (que nunca autoriza un privado).
Primer mapa del proyecto lo crea Gemini con cabecera "NO verificado";
exploradores lo verifican contra el codigo. Mitigaciones automaticas:
puntos de entrada reales inyectados como hechos, [hecho]/[inferencia]/
[no consta] por afirmacion, verificacion de rutas citadas, autoauditoria
interna en el prompt (inventario cerrado, borrador, comprobar, borrar lo
no apoyado, checklist), salida estructurada corta, validacion
determinista al recibir. Lo que propone entra como sospechado; solo un
test, herramienta o el lider lo convierte en verificado.
No delegar: decisiones, veredicto final de seguridad, codigo sin revisar,
datos privados o credenciales (sale a Google; free tier puede usarse
para mejorar productos). Limites: 429 = esperar y reintentar una vez;
pocas llamadas grandes mejor que muchas pequenas; dos cuentas alternan
cuando la segunda clave sea valida.
Residuales: inyeccion en pixeles de imagen sin OCR no se detecta
(solo texto incrustado; lo cubre `--public`); `--out` existente
sin `--force` falla temprano, antes de llamar al modelo.
Coste: si el conector devuelve `usageMetadata`, se registra el usage
real; si devuelve texto plano sin `usageMetadata`, `usage=null` y no
se inventa ningun numero (queda coste desconocido con motivo).
