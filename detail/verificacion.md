<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Verificacion y herramientas adoptadas

- Mapa de repo antes de explorar: `scripts/repo_map.py <ruta>`
  (PageRank sintactico, presupuesto duro). Orienta, no prueba.
- CI verificacion: cache Gradle + jobs paralelos tests/lint/build,
  fail-fast; lint fuera del camino critico o acotado al diff.
- Caducidad: versiones, modelos y backtests de este detail son
  foto de 2026-12-17/20; re-comprobar antes de usarlos (Robolectric/
  SDK y el backtest pueden haber cambiado).
- Robolectric 4.18.1 en rama verify del fork, SDK fijado 36: UI Android
  sin emulador ni telefono. Roborazzi para screenshots (estable sobre
  Robolectric, AGP 9); Paparazzi descartado (solo alpha). No anadir
  dependencias a PR upstream solo para verificar.
- **Privacidad y `--public`**: `--public` es una atestacion del llamador
  de que el codigo puede salir a servicios externos (Z.ai), no un
  interruptor de conveniencia, y donde se puede comprobar no basta sola:
  las herramientas verifican la visibilidad de los remotos con `gh`
  antes de enviar (detalle por herramienta abajo). Solo se pasa si el
  repo es publico de verdad o el dueno autorizo esa salida para ese
  codigo; ante la duda, no se pasa y se usa revision propia. Nunca
  salen credenciales, datos personales ni codigo privado, aunque el
  diff los toque de pasada: si el paquete los incluye, se para y se
  avisa. La misma regla aplica a GLM y a cualquier revisor externo,
  con o sin flag.
- Revision pre-PR gratuita (replica de Greptile, cuya CLI local es de
  pago: el plan gratis no la incluye): `scripts/pr_review.py --repo R
  --base REF --head REF --public`. Paquete determinista (diff + unidad
  envolvente + llamadores a 1 salto + checklist de bordes) y un
  revisor externo gratuito (GLM) con hallazgos JSON falsables y
  deduplicacion; exit 2 si quedan P1/P2, exit 3 degradado (nunca
  "limpio"). Orden 2026-12-20: Gemini retirado, todo lo demas lo
  hace Muse; `--reviewers gemini` se rechaza antes de construir el
  paquete o llamar a ningun modelo. `verde=true` exige 2 revisores
  independientes distintos, refutacion independiente completa,
  revision limpia y parseable y CI verde verificable
  (`--ci-evidence`); un solo revisor o `--no-refute` nunca dan
  verde, asi que con GLM solo este script ya no da verde: es red
  de hallazgos y la segunda mirada independiente la pone un agente
  Muse ciego/fresco (puede consumir el paquete con `--dry-run`).
  SOLO repos publicos (el codigo sale a Z.ai):
  exige `--public` y verifica con `gh` todos los remotos GitHub y que
  el commit head consta publicado en un remoto publico; privado
  bloquea siempre, no verificable con `gh` bloquea salvo
  `--allow-unverified` explicito (que nunca autoriza un privado ni un
  head sin publicar), y sin remoto GitHub o sin `gh` manda la
  atestacion y la salida lo dice sin fingir verificado. Privado =
  revision externa prohibida, solo revisor independiente propio.
  Ningun PR nuevo sin pasar este pipeline y corregir/refutar sus
  P1/P2 (orden de Alain 2026-12-17). Residuales: `--out` existente
  sin `--force` falla temprano, antes de llamar a modelos, en
  `pr_review.py`. Escaner (`_escaner.py`, fuente unica):
  mnemonic sin wordlist BIP39 embebida (forma + paradas; lista de
  vocabulario de 12 minusculas sin paradas puede bloquear) y TOTP
  base32 pelado exige digito y >=8 distintos (sin digitos ni
  etiqueta puede pasar).
  Greptile en el PR queda como segunda red donde este instalado:
  esperar su revision antes de dar el PR por terminado.
  Leccion 2026-12-17: Greptile cazo P1 que la revision propia no vio
  (recreacion de actividad, landscape sin scroll, shuffle que saltaba
  el filtro, fuente grande); ese checklist vive en pr_review.py.
- Backtest ciego 2026-12-17 (PR #355-361, 11 hallazgos Greptile,
  foto historica con el revisor externo de entonces, hoy retirado):
  5/11 por corrida, union de dos corridas 6/11, falsos positivos
  por encima de 3; GLM gratuito caido (429/timeout en las 7).
  NO cumple >=8/11: es red adicional, no sustituye revision
  independiente Muse ni Greptile en PR.
- **Verificador Muse ciego (Capy 1)**: un finding con repro
  declarada lo verifica otro agente Muse sin notas del buscador
  (nada despacha a Gemini; limitacion: misma familia, la
  independencia es la ceguera + kit congelado + control):
  `enjambre.py kit-ciego finding.json --familia-buscador claude
  [--db <db> --autor <agente>]` construye el kit congelado
  (`scripts/kit_ciego.py`, lista blanca prueba+control, escaneo
  fail-closed), publica su sha256 en la pizarra y devuelve el
  prompt ciego solo para el agente verificador. La respuesta se
  juzga con `enjambre.py
  kit-ciego-veredicto respuesta.txt`: el veredicto solo cuenta si
  `CONTROL: COMO-ESPERADO`; si el control tambien dispara, es
  no-concluyente y no confirma ni refuta.
- **Evidencia bundle de un comando (F2)**: `enjambre.py evidencia
  bundle finding.json --out <trabajo>/evidencia --autor A
  --reproductor B` (o `scripts/evidencia.py bundle ...`) hace kit
  ciego + reproduccion en lab sin red (unshare+bwrap, argv sin
  shell, fail-closed sin aislamiento) + CAS
  `objects/sha256/...` con manifiesto raiz citado por hash en
  `manifiesto.sha256` + canario anti-filtracion plantado en las
  notas (si aparece en la salida no se escribe nada) + reporte de
  seguridad en texto plano que el proyecto ejecuta en un minuto
  con `evidencia reproduce <bundle>`. Tabla completa: prueba si +
  control si = confirmed solo en nivel A ejecutable; prueba si +
  control si-dispara = kit invalido `uncertain`; prueba no +
  control ok = rejected; resto uncertain. Niveles B inspeccionable
  y C juicio maximo uncertain; autor == reproductor capa a
  uncertain. Sin Gemini; limitacion de misma familia declarada en
  manifiesto, prompt y reporte.
- Property-based solo donde hay ley enunciable; mutation acotado a diff
  o nocturno, nunca por commit; cobertura como puerta global nunca.
- Imports nuevos contrastados con patrones del repo antes de CI.
- Fallo de CI se clasifica antes de reintentar (agente Muse
  clasifica el log contra el diff); un frente rojo no para a los
  demas.
- Tecnologias del nucleo: SQLite/Python/socket unix/worktrees/GitHub
  Actions/ripgrep; cambiar solo con agentes en varias maquinas.
- LangGraph/CrewAI y similares: **robar patrones, no adoptar**. Valen
  sus ideas (grafo de estados explicito, checkpoints, roles con tarea y
  salida tipadas, reintentos acotados) y ya viven aqui como modos,
  pizarra y briefs; no vale pagar su runtime, sus dependencias ni su
  modelo de estado opaco para lo que SQLite + procesos ya resuelven.
  Reconsiderar solo si los agentes corren en varias maquinas o el grafo
  deja de caber en los modos.
