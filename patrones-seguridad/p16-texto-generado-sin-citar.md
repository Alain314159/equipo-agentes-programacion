# Texto generado para shell sin citar: la zona/ruta se ejecuta al pegar
Estado: confirmado

## Patrón
Una herramienta genera texto que otro pegará en shell (brief, comando sugerido) con rutas/zonas del plan sin citar: un nombre con `$(...)` o `;` se ejecuta al sustituirlo. Gemelo: secretos o tokens en argv/texto publicado en vez de por entorno.

## Señales de búsqueda
Todo texto generado que manda ejecutar: buscar interpolaciones de rutas/nombres sin quote; comandos de ejemplo con variables sin citar; tokens en la línea de comando generada.

## Dónde mirar
Lanzadores que escriben briefs/instrucciones, generadores de comandos de reserva/cierre, plantillas con rutas del usuario.

## PoC tipo
Plan con file `lab/$(id>/tmp/PWNED).py` en lab: el brief lo trae crudo y al pegar el comando se crea el marcador; control citado no ejecuta. Nunca contra pizarras reales.

## Falsos positivos
Valores validados contra charset cerrado antes de generar; quote en cada interpolación y ejemplo literal probado; secreto solo por entorno con nombre, nunca en argv.

## Procedencia
enjambre-perfecta-2026-12-20 informes-r2/v07-lanzador.md seq 518 (media, brief files/zona sin quote shell, variante de seq 196) — confirmado y luego arreglado con shlex.quote en el lanzador.
