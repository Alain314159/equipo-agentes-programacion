# Fail-open: código de error negativo devuelto como booleano verdadero
Estado: confirmado-poc

## Patrón
Una función `is_*` devuelve directamente el retorno de una librería que usa negativo para error y 1/0 para sí/no: al devolverlo como `gboolean`/`bool`, el error (-6) se convierte en TRUE y se concede el permiso pensado para el caso favorable (sesión activa/local).

## Señales de búsqueda
`grep -rn 'return sd_\|return.*_is_.*(' src/`; funciones `is_*`/`has_*` sin `> 0`; chequeos `!= 0` sobre retornos con error negativo; el camino de error de cada comprobación de autorización.

## Dónde mirar
Comprobaciones de sesión/identidad/permiso, wrappers finos sobre libsystemd/D-Bus, y variantes `sd_*` en todo el repo tras confirmar una.

## PoC tipo
Llamar a la librería real con el objeto inexistente/muerto: error negativo convertido en verdadero; controles 1/0 correctos; fix `> 0` verificado en el mismo harness.

## Falsos positivos
El llamante trata el error antes; el tipo de retorno conserva el negativo y se comprueba; el caso favorable no concede nada extra.

## Procedencia
buscar-fallos-linux informe.md #136 (media, polkit `polkitbackendsessionmonitor-systemd.c:488`), PoC independiente seq 164; sin variantes `sd_*` en polkit ni udisks.
