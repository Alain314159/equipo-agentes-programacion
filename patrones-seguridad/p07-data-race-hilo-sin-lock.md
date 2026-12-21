# Data race: un hilo toca la tabla sin el lock que el principal sí usa
Estado: confirmado

## Patrón
Una estructura compartida se muta desde el hilo de eventos/uevents sin lock mientras el hilo principal la usa con lock: crash o corrupción de heap en el demonio root, disparable con eventos que el llamante puede provocar.

## Señales de búsqueda
Inventario de hilos y de cada estructura compartida; `grep -rn 'g_hash_table_\|_lock\|mutex' src/` y cruzar accesos con/sin lock por estructura; handlers `HANDLE_METHOD_INVOCATIONS_IN_THREAD`.

## Dónde mirar
Monitores uevent/inotify, handlers D-Bus en hilo, callbacks de librerías que llegan en otro hilo.

## PoC tipo
TSan sobre harness con el código real: race reportada en la estructura (3/3 en el caso semilla); sin TSan, estrés con eventos + llamadas concurrentes en lab.

## Falsos positivos
Todos los accesos en el mismo hilo (main loop) o con el mismo lock; estructura inmutable tras publicar; copia profunda bajo lock antes de usar fuera.

## Procedencia
buscar-fallos-linux informe.md #18 (media, udisks `sysfs_to_block` uevent-monitor sin lock vs principal con provider_lock, TSan 3/3) y findings-verificados.txt #33 (MDRaidObject sin lock entre handlers en hilo y uevents).
