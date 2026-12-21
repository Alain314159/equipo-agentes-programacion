# Doble completed: cancelación y salida completan la misma operación
Estado: confirmado

## Patrón
Cancelar y terminar son dos caminos que emiten `completed` sin guarda once: el idle de cancelación no se retira al salir el hijo (o al revés) y el callback corre dos veces sobre memoria ya liberada (UAF/double-free) en el demonio root.

## Señales de búsqueda
`grep -rn 'on_cancelled\|child_watch\|emit_completed\|g_idle_add' src/`; ausencia de flag `completed`/`done` comprobado-y-marcado en todos los emisores; unref en el handler que cancela.

## Dónde mirar
Jobs asíncronos con cancelación (spawn, D-Bus async, io_watch), sesiones de agente con kill/completed.

## PoC tipo
Harness que fuerza cancel-vs-exit en la ventana: contador de completed = 2 y/o ASan UAF; control con guarda once = 1.

## Falsos positivos
Guarda once atómica en el único punto de emisión; cancelación retira el idle/watch antes de completar; refcount que mantiene vivo el objeto hasta el segundo callback inocuo.

## Procedencia
buscar-fallos-linux findings-verificados.txt #49 (media, udisks SpawnedJob doble completed cancel-vs-exit, `udisksspawnedjob.c:262-274,348-377`, sin guarda en todo el archivo), #113 (UAF io_watch del agente) y #24 (doble unref al morir listener).
