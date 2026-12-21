# Lectura como root de fichero/secreto del llamante antes de autorizar (oráculo + DoS)
Estado: confirmado

## Patrón
El demonio lee como root, antes de la autorización, una ruta que controla el llamante (keyfile, passphrase, blob): oráculo de error/existencia, lectura bloqueante o sin límite (FIFO/fichero enorme -> DoS), secreto en memoria sin wipe. La autorización llega después de tocar el fichero.

## Señales de búsqueda
Orden en cada handler: localizar el check de autorización y todo lo que se lee/abre antes; `grep -rn 'g_file_get_contents\|fopen\|open(' src/` cruzado con la línea del check; rutas sin canonicalizar ni límite de tamaño/tipo.

## Dónde mirar
Handlers D-Bus con opción de ruta (unlock, configuración secreta, simulación con blob), cualquier `*_file`/`*_path` en opciones del llamante.

## PoC tipo
Llamada sin autorizar con FIFO/fichero enorme/ruta fuera de la zona: bloqueo, OOM acotado u oráculo de error medible en lab, sin leer secretos reales.

## Falsos positivos
Lectura tras auth con límite y tipo comprobados por fd; ruta fijada por config de root, no por el llamante; error indistinguible y sin bloqueo.

## Procedencia
buscar-fallos-linux findings-verificados.txt #11 y #14 (udisks Unlock/GetSecretConfiguration leen keyfile/passphrase como root antes de polkit; #14 oráculo de error) y #75 (SmartUpdate `atasmart_blob` sin límite).
