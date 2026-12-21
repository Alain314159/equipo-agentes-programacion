# Recursión por ruta reconstruida: symlink intermedio escapa del árbol autorizado
Estado: confirmado-poc

## Patrón
Se lista/abre con fd y `O_NOFOLLOW` (parece seguro) pero al recursar se reconstruye la ruta por nombre y se reabre: un symlink en un componente intermedio, intercambiado tras el open, redirige la operación privilegiada recursiva (chown/chmod/borrado) fuera del árbol autorizado.

## Señales de búsqueda
`grep -rn 'O_NOFOLLOW\|openat\|fchownat\|unlinkat' src/`; recursión que concatena rutas (`g_build_filename`, `snprintf("%s/%s")`) en vez de `openat(dirfd,...)`; chequeo de prefijo sobre string.

## Dónde mirar
Toda operación recursiva privilegiada sobre árbol escribible por el llamante: take-ownership, limpieza, copia, extracción de archivos, tmpfiles.

## PoC tipo
En lab: árbol autorizado + symlink intermedio intercambiado entre listado y recursión; efecto real fuera del root (p. ej. chown uid 0->65534) con control sin escape que no sale.

## Falsos positivos
Recursión 100% por dirfd con `AT_SYMLINK_NOFOLLOW`; árbol no escribible por el llamante ni por terceros; operación sin privilegio sobre el destino escapado.

## Procedencia
buscar-fallos-linux informe.md #53 (alta, udisks TakeOwnership `src/udiskslinuxfilesystemhelpers.c:51,63,95,102`), PoC independiente seq 170 (2/2 + control); único traversal recursivo en src/+modules/.
