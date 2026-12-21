# Allowlist que casa la clave y deja pasar cualquier valor
Estado: confirmado-poc

## Patrón
Una lista de opciones permitidas casa solo el nombre (`errors`) y acepta cualquier valor, incluido el peligroso (`errors=panic`), mientras un hermano bien hecho fija el valor exacto seguro (`errors=remount-ro`). El llamante sin privilegios elige el valor y el proceso privilegiado/kernel lo aplica.

## Señales de búsqueda
`grep -rn '_allow\|allowlist\|whitelist' data/ src/`; entradas sin `=` en la lista; comparador que casa prefijo/clave y no el par completo; defaults seguros colocados antes de la opción del usuario (último gana).

## Dónde mirar
Config de opciones de montaje/ejecución, parsers de opciones `clave=valor` que cruzan a root/kernel, y la tabla completa: cada entrada sin valor fijado es sospechosa; buscar la clase entera, no la instancia.

## PoC tipo
Extraer verbatim el matcher real en un harness: opción peligrosa aceptada y colocada tras el default; control con el hermano restringido rechazándola. El efecto final (panic) solo en VM desechable, nunca en la máquina real.

## Falsos positivos
Valor luego revalidado contra lista cerrada antes del sink; opción solo alcanzable con auth_admin; el kernel/helper ignora el valor para ese fstype/modo.

## Procedencia
buscar-fallos-linux informe.md #101 (alta, udisks exfat `errors=panic`, `data/builtin_mount_options.conf:11` + `src/udiskslinuxmountoptions.c:982-987`), PoC independiente seq 166; variante única de su clase en el conf.
