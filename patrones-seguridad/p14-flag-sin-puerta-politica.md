# Flag del llamante sin puerta de política que cambia el privilegio
Estado: confirmado-codigo

## Patrón
Una opción de línea de comandos o de la llamada cambia el conjunto de privilegios (grupos preservados, identidad, confinamiento) sin que la política del admin la autorice: el llamante se concede lo que la configuración deniega por defecto.

## Señales de búsqueda
Inventario de flags/opciones que afectan a uid/gid/grupos/caps y su puerta de política una a una; flag presente en el front-end y ausente en el backend de política.

## Dónde mirar
Front-ends setuid, opciones D-Bus booleanas que relajan, modos de compatibilidad que saltan el check nuevo.

## PoC tipo
Invocación con el flag y política que lo deniega: privilegio resultante mayor que sin flag, en lab; control sin flag. Sin PoC ejecutada, máximo confirmado-en-código.

## Falsos positivos
Puerta de política en el backend aunque el front-end no la enseñe; flag que solo restringe, nunca amplía; admin que lo habilita explícitamente.

## Procedencia
buscar-fallos-linux/auditoria-sudo-systemd informe.md #79 (baja confirmada en código, sudo `-P` preserve_groups sin puerta sudoers, `plugins/sudoers/sudoers.c:369`); sin PoC ejecutada todavía.
