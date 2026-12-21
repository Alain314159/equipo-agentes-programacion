# Filtrado de entorno privilegiado incompleto (LD_PRELOAD y compañía)
Estado: confirmado-codigo

## Patrón
Al ejecutar como otro usuario, el entorno del llamante se filtra con lista de denegación incompleta o una ruta (subcomando interceptado, PS1, PAM env_merge) salta el filtro: `LD_PRELOAD` u otra variable de carga llega al proceso runas permitido.

## Señales de búsqueda
Tablas keep/delete y cada ruta que construye el entorno final (exec principal, subcomando, PAM, askpass); variables de carga/loader y de intérpretes ausentes de la tabla; `!env_reset` y equivalentes.

## Dónde mirar
sudo/setuid que ejecuta como runas, helpers que lanzan subcomandos, merge de entorno PAM tras el filtrado.

## PoC tipo
En lab/VM: comando permitido con la variable puesta y marcador de carga en el proceso runas; control con la variable filtrada. Sin PoC ejecutada, máximo confirmado-en-código.

## Falsos positivos
Allowlist cerrada de entorno en todas las rutas; loader que ignora la variable por setuid real (comprobar, no suponer); subcomando sin privilegio extra.

## Procedencia
buscar-fallos-linux/auditoria-sudo-systemd informe.md #71 (media confirmada en código, intercept LD_PRELOAD pasa como runas, `src/exec_intercept.c:428`), #73 (SUDO_PS1 salta env_keep) y #75 (env_delete incompleto con !env_reset); sin PoC ejecutada todavía.
