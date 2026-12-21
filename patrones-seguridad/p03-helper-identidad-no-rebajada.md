# Helper privilegiado que no se rebaja a la identidad del solicitante (PAM ruid/RUSER)
Estado: confirmado-poc

## Patrón
Un helper que corre como root captura el uid del peer pero nunca hace `setresuid` al solicitante y fija `PAM_RUSER` al usuario destino: módulos PAM que confían en el ruid o en RUSER (p. ej. `pam_rootok` sufficient) autentican sin contraseña o autorizan al equivocado.

## Señales de búsqueda
`grep -rn 'PAM_RUSER\|pam_start\|setresuid\|SO_PEERCRED' src/`; servicio socket-activated sin `User=`; uid del peer usado solo para responder, no para bajar privilegio.

## Dónde mirar
Helpers de autenticación (polkit, sudo askpass, agentes), cualquier proceso root que habla con PAM en nombre de otro.

## PoC tipo
Harness con PAM real en lab: `pam_authenticate rc=0` sin contraseña con ruid=0 y stack con módulo que confía en ruid; control con ruid=peer denegado (rc=7). Declarar prerrequisitos de config.

## Falsos positivos
Stack por defecto sin módulo que confíe en ruid/RUSER y modo opt-in apagado: severidad condicional, no alta; helper que sí baja a peer antes de PAM.

## Procedencia
buscar-fallos-linux informe.md #114 (media condicional, polkit helper-pam.c:150-193,236), PoC independiente seq 168; #145 (`PAM_RUSER`=destino, helper-pam.c:234) confirmado en findings-verificados.txt.
