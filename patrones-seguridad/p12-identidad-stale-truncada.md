# Identidad stale o truncada: pid/uid que ya no es quien se cree
Estado: confirmado

## Patrón
La identidad se captura una vez y los setters la dejan obsoleta (pidfd del pid viejo), o el valor tipado se trunca/envuelve (pid>=2^31 -> 0, uid=4294967295 -> NULL sin error): la autorización se decide sobre otro proceso/usuario o la respuesta nunca llega.

## Señales de búsqueda
`grep -rn 'pidfd\|set_pid\|unix_process\|GetConnectionUnix' src/`; setters que no refrescan campos derivados (cgroup, ctty, start_time, uid); casts uid_t/pid_t sin rango; NULL sin GError en constructores desde GVariant.

## Dónde mirar
Sujetos de autorización (unix-process/session/user), expansión de admins (root que entra pese a include_root=FALSE), hashes con overflow con signo en ids altos válidos.

## PoC tipo
Setter con pid nuevo y pidfd viejo observable; GVariant con pid/uid en el límite: truncado o NULL sin error en harness; control con valores normales.

## Falsos positivos
Pidfd abierto del pid correcto y campos refrescados o identidad inmutable; rango validado con error; muerte+reuso de pid cubierto por pidfd de verdad.

## Procedencia
buscar-fallos-linux findings-verificados.txt #63 (set_pid abre pidfd del pid viejo, identidad stale), #132/#133 (uid/pid límite -> NULL sin error / pid truncado a 0), #87 (expansión admin ofrece root pese a include_root=FALSE) y #135 (hash signed overflow).
