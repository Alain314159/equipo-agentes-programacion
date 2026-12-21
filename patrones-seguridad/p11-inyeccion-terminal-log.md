# Texto del llamante sin sanear llega a terminal o log del privilegiado
Estado: confirmado

## Patrón
Cadenas que controla el llamante o el dispositivo (argv, etiqueta, action_id) se imprimen sin escapar en el prompt de autenticación, la terminal del admin o el log del demonio: secuencias ANSI que falsifican el prompt y saltos de línea que inyectan entradas de log.

## Señales de búsqueda
Flujo texto-no-confiable -> `g_print`/`printf`/`g_warning`/syslog/prompt; contraste con el saneado que sí existe en otra ruta del mismo binario (syslog sí, prompt no).

## Dónde mirar
Prompts de agente/pkexec, herramientas CLI que imprimen propiedades de dispositivo (con pager `less -R`), logs con ids del llamante.

## PoC tipo
Valor con ESC[ y \n en lab: el prompt/log muestra la secuencia cruda; control saneado en la ruta hermana. Impacto: engaño al admin, no ejecución; severidad baja salvo cadena mayor.

## Falsos positivos
Salida a fichero/pipe sin terminal y sin lector humano; saneado en el sink aunque la fuente parezca limpia; id validado contra charset cerrado antes del log.

## Procedencia
buscar-fallos-linux findings-verificados.txt #128 (pkexec argv ANSI sin sanear en prompt), #105 (udisksctl imprime cadenas de dispositivo sin escapar, con less -R), #23 (escape en prompt del agente) y #117 (action_id sin sanear a log de polkitd, variante CWE-117).
