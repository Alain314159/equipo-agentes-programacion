# Precedencia invertida de config y fallback silencioso a lo inseguro
Estado: confirmado

## Patrón
Dos mecanismos gemelos: el fichero de menor prioridad sobrescribe al del admin en duplicados (precedencia invertida), o un valor vacío/ausente cae en silencio al camino inseguro (plaintext, detalles heredados de otra acción) en vez de error. El admin cree haber fijado una cosa y rige otra.

## Señales de búsqueda
Orden de carga de directorios de config y dedup por basename vs id; `grep -rn 'fallback\|default' src/` en caminos de secreto/autorización; vacío tratado como ausente; detalles/resultado heredados de la acción implicante.

## Dónde mirar
Pools de acciones/políticas con override en /etc, opciones binarias de secreto, implicación entre acciones, colisiones de nombre de objeto por char con signo.

## PoC tipo
Mismo id en /etc y /usr con basename distinto: rige el de /usr; opción vacía: se usa el fallback inseguro sin aviso; controles con precedencia y error correctos.

## Falsos positivos
Precedencia documentada y probada con duplicados; vacío = error explícito; herencia de detalles solo de campos no reservados.

## Procedencia
buscar-fallos-linux informe.md #44 (media, `.policy` de menor prioridad sobrescribe el override de /etc) y findings-verificados.txt #54 (ay vacío -> Format plaintext silencioso), #67 (imply contamina details reservados) y #55 (colisión de object path por char con signo).
