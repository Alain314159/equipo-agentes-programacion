# Parser que trunca, desplaza campos o acepta basura en silencio
Estado: confirmado

## Patrón
El parser de entrada no confiable trunca un campo largo y desplaza el resto, sobrescribe por trozos quedándose con el último, o acepta octal/hex/basura final/overflow: el valor resultante apunta a otro objeto/sujeto o pierde la parte que importaba, sin error.

## Señales de búsqueda
`grep -rn 'sscanf\|strtol\|atoi\|_cdata' src/`; buffers fijos con `%Ns`; callbacks de chunk que asignan en vez de acumular; conversiones sin comprobar resto ni rango.

## Dónde mirar
Parsers de /proc, mountinfo, XML de política, argumentos `--process`/ids, ficheros de estado que escribe otro.

## PoC tipo
Entrada en el límite (campo > buffer, id con basura/overflow, entidad que parte el texto en chunks): valor final distinto del declarado, mostrado en harness; control con entrada normal.

## Falsos positivos
Parser que rechaza al exceder y valida resto/rango; acumulación por chunks; el campo truncado no se usa para decidir autorización.

## Procedencia
buscar-fallos-linux findings-verificados.txt #82 (mountinfo `sscanf %4096s` trunca y desplaza campos), #46 (actionpool `_cdata` sobrescribe por chunk) y #6 (pkcheck/pkttyagent `sscanf %i` acepta octal/hex/basura/overflow -> sujeto equivocado).
