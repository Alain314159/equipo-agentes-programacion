# Variable sin inicializar cuando la opción tipada no es del tipo esperado
Estado: confirmado

## Patrón
Se declara una variable, se rellena solo si la opción del llamante es del tipo esperado (string en un `a{sv}`), y se usa igual si era de otro tipo: puntero sin inicializar pasado a una librería como root. Misma familia: NULL de una llamada que falla usado sin comprobar en varios llamantes.

## Señales de búsqueda
`grep -rn 'g_variant_lookup\|g_variant_get_' src/` siguiendo cada variable hasta su uso; declaraciones sin `= NULL`; llamantes que ignoran el retorno de funciones que pueden dar NULL.

## Dónde mirar
Parsers de opciones D-Bus/GVariant, módulos con opciones, y todo callee que devuelve NULL con llamantes que no comprueban (enumerar llamantes, no uno).

## PoC tipo
Opción con tipo incorrecto en lab: MSan/valgrind o crash determinista al pasar el valor sin inicializar; control con tipo correcto. Para NULL: forzar el fallo del callee.

## Falsos positivos
Variable inicializada a NULL y uso protegido; tipo validado con error antes del sink; callee que nunca devuelve NULL en ese camino (probarlo).

## Procedencia
buscar-fallos-linux findings-verificados.txt #20 (media, udisks iSCSI `param_value` sin inicializar con opción a{sv} no-string tras auth_admin_keep), #4 (NULL deref lsm, 3 llamantes sin comprobar), #83 (opts=NULL a g_variant_new_bytestring) y #149 (propiedad cacheada NULL).
