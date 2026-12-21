# Fuga o acumulación sin límite por llamada en demonio longevo
Estado: confirmado

## Patrón
Cada llamada del llamante filtra un objeto o acumula salida sin tope en un proceso root que no reinicia: repetir la llamada (a menudo sin autorizar o con error provocado) crece el RSS hasta OOM. La señal es por-llamada y repetible, no un leak único.

## Señales de búsqueda
Rutas de error que no liberan (return temprano tras alloc/ref); `grep -rn 'read_to_end\|append_len\|g_string_append' src/` sin cota; buffers de stdout/stderr de helpers acumulados enteros.

## Dónde mirar
Handlers D-Bus repetibles, spawn de helpers con salida capturada, parsers que acumulan antes de validar tamaño.

## PoC tipo
Bucle de llamadas en lab midiendo RSS: crecimiento lineal por llamada (caso semilla 4.920->122.156 kB en 500k) o salida de helper sin tope que OOMa el harness acotado.

## Falsos positivos
Rate-limit/auth previa que impide repetir; liberación en la ruta de error (comprobar con LSan); tope de acumulación con truncado declarado.

## Procedencia
buscar-fallos-linux informe.md #134 (media, fuga GVariant por llamada con system-bus-name inválido contra polkitd) y findings-verificados.txt #28 (spawn acumula stdout/stderr del helper sin límite, OOM polkitd).
