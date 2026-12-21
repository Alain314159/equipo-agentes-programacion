# Fee-on-transfer / rebasing: se contabiliza lo enviado, llega menos
Estado: generica-sin-confirmar

## Patrón
PLANTILLA GENÉRICA SIN CONFIRMAR: no consta ningún caso en las pizarras/informes de la siembra. Se acredita el importe nominal de una transferencia que cobra comisión o rebasa, sin medir el delta real de balance: contabilidad inflada y retirada de más.

## Señales de búsqueda
Acreditaciones tras transferFrom sin balanceOf antes/después; tokens con fee/rebasing aceptados; shares calculadas sobre importe nominal.

## Dónde mirar
Vaults/pools/puentes que aceptan tokens arbitrarios; solo si el alcance autorizado lo incluye.

## PoC tipo
En lab/fork local con token con fee: depositar, acreditar nominal, retirar más de lo que entró; control midiendo delta.

## Falsos positivos
Medición de delta real, lista cerrada de tokens sin fee, o contabilidad por shares sobre balance efectivo.

## Procedencia
Sin procedencia: plantilla genérica marcada sin confirmar (ejemplo pedido en g07); no citar como patrón confirmado ni como fallo de ningún objetivo.
