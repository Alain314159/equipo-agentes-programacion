# Rol privilegiado que puede drenar fondos/activos
Estado: generica-sin-confirmar

## Patrón
PLANTILLA GENÉRICA SIN CONFIRMAR: no consta ningún caso en las pizarras/informes de la siembra. Un rol (owner/admin/keeper) puede retirar o redirigir activos sin timelock, límite ni multisig, o el rol se puede obtener/asignar sin la puerta prevista.

## Señales de búsqueda
Funciones de retirada/transferencia y su control de rol; asignación de roles; timelock/límites ausentes; rol inicial sin renunciar.

## Dónde mirar
Contratos/servicios con tesorería, roles y retirada; solo si el alcance autorizado lo incluye.

## PoC tipo
En lab/fork local: cuenta con el rol (o que lo obtiene por la ruta sospechosa) drena a dirección propia; control sin rol denegado.

## Falsos positivos
Timelock + multisig reales, límites por periodo, rol renunciado o incapaz de mover fondos de usuarios.

## Procedencia
Sin procedencia: plantilla genérica marcada sin confirmar (ejemplo pedido en g07); no citar como patrón confirmado ni como fallo de ningún objetivo.
