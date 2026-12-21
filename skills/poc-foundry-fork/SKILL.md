---
name: poc-foundry-fork
description: PoC Foundry en fork con bloque fijado y control que discrimina: cheatcodes mínimos, impacto asertado en unidades del activo, sin broadcast ni claves. Fusión corta de web3-poc-foundry del catálogo.
---
# PoC Foundry/fork: prueba mínima que discrimina

Objetivo: que otro agente, sin tus notas, ejecute y vea el impacto.
La PoC prueba el impacto afirmado, no uno menor disfrazado.

## Setup reproducible
- Fork con bloque fijado: `vm.createSelectFork(url, bloque)` o
  `forge test --fork-url <rpc> --fork-block-number <n>`; registra
  cadena, bloque, commit del contrato y comando exacto. RPC por
  entorno, nunca clave ni URL con secreto en el repo/informe.
- Sin `--broadcast`, sin claves reales, sin tocar mainnet: todo en
  fork/local. `deal`/`prank`/`warp`/`roll` solo dentro del test.
- Estado previo realista: saldos/roles del bloque fijado; si necesitas
  capital, decláralo (flash loan simulado cuenta como prerrequisito).

## Forma del test
1. Arrange: actores con `makeAddr`, saldos iniciales asertados.
2. Act: la secuencia mínima del atacante (una función si basta).
3. Assert: impacto en unidades del activo (`assertGt(ganancia, X)` o
   igualdad exacta), no solo «no revierte» ni logs.
4. Control: mismo test con el check correcto/precio honesto/rol sin
   privilegio debe NO extraer; sin control la prueba no discrimina
   (es el control del kit ciego, `scripts/kit_ciego.py`).
Cheatcodes que bastan casi siempre: `prank/startPrank`, `deal`,
`warp`, `roll`, `expectRevert`, `snapshot/revertTo`, `mockCall` solo
si el mock no esconde el fallo. Evita `store` salvo que el slot sea
el prerrequisito declarado.

## Fallos típicos de PoC
Fork sin fijar (pasa hoy, falla mañana), impacto medido antes de
devolver el flash loan, `deal` que crea el activo «robado», aserción
sobre saldo del atacante sin restar capital inicial, test que pasa
también con el arreglo aplicado (no prueba nada).

## Salida
Comando, bloque, salida del test (prueba y control), ganancia neta y
prerrequisitos. Si no reproduce: el intento exacto y qué difiere del
escenario afirmado; eso baja el hallazgo a incierto.
