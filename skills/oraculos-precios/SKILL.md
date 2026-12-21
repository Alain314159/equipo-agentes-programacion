---
name: oraculos-precios
description: Auditoría de oráculos y precios en contratos: frescura, confianza, TWAP, spot manipulable, secuenciador, decimales y fallo cerrado. Fusión corta de la clase oráculo de web3-audit y evm-token-decimals del catálogo.
---
# Oráculos: el precio es entrada no confiable

Trata todo precio como input del atacante hasta probar lo contrario:
quién lo mueve, con cuánto capital, durante cuánto tiempo, y qué
decide el contrato con él (mint, liquidación, colateral, payout).

## Checks por fuente
- Chainlink: `updatedAt` contra heartbeat del feed (staleness),
  `answer > 0`, ronda completa (`answeredInRound >= roundId`),
  decimales del feed leídos, no asumidos; en L2, secuenciador caído
  (`sequencerUptimeFeed`) y gracia tras reinicio.
- Pyth: intervalo de confianza usado (precio ± conf), antigüedad
  máxima, expo aplicado; ignorar `conf` es candidato.
- TWAP: ventana demasiado corta para el capital de un flash loan;
  liquidez real del pool; observación inicializable/manipulable.
- Spot: reservas del AMM o `slot0` como precio = manipulable en el
  mismo bloque; candidato salvo guardarraíl que lo acote.
- Fuente única sin desviación máxima ni fallback: ¿qué pasa si el
  feed se congela, revierte o devuelve cero? Fail-open (precio viejo
  o cero aceptado) es el fallo; fail-closed documentado no.
- Normalización: decimales feed/token/contrato en una sola fórmula
  revisada con valores borde (precio mínimo, token de 6 decimales,
  redondeo que favorece al atacante en liquidación/mint).

## Cuantificar
Coste de mover el precio X% durante la ventana que el contrato exige
vs beneficio extraíble en esa ventana; si beneficio > coste con
capital de flash loan, es explotable aunque «parezca caro».
Prueba en fork con bloque fijado (skill `poc-foundry-fork`): precio
manipulado, operación víctima, activo extraído, y control con precio
honesto que no extrae.

## Salida
Fuente, check ausente (ruta:línea), ventana/capital/beneficio con
números y prerrequisitos. Sin candidato: tabla fuente→checks presentes
con evidencia, no «usa Chainlink, ok».
