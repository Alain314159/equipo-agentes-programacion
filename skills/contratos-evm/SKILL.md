---
name: contratos-evm
description: Auditoría de contratos Solidity/EVM por clases de fallo con impacto cuantificado: contabilidad, acceso, caminos incompletos, límites, ERC4626, reentrada, proxy y redondeo. Fusión corta de web3-audit, auditing-foundry-smart-contract-security y solidity-security del catálogo.
---
# Contratos EVM: auditar por clase, probar con números

Un candidato sin impacto cuantificado (qué activo, cuánto, con qué
capital/prerrequisitos) no entra. Patrones de clase conocidos:
`patrones-seguridad/INDICE.md` del repo (biblioteca g07; referencia por ruta, no copiar).

## Mapa antes de leer
Contratos en alcance y despliegue real (proxy→implementación, roles,
oráculos, tokens aceptados con sus decimales/fee-on-transfer/rebasing).
Funciones que mueven valor o cambian estado contable: familia completa
(deposit/mint, withdraw/redeem, claim) comparada entre hermanas.

## Clases (buscar la clase entera, no la instancia)
- Contabilidad desincronizada: todo early-return/atajo salta las
  actualizaciones del camino normal; `balanceOf` como contabilidad
  (donación infla precio); shares sin activos o al revés.
- Acceso: hermana sin modificador, check de existencia en vez de
  propiedad, modificador que no revierte, `initialize` sin proteger o
  implementación inicializable, rol concedido al contrato equivocado.
- Camino incompleto: update sin refund, fill parcial que retiene
  fondos, mint que salta el check de deposit.
- Límites: `>` vs `>=` en época/cantidad (probar el caso igual),
  cantidad cero, primer depositante ERC4626 (inflación de shares:
  ¿offset de decimales o activos virtuales?), redondeo siempre a favor
  del protocolo, downcast sin rango, decimales asumidos (6/8/18).
- Reentrada: llamada externa (incl. hooks ERC777/721/1155 y callbacks
  de flash loan) antes de actualizar estado; guard en otro contrato.
- Proxy/upgrade: slot de implementación, colisión de storage,
  `delegatecall` a destino controlable, selfdestruct forzando saldo.
- Firmas: replay sin nonce/dominio/chainId, `ecrecover` sin check de
  cero ni maleabilidad, permit frontrun como DoS.

## Herramientas deterministas primero
`forge build` limpio; Slither y Aderyn si están (registrar versión y
qué no corrió; su salida es pista, no hallazgo). Invariantes con
handler+ghost variables para contabilidad (`forge test` fuzz/invariant):
la invariante que no sabes enunciar es el hueco de cobertura.

## Salida
Por candidato: clase, ruta:línea, cadena llamante→estado→activo,
prerrequisitos reales (capital, rol, timing), impacto en unidades del
activo y `check` ejecutable en fork/local (skill `poc-foundry-fork`).
Sin candidato: búsqueda negativa por clase con consulta y alcance.
