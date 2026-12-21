---
name: reporte-limpio
description: Reporte de hallazgo limpio y accionable: título con causa e impacto cuantificado, prerrequisitos, reproducción mínima, arreglo y duplicado comprobado, sin relleno ni severidad inflada. Fusión corta de web3-triage-report, bug-bounty-hunter y bug-report del catálogo.
---
# Reporte limpio: que el mantenedor actúe sin adivinar

## Puerta antes de redactar como hecho
Confirmado + reproducción independiente (o kit ciego válido); si no,
el borrador dice «sin confirmar» en el título. Duplicado comprobado
contra CVE/advisories/issues y la pizarra: mismo síntoma con otra
causa raíz no es duplicado; misma causa en otra función es variante.

## Forma exacta
- Título: `[función en Contrato/archivo] — [causa raíz en ≤10
  palabras] permite [impacto cuantificado]`.
- Resumen: condición → criterio → causa → efecto en 3-5 frases.
- Impacto: activo y cantidad (o rango con supuestos), quién pierde,
  prerrequisitos reales (rol, capital, timing, config no por defecto)
  enumerados; severidad por impacto demostrado, no por la técnica.
- Reproducción: pasos mínimos o comando de PoC con bloque/commit
  fijado y salida esperada; sin PoC armada en canal público.
- Arreglo sugerido: el cambio mínimo en la causa raíz, y qué test lo
  prueba (el control que antes extraía y ahora no).
- Variantes buscadas: clase entera revisada, con búsqueda registrada
  si no hay más instancias. Cobertura: qué se miró y qué no.

## Limpieza
Sin relleno de IA («es importante destacar», listas genéricas de
buenas prácticas), sin métricas no observadas ni «% seguro», sin
datos personales más allá del crédito aprobado, sin prometer plazos
de terceros. Cada afirmación con ruta:línea, URL+fecha o salida de
comando; lo no verificado se marca como tal, no se suaviza.
Enviar/publicar nunca por tu cuenta: borrador + evento en pizarra,
decide Alain.
