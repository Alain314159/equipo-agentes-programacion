---
name: verificacion-ciega
description: Verificación ciega con kit congelado de scripts/kit_ciego.py: solo prueba y control, sin notas del buscador; veredicto válido solo si el control discrimina. Creada porque el catálogo no trae equivalente (blindspot-pass es otra cosa).
---
# Verificación ciega: solo la prueba, nunca las notas

Referencia, no copia: el kit lo construye y congela
`scripts/kit_ciego.py` (g04) y lo despacha
`enjambre.kit_ciego_para_verificar`; patrones de clase en `patrones-seguridad/INDICE.md`
(g07). Esta skill es el criterio de uso, no otra implementación.

## Reglas
- El verificador recibe SOLO el kit (prueba + control + esperado) y
  su sha256: ni hipótesis, ni severidad, ni autor, ni razonamiento
  del buscador. Si algo de eso llega en el prompt, se devuelve sin
  verificar: contaminado no cuenta.
- Verificador = otro agente Muse ciego (sin Gemini); la
  independencia viene de la ceguera y del control, no de la familia
  de modelos: esa limitación se declara en el veredicto.
- Hash distinto del publicado en pizarra = kit cambiado: no se
  ejecuta como si fuera el congelado.

## Ejecutar y juzgar
1. Corre la prueba tal cual (comando del kit, entorno del kit) y el
   control tal cual; registra código de salida y salida literal.
2. Formato exacto de respuesta: `PRUEBA: REPRODUCE|NO-REPRODUCE|
   NO-CONCLUYENTE` y `CONTROL: COMO-ESPERADO|NO-COMO-ESPERADO|
   NO-CONCLUYENTE` (lo parsea `enjambre.veredicto_kit_ciego`).
3. Control que también dispara = la prueba no discrimina:
   no-concluyente, ni confirma ni refuta, aunque la prueba reproduzca.
4. REPRODUCE + control como esperado confirma SOLO lo que la prueba
   demuestra (impacto medido), no la severidad que el buscador quería.

## Qué no hace
No busca fallos nuevos, no arregla la PoC del autor (si está rota,
NO-CONCLUYENTE con el error exacto), no pide las notas «para
entender»: pedirlas rompe la ceguera y anula el veredicto.
