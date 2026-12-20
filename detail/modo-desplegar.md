<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo DESPLEGAR / OPERAR

Artefacto: sistema vivo; verificacion: smoke/SLO/rollback; riesgo:
produccion e irreversibilidad. Pipeline, entornos, despliegue gradual
con criterios escritos de avance/retroceso, observabilidad, release
(versionado, changelog, notas) como subcaso con plantilla.
**Incidente**: mitigar antes de diagnosticar (rollback o flag primero),
comunicar, diagnosticar despues, postmortem con leccion a memoria.
Aprobacion humana solo en irreversible o salida externa; el resto
asincrono con resumen y evidencia.

Subcasos con plantilla, no modos: documentar (Diataxis, ejemplos
ejecutados en CI; va en el mismo PR que el cambio), revisar PR ajeno
(auditar acotado al diff: hace lo que dice, radio de impacto, casos
borde, evidencia), descubrimiento de producto (investigar con entregable
decision si/no), cumplimiento/licencias (auditar).
Cadencias que disparan modos, no modos: mantenimiento continuo
(Dependabot/Renovate, escaneos) y triaje de entrada.
