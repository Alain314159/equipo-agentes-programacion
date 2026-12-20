<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo DESPLEGAR / OPERAR

Artefacto: sistema vivo; verificacion: smoke/SLO/rollback; riesgo:
produccion e irreversibilidad. Pipeline, entornos, despliegue gradual
con criterios escritos de avance/retroceso, observabilidad, release
(versionado, changelog, notas) como subcaso con plantilla.
**Incidente**: mitigar antes de diagnosticar (rollback o flag primero),
comunicar, diagnosticar despues, postmortem con leccion a memoria.
Aprobacion humana solo en irreversible o salida externa; el resto
asincrono con resumen y evidencia. Esa aprobacion, en la pizarra, es
estructurada (abajo): la prosa libre no publica ni autoriza.

Subcasos con plantilla, no modos: documentar (Diataxis, ejemplos
ejecutados en CI; va en el mismo PR que el cambio), revisar PR ajeno
(auditar acotado al diff: hace lo que dice, radio de impacto, casos
borde, evidencia), descubrimiento de producto (investigar con entregable
decision si/no), cumplimiento/licencias (auditar).
Cadencias que disparan modos, no modos: mantenimiento continuo
(Dependabot/Renovate, escaneos) y triaje de entrada.

**Puerta de cierre en codigo** (`close --outcome success` bloquea sin
las tres; checks `aprobacion_vigente`, `sin_incidentes_abiertos`,
`sin_solicitudes_pendientes`):
1. `delivery` vigente del artefacto, primero:
   `publish <autor> delivery "..." --meta '{"artifact":"<artefacto>","sha":"<hex 7-64>"}'`
   (o `hash` de >=16 en vez de `sha`).
2. `approval` estructurada de un lider, sin caducar, atada a esa
   delivery: `publish <lider> approval "..." --meta
   '{"scope":"deploy:<artefacto>","hash":"<sha/hash de la delivery>","expires":"<fecha ISO>"}'`.
   El `hash` debe casar con el sha/hash de la delivery vigente (prefijo
   de >=7); si la delivery se supersede con otro sha, la approval deja
   de casar. No se aprueba un artefacto futuro: sin delivery previa,
   publicar la approval se rechaza. Approvals legadas en prosa
   (`prod`, `release notes`) ya no satisfacen la puerta.
3. Sin `incident` abierto (ultimo estado por `meta.incident_id`/`id`:
   `open|mitigated|resolved`; mitigado/resuelto no bloquea) y sin
   `approval-request` pendiente: una solicitud solo la salda una
   approval valida del mismo `scope` (lider, sin caducar, objeto
   atado); una caducada o de no-lider no la lava, y una solicitud con
   `meta.expires` ya pasada deja de bloquear.
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
