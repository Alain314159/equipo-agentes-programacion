<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo SEGURIDAD (buscar fallos / divulgacion responsable)

Entregable: fallo **demostrado** en alcance autorizado y divulgado
responsablemente (CVE si aplica), o busqueda negativa honesta. Nivel
profundo por defecto; **expres rechazado en codigo** (`init --mode
seguridad --level expres` falla). Sin autorizacion clara no se empieza;
fuera de alcance se reporta y no se persigue. Nada de sistemas ajenos
sin programa/permiso escrito: laboratorio local propio siempre que el
objetivo sea codigo abierto o copia autorizada.

0. **Priorizar programas por probabilidad de cobro** antes de gastar
   horas: `scripts/priorizacion_cobro.py entrada.json` (historial de
   pago, tiempo de respuesta y tabla real con procedencia; lo
   desconocido se declara, filtros duros de cobro del operador).
1. **Alcance antes de tocar nada** (puerta en codigo): evento
   `security-scope` con `target, version, authorization, lab,
   out_of_scope, disclosure_contact, stop_rules`. Sin el, publicar un
   `finding` se rechaza, `next-actions` marca `seguridad-sin-alcance` y
   el cierre success bloquea.
2. **Memoria de patrones** (`patrones-seguridad/INDICE.md`, lectura
   obligatoria, contada en presupuesto): leer solo plantillas cuyas
   senales casen, buscar la clase entera, registrar aunque de cero;
   una plantilla no confirma nada.
   **Auditoria de codigo** por frentes reales (superficie privilegiada
   primero: setuid, demonios root, parsers de entrada no confiable,
   fronteras de confianza). Inventario determinista + lectura manual
   dirigida; cada candidato entra como `finding` falsable
   (location/scenario/evidence/fix/check), nadie se autoverifica con
   su nombre (identidad con token por agente: `detail/pizarra.md`).
3. **Laboratorio local**: version exacta fijada (commit/paquete),
   entorno reproducible y desechable, sin red salvo necesidad escrita.
   Fuzzing/SAST como capas que fallan distinto, no como veredicto.
4. **PoC segura e independiente** (puerta en codigo): evento `poc`
   enlazado al finding con `command, environment, impact,
   result=reproduced, safe_poc=true` — prueba acotada del impacto, sin
   dano ni exfiltracion real. Debe reproducirla **otro agente** distinto
   del autor del finding; la PoC propia no cuenta. Verdict confirmado
   sin PoC independiente = `poc-independiente-pendiente`, sin cierre.
5. **Variantes**: tras confirmar, buscar la clase entera en el codigo
   (causa raiz, no instancia) antes de divulgar.
6. **Divulgacion responsable** (puerta en codigo): evento `disclosure`
   con `channel, status` en draft|sent|acknowledged|cve-assigned|
   published|no-finding; `cve-assigned` exige `cve` con formato
   CVE-AAAA-NNNN; `embargo_until` ISO si hay embargo. Cierre success
   exige alcance + findings con verdict + PoC independiente por
   confirmado + disclosure en sent o posterior QUE CUBRA cada
   confirmado tras su PoC (enlaza con `--reply-to <finding>` o
   `meta.findings:[seq...]`; una generica previa no cubre
   confirmados posteriores). Sin hallazgo: cierre solo declarando
   `no-finding` con `meta.coverage` (superficies/metodos buscados)
   en la disclosure o en el informe final; nunca se inventa un
   fallo para cerrar. El scope va antes del primer finding y el
   finding puede declarar `meta.target` dentro del alcance.
7. **Informe**: alcance, cobertura (que se miro y que no), hallazgo
   condicion-criterio-causa-efecto-recomendacion, PoC, contacto y
   fechas de divulgacion, CVE si se asigna. `snapshot --security` y
   `report.security` son la fuente de verdad del estado.

Severidad por impacto demostrado con prerrequisitos reales, no por la
tecnica. Reportes de IA sin reproducir no se envian: la reproduccion
independiente es la puerta, no un tramite.
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
