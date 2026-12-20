<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo INVESTIGAR

Donde el equipo mas gana: lectura descomponible, sintesis en serie.
Riesgo principal: confirmar lo que ya se creia con ecos de una sola
raiz y citas que nadie abrio. El metodo de abajo es el antidoto;
escala por nivel al final de la seccion. Un explorador por frente
independiente; encargos con objetivo, formato, fuentes y limites (sin
eso duplican y dejan huecos); exploracion ancha -> estrecha; retorno
comprimido con evidencia, fuente, fecha y confianza, tope duro.

**Protocolo pre-registrado, antes de buscar.** Pregunta principal,
subpreguntas numeradas, decision que habilita, **umbral** (que magnitud/
direccion/certeza cambiaria la decision), **regla de decision** (si X ->
A, si Y -> B, si incierto -> que), criterios de inclusion/exclusion de
fuentes, fecha de corte, formato de salida, presupuesto y regla de
parada. En profundo se registra en la pizarra antes de la primera
busqueda: `publish lider protocol "..." --meta '{"question":"...",
"threshold":"...","decision":"...","queries":[...],
"inclusion":[...],"exclusion":[...],"cutoff":"YYYY-MM-DD",
"stop_rule":"..."}'` (completo o no entra; en profundo va ANTES de la
primera question/claim/source, puerta en codigo) y el cierre success
profundo lo exige. Cambiar el protocolo tras ver resultados =
enmienda con `--supersedes` + `amendment_reason`/`amendment_date`,
nunca reescribir el original ni un segundo protocolo coexistiendo;
lo exploratorio se etiqueta exploratorio. Sin umbral fijado antes,
cualquier resultado "convence": eso no es investigar, es ilustrar.

**Busqueda reproducible (PRISMA-S).** Cada busqueda se registra para que
otro la repita: fuente/base, fecha, query exacta, filtros y limites,
resultados devueltos, cribados, incluidos y excluidos con motivo
(flujo de numeros, no impresiones). Variantes: sinonimos, terminos
tecnicos y de usuario, otro idioma si la literatura vive ahi, nombres
anteriores. "No hay evidencia de X" solo vale con ese registro
(busqueda negativa); sin el, se dice "no encontrado en <alcance>".

**Queries simetricas en contra.** Por cada query a favor, su pareja en
contra con el mismo esfuerzo y las mismas fuentes: beneficios/limites,
funciona/falla, criticas, alternativas, quien lo abandono y por que.
Buscar la refutacion deliberadamente, no esperar a que aparezca. Si la
busqueda en contra es mas floja que la de a favor, la conclusion esta
sesgada por construccion y se dice.

**Cribado.** Titulo/resumen -> texto completo, contra los criterios del
protocolo, con excluidos y motivo. En profundo, **cribado duplicado**:
dos cribadores independientes (ninguno ve el veredicto del otro hasta
terminar), desacuerdos resueltos por el criterio escrito o un tercero,
acuerdo registrado; si el volumen obliga a muestrear, la regla de
muestreo se declara antes y el limite queda en el informe. Estandar: un
cribador + verificador sobre una muestra declarada.

**Citas solo recuperadas, verificadas en existencia y soporte.** Solo
se cita lo abierto y leido de verdad: nada de memoria del modelo, nada
de cita de segunda mano sin abrir el original (si solo se accede al
resumen, se cita como resumen). Verificacion en dos pasos: **existencia**
(autor/titulo/fecha/DOI o URL resuelven, no retractado, version y fecha
de acceso anotadas) y **soporte** (la fuente dice eso, en esa pagina/
seccion, con esa magnitud y esas condiciones; no solo trata del tema).
Cita que no soporta = fuera, o claim rebajado a lo que si soporta.
Afirmacion clave enlaza a fuente primaria abierta; cadenas de citas
cuentan como la raiz, no como N evidencias.

**Contar raices de independencia, no enlaces.** Independencia = raiz de
datos, autoria y financiacion: diez articulos citando el mismo estudio
son **una** raiz; dos estudios del mismo equipo con los mismos datos,
una raiz; un blog y el paper que resume, una raiz. En la pizarra,
`source --reply-to <claim>` con `url/date/primary/independence_group`
donde el grupo es la raiz; `snapshot --research` cuenta grupos, no
fuentes. Claim clave con una sola raiz se declara como tal y su certeza
no pasa de baja, por muchos enlaces que lo repitan.

**Hipotesis rivales (ACH).** Listar las hipotesis que explican lo
observado, incluida la nula y la incomoda, antes de concluir. Matriz
evidencia x hipotesis (consistente / inconsistente / diagnostica):
se busca la evidencia que **discrimina** entre rivales, no la que
confirma la favorita. Conclusion = hipotesis menos refutada, con que
evidencia la tumbaria. Una sola hipotesis sin rival no es analisis, es
defensa.

**Certeza GRADE-lite por claim.** Alta/media/baja/muy baja segun:
diseno y numero de raices, consistencia entre raices, precision (rango,
no solo punto), directitud (aplica a nuestro contexto o es prestado),
riesgo de sesgo e intereses, actualidad. Se baja por una sola raiz,
conflicto de interes, evidencia indirecta o imprecisa, resultados que
se contradicen sin explicacion. Sintesis en serie por el lider, tabla
claim -> evidencia (raices) -> certeza -> que la invalidaria;
contradiccion entre raices se reporta, no se promedia; consenso de ecos
no es consenso independiente.

**Parada por saturacion sobre raices.** Se para cuando una ronda entera
(queries nuevas, fuentes nuevas) no anade **raiz independiente nueva**
ni claim que cambie la decision segun el umbral del protocolo, y las
contradicciones estan resueltas o identificadas como hueco. Repetir
ecos no es saturacion ni es evidencia. O presupuesto agotado,
diciendolo con lo que quedo sin cubrir.

**Cierre auditable.** El informe permite rehacer el camino: protocolo
(y enmiendas), flujo de busqueda con numeros, incluidos/excluidos con
motivo, matriz ACH, certeza por claim, huecos con su busqueda negativa,
limitaciones y fecha de corte. En la pizarra: subpreguntas `question`,
afirmaciones `claim` enlazadas a su subpregunta, fuentes `source`,
protocolo `protocol`; `snapshot --research` muestra protocolo,
cobertura y raices reales. Lo no resuelto se declara hueco, no se
rellena con prosa segura.

Escala por nivel: **expres** = 1 agente, 1-3 fuentes primarias abiertas,
pregunta y umbral en el brief, respuesta con fecha; **estandar** =
protocolo breve registrado, queries simetricas, verificacion de soporte
separada, un explorador por frente real, sintesis del lider;
**profundo** = todo lo anterior + protocolo en pizarra (puerta de
cierre), cribado duplicado, ACH, GRADE-lite y cierre auditable completo.
Pregunta de un dato = 1 agente, en cualquier nivel.

**Puerta de cierre en codigo** (`close --outcome success` bloquea sin):
checks `preguntas_respondidas` (>0 subpreguntas `question` y todas
respondidas), `claims_con_2_fuentes` (>=1 claim confirmado, cada
confirmado con >=2 raices independientes y >=1 fuente primaria, y
ningun claim fuera de confirmado/rechazado) y, en profundo,
`protocol` (protocolo pre-registrado completo antes de la primera
question/claim/source). `snapshot --research` muestra el estado.
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
