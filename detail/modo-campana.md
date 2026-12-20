<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo CAMPANA (distribucion / referidos)

Entregable: placements verificados en canales de terceros y **canjes
medidos**, no enlaces publicados. Exito = canjes atribuibles por ola sin
dano a la cuenta ni a la comunidad; publicar mucho con cero canjes es
actividad, no resultado. Lectura de canales en paralelo; **un solo
publicador por canal/cuenta a la vez** (nunca dos agentes publicando en
el mismo canal: candado por canal, publicacion en serie). Campana
siempre lleva pizarra/registro maestro, tambien en expres: el nivel
reduce ceremonia, nunca registro, disclosure ni baseline. Estandar por
defecto; profundo si cuenta principal, dinero, codigo escaso o muchos
canales, con verificador independiente de reglas/disclosure/privacidad
antes de cada ola.

**Fase 0 — baseline, terminos, reglas y blacklist, antes de publicar.**
Leer los terminos del programa en fuente oficial: elegibilidad, ventana
de canje, limite de usos, caducidad del codigo, que cuenta como canje y
que esta prohibido (autorreferido, incentivo, donde se puede compartir).
Reglas de cada canal candidato: autopromocion permitida o no, disclosure
exigido, frecuencia, formato, donde va el codigo/enlace. **Blacklist
escrita**: canales vetados por el usuario, comunidades donde ya hubo
retirada o warning, propiedades propias si estan excluidas, canales que
exigen datos personales o pago para publicar. **Baseline registrado**:
canjes y usos restantes antes de empezar, con fecha/hora y fuente (la
pantalla oficial del programa); sin baseline no hay delta atribuible.
Codigo caducado o agotado no se distribuye. Si los terminos prohiben
esta distribucion, no se publica: se reporta y se para.

**Assets: valor primero, disclosure junto al codigo.** Cada asset vale
sin el codigo (tutorial, guia, comparativa, lista, respuesta real a una
pregunta real); si quitando el codigo no queda nada util, no se publica
ahi. **Disclosure visible junto al codigo/enlace, antes de usarlo**, no
enterrado al final: texto claro del beneficio mutuo ("si usas mi codigo,
ambos recibimos X", adaptado a lo que los terminos garantizan, sin
prometer mas). Variantes por canal y audiencia: la copia identica masiva
es spam para la comunidad y para los filtros. **Privacidad: primer
nombre como maximo** en todo lo publico; nada de apellidos, email,
direccion, fecha de nacimiento ni datos de cuenta, tampoco en metadatos,
nombres de archivo o parametros del enlace. Revisar el asset entero
antes de publicar, no solo el parrafo del codigo.

**Olas escalonadas por tiers, una variable por ola.** Tier 1: mayor
encaje y menor riesgo (directorios de referidos, comunidades donde la
autopromocion esta permitida y el tema encaja). Tier 2: encaje medio.
Tier 3: canales amplios de menor encaje, solo si las olas previas no
dieron warning y dieron alguna senal. Escalonar tambien en tiempo:
respetar la frecuencia de cada canal, no todo el mismo dia a la misma
hora. **Una variable por ola** (canal, o asset, o audiencia, o horario;
no todo a la vez) o no se puede atribuir el resultado. Antes de cada ola
se escribe: hipotesis, placements previstos, ventana de medicion y
umbral para seguir/cambiar/parar. Escalar por volumen con cero canjes y
cero senal no es una ola, es ruido: cambiar la variable o parar.

**Registro maestro de placements.** Cada placement entra en la pizarra
al publicar, no de memoria al final, y se verifica en vivo (la URL abre
y el disclosure se ve junto al codigo):
`publish <autor> placement "..." --meta '{"url":"https://...",
"channel":"...","disclosure":"<texto exacto publicado>",
"status":"published","wave":1,"tier":1,"expires":"YYYY-MM-DD"}'`
(`expires`, `wave`, `tier`, `asset` opcionales; `status` en
planned|published|pending|removed|expired|warning). Cambio de estado =
nuevo evento `placement` de la misma URL (el ultimo manda; el historial
queda). El registro es la fuente de verdad si el codigo cambia: de ahi
sale la lista completa de sitios a actualizar o retirar.
`snapshot --campaign` da placements vigentes, warnings, caducados y
canjes por ola.

**Medicion: canjes por ola, no enlaces.** `publish <autor> redemption
"..." --meta '{"delta":<canjes nuevos>,"wave":<ola>}'` o `{"count":
<total acumulado observado>}` (exactamente uno), medido en la ventana
definida para la ola y comparado contra baseline y ola anterior.
Enlaces, vistas y clics son diagnostico, no resultado. Atribucion
honesta: canje que no se puede ligar a una ola se registra sin ola, no
se reparte a ojo; correlacion temporal no prueba que canal fue. La
decision de cada ola (seguir, cambiar variable, parar) se toma con
canjes, no con placements.

**Vigilancia de caducidades.** Cada placement con `expires` (pool o
directorio que caduca, post que se archiva, ventana del codigo) se
vigila: `next-actions` marca `placement-caducado`. Renovar solo si el
canal sigue rindiendo y las reglas vigentes lo permiten; si no,
retirar y actualizar el registro. Si el codigo cambia o se agota, se
actualizan o retiran **todos** los placements del registro maestro, no
los que uno recuerde. Cadencia de vigilancia proporcional a la ventana
de canje; avisar solo si hay canje, warning o caducidad que exija accion.

**Parada dura ante warning.** Primer warning, retirada o bloqueo en un
canal: **parar ese canal de inmediato**, registrar el placement con
`status":"warning"`, no republicar una variante ni usar otra cuenta
para esquivarlo. Warning sobre la cuenta o el programa = parada total
de la campana hasta decision del usuario. Resolver = retirar o corregir
segun la regla infringida y registrar el nuevo estado de la misma URL;
apelacion solo por la via oficial si existe. Con warning sin resolver
no hay cierre success (puerta en codigo) y `next-actions` lo marca
`placement-warning` hasta resolverlo.

**Cierre.** Codigo agotado (usos restantes 0) o ventana cerrada:
retirar o actualizar los placements donde se pueda, marcar
removed/expired, e informar canjes por ola, coste, canales que rindieron
y los que no, warnings y como se resolvieron, placements que quedan
vivos y su caducidad. Tambien se cierra por saturacion (olas sin canjes
ni senal) o por parada, diciendolo. Cierre success en la pizarra exige
placements con disclosure, al menos un `published` real (un `planned`/
`pending` no cuenta como publicado), sin warning ni caducado sin
resolver y sin regresion de canjes.

**Prohibido siempre, en cualquier nivel:** autorreferido (canjear el
propio codigo, tambien con cuentas controladas), cuentas falsas, spam
(copia masiva, frecuencia contra las reglas, publicar donde no encaja),
DM frio o mensajes no solicitados, comprar canjes/codigos/cuentas,
incentivar contra los terminos, ocultar o enterrar el disclosure,
esquivar un ban o warning con otra cuenta. Si un canal solo funciona
haciendo eso, ese canal queda fuera de la campana.
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
