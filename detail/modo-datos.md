<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo DATOS / ML (breve)

Entregable: un numero honesto, no un modelo bonito. Definir metrica y
decision que habilita -> baseline trivial (regla/media/modelo simple)
antes que nada -> split que respeta el futuro (tiempo/grupo, sin fuga:
nada de estadisticas calculadas con el test) -> un cambio por iteracion
medido contra el baseline, como optimizar -> error analizado por
segmentos, no solo media -> deriva y caducidad del dato/modelo con
fecha de revision. Datos personales: minimo necesario, fuera de
servicios externos sin autorizacion (ver privacidad). Sin baseline ni
split honesto, cualquier mejora es sospechada, no verificada.

**Puerta de cierre en codigo** (`close --outcome success` bloquea sin
las dos; checks `baseline_y_after`, `split_declarado`):
- Par `measurement` baseline/after de la misma metrica, unidad y
  direccion: `publish <autor> measurement "..." --meta
  '{"metric":"<m>","unit":"<u>","value":<n>,"phase":"baseline|aa|after","direction":"lower|higher","dispersion":<n opcional>}'`.
  Hacen falta >=3 baselines (o `meta.baseline_exception` con texto
  real en una de las mediciones) y un `after` posterior a los
  baselines que mejore la media baseline mas alla de la dispersion
  (la mayor declarada en baseline/aa): en `lower`, `after < media -
  dispersion`; en `higher`, al reves. Una mejora dentro del ruido no
  cierra.
- Split declarado: algun evento vigente con `meta.split` (texto real
  que describe el corte tiempo/grupo sin fuga), p. ej. en la
  measurement baseline o en una `decision`. Sin split registrado, el
  numero no cierra aunque el par exista.
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
