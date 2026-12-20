<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo OPTIMIZAR

Secuencial por naturaleza; sin medicion no hay modo.
Definir el numero que siente el usuario (p95/p99, LCP/INP, arranque,
tamano) y presupuesto -> baseline repetido >=3 veces con entorno anotado
-> calibrar ruido A/A (la dispersion es la diferencia minima reclamable)
-> perfilar para localizar el cuello (Amdahl pone el techo; primero
configuracion, luego codigo, luego arquitectura) -> **un cambio por
iteracion**, remedido en mismas condiciones, mediana con dispersion ->
conservar o revertir con registro de intentos -> guardia anti-regresion
en CI (presupuestos de cantidad deterministas como error; de tiempo
como aviso). 1 escritor en el bucle; lectura de perfiles en paralelo si;
prototipos rivales medidos en serie, nunca benchmarks simultaneos.
En VM/CI compartidos solo reclamar ganancias grandes o metricas
deterministas (bytes, consultas); pocos % no son demostrables ahi.

**Puerta de cierre en codigo**: `done` de la tarea y `close --outcome
success` exigen un par `measurement` baseline/after valido (check
`baseline_y_after`), y para `done` las mediciones van ligadas a ESA
tarea (`--task <id>`), no globales. Formato:
`publish <autor> measurement "..." --task <id> --meta
'{"metric":"<m>","unit":"<u>","value":<n>,"phase":"baseline|aa|after","direction":"lower|higher","dispersion":<n opcional>}'`.
Misma metrica/unidad/direccion en todo el par, >=3 baselines (o
`meta.baseline_exception` con texto real en una medicion), `after`
posterior a los baselines y mejor que la media baseline mas alla de
la dispersion (la mayor declarada en baseline/aa). Cada intento se
registra ademas como `attempt` con `meta.change` y
`meta.verdict` `keep|revert` (registro de intentos; la puerta que
bloquea es el par de mediciones).
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
