<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo ARREGLAR

Dos submodos. En ninguno escriben dos agentes el mismo bug.

**Causa conocida/localizada, reproducible: 1 agente, 5 pasos, sin
pizarra ni ceremonia.**
1. Reproducir: test/script minimo que falla hoy (rojo antes, verde despues).
2. Localizar causa raiz leyendo solo lo necesario.
3. Arreglo minimo en la causa, no en el sintoma; nada fuera de alcance.
4. Verificar: reproduccion pasa + tests del modulo + lint/build.
5. Entregar: commit/PR con causa, arreglo y verificacion; el test queda
   como regresion.
Fuera: especificacion, opciones, contratos, reservas, revision por defecto.
Revisor fresco solo si riesgo (datos, seguridad, interfaz compartida,
concurrencia) o diff no pequeno. Segunda opinion de otro agente Muse opcional.

**Causa desconocida o intermitente: 1 escritor + diagnostico cientifico.**
Sin reproduccion no hay arreglo; sin explicacion no se toca codigo.
Capturar sintoma exacto; reproducir y cuantificar tasa de fallo;
minimizar (delta debugging); hipotesis rivales con prediccion y
experimento mas barato que las refute; biseccion en tiempo
(`git bisect run`), entrada y pila/config; instrumentar donde hay
ceguera. Causa raiz = explica todos los sintomas y predice como
hacerlo aparecer/desaparecer. Equipo solo de lectura si no reproduce,
la causa no aparece o el rastro cruza modulos: cada explorador defiende
una hipotesis; uno solo arregla. Dos intentos sin converger: parar y
replantear hipotesis, no parchear. Varios bugs independientes a la vez:
equipo completo, un namespace por bug.

**Estados intermedios y salidas** (un bug no solo termina "arreglado";
cada estado se publica con siguiente accion y dueno, ninguno queda en
silencio): reportado -> reproducido | no-reproducido -> causa localizada
| hipotesis viva -> mitigado -> corregido -> verificado -> cerrado.
Salidas validas, cada una con su evidencia:
- **Corregido**: causa raiz + test de regresion rojo->verde + variantes
  buscadas (la clase entera: mismo patron en otros call sites/versiones,
  con busqueda negativa registrada si no hay mas).
- **Mitigado, no corregido**: workaround/flag/rollback que corta el
  dano; se registra como tal con dueno, fecha de caducidad y condicion
  de reapertura. Mitigar no cierra el bug ni cuenta como arreglo.
- **Datos reparados**: si el bug corrompio datos, el arreglo de codigo
  no basta; reparacion aparte con dry-run, conteo antes/despues,
  script idempotente y reversible, y verificacion de que no quedan
  filas afectadas. Sin esto, salida incompleta aunque el codigo este bien.
- **No reproducido**: evidencia de busqueda negativa (entorno, pasos,
  tasa intentada) y que dato lo reabriria; no se cierra como falso.
- **No es bug / duplicado / bloqueado externo / riesgo aceptado**:
  con la especificacion citada, el original enlazado, el bloqueo y su
  dueno, o la aceptacion con caducidad, respectivamente.

**Puerta de cierre en codigo** (check `evidencia_test_o_errores`):
`close --outcome success` exige un `test-result` verde vigente
(`meta.command`, `meta.exit_code: 0`, `meta.sha`) o errores contados
antes/despues con mejora (`close --errors-before N --errors-after M`,
M < N). En nivel profundo, si dos tareas `done` solapan archivos, se
exige ademas `integration` con `meta.state: "merged"` cuyo
`merged_sha` case un `test-result` verde y cuyo autor no sea ninguno
de los duenos solapados (integracion independiente, check
`integracion_profunda`).
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
