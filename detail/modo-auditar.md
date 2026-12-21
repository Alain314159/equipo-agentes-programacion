<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo AUDITAR

Producto: informe priorizado de hallazgos **verificados**, no codigo.
Riesgo principal: inventar. No se implementa nada auditando; lo aprobado
pasa a arreglar/crear/refactorizar.

1. **Inventario determinista antes que IA** (gratis): mapa del repo
   (`scripts/repo_map.py <ruta>`, orienta frentes), SBOM (syft),
   OSV-Scanner para CVE (priorizar por explotacion real KEV/EPSS y
   alcanzabilidad, no solo CVSS), endoflife.date para vigencia (aviso a
   180 dias), outdated por ecosistema, Semgrep/CodeQL, Gitleaks, Trivy
   si hay contenedores (fijar por SHA), axe-core/Lighthouse si hay web,
   cobertura y mutacion acotada para tests, licencias SPDX.
   Dependabot o Renovate, uno, no ambos.
2. **Frentes en paralelo solo en dimensiones que el proyecto tenga**:
   tecnologias y vigencia; alternativas y reinvencion (codigo propio que
   una libreria probada ya hace; tabla de comparacion justa: encaje,
   mantenimiento, seguridad, licencia, coste total 3 anos, salida;
   coste de migracion estimado; "mas moderno" no es evidencia; el
   "no cambiar" tambien se registra); arquitectura/deuda (donde duele
   cambiar: churn x complejidad); seguridad alcanzable; rendimiento
   medido; accesibilidad; tests; datos e infraestructura.
3. **Hallazgo falsable obligatorio**: archivo:linea o dependencia@version,
   escenario concreto de fallo o coste, evidencia (salida de herramienta,
   version y fecha, enlace oficial), arreglo propuesto y como se
   comprobaria. Sin eso no entra. Lista de no-reportar: estilo de linter,
   preferencias sin impacto.
4. **Verificacion adversarial**: verificador independiente intenta
   refutar cada hallazgo; veredicto confirmado/incierto/descartado;
   severidad final la pone el verificador. Solo confirmado entra al
   informe principal.
5. **Priorizacion** impacto x riesgo x exposicion / esfuerzo:
   hacer ya / planificar / vigilar / no hacer, con siguiente paso concreto.

**Pipeline en la pizarra** (bruto -> canonico -> veredicto -> prioridad
-> retest; la pizarra es el registro, no un informe paralelo):
- **Bruto**: cada candidato entra como `publish <autor> finding
  "<titulo>" --meta '{"location":"ruta:linea","scenario":"...",
  "evidence":"...","fix":"...","check":"..."}'` (nace `proposed`,
  nadie se autoverifica con su nombre; identidad con token por agente, ver
  `detail/pizarra.md`). Lo que no cumple el formato no entra.
- **Canonico**: deduplicar por causa raiz, no por sintoma, en lote
  antes de asignar verificadores: `B dedup-candidates` sugiere pares
  (banda sugerir J>=0.30, cola 0.15-0.30; nunca fusion automatica) y
  solo el coordinador fusiona con `B dedup --canonical X --dup Y
  --by <lider> --reason "..."` (Y pasa a `status=duplicate`, fuera de
  la cola de verdict y de la estadistica de rejected; X acumula
  `variants[]` como checklist de arreglo/retest; reversible con
  `B undedup --dup Y --by <lider>` y resucita si X cae rechazado).
  No retirar duplicados con `reject`: contamina la precision; severidad
  propuesta y dimension numerica 0-10 en el meta
  (`impact/risk/exposure/effort` si vienen: `"impact":"media"` se
  rechaza) y `bucket` en `hacer-ya|planificar|vigilar|no-hacer`.
- **Veredicto**: verificador independiente (nunca el autor; la pizarra
  lo bloquea por nombre —token por agente, integridad de proceso—) con `B verdict <seq> --by <verificador> --status
  confirmed|uncertain|rejected --final-severity critica|alta|media|baja
  --reason "..." --evidence "..."`. Solo `confirmed` entra al informe
  principal; `uncertain` va aparte con que lo resolveria.
- **Prioridad**: `B snapshot --findings` da confirmados ordenados por
  bucket (hacer-ya/planificar/vigilar/no-hacer) y puntuacion; el informe
  sale de ahi, no de memoria. Siguiente paso y dueno por hallazgo.
- **Retest**: tras el arreglo, el verificador repite el `check` del
  hallazgo y publica el resultado enlazado; sin retest verde o excepcion
  con caducidad, la auditoria no se cierra. En codigo: `test-result`
  verde (`exit_code: 0`) con `meta.retest_of: <seq del finding>`, de un
  agente distinto del autor (cadena incluida) y posterior al verdict;
  o excepcion declarada en el meta del finding
  (`retest_exception` texto real + `retest_exception_expires` ISO
  futura) Y `approval` estructurada de lider o del verificador (nunca
  el autor) con `scope:"retest_exception:<seq>"`, `hash` y `expires`.
  La excepcion autodeclarada sin esa approval no basta.
Exito = hallazgos confirmados sin falsos positivos que se convierten en
decisiones, no longitud del informe.

### Auditoria estricta (nivel profundo, y por defecto en seguridad)

Evidencia: ningun metodo solo caza todo (7 SAST juntos perdieron 70,9%
de CVE reales; fuzzing y SAST apenas se solapan; auditor IA sin filtro
~80% falsos positivos). Rigor = capas que fallan distinto.
0. **Alcance y criterio escritos antes de leer**: commit exacto,
   dentro/fuera, criterio nombrado (ASVS nivel, MASVS en movil, CWE) y
   cobertura declarada por dimension (exhaustivo automatizado / manual
   dirigido / muestreado con regla: un defecto en la muestra = buscar
   la clase en todo). "Sin hallazgos" sin alcance no dice nada.
1. **Threat model ligero antes de repartir frentes**: activos,
   fronteras de confianza, STRIDE por frontera, matriz de autorizacion
   (endpoint x auth requerida x aplicada) si hay endpoints. Decide
   donde va el tiempo manual.
2. **Taint nombrado**: mapa de entradas; source->sanitizer->sink con
   cadena archivo:linea completa o no es hallazgo de inyeccion.
   Sanitizador correcto para ESE sink. Incluir segundo orden (dato
   guardado que vuelve).
3. **Puntos ciegos obligatorios** (lo que las auditorias pierden):
   logica de negocio (saltar/repetir/reordenar pasos, valores del
   cliente), autorizacion entre usuarios/tenants (dos cuentas por rol,
   IDOR en lectura/escritura/borrado/export), concurrencia TOCTOU e
   idempotencia, fail-open y escrituras parciales, migraciones
   viejo/nuevo conviviendo, secretos en historial completo (revocar
   antes que limpiar), dependencias transitivas e install scripts,
   configuracion efectiva desplegada y permisos reales, terceros con
   acceso, backups nunca restaurados.
4. **Tres puertas del verificador**: alcanzabilidad, explotabilidad
   con prerrequisitos reales, impacto calibrado en este sistema.
   Disposicion cerrada: verdadero positivo / falso positivo / riesgo
   aceptado con caducidad / no aplica; desestimar exige camino roto
   probado, no duda. Hallazgo de comportamiento sin reproduccion
   ejecutada = maximo incierto, nunca confirmado. Critico cruzado
   (otro agente Muse ciego) solo sobre confirmados.
5. **Variantes**: tras cada confirmado, buscar la clase entera en todo
   el codigo antes de cerrar (metodo Project Zero). Causa raiz, no
   instancia.
6. **Informe comprobable + retest**: alcance, metodologia, hallazgos
   condicion-criterio-causa-efecto-recomendacion, dueno y fecha por
   hallazgo; la auditoria termina verificando arreglos o excepcion con
   caducidad, no en el informe. Precision propia registrada
   (confirmados/descartados); frente que descarta >80% tiene mal el
   prompt o la dimension. Declarar no cubierto siempre; recall real
   ~50% en el mejor caso: reduce riesgo, no certifica ausencia.

**Puerta de cierre en codigo** (`close --outcome success` bloquea sin):
checks `findings_con_verdict` (ningun finding `pending` ni
`uncertain`), `confirmados_con_retest` (cada confirmado con retest o
excepcion aprobada, arriba) y `cobertura_o_findings` (>=1 finding
decidido, o busqueda negativa con cobertura real: `close ...
--report-coverage '<zonas revisadas>'` junto al informe completo, o
`meta.coverage` en el `final-report` o en una `disclosure`
`no-finding`): auditar no cierra vacuo.
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
