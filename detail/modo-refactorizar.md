<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Modo REFACTORIZAR / MIGRAR

Contrato: **comportamiento identico**. Dos mitades medidas por separado:
la migracion ocurrio (lo viejo desaparecio) y el comportamiento se
conservo. Nunca reescritura libre de un agente.
1. Inventario y mapa de dependencias; orden hojas -> raiz.
2. Red de tests de caracterizacion **antes** de cambiar, bloqueada
   durante la migracion (quien migra no la edita).
3. Costura antes que cambio: branch by abstraction / strangler / flag;
   datos con expand-contract, nunca destructivo en un paso.
4. Codemod determinista primero (OpenRewrite, ast-grep, libcst) para lo
   mecanico; probado en zona piloto, bucle receta -> fallos -> receta.
5. Cola semantica: agentes por zonas disjuntas del grafo, contrato =
   caracterizacion verde + lo viejo eliminado en su zona.
6. Paridad y despliegue gradual si hay produccion; rollback por zona y
   por flag disenado antes.
7. Retirada de lo viejo y auditoria final: grep de que no queda uso.
Zona que no converge en dos rondas se aparca; las demas siguen.

**Puerta de cierre en codigo** (check `paridad_completa`; tambien
bloquea el `done` de cada tarea): cada tarea declara su zona al
crearla, `task <id> --title ... --meta '{"zone":"<zona>"}'` (sin zona
ni exencion, el `done` se rechaza: la paridad no es evadible), y cada
zona declarada alguna vez necesita un `parity-result` vigente
migrado: `publish <autor> parity-result "..." --meta
'{"zone":"<zona>","green":true,"old_remaining":0,"command":"<comando de caracterizacion>"}'`
(`green` + `old_remaining: 0` exige `command`; el ultimo resultado por
zona manda, `snapshot --zones` lo muestra). El cierre exige >=1 zona
migrada (o exencion aprobada) y todas las zonas migradas. Salidas
aprobadas, nunca autodeclaradas:
- Exencion de una tarea: `meta.parity_exempt` con motivo real (>=10
  caracteres, o `true` + `meta.parity_exempt_reason`) en la tarea Y
  `approval` de lider (no el dueno) con
  `scope:"parity_exempt:<tarea>"`, `hash` y `expires` ISO.
- Retirar/cambiar la zona declarada no lava su paridad: solo la retira
  una `approval` de lider con
  `scope:"zone_change:<tarea>:<origen>-><nueva|->"` y el destino debe
  ser real (la tarea ya esta en `<nueva>`, o salio de `<origen>` si
  `->-`).
En nivel profundo, si dos tareas `done` solapan archivos, se exige
ademas `integration` merged cuyo `merged_sha` case un `test-result`
verde y cuyo autor no sea ninguno de los duenos solapados (check
`integracion_profunda`, igual que en arreglar/crear).
Puertas genericas siempre, en cualquier modo: `sin_tareas_abiertas`
y las puertas por artefacto pendiente (lista en
`detail/pizarra.md`) bloquean `close success` aunque el artefacto
sea de otro modo.
