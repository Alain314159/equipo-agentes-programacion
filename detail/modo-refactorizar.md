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
