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
