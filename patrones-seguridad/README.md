# Memoria de patrones de seguridad

Patrones de fallo **confirmados** en auditorías reales de Enjambre, para
que cada auditoría nueva busque la clase entera sin depender de la
memoria del coordinador. No es una lista de CVE ni de consejos
genéricos: cada plantilla nace de un hallazgo confirmado y cita su
procedencia.

## Cómo se usa (presupuesto medido)

- `INDICE.md` es lectura obligatoria en modo seguridad: el lanzador
  (`scripts/enjambre.py`, `_rutas_lectura`) lo incluye en el brief y
  sus bytes cuentan en el presupuesto de arranque
  (`presupuesto_bytes` / defecto), igual que SKILL.md y los detail.
- Las plantillas se leen **bajo demanda**: solo las cuyas señales casen
  con la zona del agente. El índice declara los bytes de cada una
  para que ese coste sea visible antes de leerla; no se inyectan
  todas en cada brief.
- Al aplicar una plantilla, registrar la búsqueda (herramienta,
  consulta, alcance) aunque dé cero, y buscar variantes de la clase
  entera, no solo la instancia semilla.
- Una plantilla no confirma nada en un objetivo nuevo: el hallazgo
  sigue necesitando su evidencia y, en seguridad, PoC independiente.

## Formato de plantilla

Cada plantilla lleva, en este orden: título, `Estado:`, y las
secciones `## Patrón`, `## Señales de búsqueda`, `## Dónde mirar`,
`## PoC tipo`, `## Falsos positivos` y `## Procedencia`.
`tests/test_fase_g07.py` exige ese formato, que el índice liste cada
plantilla con su estado y sus bytes exactos, y que ninguna plantilla
confirmada carezca de cita de procedencia.

## Estados y regla de siembra

- `confirmado-poc`: confirmado con PoC independiente reproducida.
- `confirmado`: confirmado con evidencia ejecutada o verificación
  independiente, sin PoC independiente de esa instancia.
- `confirmado-codigo`: confirmado por cadena de código verificada,
  aún sin PoC ejecutada; no divulgar como probado.
- `generica-sin-confirmar`: plantilla genérica en `genericas/`, sin
  ningún caso en las pizarras/informes. Se marca así en el título de
  estado, en el índice y en la procedencia; nunca se cita como
  patrón confirmado.

Siembra: solo patrones que consten como confirmados en pizarras o
informes existentes, citando seq y/o informe en `## Procedencia`.
Nada de fallos inventados, inciertos o descartados como semilla: un
incierto entra cuando se confirme, con su cita. Al añadir una
plantilla: crear el archivo con el formato, añadir su línea al
índice con estado y bytes exactos, y comprobar que el arranque de
seguridad sigue bajo el presupuesto por defecto (el test lo mide
con todos los perfiles del manifiesto).

## Siembra inicial (g07)

16 plantillas confirmadas agrupadas por clase desde
buscar-fallos-linux (polkit/udisks: 41 confirmados, 4 con PoC
independiente; sudo/systemd: 4 confirmados en código) y
enjambre-perfecta (seq 518), más 2 genéricas sin confirmar
(rol que drena, fee-on-transfer) porque no constan en esas fuentes.
La inicialización y el oráculo pedidos como ejemplos sí constan:
p08 (sin inicializar, #20) y p05 (oráculo pre-auth, #14).
Detalle y recuento en el informe de la fase g07.
