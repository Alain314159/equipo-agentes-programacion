<!-- Detail de SKILL.md (carga progresiva): leer entero tras enrutar; no cargar los demas modos. -->

## Brief, ambiguedad y busqueda negativa

Brief con plantilla fija y orden canonico (estable primero, volatil al
final, para cache de contexto). Plantilla real, rellenar entera; un
campo vacio se escribe "ninguno", no se omite:

```text
OBJETIVO: <entregable en una frase, comprobable>
MODO/NIVEL: <modo>/<nivel> porque <senal>; reclasificar si <disparador>
CONTEXTO: <rutas:lineas, commits, enlaces; nunca volcados de codigo>
DENTRO: <alcance exacto>   FUERA: <no-objetivos explicitos>
CONTRATO: entrada <...> -> salida <formato y tope de tokens>
RESTRICCIONES: <zona de archivos, no tocar X, privacidad, presupuesto>
EVIDENCIA EXIGIDA: <test/comando/fuente que prueba el resultado>
PUBLICAR: al descubrir lo que afecte a otros
BUZON OBLIGATORIO: al empezar y antes de entregar, `inbox <tu-nombre>` y
  ack de cada important/critical (no-afecta|ajusto|bloqueado); sin ack
  el cierre success queda bloqueado en codigo
PARADA/ESCALADO: <cuando parar, aparcar o pedir decision, y a quien>
SUPUESTOS: <cada supuesto asumido y como se invalida>
```

**Perfil y skills por agente (opcional, aditivo).** Un agente del plan del
lanzador puede llevar `perfil` y/o `skills` extra (nombre logico o ruta
contenida en las raices de skills). La biblioteca vive **dentro del repo**:
`manifiesto.json` (v2) + `perfiles/` en la raiz, resuelta relativa al
script; `perfiles_dir` del plan es solo un override. Perfiles de seguridad:
superficie privilegiada, codigo C, historial CVE, fuzzing, verificador,
PoC, divulgacion, coordinador. El manifiesto v2 declara permisos por
perfil (`fs` solo-lectura/lab/escritura, `write` con las rutas escribibles,
`exec`, `red`, `board`); el plan puede estrecharlos con `permisos` en el
agente, nunca ampliarlos. `validate` rechaza perfil/archivo/skill
inexistente, tarea `write` fuera de `permisos.write`, `role` que
sobrescribe el perfil y tarea `review` sin `reviews`, con revisor = autor
o sin `depends` transitivo hasta la tarea revisada. En modo seguridad,
agente sin perfil se rechaza salvo `sin_perfil_motivo` explicito, que
queda registrado. `launch` persiste agent/kind/reviews/perfil/permisos en
la tarea y publica el registro del agente (perfil, permisos,
`sin_perfil_motivo`, hashes sha256 de perfil/manifiesto/skills); el brief
inyecta perfil, skills a leer enteras, metodo, restricciones y permisos,
y el rol en la pizarra es el perfil. Sin `perfil`/`skills`, el plan y el
brief se comportan como antes (fuera de seguridad). **Limite honesto**:
validate+registro no impide una escritura en el sistema de archivos de un
agente con shell y el mismo uid; prevenirla exige frontera del sistema
operativo (montaje solo-lectura, uid distinto o sandbox). Una skill en la
biblioteca no mejora a un agente si su brief no se la mete.

Protocolo de ambiguedad, preguntar vs asumir. **Preguntar** (una
pregunta, con opciones y recomendacion) si la respuesta cambia el
entregable y es preferencia del usuario, o si el paso es irreversible,
toca produccion/datos/seguridad/dinero, o cuesta deshacer mas que
preguntar. **Asumir y seguir** si es reversible, hay convencion del
repo que lo decide, o el coste de equivocarse es un reintento barato.
Nunca asumir: credenciales, permisos, alcance de seguridad, datos
personales, ni que algo es publico (ver privacidad). Todo supuesto se
registra en el brief y, con pizarra, como `decision` con el supuesto,
la alternativa descartada y el disparador que lo invalida; un supuesto
que resulta falso se supersede, no se borra.

**Evidencia de busqueda negativa**: "no existe / no hay precedente /
sin variantes" solo vale con la busqueda registrada: herramienta y
consulta exacta (terminos y variantes), alcance (rutas, refs, fecha),
resultado cero y limites (generado, dinamico, privado, otro idioma).
Sin eso se dice "no encontrado en <alcance>", que es otra afirmacion.
Aplica a precedente, variantes de un bug, fuentes y hallazgos.
