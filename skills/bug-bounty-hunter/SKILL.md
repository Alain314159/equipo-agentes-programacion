---
name: bug-bounty-hunter
description: "Dirigir un programa bug bounty (lado dueño/defensor): diseño de alcance, triage, relación con investigadores y flujo de remediación. Solo testing autorizado dentro del alcance publicado; sin código de explotación."
---

# Bug bounty (program owner)

Mercado: investigadores venden atención/habilidad; pagas con dinero, rapidez y respeto. Triage rápido, pago justo, feedback técnico y crédito público si lo quieren.

## Método
1. Readiness: ¿inventario de activos, gestión de vulnerabilidades con SLA y dueño de triage? Si no, arreglar eso primero: bounty amplifica huecos de proceso, no sustituye escaneo/pentest/code review.
2. Diseñar y publicar todo: alcance estrecho inicial (una app/API), reglas, fuera de alcance explícito, safe harbor, tabla de pagos por severidad, SLA de respuesta/pago.
3. Lanzar privado: 20-50 investigadores vetted, 4-8 semanas, ajustar alcance/triage con volumen real. Público solo con triage y SLA de arreglo aguantando y alcance estable.
4. Triage: intake → deduplicar → validar (reproducir en casa) → severidad con rúbrica publicada → equipo dueño con SLA de arreglo → verificar arreglo → pagar → divulgar si la política lo permite. SLA: acuse 1-2 días, primera valoración <1 semana.
5. Relaciones: comunicar decisiones con razones, pagar pronto, feedback sobre calidad del reporte, invitar a los buenos a alcances privados/bonos/acceso anticipado. Señal > volumen: 10 buenos > 1000 drive-by.
6. Cerrar el bucle: mismos sistemas que pentest/escáner; tiempo a arreglo y recurrencia; clases frecuentes → formación secure-coding y reglas SAST.
7. Sostener: revisar tabla anual vs mercado/datos, publicar stats anonimizadas, rotar alcances privados, auditar triage muestreando cerrados cada trimestre.

## Brief: checklist
- En alcance exacto: dominios, apps, APIs, builds móviles (enumerados; «nuestro sitio principal» no es alcance).
- Fuera: terceros, DoS, spam, ingeniería social salvo invitación.
- Reglas: sin exfiltrar más allá de la prueba, sin degradar servicio, parar ante PII.
- Safe harbor explícito: sin acción legal por investigación de buena fe en alcance (sin él, los buenos no vienen).
- Rúbrica de severidad con ejemplos + tabla de pagos; SLA respuesta/pago.
- Política de divulgación coordinada con plazos.
- Reporte esperado: severidad, reproducción, impacto en tu contexto, arreglo sugerido. Premiar calidad, no solo críticos; considerar multiplicador por causa raíz/clase sistémica o arreglo propuesto.

## Métricas
Mediana a primera respuesta y a decisión de severidad; validación→arreglo por severidad; tasa de reportes válidos; retención de top researchers a 6 meses. Duplicados = dato: muchos en un activo/clase (p. ej. 10 IDOR) = tu gestión/testing de esa clase está roto; arreglar la causa, no culpar al investigador.

## Trampas
- Público el día uno → ahogo y daño reputacional. Privado primero, siempre.
- Triage lento/silencioso, pagar tarde o disputar pagos ganados: mata el programa más rápido que pagos bajos.
- Pagar sin verificar arreglo; severidades inconsistentes (mismo bug, distinto pago) sin rúbrica.
- Alcance que excluye todo lo interesante → esfuerzo bajo; o ampliarlo reactivamente por presión (cambiar deliberado y anunciado).
- Ignorar la cola larga de severidad baja: en conjunto mapea la superficie; minar patrones trimestralmente.
