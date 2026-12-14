# Backlog v2 — estado inicial tras mapeo con trabajo previo (2026-12-15)

El backlog v2 (567 tareas) conserva las 204 del v1 (172 DONE/21 PARCIAL/11 DIFERIDO) y añade 363 tareas de fase.
Mapeo honesto de las nuevas fases contra evidencia ya existente:

| Fase v2 | Estado heredado | Evidencia |
|---|---|---|
| 00 alcance/hipótesis | PARCIAL | glosario de certeza ya aplicado en docs/07 y errata; falta registro formal de hipótesis |
| 01 preservación | HECHO-PARCIAL | inventario 25/25 hashes verificados, cadena de custodia (P0 v1) |
| 02 triage | PARCIAL | fichas parciales por muestra; falta ssdeep/TLSH, ADS, overlay, capa |
| 03 PE/formatos | PARCIAL | PE info básica; falta TLS callbacks, rich header, load config |
| 04 reversing Rust TREZ | PARCIAL | análisis strings/bloque embebido; reversing profundo pendiente |
| 05 SystemSP | HECHO | informe completo scripts/persistencia/sabotaje |
| 06 PyInstaller | HECHO | max.pyc decompilado, IoC Dropbox nuevo, kamzat≡WCA |
| 07 Pulsar .NET | HECHO-PARCIAL | ilspycmd + clipper 9 monedas confirmado; falta config C2 |
| 08 PDF/INI | HECHO | informe señuelos sk-SK/milan/Canva |
| 09 OSINT | HECHO-PARCIAL | fuentes archivadas en backup framework |
| 10–12 endpoint/memoria/red | CONDICIONAL | no hay fuente víctima — correcto como condicional |
| 13 dinámico | EN CURSO ROTO TECHO | **lab operativo + ejecución validada** (ver DINAMICO-LAB) |
| 14 correlación | PARCIAL | timeline preliminar existe |
| 15–18 detecciones | PARCIAL | reglas recuperadas a detection/; falta validación contra telemetría dinámica REAL ya disponible en la VM |
| 19 framework | PARCIAL | recuperación selectiva hecha |
| 20–21 informe/release | PENDIENTE | — |

## Ventaja clave disponible ahora
La VM `gminst4ll-analysis` tiene los procesos vivos y FakeNet activo: muchas tareas de fases 13/16/17 pueden cerrarse con evidencia real en la próxima sesión (captura fr.txt pendiente en guest, procdump de pulsar para config C2, clipper test).

## Nota de continuidad
Sesión anterior agotada tras construir el laboratorio. Para ejecutar v2 sistemáticamente: continuar en sesión fresca empezando por (1) completar capturas dinámicas pendientes en la VM, (2) fase 02 triage técnico automatizable, (3) cierres formales fases 00/14/15-18.
