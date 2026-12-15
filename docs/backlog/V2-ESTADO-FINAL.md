# Estado final backlog v2 — cierre 2026-12-16

Este documento sustituye al estado inicial como índice de cierre. Las fases condicionales F10/F11/F12 permanecen cerradas por ausencia de endpoint/memoria/red víctima.

## Fases cerradas

| Fase | Estado final | Referencia |
|---|---|---|
| F00 alcance/hipótesis | cerrada | `reports/analysis/FASE00-ALCANCE-HIPOTESIS.md` con resolución final |
| F01 inventario/custodia | cerrada | `evidence/inventory/EVIDENCE-ADDENDUM-20261215.md` |
| F02/F03 triage | cerrada | `reports/analysis/TRIAGE-V2-F02F03.md` |
| F04 reversing TREZ | cerrada para alcance v2 | gate/endgame resuelto; overlay refutado en `TREZ-OVERLAY-CARVING.md` |
| F05 extracción | cerrada | extracción y hashes consolidados |
| F06 payloads PyInstaller | cerrada | `postevak` desempaquetado; `PYINSTALLER-PAYLOADS.md` |
| F07 Pulsar | cerrada con decisión de no ejercitar comandos intrusivos | comandos benignos + clipper validados; HVNC/keylogger/webcam quedan capacidad implementada, no observación |
| F08/F09 reversing/relaciones | cerrada | grafo de procedencia y timeline |
| F13 dinámico | cerrada | `DINAMICO-INFRA-DEADDROP.md`, sección cierre F13 |
| F14 timeline/correlación | cerrada | `TIMELINE-F14-UNIFICADO.md` |
| F15/F16/F17 detecciones | cerrada | YARA/Sigma/Suricata/queries validados sintácticamente y contra telemetría documentada |
| F18 IoC/ATT&CK/MBC/STIX | cerrada | `detection/` + `detection/mbc/mbc-mapping.md` |
| F19 framework/calidad | cerrada | `FRAMEWORK-F19-REPRODUCIBILIDAD.md` |
| F20/F21 informe/release | cerrada | `reports/INFORME-FINAL-GMINST4LL.md` + `release/RELEASE-NOTES-v2.md` |

## Decisiones de no ejecución

- No se ejercitan keylogger, HVNC, webcam, audio, remote shell ni comandos intrusivos de Pulsar. Motivo: el valor incremental de defensa es bajo frente al riesgo operativo; ya existe evidencia suficiente de implementación y comunicación. Se documentan como capacidad implementada, no como comportamiento observado.
- No se interactúa con infraestructura viva. Los indicadores de plataforma son históricos.
- No se fuerza restauración de `appy_patched.exe` en el host porque el antivirus lo elimina; el blob permanece en git y las copias de análisis están en `derived/`.

## Limitaciones permanentes

- `start.zip` original no disponible.
- ADS/MOTW no preservado.
- Telegram exfil implementada pero no observada.
- Causa exacta del fallo `E3s5iTTz` inferida, no localizada a línea Rust exacta.
- Efectos destructivos SystemSP no observados por uso deliberado de payload neutralizado.
- Sin endpoint/memoria/red víctima real.

## Snapshot final

- `final-analysis-20261215` quedó verificado como snapshot actual tras desbloquear la operación live sin apagar la VM. La VM volvió a `running` y `CurrentSnapshotName=final-analysis-20261215`.
- `post-pulsar-c2-20261215` permanece como snapshot histórico adicional. Reversión a `clean-tooled` queda como paso manual posterior si se reutiliza la VM.

## Addendum 2026-12-16: matriz protobuf y cierre Sigma

- Matriz completa de 126 subtypes protobuf-net de Pulsar reconstruida en `detection/protocols/pulsar_protobuf_matrix.{csv,json}` y explicada en `reports/analysis/PULSAR-PROTOBUF-MATRIX.md`. La ordenación quedó validada por 11/11 IDs observados dinámicamente.
- Se implementaron seis reglas Sigma pendientes/alto valor y se validaron las 12 reglas mediante parseo YAML y conversión `sigma-cli` a Splunk. Los candidatos Sigma pendientes citados en `DETECCIONES-Y-FRAMEWORK.md` quedan cerrados en lo esencial; no se reetiquetan IDs históricos del tracker porque `P1-104` pertenece a semántica de errores del escáner, no a estas reglas.

## Addendum 2026-12-16: gate E3 reacotado

`reports/analysis/TREZ-E3-GATE-STATIC-20261216.md` confirma la cadena exacta del gate y la existencia de normalización por `catch_unwind`. Conclusión corregida: el fallo es pre-red dentro de la obtención `E3s5iTTz`, pero la hipótesis Tokio/`no reactor running` sigue **no probada**; el sentinel final no discrimina panic de error ordinario reqwest/red.
