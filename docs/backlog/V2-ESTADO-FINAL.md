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
- No se fuerza restauración de `appy_patched.exe` en texto plano en el host porque el antivirus lo elimina; queda custodiado como `appy_patched.exe.enc` con verificador reproducible, y el blob original permanece recuperable en el historial git.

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

## Addendum 2026-12-16: dead-drop inicial TREZ reconstruido

`reports/analysis/TREZ-DEADDROP-FALLBACK.md` reconstruye el selector inicial Reddit → Pastebin. Confirmado estáticamente: Reddit `Over_Media6257/.../miks/.json` se intenta primero y `pastebin.com/raw/FgUMQ9vE` es fallback condicional cuando Reddit produce el sentinel de error. El contrato de salida son dos strings consumidos por el emisor Telegram `sendDocument`; `FgUMQ9vE` no es equivalente a `E3s5iTTz`, que pertenece a la etapa posterior SystemSP/Dropbox. La asignación exacta primera línea=bot token y segunda=chat id queda como inferencia fuerte, no como observación contra credenciales reales del operador.

## Addendum 2026-12-16: validación Sigma-Sysmon

Se añadió `scripts/detection/validate_sigma_sysmon.py` y se validaron las 12 reglas Sigma contra 37.631 eventos Sysmon disponibles. Artefactos: `reports/analysis/SIGMA-SYSMON-VALIDATION.md`, `reports/analysis/sigma-sysmon-validation.json` y `reports/analysis/SIGMA-SYSMON-VALIDATION-ANALISIS.md`.

Resultados materiales:

- `trez_execution_marker.yml` validada con dos verdaderos positivos.
- `trez_av_scan_tasklist.yml` corregida tras detectar un falso negativo real causado por el filtro de shell; ahora validada con cuatro coincidencias.
- `systemsp_directory_creation.yml` corregida tras detectar un falso positivo de diseño causado por copias de evidencia del analista; ahora se limita a `C:\ProgramData\SystemSP\`.
- El resto de reglas sin coincidencias queda correctamente clasificado como no validado por ausencia de telemetría/campaña o laguna de ventana, no como comportamiento refutado.

Esto cierra sustantivamente la revisión práctica de las reglas Sigma existentes (`P2-028`) y deja `P2-029` parcialmente cerrado: validación local documentada contra la telemetría disponible, sin medición de falsos positivos en producción.

## Addendum 2026-12-16: validación de schemas YARA/STIX/Suricata

`reports/analysis/DETECTION-SCHEMA-VALIDATION.md` cierra `F19-014` para alcance v2. Resultados: 4/4 reglas YARA compilan con `yara-python 4.5.4`; 12/12 reglas Sigma parsean/convierten con `sigma-cli 4.1.2`; el bundle STIX 2.1 es válido con `stix2-validator 3.3.2`; Suricata 7.0.7 carga 8/8 reglas con 0 fallos.

Se corrigieron las advertencias STIX materiales de vocabulario/descripciones mediante `scripts/static/update_iocs_stix.py` (`stix_normalized=25`). Persisten solo advertencias `{103}` por IDs UUIDv5 deterministas, conservados deliberadamente por trazabilidad; no son errores de schema. La validación Suricata es de motor/sintaxis, no replay PCAP ni eficacia en producción.

## Addendum 2026-12-16: replay Suricata y mitigación pasiva TLS

Se implementó `scripts/detection/replay_suricata_pcaps.py` y `detection/suricata/gminst4ll_tls_dns_hunting.rules`. Artefactos: `reports/analysis/SURICATA-PCAP-VALIDATION.md`, `reports/analysis/suricata-pcap-validation.json` y `reports/analysis/SURICATA-TLS-HUNTING-ANALISIS.md`.

Resultados materiales: la regla URI original `9000001` disparó una vez sobre `/raw/FgUMQ9vE` en el PCAP con HTTP claro; los PCAPs HTTPS produjeron 0 alertas URI como era esperado; las reglas pasivas DNS/TLS-SNI produjeron visibilidad de dominio y la correlación Pastebin→Dropbox disparó por TLS y DNS en `packets_20261215_072817.pcap`.

Esto supera la limitación de ausencia de replay y reduce la ceguera HTTPS. No afirma eficacia en producción: las alertas atómicas son hunting sobre servicios legítimos, no recuperan paths/tokens dentro de TLS, y falta baseline benigno para medir falsos positivos.

## Addendum 2026-12-16: correlación endpoint-red y atribución de proceso

`scripts/detection/correlate_suricata_sysmon.py` implementa la correlación recomendada para compensar la ceguera TLS. Resultados en `reports/analysis/ATTRIBUTION-SURICATA-SYSMON.md`: Sysmon EID 22 atribuye la consulta `www.reddit.com` directamente a `C:	ools\TREZ_cor.exe` (11:22:42) y EID 3 muestra su conexión inmediata a 443; las consultas `pastebin.com` del fallback aparecen un segundo después con `<unknown process>` (laguna conocida de atribución DNS de Sysmon, no refutación).

Limitación honesta: PCAPs y exportaciones Sysmon pertenecen a ventanas/campañas distintas, por lo que el join temporal directo alerta-Suricata↔proceso no es comprobable en el corpus actual. Queda como lección de laboratorio: capturar PCAP y Sysmon en la misma ventana en futuras campañas.
