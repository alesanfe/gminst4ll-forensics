# Índice general — GMinst4ll Forensics v2

**Estado:** índice editorial vigente, actualizado 2026-12-16

## 1. Documentación vigente

Usar primero el paquete editorial consolidado:

| Documento | Contenido |
|---|---|
| `reports/publication/00-RESUMEN-EJECUTIVO.md` | resumen autónomo para dirección/DFIR |
| `reports/publication/01-INFORME-PRINCIPAL.md` | informe principal consolidado |
| `reports/publication/02-METODOLOGIA-FORENSE.md` | metodología y reproducción |
| `reports/publication/03-DIAGRAMAS-CADENA-Y-ARQUITECTURA.md` | cadena de infección y arquitectura |
| `reports/publication/04-TIMELINE-VISUAL.md` | timeline UTC con fuentes/confianza |
| `reports/publication/05-MATRIZ-CAPACIDADES.md` | capacidades por componente/evidencia/confianza |
| `reports/publication/06-OSINT-NORMALIZADO.md` | fuentes OSINT, ciclo de vida y atribución |
| `reports/publication/07-ANEXO-IOCS.md` | indicadores normalizados y advertencias |
| `reports/publication/08-ANEXO-DETECCIONES.md` | YARA/Sigma/Suricata/STIX/SIEM |
| `reports/publication/09-ANEXO-CADENA-CUSTODIA.md` | custodia, hashes y transformaciones |
| `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md` | limitaciones y preguntas abiertas |
| `reports/publication/11-REFERENCIAS-INTERNAS.md` | trazabilidad de afirmaciones |
| `reports/publication/12-NOMENCLATURA-Y-FORMATO.md` | nomenclatura y guía editorial |

## 2. Evidencia técnica detallada

`reports/analysis/` contiene los informes por línea de investigación. Los más importantes son:

- `DINAMICO-INFRA-DEADDROP.md` — dinámica TREZ/SystemSP/Pulsar, infra simulada, limitaciones.
- `TIMELINE-F14-UNIFICADO.md` — cronología estática+dinámica y matriz cruzada.
- `PYINSTALLER-PAYLOADS.md` — kamzat/WCA/postevak/WCA-Host.
- `PULSAR-NET.md` y `PULSAR-PROTOBUF-MATRIX.md` — Pulsar .NET y protocolo.
- `SYSTEMSP-ANALISIS.md` — scripts SystemSP.
- `TREZ-OVERLAY-CARVING.md` — refutación del overlay como contenedor.
- `TREZ-E3-GATE-STATIC-20261216.md` — gate pre-red `E3s5iTTz`.
- `DETECCIONES-Y-FRAMEWORK.md` y `DETECTION-SCHEMA-VALIDATION.md` — detecciones y validación.
- `SIGMA-SYSMON-VALIDATION-ANALISIS.md` — validación Sigma contra Sysmon.
- `SURICATA-TLS-HUNTING-ANALISIS.md` — hunting pasivo TLS/DNS.
- `UNIFIED-CAMPAIGN-20261216.md` — campaña unificada y límites de laboratorio.

## 3. Artefactos operativos

| Carpeta | Uso |
|---|---|
| `detection/` | reglas YARA/Sigma/Suricata, IoCs, STIX, queries SIEM, ATT&CK/MBC |
| `evidence/inventory/` | inventario, índices de evidencia y cadena de custodia |
| `release/security/` | política de publicación, auditoría y validación de redacción |
| `release/restricted/` | manifiesto de versión restringida |
| `release/public/gminst4ll-public-v2/` | snapshot público sanitizado generado |
| `scripts/release/` | construcción/validación de versiones públicas y restringidas |
| `scripts/detection/` | validadores y replay de detecciones |

## 4. Documentos históricos

Los documentos `docs/01..08` pertenecen a las fases iniciales o a estados intermedios de la investigación. Se conservan para trazabilidad, pero no son la referencia vigente cuando difieran del paquete editorial. En particular:

- `01_INFORME_PRINCIPAL_GMINST4LL.md` — informe inicial superseded por `reports/publication/01-INFORME-PRINCIPAL.md`.
- `02_BITACORA_FASES_GMINST4LL.md` — bitácora histórica con estados intermedios.
- `03_IOCS_Y_DETECCION_GMINST4LL.md` — material inicial de IoCs; usar anexos actuales y `detection/`.
- `04_OSINT_Y_CAMPANA_GMINST4LL.md` — OSINT inicial; usar `06-OSINT-NORMALIZADO.md`.
- `05_PENDIENTES_Y_PLAN_GMINST4LL.md` — plan histórico; muchas preguntas ya están cerradas.
- `07_ERRATA_Y_CORRECCIONES.md` — errata intermedia; limitaciones vigentes en el anexo actual.
- `08_MATRIZ_CAPACIDADES.md` — matriz intermedia; usar `05-MATRIZ-CAPACIDADES.md`.

## 5. Backlog y estado

- `docs/backlog/TRACKER.md` — estado renderizado de tareas.
- `docs/backlog/tracker.json` — fuente máquina del tracker.
- `docs/backlog/V2-ESTADO-FINAL.md` — cierre técnico v2.
- `docs/backlog/Backlog_maestro_GMinst4ll_Forensics.md` — definiciones y criterios de aceptación.

## 6. Regla de precedencia

Si un documento histórico contradice el paquete editorial o el informe final, prevalece esta orden:

1. `reports/publication/`
2. `reports/INFORME-FINAL-GMINST4LL.md`
3. `reports/analysis/` específico de la línea técnica
4. documentos históricos `docs/`

Esta regla evita interpretar estados intermedios de investigación como conclusiones actuales.
