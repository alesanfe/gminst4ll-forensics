# Release v2 — gminst4ll-forensics

**Fecha de preparación:** 2026-12-16  
**Estado:** release candidate editorial, pendiente de revisión humana independiente `P3-017` y tag formal `P3-018`  
**Clasificación:** análisis defensivo; contiene IoCs y descripciones de malware. No incluye instrucciones operativas para dañar sistemas.

## Contenido principal vigente

- Resumen ejecutivo: `reports/publication/00-RESUMEN-EJECUTIVO.md`
- Informe principal: `reports/publication/01-INFORME-PRINCIPAL.md`
- Metodología: `reports/publication/02-METODOLOGIA-FORENSE.md`
- Diagramas: `reports/publication/03-DIAGRAMAS-CADENA-Y-ARQUITECTURA.md`
- Timeline visual: `reports/publication/04-TIMELINE-VISUAL.md`
- Matriz de capacidades: `reports/publication/05-MATRIZ-CAPACIDADES.md`
- OSINT normalizado: `reports/publication/06-OSINT-NORMALIZADO.md`
- IoCs: `reports/publication/07-ANEXO-IOCS.md`
- Detecciones: `reports/publication/08-ANEXO-DETECCIONES.md`
- Custodia: `reports/publication/09-ANEXO-CADENA-CUSTODIA.md`
- Limitaciones: `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`
- Referencias internas: `reports/publication/11-REFERENCIAS-INTERNAS.md`
- Nomenclatura: `reports/publication/12-NOMENCLATURA-Y-FORMATO.md`
- Informe técnico final compacto: `reports/INFORME-FINAL-GMINST4LL.md`

## Evidencia técnica detallada

- Dinámica y dead-drop: `reports/analysis/DINAMICO-INFRA-DEADDROP.md`
- Instrumentación F22/TLS: `reports/analysis/F22-E3DBG-20261217.md`
- Payloads PyInstaller/postevak: `reports/analysis/PYINSTALLER-PAYLOADS.md`
- Endgame WinDate32/Pulsar: `reports/analysis/F28-ENDGAME-WCA-WINDATE32-20261219.md`
- Capstone deploy vía tasking: `reports/analysis/CAPSTONE-PULSAR-TASKING-DEPLOY-20261221.md`
- Evolución v2026 clipper/miner: `reports/analysis/WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md`
- Historial git del actor (2 años): `reports/analysis/GIT-HISTORY-RECOVERY-MISSING-LINK-20261221.md`
- OSINT refresh/infra viva: `reports/analysis/OSINT-REFRESH-20261220.md`
- Overlay TREZ refutado: `reports/analysis/TREZ-OVERLAY-CARVING.md`
- Triage F02/F03: `reports/analysis/TRIAGE-V2-F02F03.md`
- Timeline F14: `reports/analysis/TIMELINE-F14-UNIFICADO.md`
- Pulsar .NET: `reports/analysis/PULSAR-NET.md`
- Matriz protobuf Pulsar: `reports/analysis/PULSAR-PROTOBUF-MATRIX.md`
- Validación Sigma/Sysmon: `reports/analysis/SIGMA-SYSMON-VALIDATION-ANALISIS.md`
- Validación de schemas: `reports/analysis/DETECTION-SCHEMA-VALIDATION.md`

## Artefactos operativos

- MBC: `detection/mbc/mbc-mapping.md`
- ATT&CK Navigator: `detection/attack-navigator/navigator_layer.json`
- STIX/IoCs: `detection/stix/stix_bundle.json`, `detection/iocs/`
- YARA/Sigma/Suricata/SIEM queries: `detection/`
- Copia pública sanitizada estable: `release/public/gminst4ll-public-v2/`
- Copia pública sanitizada con addendum F22: `release/public/gminst4ll-public-v2-f22/`
- Manifiesto público F22: `release/public/gminst4ll-public-v2-f22/PUBLIC-RELEASE-MANIFEST.json`
- Manifiesto restringido: `release/restricted/RESTRICTED-RELEASE-MANIFEST.json`
- Changelog: `release/CHANGELOG-v2.md`

## Novedades respecto al estado inicial

- Resolución dinámica del gate TREZ/SystemSP con infraestructura controlada.
- Refutación del overlay TREZ como contenedor carvable.
- Unpacking completo de `postevak` y script reproducible.
- Similitud kamzat/WCA validada por hash criptográfico, ssdeep y TLSH.
- Clipper BTC Pulsar validado contra C2 emulado.
- PCAP/Sysmon/snapshots/limitaciones dinámicas cerradas.
- Reglas YARA, Sigma, STIX y Suricata validadas estructuralmente; Sigma además validada contra corpus Sysmon disponible.
- Paquete editorial consolidado creado en `reports/publication/`.
- Documentos de entrada actualizados y documentos legacy marcados como históricos/superseded.
- Snapshot público sanitizado generado inicialmente con 95 entradas de manifiesto y validado con 0 hallazgos de patrones, 0 fugas exactas y 0 artefactos prohibidos.
- Extracción avanzada F22: ejecución normal de TREZ llega hasta E3; error interno exacto `tls connection init failed` antes de HTTP. Snapshot público aditivo `release/public/gminst4ll-public-v2-f22/` generado con 96 entradas y validado con 0 hallazgos.

## Notas de publicación

- La versión pública es un snapshot sanitizado; no procede de `.git` ni incluye historial.
- La versión pública no incluye muestras, binarios, contenedores, tokens, chat IDs, correos, handles ni contraseñas operativas.
- URLs sensibles de payload/dead-drop se redactan en público; URLs no sensibles se defangan. La infraestructura es histórica/volátil.
- La versión restringida sigue siendo el expediente completo bajo control de acceso; `release/restricted/` solo contiene inventario/manifiesto, no una segunda copia de muestras.
- `appy_patched.exe` permanece preservado como contenedor cifrado `appy_patched.exe.enc`; ver `reports/publication/09-ANEXO-CADENA-CUSTODIA.md`.

## QA automatizado actual

- Consistencia editorial: `scripts/release/check_publication_consistency.py` → 13 documentos, 0 errores, 0 advertencias.
- Auditoría de patrones sensibles sobre copia pública → 0 hallazgos.
- Validación exacta de valores sensibles sobre copia pública → 0 coincidencias.
- Artefactos prohibidos en copia pública → 0.

Estos controles no sustituyen la revisión humana independiente exigida por `P3-017`.

## Pendiente antes de release formal

1. Ejecutar revisión humana independiente según `release/review/P3-017-REVIEW-PACKET.md`.
2. Resolver o aceptar explícitamente los comentarios de esa revisión.
3. Crear copia de entrega final según `release/delivery/DELIVERY-README.md`.
4. Commit/tag final y archivado verificado.
