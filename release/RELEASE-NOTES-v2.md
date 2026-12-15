# Release v2 — gminst4ll-forensics

**Fecha:** 2026-12-16  
**Clasificación:** análisis defensivo; contiene IoCs y descripciones de malware. No incluye instrucciones operativas para dañar sistemas.

## Contenido principal

- Informe final consolidado: `reports/INFORME-FINAL-GMINST4LL.md`
- Dinámica y dead-drop: `reports/analysis/DINAMICO-INFRA-DEADDROP.md`
- Payloads PyInstaller/postevak: `reports/analysis/PYINSTALLER-PAYLOADS.md`
- Overlay TREZ refutado: `reports/analysis/TREZ-OVERLAY-CARVING.md`
- Triage F02/F03: `reports/analysis/TRIAGE-V2-F02F03.md`
- Timeline F14: `reports/analysis/TIMELINE-F14-UNIFICADO.md`
- MBC: `detection/mbc/mbc-mapping.md`
- ATT&CK Navigator: `detection/attack-navigator/navigator_layer.json`
- STIX/IoCs: `detection/stix/stix_bundle.json`, `detection/iocs/`
- YARA/Sigma/Suricata/SIEM queries: `detection/`

## Novedades respecto al estado inicial

- Resolución dinámica del gate TREZ/SystemSP con forceendgame3 controlado.
- Unpacking completo de `postevak` y script reproducible.
- Similitud kamzat/WCA validada por ssdeep/TLSH.
- PE/Authenticode/ADS y fichas normalizadas por artefacto.
- CAPA ejecutado con reglas/firmas v7.4.0 correctas.
- Clipper BTC Pulsar validado contra C2 emulado.
- PCAP/Sysmon/snapshots/limitaciones dinámicas cerradas.
- Chain of custody actualizado y política de redacción de secretos.

## Notas de publicación

- Token/chat_id Telegram están parcialmente redactados en narrativa. El token exacto permanece solo en material interno de detección/evidencia por su valor de alta fidelidad; para publicación externa debe usarse una variante redactada del bundle.
- URLs de plataformas públicas se conservan como evidencia histórica cuando aportan defensa; pueden estar retiradas.
- Los binarios/artefactos maliciosos no deben incluirse en una publicación pública sin controles de acceso y aviso legal.
- Para reproducir dinámica, usar solo VM aislada y payloads neutralizados.
