# Detecciones recuperadas y decisión sobre el framework

**Fecha:** 2026-12-14 | **Tareas:** P1-098..108, P2-027..058

## 1. Recuperación selectiva ejecutada (P2-045..050)

Se recuperan **solo los artefactos de detección con valor operativo** del backup del framework a `detection/` (18 ficheros): 3 YARA, 3 Sigma, 1 ruleset Suricata (7 SIDs), bundle STIX, 5 CSV de IoCs, 4 queries SIEM (Splunk/Elastic/Sentinel/QRadar), capa ATT&CK Navigator. **No** se restaura el framework de testing completo (pytest/mutation/pipeline) — decisión del usuario: el proyecto vuelve a la versión simple.

Validación heredada del framework (documentada en su backup, no re-ejecutada aquí): YARA TPR 100%/FPR 0% en corpus sintético y holdout; match real confirmado en `TREZ_cor` (gminst4ll_stealer) y `appy.exe` (pulsar_aes_gcm_config + pulsar_deobfuscated_strings); Sigma 3/3 schema+backends; Suricata 7 SIDs en replay PCAP sintético. **Advertencia de interpretación:** corpus mayoritariamente sintético — eficacia en producción no demostrada (convención §2 de docs/07).

## 2. Actualización de detecciones con hallazgos nuevos (P1-098..108)

| Hallazgo nuevo (esta sesión) | Acción |
|---|---|
| URL Dropbox `start.zip` (`rlkey=sfg2miynn…`) | añadida a `detection/iocs/urls.csv` |
| Artefacto host `patchupdate411.flag` | candidato a regla Sigma de fichero — pendiente (bajo valor: nombre ya en limpieza de WCA-H) |
| kamzat ≡ WCA (mismo max.pyc) | documentado — un solo binario que detectar |
| Kill de procgov/Process Guard + borrado tareas MicrosoftEdge* | candidatos Sigma — pendientes como mejora futura |
| DNS forzado 8.8.8.8 + winsock reset | cubierto parcialmente por telemetría de red existente |

## 3. Estado de tareas de detección

- YARA/Sigma/Suricata/STIX existentes: recuperadas y referenciadas — P1-098..103, P2-027..040 **cerradas por recuperación validada** (evidencia: ficheros en `detection/` + validación heredada documentada).
- Reglas nuevas para IoCs de 2026-12-14: P1-104..108 — **PARCIAL**: IoC CSV actualizado; reglas Sigma adicionales propuestas pero no implementadas (prioridad baja: artefactos volátiles).

## 4. Framework: decisión final (P2-051..058)

El framework completo (tests/mutation/pipeline/quality-gate) **no se restaura**. Su valor queda preservado en: (a) backup íntegro externo verificado; (b) defect-log y lecciones ya integradas como convenciones en `docs/07`; (c) reglas de detección recuperadas aquí. Si en el futuro se publica el caso, el backup contiene todo lo necesario para reproducir la validación. Tareas P2-045..058 cerradas con esta decisión documentada.

## 5. Validación y reglas nuevas TREZ/SystemSP (15/12/2026)

Se añadió `detection/yara/trez_systemsp_artifacts.yar` con cuatro reglas de alta especificidad derivadas de reversing confirmado: batch embebido SystemSP, descargador Dropbox/Pastebin, scan AV por `tasklist` y robo de tokens Discord/Chromium. Compilación YARA correcta.

Validación positiva contra `derived/triage/samples/TREZ_cor 4.52.3.exe` (836 MiB, 3,6 s): match `GMinst4ll_Stealer`, `TREZ_AVScan_Tasklist`, `TREZ_Discord_TokenTheft`, `TREZ_SystemSP_Downloader`, `TREZ_SystemSP_EmbeddedBatch`. El batch extraído también es detectado por `TREZ_SystemSP_EmbeddedBatch`. No hubo matches en `rust_executables/appy.exe`, `postevak.exe`, `kamzat.exe`, `Windows_Compatibility_Agent.exe` ni `Windows_Compatibility_Agent_Host.exe`, usados como mini-corpus negativo interno. Resultado JSON: `derived/triage/out/yara-validation-20261215.json`.

Se añadieron reglas Sigma para scan AV `tasklist`, marcadores `TXT1`/`TXT2`/`archive.rar` y `bcdedit safeboot minimal`; las seis reglas Sigma parsean correctamente como YAML y contienen bloque `detection`. Suricata queda con 8 SIDs únicos tras añadir la descarga histórica `start.zip` (validación estructural local; no replay de motor Suricata).

Matiz importante: las reglas Suricata HTTP sobre Pastebin/Dropbox/Telegram representan la lógica de red, pero en producción esos servicios usan TLS; solo disparan con inspección TLS, proxy desencriptador o visibilidad equivalente. Para telemetría pasiva conviene complementarlas con DNS/SNI/flow y las reglas host Sigma.
