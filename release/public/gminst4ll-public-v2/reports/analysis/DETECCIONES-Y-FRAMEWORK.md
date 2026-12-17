# Detecciones recuperadas y decisión sobre el framework

**Fecha:** 2026-12-14 | **Tareas:** P1-098..108, P2-027..058

## 1. Recuperación selectiva ejecutada (P2-045..050)

Se recuperan **solo los artefactos de detección con valor operativo** del backup del framework a `detection/` (18 ficheros): 3 YARA, 3 Sigma, 1 ruleset Suricata (7 SIDs), bundle STIX, 5 CSV de IoCs, 4 queries SIEM (Splunk/Elastic/Sentinel/QRadar), capa ATT&CK Navigator. **No** se restaura el framework de testing completo (pytest/mutation/pipeline) — decisión del usuario: el proyecto vuelve a la versión simple.

Validación heredada del framework (documentada en su backup, no re-ejecutada aquí): YARA TPR 100%/FPR 0% en corpus sintético y holdout; match real confirmado en `TREZ_cor` (gminst4ll_stealer) y `appy.exe` (pulsar_aes_gcm_config + pulsar_deobfuscated_strings); Sigma 3/3 schema+backends; Suricata 7 SIDs en replay PCAP sintético. **Advertencia de interpretación:** corpus mayoritariamente sintético — eficacia en producción no demostrada (convención §2 de docs/07).

## 2. Actualización de detecciones con hallazgos nuevos (P1-098..108)

| Hallazgo nuevo (esta sesión) | Acción |
|---|---|
| URL Dropbox `start.zip` (`rlkey=sfg2miynn…`) | añadida a `detection/iocs/urls.csv` |
| Artefacto host `patchupdate411.flag` | implementado en `detection/sigma/pulsar_patchupdate411_flag.yml` |
| kamzat ≡ WCA (mismo max.pyc) | documentado — un solo binario que detectar |
| Kill de procgov/Process Guard + borrado tareas MicrosoftEdge* | implementados en `wcahost_monitor_process_kill.yml` y `wcahost_microsoftedge_task_cleanup.yml` |
| DNS forzado 8.8.8.8 + winsock reset | cubierto parcialmente por telemetría de red existente |

## 3. Estado de tareas de detección

- YARA/Sigma/Suricata/STIX existentes: recuperadas y referenciadas — P1-098..103, P2-027..040 **cerradas por recuperación validada** (evidencia: ficheros en `detection/` + validación heredada documentada).
- Reglas nuevas para IoCs de 2026-12-14 — **cerradas en lo esencial** el 2026-12-16: IoC CSV actualizado y reglas Sigma implementadas para `patchupdate411.flag`, `Process Guard Runtime Observer.exe`, terminación de procesos de monitorización, limpieza de tareas MicrosoftEdge*, `seksys7netsy` y ejecución TEMP de `RuntimeBroker.exe`.

## 4. Framework: decisión final (P2-051..058)

El framework completo (tests/mutation/pipeline/quality-gate) **no se restaura**. Su valor queda preservado en: (a) backup íntegro externo verificado; (b) defect-log y lecciones ya integradas como convenciones en `docs/07`; (c) reglas de detección recuperadas aquí. Si en el futuro se publica el caso, el backup contiene todo lo necesario para reproducir la validación. Tareas P2-045..058 cerradas con esta decisión documentada.

## 5. Validación y reglas nuevas TREZ/SystemSP (15/12/2026)

Se añadió `detection/yara/trez_systemsp_artifacts.yar` con cuatro reglas de alta especificidad derivadas de reversing confirmado: batch embebido SystemSP, descargador Dropbox/Pastebin, scan AV por `tasklist` y robo de tokens Discord/Chromium. Compilación YARA correcta.

Validación positiva contra `derived/triage/samples/TREZ_cor 4.52.3.exe` (836 MiB, 3,6 s): match `GMinst4ll_Stealer`, `TREZ_AVScan_Tasklist`, `TREZ_Discord_TokenTheft`, `TREZ_SystemSP_Downloader`, `TREZ_SystemSP_EmbeddedBatch`. El batch extraído también es detectado por `TREZ_SystemSP_EmbeddedBatch`. No hubo matches en `rust_executables/appy.exe`, `postevak.exe`, `kamzat.exe`, `Windows_Compatibility_Agent.exe` ni `Windows_Compatibility_Agent_Host.exe`, usados como mini-corpus negativo interno. Resultado JSON: `derived/triage/out/yara-validation-20261215.json`.

Se añadieron reglas Sigma para scan AV `tasklist`, marcadores `TXT1`/`TXT2`/`archive.rar` y `bcdedit safeboot minimal`; las seis reglas Sigma parsean correctamente como YAML y contienen bloque `detection`. Suricata queda con 8 SIDs únicos tras añadir la descarga histórica `start.zip` (validación estructural local; no replay de motor Suricata).

Matiz importante: las reglas Suricata HTTP sobre Pastebin/Dropbox/Telegram representan la lógica de red, pero en producción esos servicios usan TLS; solo disparan con inspección TLS, proxy desencriptador o visibilidad equivalente. Para telemetría pasiva conviene complementarlas con DNS/SNI/flow y las reglas host Sigma.

## 6. Actualización IoCs/ATT&CK/STIX con hallazgos del 15/12/2026

Se añadió `scripts/static/update_iocs_stix.py` como utilidad reproducible e idempotente. Cambios aplicados:

- `detection/iocs/urls.csv`: paste Pulsar `H2JvSRJP`, URL directa `kamzat.exe` usada por postevak, URL Dropbox SystemSP exacta con `rlkey/st/dl`, y URL `start.zip` normalizada.
- `detection/iocs/mutex.csv`: mutex Pulsar `126cc3d8-6874-4a8f-8938-217d6f35d25e`.
- `detection/iocs/artifacts.csv` nuevo: `%TEMP%\RuntimeBroker.exe`, `%TEMP%\patchupdate411.flag`, `%TEMP%\seksys7netsy`, `TXT1`, `TXT2`, `archive.rar`, `SystemSP\max.vbs` y `Service Runtime Management Agent.exe`.
- `detection/stix/stix_bundle.json`: 7 indicadores nuevos con relaciones `indicates` hacia la malware entry existente; JSON validado.
- `detection/attack-navigator/navigator_layer.json`: comentarios actualizados tras la validación dinámica y técnicas añadidas/afinadas para masquerading, ingress tool transfer, indicator removal, clipboard/clipper y deobfuscación multicapa de postevak.

Convención de certeza aplicada: Telegram sigue como capacidad implementada pero **no** evento observado; la descarga Dropbox/SystemSP y la lógica de reinstalación postevak sí quedan confirmadas por dinámica o código final recuperado.

## 7. Cierre de candidatos Sigma y validación backend (16/12/2026)

Se implementaron seis reglas Sigma pendientes/de alto valor: `pulsar_patchupdate411_flag.yml`, `pulsar_process_guard_observer.yml`, `wcahost_monitor_process_kill.yml`, `wcahost_microsoftedge_task_cleanup.yml`, `trez_execution_marker.yml` y `postevak_runtimebroker_temp_execution.yml`.

Validación ejecutada:

- las 12 reglas Sigma del directorio parsean como YAML;
- `sigma convert -t splunk -p splunk_windows detection/sigma --skip-unsupported` completó sin errores y generó consultas para todas las reglas;
- no se realizó replay contra EVTX completo ni evaluación de falsos positivos en producción; esa limitación sigue documentada.

La conversión Splunk confirma que los modificadores usados (`endswith`, `contains`, `contains|all`) son aceptados por pySigma/sigma-cli en esta instalación.

## 8. Validación offline contra Sysmon y correcciones (16/12/2026, segunda iteración)

Se añadió `scripts/detection/validate_sigma_sysmon.py`, un validador offline reproducible para el subconjunto Sigma usado por este repositorio, y se ejecutó contra 37.631 eventos Sysmon disponibles. Resultados completos: `reports/analysis/SIGMA-SYSMON-VALIDATION.md` y `reports/analysis/SIGMA-SYSMON-VALIDATION-ANALISIS.md`.

Hallazgos materiales:

- `trez_execution_marker.yml` queda validada con dos verdaderos positivos de `%TEMP%\seksys7netsy`.
- `trez_av_scan_tasklist.yml` tenía un falso negativo real: el filtro contra `cmd.exe` eliminaba exactamente la cadena TREZ `TREZ_cor*.exe → cmd.exe → tasklist.exe`. La regla fue corregida y ahora valida con cuatro coincidencias (wrapper e hijo en dos campañas).
- `systemsp_directory_creation.yml` tenía un falso positivo de diseño: `TargetFilename|contains: SystemSP` detectaba la copia de evidencia del analista en `C:\tools\systemsp-v2-evidence`. Se restringió a `C:\ProgramData\SystemSP\` y se renombró como `SystemSP Artifact Creation`.
- Las reglas sin coincidencias no se presentan como validadas: la telemetría disponible no cubre WCA/Pulsar/postevak o la creación original quedó fuera de la ventana Sysmon por la laguna/reinicio.

Las 12 reglas siguen parseando como YAML y `sigma convert -t splunk -p splunk_windows detection/sigma --skip-unsupported` termina con código 0 tras las correcciones.

## 9. Validación consolidada de schemas (16/12/2026)

`reports/analysis/DETECTION-SCHEMA-VALIDATION.md` consolida la revalidación de YARA/Sigma/STIX/Suricata: 4/4 reglas YARA compilan con `yara-python 4.5.4`; 12/12 Sigma convierten con `sigma-cli 4.1.2`; el bundle STIX 2.1 es válido con `stix2-validator 3.3.2`; y Suricata 7.0.7 carga 8/8 reglas con 0 fallos. Las advertencias STIX restantes son exclusivamente IDs UUIDv5 deterministas conservados por trazabilidad; las advertencias de vocabulario y descripciones fueron corregidas.

## 10. Replay Suricata y hunting pasivo TLS (16/12/2026)

`scripts/detection/replay_suricata_pcaps.py` reproduce los PCAPs disponibles contra las reglas Suricata. La regla URI original validó `/raw/FgUMQ9vE` en HTTP claro; los PCAPs HTTPS produjeron 0 alertas URI, confirmando la limitación estructural. `detection/suricata/gminst4ll_tls_dns_hunting.rules` añade hunting exact-host por DNS/TLS-SNI y correlación `xbits` Pastebin→Dropbox validada en replay. Interpretación y límites: `reports/analysis/SURICATA-TLS-HUNTING-ANALISIS.md`.

