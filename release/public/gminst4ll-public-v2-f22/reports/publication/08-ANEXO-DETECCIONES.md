# Anexo de detecciones — YARA, Sigma, Suricata, STIX y SIEM

**Estado:** consolidado para v2.  
**Advertencia:** la validación de schema/backend no equivale a eficacia completa en producción. Antes de desplegar, adaptar a telemetría local, volumen y falsos positivos.

## 1. Inventario de artefactos

| Familia | Ubicación | Contenido | Validación de formato |
|---|---|---|---|
| YARA | `detection/yara/` | 4 reglas | 4/4 compilan con `yara-python 4.5.4` |
| Sigma | `detection/sigma/` | 12 reglas | 12/12 parsean y convierten con `sigma-cli 4.1.2` |
| Suricata | `detection/suricata/` | 2 rulesets, 8 SIDs activos | 8/8 cargadas con `suricata 7.0.7` |
| STIX | `detection/stix/stix_bundle.json` | bundle STIX 2.1 | válido con `stix2-validator 3.3.2` |
| SIEM | `detection/queries/` | Splunk, Elastic, Sentinel, QRadar | consultas de hunting generadas/manualmente adaptables |
| ATT&CK | `detection/attack-navigator/navigator_layer.json` | capa Navigator | JSON válido |
| MBC | `detection/mbc/mbc-mapping.md` | mapeo de comportamientos | revisión manual |

## 2. YARA

| Regla | Propósito | Validación positiva/negativa | Limitaciones |
|---|---|---|---|
| `gminst4ll_stealer.yar` | detectar TREZ/GMinst4ll | match en `TREZ_cor`; sin matches en mini-corpus negativo interno | corpus limitado; no eficacia universal |
| `trez_systemsp_artifacts.yar` | batch SystemSP, downloader, scan AV y robo Discord/Chromium | match en TREZ y batch extraído | reglas específicas de esta campaña |
| `pulsar_aes_gcm_config.yar` | configuración AES-GCM de Pulsar | match en `appy.exe`/Pulsar | dependiente de layout/ofuscación |
| `pulsar_deobfuscated_strings.yar` | strings desofuscados de Pulsar | match en Pulsar | puede variar por build/configuración |

Uso recomendado: escaneo de ficheros en laboratorio, triage y hunting controlado. No usar como única prueba de infección si hay packed/builds nuevos.

## 3. Sigma

Las reglas cubren:

- modificación Winlogon/UserInit;
- ejecución WScript sospechosa;
- creación de directorio/artefactos SystemSP;
- marcadores `TXT1/TXT2/archive.rar`;
- `bcdedit safeboot minimal`;
- scan AV `tasklist` TREZ;
- marcador `%TEMP%\seksys7netsy`;
- `%TEMP%\patchupdate411.flag`;
- ejecución `%TEMP%\RuntimeBroker.exe`;
- `Process Guard Runtime Observer.exe`;
- terminación de procesos de monitorización;
- limpieza de tareas MicrosoftEdge*.

### Validación contra Sysmon

- Validador: `scripts/detection/validate_sigma_sysmon.py`.
- Corpus: 37.631 eventos Sysmon exportados de laboratorio.
- `trez_execution_marker.yml`: dos verdaderos positivos de `%TEMP%\seksys7netsy`.
- `trez_av_scan_tasklist.yml`: se detectó y corrigió un falso negativo causado por filtrar `cmd.exe`; tras corrección valida la cadena TREZ `TREZ_cor*.exe → cmd.exe → tasklist.exe`.
- `systemsp_directory_creation.yml`: se corrigió un falso positivo causado por copias de evidencia del analista; ahora se limita a `C:\ProgramData\SystemSP\`.
- Las reglas sin coincidencias no se declaran validadas dinámicamente: la telemetría disponible no cubre todos los componentes o quedó fuera de ventana.

### Conversión backend

```text
sigma convert -t splunk -p splunk_windows detection/sigma --skip-unsupported
# resultado: código 0 para las 12 reglas
```

## 4. Suricata

### Rulesets

| Archivo | Contenido | Validación |
|---|---|---|
| `gminst4ll.rules` | lógica HTTP/URI histórica de Pastebin/Dropbox/Telegram/GitHub y payload paths | carga correcta en Suricata 7.0.7 |
| `gminst4ll_tls_dns_hunting.rules` | hunting exact-host DNS/TLS-SNI y correlación Pastebin→Dropbox con `xbits` | validada en replay de PCAPs disponibles |

### Limitación TLS

En producción los servicios usados son HTTPS. Las reglas HTTP/URI solo disparan si existe inspección TLS, proxy desencriptador, endpoint logging o visibilidad equivalente. Para telemetría pasiva hay que complementar con DNS, TLS-SNI, flow y artefactos host.

### Replay documentado

- URI `/raw/FgUMQ9vE` validada en HTTP claro.
- PCAPs HTTPS produjeron 0 alertas URI, confirmando la limitación estructural.
- La correlación exact-host Pastebin→Dropbox quedó validada como hunting pasivo.
- Las PCAP no atribuyen proceso por sí solas; la atribución se hace correlacionando Sysmon EID 3/22.

Referencias: `reports/analysis/SURICATA-PCAP-VALIDATION.md`, `reports/analysis/SURICATA-TLS-HUNTING-ANALISIS.md`, `reports/analysis/ATTRIBUTION-SURICATA-SYSMON.md`.

## 5. STIX 2.1

- `detection/stix/stix_bundle.json` valida como STIX JSON sin errores.
- Se normalizaron descripciones y vocabulario (`malware_types`, `threat_actor_types`).
- Persisten advertencias de IDs UUIDv5 deterministas. Decisión: conservarlos por estabilidad/reproducibilidad; no son errores de schema. Si un consumidor exige UUIDv4 estricto, migrar IDs preservando mapping antiguo→nuevo.

## 6. Consultas SIEM

Ubicación: `detection/queries/`.

| Plataforma | Archivo | Uso |
|---|---|---|
| Splunk | `splunk.spl` | hunting de artefactos, procesos y secuencias |
| Elastic | `elastic.ndjson` | consultas importables/adaptables |
| Microsoft Sentinel | `sentinel.kql` | hunting KQL |
| IBM QRadar | `qradar.aql` | hunting AQL |

Deben adaptarse a nombres de índices, campos y cobertura local. No son sustitutos de reglas EDR ni garantía de detección.

## 7. Estrategia de despliegue recomendada

1. **Primera capa host:** Sigma/EDR sobre artefactos `%TEMP%`, `%PROGRAMDATA%`, persistencia y procesos masquerading.
2. **Segunda capa fichero:** YARA en triage, cuarentena, descargas y análisis retrohunt.
3. **Tercera capa red:** DNS/TLS-SNI exact-host y correlación de secuencia, no dominio público aislado.
4. **Cuarta capa contexto:** SIEM une proceso, usuario, artefacto, red y tiempo.
5. **Validación local:** ejecutar contra telemetría benigna y corpus de laboratorio antes de activar bloqueo automático.

## 8. Limitaciones operativas

- Corpus de validación inicial mayoritariamente sintético o de laboratorio.
- Cobertura incompleta para WCA/postevak por falta de telemetría real en ventana.
- Los nombres de artefactos son específicos de esta campaña; variantes pueden cambiarlos.
- Reglas de red sobre plataformas públicas pueden generar falsos positivos si se usan sin contexto.
- STIX conserva advertencias UUIDv5 por decisión de trazabilidad.

## 9. Fuentes internas

- `reports/analysis/DETECCIONES-Y-FRAMEWORK.md`
- `reports/analysis/DETECTION-SCHEMA-VALIDATION.md`
- `reports/analysis/SIGMA-SYSMON-VALIDATION.md`
- `reports/analysis/SIGMA-SYSMON-VALIDATION-ANALISIS.md`
- `reports/analysis/SURICATA-PCAP-VALIDATION.md`
- `reports/analysis/SURICATA-TLS-HUNTING-ANALISIS.md`
