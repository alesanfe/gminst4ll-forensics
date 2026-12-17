# F19 — Framework, calidad y reproducibilidad

**Fecha:** 2026-12-16. Este documento cierra la revisión de scripts y describe el estado de reproducibilidad del laboratorio.

## 1. Scripts dinámicos validados

| Script | Función | Validación realizada | Limitaciones |
|---|---|---|---|
| `scripts/dynamic/gminst_infra_server.py` | DNS/HTTP/HTTPS/Telegram/GitHub/Dropbox simulados, logging JSONL | usado en campañas seeding/forceendgame; GET Dropbox sirvió `systemsp-rar` y log JSONL fue consistente | infra de laboratorio; no reproduce Internet real; depende de certificados generados |
| `scripts/dynamic/vbox_guest.py` | wrapper guestcontrol copyto/run/read | usado repetidamente para copiar/parchear/recuperar artefactos | guest additions pueden ser intermitentes tras reboots |
| `scripts/dynamic/trez_guest_monitor.ps1` | monitorea procesos/artefactos/userinit/safeboot dentro del guest | produjo `forceendgame*_monitor.log` y verificaciones UserInit/safeboot | no es sustituto de Sysmon; polling con ventanas discretas |
| `scripts/dynamic/parse_fakenet_pcap.py` | parsea PCAP: DNS, TLS ClientHello/SNI, HTTP en claro, flujos | generó `pcap-summary.json/md` para los PCAPs pendientes | no atribuye proceso; requiere correlación externa |
| `scripts/dynamic/extract_dynamic_evidence.ps1` | recuperación de artefactos/EVTX/PCAP desde VM | usado en campañas v2/fakenet | dependiente del estado de la VM y rutas de laboratorio |
| `scripts/dynamic/gminst_c2_emulator.py` | emulador C2 Pulsar protobuf-net/TLS | validó identificación, comandos benignos y flujo clipper BTC | protocolo implementado según reversing; no emulador completo de todos los subtypes |

## 2. Scripts estáticos/triage validados

| Script | Función | Validación |
|---|---|---|
| `scripts/static/postevak_unpack.py` | replica la clave XOR 72 y capas zlib/base64/marshal hasta payload final | regenera artefactos y compara hash esperado |
| `scripts/static/update_iocs_stix.py` | inserta indicadores STIX 2.1 deduplicados y normaliza advertencias de vocabulario/descripciones | generó 7 indicadores nuevos sin romper JSON; en F19-014 normalizó 25 objetos/campos y dejó el bundle válido con `stix2-validator 3.3.2` |
| `scripts/static/run_fast_triage.py` | hash TLSH/PE metadata/entropía/cards | generó artifact-cards JSON/CSV; filtrado posterior necesario para artefactos auxiliares |
| `scripts/gen_inventory.py` | inventario maestro read-only de `malware_samples` | generó INVENTORY_MASTER e inventory-master.json |
| `scripts/detection/validate_sigma_sysmon.py` | validación offline del subconjunto Sigma usado por el repo contra Sysmon EVTX/XML/JSONL | validó 12 reglas contra 37.631 eventos; detectó un falso negativo y un falso positivo reales |
| `scripts/detection/replay_suricata_pcaps.py` | replay offline de PCAPs contra reglas Suricata originales y DNS/TLS hunting | validó URI `/raw/FgUMQ9vE` en HTTP claro y correlación Pastebin→Dropbox en HTTPS vía SNI/DNS |
| `scripts/detection/correlate_suricata_sysmon.py` | correlación endpoint-red Sysmon EID 3/22 para dominios de campaña | atribuyó `www.reddit.com` a `TREZ_cor.exe` y documentó la laguna de solape PCAP/Sysmon |

## 3. Herramientas containerizadas

- `flare-capa==7.4.0` en imagen `gminst-capa:7.4.0`.
- `capa-rules` alineado a tag `v7.4.0` en `derived/capa-rules`.
- firmas FLIRT de `mandiant/capa` tag `v7.4.0` en `derived/capa-src/sigs`.
- `ssdeep 2.14.1` y `tlsh` usados vía contenedor Python para evitar dependencias del host.

Lección operativa: capa 7.x exige reglas compatibles de la misma generación; master de capa-rules no siempre es compatible con releases antiguos. Además la instalación pip no incluye por defecto las firmas FLIRT en el layout esperado; hay que montar `sigs` explícitamente.

## 4. Pruebas de consistencia aplicadas

- JSON válido: STIX y artifact cards parseables.
- Dedupe STIX por indicador/patrón: no se duplicaron indicadores existentes.
- Validación de hashes dinámicos críticos: archive.rar/dlldll/TXT/SystemSP-neutralized.log registrados en manifiesto.
- Validación cruzada de Pulsar: comandos C2 contrastados con framing protobuf-net y memoria.
- Validación independiente de similitud: TLSH diff 15 y ssdeep 99 para kamzat/WCA.
- Validación de carving overlay: 0 contenedores válidos pese a entropía alta; conclusión negativa documentada.

## 5. Problemas de calidad corregidos/documentados

1. El seeding inicial fue inválido por escapes literales de PowerShell en copia guest (`\a`, `\t`, `\0`); corregido generando bytes en Python/base64.
2. Se detectó que FakeNet era dueño de 53/80/443 cuando el experimento requería `gminst-infra-server`; se reinició la infra correcta.
3. `%TEMP%\seksys7netsy` causaba falsos negativos; se interpretó como marcador anti-reinfección.
4. La primera interpretación de “descarga hardcoded” fue incorrecta; la versión final identifica precondición `E3s5iTTz`/sentinel.
5. Un crash `WerFault` en forceendgame se reconoció como efecto lab-only, no comportamiento original.
6. Un `System Exception` se confirmó como cuadro falso intencionado.
7. Sysmon v2 tiene laguna temporal y no se usa como prueba negativa.
8. Las PCAP no atribuyen procesos; se correlacionan con Sysmon/infra.
9. La validación Sigma evidenció que un filtro aparentemente razonable contra shells causaba falso negativo porque TREZ usa `cmd.exe` como wrapper; la regla fue corregida.
10. La evidencia copiada por el analista puede contaminar validaciones host (`C:\tools\systemsp-v2-evidence`); la regla SystemSP fue restringida para no confundir custodia de evidencia con actividad malware.

## 6. Recomendación de reproducción mínima

1. Restaurar `clean-tooled` en VM aislada sin salida real.
2. Verificar `VCRUNTIME140.dll`, Sysmon activo y owner correcto de 53/80/443 (`gminst-infra-server.exe`).
3. Copiar solo binarios derivados etiquetados lab-only; no ejecutar muestras fuera de VM.
4. Eliminar `%TEMP%\seksys7netsy` antes de cada repetición de TREZ si se quiere reinfección.
5. Servir contenido controlado y neutralizado para SystemSP/start.zip.
6. Capturar infra JSONL, PCAP y Sysmon desde antes del lanzamiento.
7. Recuperar artefactos con hashes y registrar limitaciones.

## 7. Estado de cierre

El framework queda suficientemente reproducible para el informe y para defensa. No se promete automatización end-to-end de un click porque varios pasos requieren juicio analítico: clicker de diálogo, control de certificados, restauración de snapshot, neutralización de payload y correlación temporal.
