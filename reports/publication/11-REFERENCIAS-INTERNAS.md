# Referencias internas y trazabilidad de afirmaciones — GMinst4ll v2

**Propósito:** permitir rastrear afirmaciones importantes a muestra, script, log, artefacto o fuente OSINT.  
**Uso:** esta tabla es la capa editorial de trazabilidad; no sustituye la lectura de los informes técnicos completos.

## 1. Afirmaciones principales

| Afirmación | Evidencia primaria | Artefactos/scripts | Nivel |
|---|---|---|---|
| `GMinst4ll 2.03.rar` contiene `TREZ_cor 4.52.3.exe` | inventario/extracción RAR | `reports/analysis/EXTRACCION-RAR.md`, `evidence/inventory/` | confirmado |
| Overlay TREZ no contiene payload carvable | carving exhaustivo | `reports/analysis/TREZ-OVERLAY-CARVING.md` | confirmado negativo |
| TREZ consulta Reddit/Pastebin | reversing + infra/lab | `reports/analysis/TREZ-DEADDROP-FALLBACK.md`, `DINAMICO-INFRA-DEADDROP.md` | confirmado en lab |
| TREZ ejecuta `tasklist` | Sysmon EID1/EID5 + reversing + F22 run9 | `reports/analysis/TIMELINE-F14-UNIFICADO.md`, `reports/analysis/F22-E3DBG-20261217.md` | observado en lab |
| TREZ alcanza E3 y falla antes de HTTP por TLS | breakpoints F22 + Sysmon DNS/TCP + ausencia de request HTTP | `reports/analysis/F22-E3DBG-20261217.md` | confirmado en lab |
| Telegram está implementado pero no observado | reversing/endpoints + ausencia telemetría | `DINAMICO-INFRA-DEADDROP.md`, informe final | implementado/no observado |
| TREZ descarga/stagea SystemSP | infra simulada + artefactos + logs | `TIMELINE-F14-UNIFICADO.md`, `DINAMICO-INFRA-DEADDROP.md` | observado en lab con limitaciones |
| `seksys7netsy` es anti-reinfección | dinámica/repetición + reversing | `DINAMICO-INFRA-DEADDROP.md` | confirmado en lab |
| SystemSP implementa persistencia/sabotaje | scripts extraídos | `reports/analysis/SYSTEMSP-ANALISIS.md` | intento confirmado |
| kamzat ≡ WCA | mismo `max.pyc`, ssdeep 99, TLSH diff 15 | `reports/analysis/PYINSTALLER-PAYLOADS.md` | confirmado |
| postevak está completamente desempaquetado | reproducción XOR/zlib/base64/marshal | `scripts/static/postevak_unpack.py`, `PYINSTALLER-PAYLOADS.md` | confirmado |
| postevak reinstala kamzat como RuntimeBroker | payload final estático | `PYINSTALLER-PAYLOADS.md` | confirmado |
| WCA-Host reinstala/limpia/contramedidas | bytecode/strings | `PYINSTALLER-PAYLOADS.md` | confirmado en código |
| Pulsar ejecuta y no está bloqueado por VirtualBox | C2 lab + Sysmon/memoria | `reports/analysis/PULSAR-NET.md`, `DINAMICO-INFRA-DEADDROP.md` | observado en lab |
| Pulsar clipper BTC funciona | protobuf-net 59/60 + portapapeles | `PULSAR-PROTOBUF-MATRIX.md`, `DINAMICO-INFRA-DEADDROP.md` | observado en lab |
| HVNC/keylogger/webcam/audio son capacidades implementadas | decompilado .NET | `PULSAR-NET.md` | implementado/no ejercitado |
| Reglas detección validan estructuralmente | herramientas versionadas | `DETECTION-SCHEMA-VALIDATION.md` | confirmado schema/backend |
| Sigma se validó contra Sysmon y se corrigieron errores | validador offline + 37.631 eventos | `SIGMA-SYSMON-VALIDATION-ANALISIS.md` | confirmado en corpus lab |
| Infra OSINT es volátil/histórica | ciclo de vida documentado | `TIMELINE-Y-OSINT.md`, `06-OSINT-NORMALIZADO.md` | confirmado/histórico |
| Atribución centroeuropea/eslovaca alias max | indicios convergentes | `TIMELINE-Y-OSINT.md`, `PDF-Y-PERFIL.md` | hipótesis confianza media |

## 2. Muestras y hashes prioritarios

| Artefacto | SHA-256 | Fuente de verificación |
|---|---|---|
| `GMinst4ll 2.03.rar` | `d70c31b02f88ad239507c47c9fbde3353b5b93b6892e48bf5ba25322aa667e77` | inventario maestro |
| `TREZ_cor 4.52.3.exe` | `a75def5353a7d9cb08949f144bebcdb894650ff75c941d9713eb40433c9d580a` | informe final/triage |
| `kamzat.exe` | `4c6284337a4065cb397d02a8a67c460d0f1eee56f6a5af79534521606c695840` | inventario maestro |
| `Windows_Compatibility_Agent.exe` | `2a867741dd5193e34df41a1af1f9d85e3f7d26287d4810b03b261e9b012c990a` | inventario maestro |
| `Windows_Compatibility_Agent_Host.exe` | `3e686426821ad5f84300717bc3eeaa11810a2e23d9dfef2ea95758a692938bef` | inventario maestro |
| `postevak.exe` | `ea9ca99f7fd90071074649b1de5a004362f4aa3265809a26b48fa3b1017c90e2` | inventario maestro |
| `appy.exe` loader | `e5c606aebddf2f6f52d66c1667cd1790ca89e7d49ce206422a8d2375c3d7d176` | inventario maestro |
| `SystemSP.rar` | `a50e078598a08faa5ec554c36e58cf201f167e5f272b39f5107fffc6c44369f8` | inventario maestro |
| `beket.rar` | `90a4e3651ce2fd6f7f3808c2c511d1f0c078932e44bea97ee4a32f2e04aecdd6` | inventario maestro |
| `appy_patched.exe` preservado cifrado | `eabe4c16caa0ad6e2228e10664a5add26202d5c68ce9a8ebd30481b7daded699` | verificación streaming/custodia |

## 3. Scripts de reproducibilidad

| Procedimiento | Script/artefacto | Resultado esperado |
|---|---|---|
| Inventario de muestras | `scripts/gen_inventory.py` | `inventory-master.json/md` |
| Desempaquetado postevak | `scripts/static/postevak_unpack.py` | capas y payload final reproducidos |
| Actualización IoC/STIX | `scripts/static/update_iocs_stix.py` | indicadores deduplicados y bundle válido |
| Validación Sigma/Sysmon | `scripts/detection/validate_sigma_sysmon.py` | reporte de matches/errores por regla |
| Replay Suricata | `scripts/detection/replay_suricata_pcaps.py` | alertas/replay por PCAP |
| Correlación Sysmon-red | `scripts/detection/correlate_suricata_sysmon.py` | atribución proceso-dominio cuando cobertura lo permite |
| Instrumentación dirigida TREZ/E3 | `scripts/dynamic/e3dbg/`, `scripts/dynamic/f22_run_guest.ps1` | traza JSONL de breakpoints en VM aislada |
| Copia pública | `scripts/release/build_public_release.py` | snapshot sanitizado + manifest |
| Auditoría sensible | `scripts/release/audit_sensitive_data.py` | hallazgos sin copiar valores |
| Validación exacta pública | `scripts/release/validate_public_release.py` | 0 coincidencias si no hay fuga |
| Manifest restringido | `scripts/release/build_restricted_manifest.py` | inventario SHA-256 de custodia |

## 4. Índice de documentos activos vs históricos

### Documentos vigentes de referencia

- `reports/publication/` — paquete editorial consolidado vigente.
- `reports/INFORME-FINAL-GMINST4LL.md` — informe técnico final compacto.
- `reports/analysis/` — evidencia técnica detallada por línea de investigación.
- `reports/analysis/F23-SYSTEMSP-SACRIFICIAL-20261217.md` — corrida sacrificial SystemSP original con memoria/persistencia.
- `reports/analysis/F24-TREZ-CICLO-COMPLETO-ORIGINAL-20261217.md` — ciclo completo TREZ original: safeboot -> safe mode -> SystemSP end-to-end.
- `reports/analysis/F25-EFICACIA-DEFENSAS-AVAST-20261217.md` — eficacia anti-AV medida contra Avast instalado: autoprotección bloquea net stop/sc stop.
- `reports/analysis/F23-MEMORIA-POSTREBOOT-VOLATILITY-20261217.md` — análisis Volatility del core post-reboot: comandos de persistencia y descarga recuperados de memoria.
- `detection/` — artefactos operativos de detección.
- `evidence/inventory/` — custodia e inventario.
- `release/security/` — política y validación de publicación.

### Documentos históricos o de contexto

- `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` — informe inicial, histórico.
- `docs/02_BITACORA_FASES_GMINST4LL.md` — bitácora cronológica, contiene estados intermedios.
- `docs/03_IOCS_Y_DETECCION_GMINST4LL.md` — IoC/detalle inicial, histórico.
- `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` — OSINT inicial, histórico.
- `docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md` — plan inicial, histórico/superseded.
- `docs/07_ERRATA_Y_CORRECCIONES.md` — errata histórica intermedia; limitaciones vigentes en `10-LIMITACIONES-Y-PREGUNTAS.md`.
- `docs/08_MATRIZ_CAPACIDADES.md` — matriz histórica intermedia; matriz vigente en `05-MATRIZ-CAPACIDADES.md`.

Regla editorial: cuando un documento histórico contradiga uno vigente, prevalece el documento vigente de `reports/publication/` o el informe final, salvo evidencia posterior documentada.

## 5. Cobertura y lagunas de trazabilidad

- Los desensamblados grandes y algunos EVTX/PCAP viven en `derived/` no versionado; se trazan por informe/hash/ruta.
- No toda afirmación OSINT puede enlazarse a una URL viva porque la infraestructura fue eliminada/reciclada; la evidencia es snapshot archivado restringido.
- Las capacidades implementadas no siempre tienen log dinámico; se trazan a reversing/decompilado y se marcan como no ejercitadas.
