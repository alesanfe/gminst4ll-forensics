# Informe final — Operación/corpus `gminst4ll`

**Fecha:** 2026-12-16  
**Alcance:** análisis defensivo del corpus preservado en este repositorio y ejecución controlada en VM aislada. No se usaron endpoints víctimas ni infraestructura real del actor.  
**Estado:** cierre técnico v2. Salvo nueva evidencia, no quedan acciones obligatorias abiertas.

## 1. Resumen ejecutivo

`GMinst4ll 2.03.rar` es un señuelo de gran tamaño que contiene `TREZ_cor 4.52.3.exe`, un dropper/stealer Rust. TREZ consulta dead-drops en Reddit/Pastebin, roba o prepara el robo de credenciales de navegadores/Discord, incorpora exfiltración Telegram y descarga una segunda etapa `SystemSP.rar` desde Dropbox cuando se satisface su precondición interna. SystemSP implementa persistencia, safeboot, sabotaje de defensas y ejecución de scripts. Otras ramas del corpus (`kamzat`, `Windows_Compatibility_Agent`, `postevak`) forman un sistema redundante de descarga/reinstalación que conduce a `appy.exe`, loader nativo que materializa Pulsar RAT. Pulsar quedó validado dinámicamente contra un C2 de laboratorio, incluido el flujo de clipper BTC.

La relación entre componentes no es una cadena lineal simple: es un ecosistema redundante con nombres reutilizados (`max`, `Windows Compatibility Agent`), varias rutas de reinstalación y payloads de mantenimiento/limpieza. El operador usó plataformas públicas como dead-drops y nombres/process masquerading de componentes Windows.

## 2. Conclusiones clave

1. **La cadena TREZ→SystemSP está validada en laboratorio** con una variante instrumentada defensiva: Reddit fallback → Pastebin → Dropbox → `archive.rar` → batch/VBS → extracción → scripts SystemSP. La validación usó payload SystemSP neutralizado, por lo que prueba maquinaria de staging, no daño real.
2. **`seksys7netsy` es un marcador anti-reinfección**, no una variable del batch; su presencia explica falsos negativos.
3. **El scan AV no era el bloqueo principal:** TREZ sí ejecuta `tasklist`. La dependencia crítica es la obtención/actualización por `pastebin.com/raw/E3s5iTTz`; su fallo genera sentinel antes del download Dropbox.
4. **El overlay enorme de TREZ es padding aleatorio**, no payload carvable: 0 contenedores válidos tras carving exhaustivo.
5. **`postevak` está completamente desempaquetado:** clave XOR 72, capas zlib/base64/marshal; payload final reinstala kamzat como `%TEMP%\RuntimeBroker.exe` y se autoborra.
6. **kamzat y Windows_Compatibility_Agent son esencialmente el mismo downloader:** mismo `max.pyc`, ssdeep 99, TLSH diff 15.
7. **Pulsar ejecuta en la VM y no fue bloqueado por VirtualBox.** Se validaron identificación, comandos benignos y clipper BTC mediante subtypes protobuf-net 59/60.
8. **Todos los ejecutables preservados principales están sin Authenticode.** No hay ADS/MOTW útil en las copias actuales.
9. **Atribución:** hipótesis de confianza media de operador individual centroeuropeo/eslovaco usando alias `max`; no hay identidad real confirmada.

## 3. Cadena de ataque reconstruida

```text
GMinst4ll 2.03.rar
  └─ TREZ_cor 4.52.3.exe
       ├─ robo/preparación credenciales navegador/Discord
       ├─ Reddit/Pastebin dead-drops
       ├─ Telegram exfil implementada (no observada)
       └─ Dropbox SystemSP.rar ── safeboot/persistencia/sabotaje/scripts

kamzat.exe / Windows_Compatibility_Agent.exe
  ├─ Dropbox start.zip (password <password-redacted>)
  ├─ GitHub appy.exe
  └─ Process Guard Runtime Observer.exe / appy.exe

postevak.exe
  └─ reinstala kamzat como %TEMP%\RuntimeBroker.exe

appy.exe
  └─ Pulsar RAT .NET materializado
       ├─ keylogger / HVNC / shell / webcam / audio / files / registry
       ├─ clipper cripto validado para BTC
       └─ C2 TLS/protobuf-net con certificado pinneado

Windows_Compatibility_Agent_Host.exe
  └─ reinstalación, limpieza anti-forense y contramedidas de monitores
```

## 4. Evidencia principal

| Evidencia | Contenido |
|---|---|
| `reports/analysis/DINAMICO-INFRA-DEADDROP.md` | dinámica completa, TREZ/SystemSP/Pulsar, PCAP/Sysmon, limitaciones |
| `reports/analysis/PYINSTALLER-PAYLOADS.md` | kamzat/WCA/postevak/WCA-Host, capas, payloads finales |
| `reports/analysis/TREZ-OVERLAY-CARVING.md` | refutación del overlay como contenedor |
| `reports/analysis/TREZ-E3-GATE-STATIC-20261216.md` | acotación estática del fallo pre-red en gate `E3s5iTTz` |
| `reports/analysis/TREZ-DEADDROP-FALLBACK.md` | flujo confirmado Reddit→Pastebin `FgUMQ9vE` y separación de `E3s5iTTz` |
| `reports/analysis/PULSAR-PROTOBUF-MATRIX.md` | matriz completa de 126 subtypes protobuf-net de Pulsar |
| `reports/analysis/SIGMA-SYSMON-VALIDATION-ANALISIS.md` | validación Sigma contra Sysmon y correcciones de reglas |
| `reports/analysis/DETECTION-SCHEMA-VALIDATION.md` | validación YARA/Sigma/STIX/Suricata con versiones y limitaciones |
| `reports/analysis/SURICATA-TLS-HUNTING-ANALISIS.md` | replay Suricata, reglas DNS/TLS-SNI y límites de detección pasiva TLS |
| `reports/analysis/ATTRIBUTION-SURICATA-SYSMON.md` | atribución de proceso vía Sysmon EID 3/22 para dominios de campaña |
| `reports/analysis/TRIAGE-V2-F02F03.md` | hashes, TLSH/ssdeep, PE/Authenticode/ADS, capa, fichas y grafo |
| `reports/analysis/TIMELINE-F14-UNIFICADO.md` | línea temporal estática+dinámica y matriz cruzada |
| `evidence/inventory/EVIDENCE-ADDENDUM-20261215.md` | cadena de custodia e IDs de evidencia recientes |
| `detection/` | YARA, Sigma, Suricata, IoCs, STIX, ATT&CK, MBC, consultas SIEM |

## 5. Hashes prioritarios

| Artefacto | SHA-256 |
|---|---|
| `GMinst4ll 2.03.rar` | `d70c31b02f88ad239507c47c9fbde3353b5b93b6892e48bf5ba25322aa667e77` |
| `TREZ_cor 4.52.3.exe` | `a75def5353a7d9cb08949f144bebcdb894650ff75c941d9713eb40433c9d580a` |
| `kamzat.exe` | `4c6284337a4065cb397d02a8a67c460d0f1eee56f6a5af79534521606c695840` |
| `Windows_Compatibility_Agent.exe` | `2a867741dd5193e34df41a1af1f9d85e3f7d26287d4810b03b261e9b012c990a` |
| `Windows_Compatibility_Agent_Host.exe` | `3e686426821ad5f84300717bc3eeaa11810a2e23d9dfef2ea95758a692938bef` |
| `postevak.exe` | `ea9ca99f7fd90071074649b1de5a004362f4aa3265809a26b48fa3b1017c90e2` |
| `appy.exe` | `e5c606aebddf2f6f52d66c1667cd1790ca89e7d49ce206422a8d2375c3d7d176` |
| `SystemSP.rar` | `a50e078598a08faa5ec554c36e58cf201f167e5f272b39f5107fffc6c44369f8` |
| `beket.rar` | `90a4e3651ce2fd6f7f3808c2c511d1f0c078932e44bea97ee4a32f2e04aecdd6` |

## 6. Detecciones y respuesta

Prioridades defensivas confirmadas:

- `%TEMP%\seksys7netsy`, `%TEMP%\patchupdate411.flag`
- `%PROGRAMDATA%\archive.rar`, `%PROGRAMDATA%\TXT1`, `%PROGRAMDATA%\TXT2`, `%PROGRAMDATA%\SystemSP\SystemSP\`
- `dlldll.bat`, `dlldll.vbs`, `max.vbs`, `babuchen.bat`, `rodendron.vbs`, `WinStatChecking.bat`
- `Process Guard Runtime Observer.exe`, `Service Runtime Management Agent.exe`, `%TEMP%\RuntimeBroker.exe`
- mutex `126cc3d8-6874-4a8f-8938-217d6f35d25e` y task `TaskServiceUpdate`
- secuencia Reddit→Pastebin→Dropbox con UA Chrome-like y `Accept: */*`
- prefijo de token Discord exfiltrado `dQw4w9WgXcQ:`
- cambios en `UserInit`, `EnableLUA`, `safeboot`, hosts/DNS y tareas programadas sospechosas
- tráfico TLS con SNI a plataformas públicas usado como dead-drop cuando no corresponde al perfil del host

Reglas versionadas: `detection/yara/`, `detection/sigma/`, `detection/suricata/`, `detection/queries/` y export STIX en `detection/stix/stix_bundle.json`.

## 7. Limitaciones finales

1. No hay endpoint víctima, memoria víctima ni red víctima.
2. `start.zip` original no está disponible.
3. La exfiltración Telegram está implementada pero no fue observada.
4. El fallo `E3s5iTTz` está acotado como pre-red dentro del gate, pero la causa exacta sigue sin probarse a nivel de línea Rust; el sentinel de error no discrimina panic de error ordinario reqwest/red.
5. Los efectos destructivos de SystemSP están confirmados en código, pero no se observaron porque la validación usó scripts neutralizados.
6. Comandos intrusivos de Pulsar no se ejercitaron; se documentan como capacidades implementadas, no comportamiento observado.
7. Timestamps PE/RAR/PDF y comentarios eslovacos son indicios, no identidad.
8. La infraestructura de plataformas públicas es volátil y mayormente histórica; los hashes y artefactos host son los IoCs duraderos.

## 8. Recomendaciones de contención si se detecta en un entorno real

1. Aislar el host y preservar memoria antes de apagar.
2. Recoger `%TEMP%`, `%PROGRAMDATA%\SystemSP*`, `%PROGRAMDATA%\archive.rar`, `TXT1/TXT2`, tareas, Run/RunOnceEx, Winlogon/UserInit, boot safeboot y logs Sysmon/Defender.
3. Revocar sesiones de Discord/navegadores y credenciales almacenadas.
4. Revisar portapapeles y transacciones cripto recientes si hubo copias de direcciones.
5. Buscar egreso histórico a Reddit/Pastebin/Dropbox/GitHub/Telegram con paths conocidos y alertas TLS/loopback inusuales.
6. Reconstruir el host si hubo cambios de `UserInit`, safeboot o deshabilitación de defensas; no basta borrar binarios.

## 9. Veredicto

El corpus representa un ecosistema modular de robo de credenciales, persistencia, sabotaje defensivo y RAT/clipper con redundancia operacional. Las preguntas dinámicas críticas quedan resueltas o correctamente acotadas como limitaciones. El material de detección y la documentación son suficientes para cierre v2 y publicación interna controlada.
