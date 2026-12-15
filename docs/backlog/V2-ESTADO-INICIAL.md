# Backlog v2 — estado inicial tras mapeo con trabajo previo (2026-12-15)

El backlog v2 (567 tareas) conserva las 204 del v1 (172 DONE/21 PARCIAL/11 DIFERIDO) y añade 363 tareas de fase.
Mapeo honesto de las nuevas fases contra evidencia ya existente:

| Fase v2 | Estado heredado | Evidencia |
|---|---|---|
| 00 alcance/hipótesis | PARCIAL | glosario de certeza ya aplicado en docs/07 y errata; falta registro formal de hipótesis |
| 01 preservación | HECHO-PARCIAL | inventario 25/25 hashes verificados, cadena de custodia (P0 v1) |
| 02 triage | PARCIAL | fichas parciales por muestra; falta ssdeep/TLSH, ADS, overlay, capa |
| 03 PE/formatos | PARCIAL | PE info básica; falta TLS callbacks, rich header, load config |
| 04 reversing Rust TREZ | PARCIAL | análisis strings/bloque embebido; reversing profundo pendiente |
| 05 SystemSP | HECHO | informe completo scripts/persistencia/sabotaje |
| 06 PyInstaller | HECHO | max.pyc decompilado, IoC Dropbox nuevo, kamzat≡WCA |
| 07 Pulsar .NET | HECHO-PARCIAL | ilspycmd + clipper 9 monedas confirmado; falta config C2 |
| 08 PDF/INI | HECHO | informe señuelos sk-SK/milan/Canva |
| 09 OSINT | HECHO-PARCIAL | fuentes archivadas en backup framework |
| 10–12 endpoint/memoria/red | CONDICIONAL | no hay fuente víctima — correcto como condicional |
| 13 dinámico | EN CURSO ROTO TECHO | **lab operativo + ejecución validada** (ver DINAMICO-LAB) |
| 14 correlación | PARCIAL | timeline preliminar existe |
| 15–18 detecciones | PARCIAL | reglas recuperadas a detection/; falta validación contra telemetría dinámica REAL ya disponible en la VM |
| 19 framework | PARCIAL | recuperación selectiva hecha |
| 20–21 informe/release | PENDIENTE | — |

## Ventaja clave disponible ahora
La VM `gminst4ll-analysis` tiene los procesos vivos y FakeNet activo: muchas tareas de fases 13/16/17 pueden cerrarse con evidencia real en la próxima sesión (captura fr.txt pendiente en guest, procdump de pulsar para config C2, clipper test).

## Nota de continuidad
Sesión anterior agotada tras construir el laboratorio. Para ejecutar v2 sistemáticamente: continuar en sesión fresca empezando por (1) completar capturas dinámicas pendientes en la VM, (2) fase 02 triage técnico automatizable, (3) cierres formales fases 00/14/15-18.

---

## Actualización sesión 12/15 (continuación dinámica + triage F02/F03)

### Ejecutado y commiteado

**F02/F03 triage técnico y PE profundo** (parcial sustancial):
- 7 ejecutables parseados completos: timestamps, TLS callbacks, overlays, Rich headers, PDBs.
- **`TREZ_cor 4.52.3.exe`: PDB `token_extractor.pdb`** + TLS callback `0x1408f2040` + overlay de
  **861.834.240 bytes (98,4% del archivo)** con 55 firmas PE, 55 gzip, 38 RAR-like internas.
- **`rust_executables/appy.exe` es un loader DISTINTO del Pulsar .NET**: PDB `base64_loader.pdb`,
  TLS callback, nativo — no confundir con `pulsar_appy.exe`.
- Similitud TLSH cuantificada: **kamzat↔WCA diff 15** (casi idénticos — confirma hallazgo pyc);
  resto de la familia PyInstaller 130–177 (parentesco estructural).
- Salidas en `derived/triage/` + `derived/lab/` (carving overlay en curso).

**F13 infraestructura dead-drop reconstruida** (`reports/analysis/DINAMICO-INFRA-DEADDROP.md`):
- FakeNet personalizado sirviendo contenido real de los pastebins/Dropbox/GitHub documentados.
- Vía HTTP validada end-to-end. Bloqueo único identificado: listener TLS de FakeNet 3.5.
- REQUESTS_CA_BUNDLE configurado; CA fakenet en almacén raíz del guest.
- 5 PCAPs en la VM pendientes de extracción (SNIs de intentos del malware).

### Estado vivo del laboratorio

- VM `gminst4ll-analysis` **encendida** con: fakenet custom operativo (HTTP), CA instalada,
  tooling en `C:\tools` (procdump, scripts clipper/persistencia), staging en `C:\stage`,
  volcados `kamzat_full.dmp`/`pulsar_full.dmp` ya en host (`derived/lab/dyn/dumps/`).
- Snapshots: `clean-tooled` (válido), `infected-chain-live` (NO fiable — incompleto).

### Bloqueantes concretos para próxima sesión (en orden)

1. Resolver listener TLS FakeNet (o pivot a mitm host-side en 192.168.56.1).
2. Relanzar cadena completa → observar progresión real, persistencia, clipper.
3. Extraer PCAPs (SNI evidence) — copyfrom necesita sintaxis corregida.
4. Carving overlay TREZ (55 PEs embebidos), blob cifrado postevak, loader base64.

---

## Actualización sesión 12/15 — desbloqueo dinámico kamzat/Pulsar (09:15 UTC)

### F13 dinámico: avance mayor verificado

1. **TLS corregido como diagnóstico:** el listener TLS de FakeNet no estaba completamente roto.
   Fallos diferenciados: revocación Schannel en curl, certificados dinámicos sin AKID/SKID para
   OpenSSL/requests y artefactos de prueba PowerShell. Se generó CA estática válida y hojas por SNI.
2. **Bloqueo real de FakeNet identificado:** pydivert/WinDivert `WinError 87` al reenviar paquetes
   loopback grandes. `DivertTraffic: No` además rompe esta build (`UnboundLocalError: fn_addr`).
3. **Infraestructura autónoma implementada:** `scripts/dynamic/gminst_infra_server.py` (DNS+HTTP/S,
   certificados por SNI, logging exacto). Validada descargando `appy.exe` completo por HTTPS.
4. **kamzat/WCA progresó end-to-end:** Dropbox `start.zip` → extracción AES-ZIP `zoro` →
   `%TEMP%\patchupdate411.flag` → ejecución de `Process Guard Runtime Observer.exe` →
   GitHub `appy.exe` → Pulsar residente.
5. **Corrección forense importante:** la marca anti-repetición está en `%TEMP%`, no en `C:\`;
   el nombre esperado dentro del ZIP es `Process Guard Runtime Observer.exe`.
6. **`start.zip` sigue no preservado:** la ejecución usó un ZIP sintético con marker benigno.
   Confirma flujo y nombre esperado, no contenido original.
7. **Pulsar vivo:** consultó `https://pastebin.com/raw/H2JvSRJP` sin User-Agent. Volcado completo
   capturado (`derived/lab/dyn/dumps/appy_live_config.dmp`, SHA256
   `04744a709cb417644a76100845ae29ffc25918b08dfe10188e965f03a473aafa`). Carving muestra
   `1.6.6`, URL H2JvSRJP, `SubDir`, `Service Runtime Management Agent.exe`,
   GUID `126cc3d8-...`, `TaskServiceUpdate`, `Logs`.
8. **No observado todavía:** respuesta real de H2JvSRJP, conexión C2, persistencia Pulsar ni
   sustitución de clipboard. TREZ sigue sin progresión atribuible.

Detalle probatorio en `reports/analysis/DINAMICO-INFRA-DEADDROP.md` §6.

### Fases afectadas

- **F06 PyInstaller:** pasa a HECHO reforzado dinámicamente para kamzat/WCA (pendiente postevak/WCA-H profundo).
- **F07 Pulsar:** avance mayor — dead-drop dinámico y memoria viva; config completa/C2 todavía parcial.
- **F13 dinámico:** de “roto/techo TLS” a **infra operativa y cadena kamzat→Pulsar reproducible**.
- **F16/17 detecciones:** ya existe telemetría nueva accionable (nombres de directorio, flag TEMP,
  `Process Guard Runtime Observer.exe`, URL H2JvSRJP, hashes/artefactos).

### Próximos bloqueos en orden

1. Reconstruir/inferir contenido de `pastebin.com/raw/H2JvSRJP` y emular C2 Pulsar.
2. Observar persistencia/clipper tras respuesta válida del paste/C2.
3. Analizar memoria completa y certificado/claves C2 de Pulsar.
4. Depurar TREZ/SystemSP: TREZ residente dormido (1 hilo/CPU 0, sin red) en la ventana observada.
5. Revisar blob cifrado postevak y overlay TREZ pendientes de F04/F03.

## Actualización sesión 12/15 — C2 Pulsar emulado y clipper positivo (10:05 UTC)

### F07/F13: avance mayor

1. **Config Pulsar descifrada:** versión `1.6.6`, dead-drop
   `https://pastebin.com/raw/H2JvSRJP`, tag `HAX1`, mutex `126cc3d8-...`, `Logs`, `SubDir`,
   `Service Runtime Management Agent.exe`, `TaskServiceUpdate`, certificado pinneado y firma.
2. **Validación criptográfica corregida:** firma RSA/SHA256 del mensaje `masterKey`; la primera
   variante de laboratorio falló por doble hash. Variante final parcheada SHA256
   `fb021688cd2e89495faabcf026a2426114e8fd22e5c51d47a07eb1552ed5ea95`.
3. **C2 emulado:** paste reconstruido `127.0.0.1:4444`; cliente conectó TLSv1.2 al listener propio y
   envió `ClientIdentification`. Servidor respondió `ClientIdentificationResult(true)` subtype37.
4. **Framing protobuf-net validado:** subtype36 identificación, subtype21 clipboard status,
   subtype59 `DoGetAddress`, subtype60 `DoSendAddress`.
5. **Clipper confirmado dinámicamente:** BTC canario fue sustituido por dirección sintética
   controlada tras el intercambio `DoGetAddress`/`DoSendAddress`. Evidencia en
   `derived/lab/dyn/pulsar-c2-run/`.
6. **Persistencia no observada por configuración:** instalación/startup están desactivadas en esta
   build aunque los nombres de persistencia existen en la configuración.

### Estado de tareas relacionadas

- F07 Pulsar: config/C2/clipper pasan de parcial a **HECHO dinámico controlado**; pendiente reversing
  más fino de comandos restantes y módulos.
- F13 dinámico: infra dead-drop+C2 operativa y reproducible en laboratorio.
- F16/17 detecciones: nuevos artefactos de alto valor — TLS pin, H2JvSRJP, mutex, tag HAX1,
  framing protobuf-net, subtypes y flujo clipper.
- Pendiente: TREZ/SystemSP sigue sin progresión; memoria completa del C2 vivo y Sysmon EVTX aún no
  analizados sistemáticamente; comandos C2 distintos de clipper no ejercitados.

### Incremento posterior — comandos C2 benignos (10:15 UTC)

La infraestructura C2 ya ejercitó comandos adicionales no intrusivos. `GetSystemInfo` subtype96
produjo `GetSystemInfoResponse` subtype11 con hardware/usuario/equipo; `GetKeyloggerLogsDirectory`
subtype54 produjo subtype14 con `C:\Users\analyst\AppData\Roaming\Logs`. Esto confirma ejecución de
comandos protobuf-net más allá del flujo clipper. Sysmon: exportados 500 eventos recientes, sin
coincidencias útiles en esa ventana; análisis EVTX completo sigue pendiente.

### Incremento posterior — GetProcesses/GetDrives (10:20 UTC)

Comandos benignos adicionales validados: `GetProcesses` subtype94 → subtype95 y `GetDrives`
subtype123 → subtype124. La respuesta de unidades muestra `C:\` sistema, `D:\` VBox GAs, `E:\` STAGE
y `F:\` TOOLS. Volcado completo del proceso autenticado generado dentro de la VM
(`appy_c2_authenticated.dmp`, ~191 MB) pero pendiente de extracción fiable al host. TREZ/SystemSP no
aparecieron vivos en la consulta posterior.

### Incremento posterior — memoria autenticada/Sysmon/TREZ (11:45 UTC)

Volcado autenticado extraído y carvado (`appy_c2_authenticated.dmp`, SHA256
`b980a0ca6484fd1a10d16e314aeb8548a270d71a7bf70fa2d8228711de393e4b`). Confirma en memoria config,
dead-drop, `127.0.0.1:4444`, clave maestra y ambas cadenas clipper. Sysmon EID3 corrobora conexiones
loopback de `appy.exe`; EID1 reciente no alcanza la creación inicial y EID22 no aporta. SystemSP no se
ejecutó dinámicamente porque su cadena documentada es destructiva (AV-killer, sabotaje Windows
Update/recovery y reinicios); requiere snapshot limpio y markers sustituidos, no la VM viva actual.

### Actualización dinámica TREZ/SystemSP — 2026-12-15

- Se identificó y superó el bloqueo ambiental inicial: `VCRUNTIME140.dll` ausente; la DLL correcta fue la incluida en `_MEI` de la infraestructura PyInstaller.
- TREZ alcanzó red inicial: DNS Reddit + HTTPS Pastebin token `FgUMQ9vE`; creó `%TEMP%\seksys7netsy`.
- El RAR neutralizado sí contiene `max.vbs` y el guest sirve el hash correcto.
- El snapshot limpio carecía de extractor; se instaló `UnRAR.exe` controlado.
- Con `archive.rar` pre-posicionado se observó `%PROGRAMDATA%\TXT1`, evidencia de entrada a la lógica batch.
- No se completó extracción/ejecución neutralizada ni exfiltración Telegram; el siguiente paso es una campaña safe-mode o un TREZ parcheado para neutralizar persistencia/`bcdedit` y forzar la rama de extracción.
- EVTX Sysmon completo quedó exportado en `derived/lab/dyn/systemsp-evidence/systemsp-evidence.zip`; análisis offline detallado sigue pendiente.

### Actualización TREZ/SystemSP v2 y EVTX — 2026-12-15 13:10 UTC

- Infraestructura v3 desplegada en guest con SHA256 `36378557CEC7EA364ABB928041932E938D6049D51B7175A69BD0A4F423CA6BFA`.
- Reddit se sirvió deliberadamente como `403` para reproducir el dead-drop real; TREZ ejecutó fallback a `pastebin.com/raw/FgUMQ9vE` sin User-Agent y recibió 57 bytes.
- No hubo Telegram, `E3s5iTTz`, Dropbox/SystemSP ni ejecución automática de `max.vbs`.
- `patch_trez_systemsp_safe.py` quedó incorporado; la copia parcheada fuerza la rama de extracción y neutraliza persistencia/`bcdedit`/shutdown como defensa en profundidad.
- Con `archive.rar` pre-posicionado, TREZ creó `TXT1` y quedó detenido en el señuelo `System Exception`; al pulsar OK salió sin extraer/ejecutar automáticamente.
- Extracción manual con UnRAR/`zoroz` funcionó y ejecución manual de `max.vbs` validó toda la cadena neutralizada: `babuchen`, `rodendron`, `WinStatChecking`, `TXT2` y reinicio controlado. `UserInit` quedó normal y no hubo `safeboot`.
- Evidencia v2 exportada en `derived/lab/dyn/systemsp-v2-evidence.zip`.
- El EVTX de la primera campaña ya fue analizado offline vía `wevtutil`: confirma EID1/EID11/EID22/EID3 de TREZ hasta Reddit/loopback 443 y creación de `%TEMP%\seksys7netsy`, sin UnRAR/wscript/SystemSP.
- El EVTX v2 no capturó la ventana TREZ previa al reinicio; se documenta como laguna de cobertura temporal, no como evidencia negativa concluyente.

**Estado:** SystemSP neutralizado está validado como subsistema; la integración automática completa desde TREZ sigue parcialmente bloqueada antes de la invocación final. La hipótesis principal pendiente es la condición stealer/exfiltración o control interno posterior al fallback Pastebin.
