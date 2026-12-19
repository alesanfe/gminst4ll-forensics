# Matriz consolidada de capacidades — GMinst4ll v2

**Convención:** cada fila separa componente, capacidad, evidencia, estado y confianza. «Implementado» significa capacidad presente en código; «observado en lab» significa comportamiento visto en VM/infra simulada; «intento confirmado» significa instrucciones en scripts aunque el efecto dañino se neutralizara.

## 1. TREZ_cor / GMinst4ll — stage-1 Rust

| Capacidad | Evidencia principal | Estado | Confianza |
|---|---|---|---|
| GUI/señuelo installer Qt5 | strings/estructura y diálogo observado | confirmado | alta |
| Overlay inflado sin payload oculto | carving exhaustivo sin contenedores válidos | confirmado negativo | alta |
| Robo tokens Discord | regex JWT y rutas leveldb; DPAPI observado en lab | implementado/parcialmente observado | alta |
| Robo cookies/sesiones navegadores Chromium | rutas LevelDB/`os_crypt` y reversing | implementado | alta |
| Descifrado de contraseñas guardadas | evidencia insuficiente | no confirmado | media |
| Consulta Reddit/Pastebin dead-drop | reversing + infra/PCAP/Sysmon | observado en lab | alta |
| Obtención token/chat desde paste | contenido archivado + infra simulada | observado en lab | alta |
| Scan AV con `tasklist` | Sysmon EID1 cmd/tasklist + reversing | observado en lab | alta |
| Exfiltración Telegram `sendDocument` | endpoint/reversing | implementado, no observado | alta como implementación |
| Descarga SystemSP.rar | infra simulada + artefacto `archive.rar` + variante instrumentada | observado en lab con limitaciones | alta para staging |
| Activación safeboot/reinicio | scripts/embedded batch + Sysmon F27 (rec 425055/425235) | ejecutado en lab F27 | alta |
| Wallets propias | corregido: sin evidencia; strings `trust` son CAs | no observado | alta |
| Anti-VM propio | corregido: strings eran MIME/Qt | no observado | alta |

## 2. SystemSP — stage-2 scripts

| Capacidad | Evidencia principal | Estado | Confianza |
|---|---|---|---|
| Persistencia UserInit | `max.vbs`/script extraído | intento confirmado | alta |
| Exclusiones Defender | `max.vbs` | intento confirmado | alta |
| Killer/sabotaje AV y Windows Update/WinRE | `babuchen.bat` + Sysmon F27 | comandos ejecutados en lab F27; eficacia destructiva no evaluable sin AV reales | alta como intención |
| Persistencia RunOnceEx de rodendron | `babuchen.bat` | intento confirmado | alta |
| Hosts poisoning dominios AV y DNS forzado | `WinStatChecking.bat` | intento confirmado | alta |
| Descarga posterior desde GitHub | `rodendron.vbs` | confirmado en código | alta |
| Creación `TXT1/TXT2` y staging `archive.rar` | artefactos de laboratorio | observado en lab | alta |
| Safeboot minimal y retorno a normalidad | secuencia batch/script + Sysmon F27 | observado end-to-end en lab aislado F27 | alta |

## 3. kamzat / Windows_Compatibility_Agent / postevak — payloads Python

| Capacidad | Evidencia principal | Estado | Confianza |
|---|---|---|---|
| kamzat ≡ WCA | mismo `max.pyc`, ssdeep 99, TLSH diff 15 | confirmado | alta |
| Descarga `start.zip` | URL/lógica en `max.pyc` + hits log F28 | confirmado dinámicamente en lab (sustituto sintético); contenido original ausente | alta para la lógica |
| Descarga `appy.exe` | URL/lógica en `max.pyc` + telemetría lab | confirmado en lab simulado | alta |
| Directorio oculto y flag `patchupdate411.flag` | `max.pyc` + artefactos guest F28 (`C:\c6Ve8iQRqm`) | confirmado dinámicamente | alta |
| postevak crypter multicapa | XOR 72 + zlib/base64/marshal reproducidos | confirmado estáticamente | alta |
| postevak payload final recuperado | `scripts/static/postevak_unpack.py` + manifiesto | confirmado | alta |
| Reinstalación kamzat como `%TEMP%\RuntimeBroker.exe` | payload final postevak | confirmado estáticamente | alta |
| Autoborrado postevak | payload final | confirmado en código | alta |
| WCA-Host mantiene/reinstala WCA | strings/bytecode | implementado | alta |
| WCA-Host elimina monitores/procgov | strings/bytecode | intento confirmado | alta |
| WCA-Host limpieza anti-forense TEMP/Prefetch/DNS | strings/bytecode | intento confirmado | alta |
| Materialización `WinDate32\script.ps1`/`WinMainTELE.vbs` por `appy.exe` Rust | estático + dinámico F28 byte-exacto (sha256 canónico idéntico) | confirmado estática y dinámicamente | alta |
| Resolución mutable de C2 mediante Pastebin/Steam/Reddit/GitHub | estático + rotación observada en vivo F28 con reintentos | confirmado dinámicamente en lab | alta |
| Cliente RAT PowerShell con polling HTTPS y ejecución Base64/IEX | F28: polling 15-22 s observado + tasking interactivo verificado (canary ejecutado) | confirmado dinámicamente bidireccional | alta |
| Persistencia `Runtime Management Agent` hacia `WinMainTELE.vbs` | `rodendron.vbs` + Sysmon F27 rec 582719 + F28 cadena completa | confirmado dinámicamente en lab | alta |

## 4. appy.exe / Pulsar RAT — control remoto

| Capacidad | Evidencia principal | Estado | Confianza |
|---|---|---|---|
| Identificación de cliente ante C2 | C2 emulado + framing protobuf-net | observado en lab | alta |
| Comandos benignos C2 | protobuf-net validado | observado en lab | alta |
| Clipper BTC | subtypes 59/60 + sustitución controlada portapapeles | observado en lab | alta |
| Clipper otras monedas | regex/código decompilado | implementado; activación depende de config | media/alta |
| Keylogger | librerías/clases .NET | implementado, no ejercitado | alta como implementación |
| HVNC/remote desktop | SharpDX/clases | implementado, no ejercitado | alta como implementación |
| Webcam/audio | AForge/NAudio | implementado, no ejercitado | alta como implementación |
| Shell/remoto, archivos, registry, proxy | clases decompiladas | implementado, no ejercitado | alta como implementación |
| Anti-VM/anti-debug | checks desofuscados | implementado | alta |
| Config C2 cifrada AES-GCM | blobs/nonces y reversing | mecanismo confirmado | alta |
| Mutex `126cc3d8-...` | reversing/config | confirmado | alta |

## 5. Relaciones cruzadas

| Relación | Evidencia | Estado | Confianza |
|---|---|---|---|
| TREZ → Pastebin/Reddit | reversing + telemetría lab | confirmado | alta |
| TREZ → Dropbox/SystemSP | infra/artefactos lab + reversing | confirmado con limitaciones | alta para staging |
| SystemSP → GitHub payloads | `rodendron.vbs` | confirmado en código | alta |
| kamzat/WCA → appy/Pulsar | `max.pyc` + telemetría | confirmado en lab/código | alta |
| kamzat/WCA → `appy.exe` Rust → WinDate32 | URLs en `max.pyc` + blob embebido extraído | confirmado estáticamente | alta |
| postevak → kamzat | payload final | confirmado estáticamente | alta |
| WCA-Host → mantenimiento de WCA | bytecode/strings | confirmado en código | alta |
| Autoría común alias «<redacted>» | nombres/rutas/reuso | probable, no identidad | media |
| Origen centroeuropeo/eslovaco | indicios convergentes OSINT/metadatos | hipótesis | media |

## 6. Lecturas prohibidas

- No convertir «implementado» en «observado en víctima».
- No afirmar exfiltración Telegram realizada: solo implementada.
- No afirmar daño real de SystemSP: la ejecución fue neutralizada.
- No afirmar que todos los comandos Pulsar fueron usados: solo comandos benignos/clipper se ejercitaron.
- No usar atribución de confianza media como identificación personal.
