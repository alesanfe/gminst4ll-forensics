# Matriz componente → capacidad → evidencia → confianza

> **ESTADO DEL DOCUMENTO: histórico / superseded — 2026-12-16.**  
> Matriz histórica intermedia. La matriz corregida y consolidada vigente es `reports/publication/05-MATRIZ-CAPACIDADES.md`.  
> Si contradice `reports/publication/` o `reports/INFORME-FINAL-GMINST4LL.md`, prevalece la versión editorial vigente.

**Fecha:** 2026-12-14 | **Tarea:** P0-002 | Convención de niveles en `docs/07_ERRATA_Y_CORRECCIONES.md` §2.

## GMinst4ll / TREZ_cor (Rust, stage-1)

| Capacidad | Evidencia | Confianza |
|---|---|---|
| GUI falsa installer (Qt5) | strings Qt5/MIME | confirmado |
| Staging: extraer `archive.rar` (pwd zoroz) con 4 archivadores | script embebido en strings | confirmado (intento) |
| Persistencia Winlogon UserInit | script embebido + max.vbs | confirmado (intento) |
| Safeboot minimal + reinicio | script embebido | confirmado (intento) |
| Robo tokens Discord (regex JWT) | regex + rutas leveldb en strings | confirmado |
| Robo cookies/sesiones 7 navegadores | rutas `Local Storage\leveldb` | confirmado |
| Acceso clave maestra Chrome (`os_crypt/encrypted_key`) | strings | confirmado (intención); descifrado efectivo **no observado** |
| Exfiltración Telegram sendDocument | endpoint embebido + reqwest multipart | confirmado (intento) |
| Descifrar contraseñas guardadas | sin evidencia suficiente | no observado |
| Wallets / anti-VM / anti-debug propios | corregido — errata E3/E4 | no observado |

## SystemSP (stage-2)

| Capacidad | Evidencia | Confianza |
|---|---|---|
| Persistencia UserInit concatenada | max.vbs | confirmado (intento) |
| Exclusiones Defender masivas | max.vbs | confirmado (intento) |
| Killer AV (~15 vendors), sabotaje Windows Update/WinRE | babuchen.bat | confirmado (intento) |
| Persistencia RunOnceEx de rodendron | babuchen.bat | confirmado (intento) |
| Hosts poisoning ~60 dominios AV + DNS 8.8.8.8 | WinStatChecking.bat | confirmado (intento) |
| Descarga WCA desde GitHub + tarea Runtime Management Agent | rodendron.vbs | confirmado (intento) |

## Payloads Python (stage-3)

| Capacidad | Evidencia | Confianza |
|---|---|---|
| Descarga start.zip (Dropbox, pwd `zoro`) + appy.exe (GitHub) | max.pyc unmarshalled | confirmado |
| Directorio aleatorio oculto en C:\ + flag ejecución única | max.pyc | confirmado |
| Crypter/loader en memoria (postevak) | stub zlib+exec+`encrypted` | confirmado (mecanismo); payload interno **no recuperado** |
| Mantenimiento silencioso, auto-reinstalación de WCA | WCA-Host strings/bytecode | confirmado |
| Kill de procgov/Process Guard/System Guard + Edge | WCA-Host | confirmado (intento) |
| Limpieza anti-forense TEMP/Prefetch + DNS 8.8.8.8 redundante | WCA-Host | confirmado (intento) |

## Pulsar RAT (stage-3, `beket/appy.exe`)

| Capacidad | Evidencia | Confianza |
|---|---|---|
| HVNC (SharpDX), keylogger, webcam, audio, clipboard, RDP, shell, proxy, file manager | librerías/clases .NET en strings desofuscados | confirmado (capacidad presente) |
| Anti-VM/anti-debug (25+ checks) | strings desofuscados | confirmado |
| Config C2 cifrada AES-GCM | blobs alta entropía + nonces | confirmado (mecanismo); config **no recuperada** |
| Wallet clipper 9 monedas (BTC/LTC/ETH/XMR/SOL/DASH/XRP/TRX/BCH) | regex en código decompilado + clipboard listener | confirmado (capacidad en código); activación/direcciones dependen de config C2 no recuperada |

## Cadena cruzada

| Relación | Confianza |
|---|---|
| TREZ_cor → Pastebin → Dropbox/SystemSP | probable (URLs en pastes archivados; orden exacto no observado) |
| SystemSP → GitHub payloads | confirmado (URL en rodendron.vbs) |
| kamzat ≡ WCA (mismo max.pyc byte a byte) | confirmado |
| Autoría común «max» (Rust path, max.vbs, max.py ×2) | probable |
| Origen/idioma eslovaco | probable (indicios convergentes, no atribución) |
