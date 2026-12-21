# Backlog — próxima sesión (generado 2026-12-21)

## P0 — Experimento capstone: despliegue Pulsar vía tasking WinDate32 — ✅ COMPLETADO 2026-12-21

Ejecutado con éxito: tasking servido desde `C:\infra\data\tasking.ps1` (handler
ahora file-driven), deploy → `pulsar_appy.exe` pid 2972 (padre: RAT pid 1960) →
connect-back TLS a 127.0.0.1:4444 con cert de laboratorio → ClientIdentification
+ respuestas a GetSystemInfo/GetKeyloggerLogsDirectory/GetProcesses/GetDrives.
Informe: `reports/analysis/CAPSTONE-PULSAR-TASKING-DEPLOY-20261221.md`.
Evidencia: `derived/lab/dyn/capstone-20261221/`.

Nueva técnica reusable: transporte del PE cifrado AES-CBC (`pulsar_appy_labcert.aes`
+ decryptor PS in-guest) — evita la purga de Defender del host sin tocar exclusiones.

## P1 — Análisis pendientes de artefactos

- **appy v1 Rust (274 KB, sha 0900ed82)** — loader temprano recuperado en `recovered/pulsar/appy-078345b0…exe` (copiar a .bin al trabajar), nunca analizado: diff contra v2/v2026 completa la evolución del loader
- **zachar2/HudSight**: verificar si el instalador Inno tiene script Pascal embebido malicioso (la dinámica mostró instalación limpia, pero `InnoInstallPlugin` delata scripting custom — extraer compiledcode.bin del instalador)
- Reversing fino de los blobs internos de Fixer/usb_file_downloader (cifrados)

## P2 — OSINT / inteligencia

- Reintentar chains con APIs caídas: XRP, ADA, ZEC, BCH, NEAR (cuantificación víctimas incompleta)
- Reintentar `nanana.zip` Dropbox vía dl.dropboxusercontent.com
- Reddit `ShotPapaya2748` con UA/endpoint alternativos (la API anónima bloquea)
- Vigilancia pasiva periódica del repo wlt56 (último commit 2026-11-05 — si reactiva, cada commit es telemetría)

## P2 — Detecciones

- Reglas para artefactos históricos: akuzativ (bootstrapper zips Dropbox), artefactos Prysmax específicos de esta operación (`Prysmax_Cookies_.txt`, `%TEMP%\PrysmaxCookies`, ipwhois.app ya en CSV)
- Detección de bats políglota con variables basura (patrón `%[A-Za-z]{20,}%` densos)
- Validar cobertura del despliegue Pulsar cuando el capstone se ejecute

## P3 — Editorial / release

- Docs principales del release (02/03) no narran la evolución v2026 — gap editorial
- Todo lo post-v2.2.0 se acumula para el siguiente release público (pipeline documentado en AGENTS.md / resumen de sesión)

## Notas operativas aprendidas

- MSYS/VBoxManage: usar `python gps.py` (stdin) en vez de shell directo; `-File` y `-EncodedCommand` fallan por quoting/segfaults intermitentes
- Python Windows necesita rutas `C:\`, no `/c/`
- Defender host: firma Pulsar conocida (purga cualquier extensión); loaders Rust del actor NO detectados — dato operativo sobre por qué la cadena necesita exclusiones Defender
- pyzipper no instalado; para cuarentena usar RAR.exe con `-pinfected`
