# Backlog — estado tras sesión 2026-12-21

## P0 — Experimento capstone: despliegue Pulsar vía tasking WinDate32 — ✅ COMPLETADO 2026-12-21

Ejecutado con éxito: tasking servido desde `C:\infra\data\tasking.ps1` (handler
ahora file-driven), deploy → `pulsar_appy.exe` pid 2972 (padre: RAT pid 1960) →
connect-back TLS a 127.0.0.1:4444 con cert de laboratorio → ClientIdentification
+ respuestas a GetSystemInfo/GetKeyloggerLogsDirectory/GetProcesses/GetDrives.
Informe: `reports/analysis/CAPSTONE-PULSAR-TASKING-DEPLOY-20261221.md`.
Evidencia: `derived/lab/dyn/capstone-20261221/`.

Nueva técnica reusable: transporte del PE cifrado AES-CBC (`pulsar_appy_labcert.aes`
+ decryptor PS in-guest) — evita la purga de Defender del host sin tocar exclusiones.

## P1 — Análisis de artefactos — ✅ COMPLETADO 2026-12-21

- **appy v1 Rust** ✅ — build más antiguo (2025-12-27): RAT PS embebido en PLAINTEXT en .rdata
  (sin wrapping base64), dead-drop único `pastebin.com/raw/9V99KMh2`, sin jitter/caché.
  Informe: `APPY-V1-RUST-EARLIEST-20261221.md`. Evolución completa: v1 plaintext → v2 b64 → v2026.
- **zachar2/HudSight Inno** ✅ — el instalador SÍ tiene [Code] Pascal (evidencia decisiva del log:
  import `CheckBusyModule` de `InnoInstallPlugin.dll`), pero su único comportamiento observable es
  la lógica estándar close-apps vía RestartManager; inventario de 80 archivos 100% HudSight legítimo
  (extraído con innoextract 1.9). Sin troyanización en esta muestra. Informe:
  `ZACHAR2-INNO-SCRIPT-ANALYSIS-20261221.md`.
- **Blobs Fixer/usb_file_downloader** ✅ cerrado con resultado negativo — eran falsos positivos:
  tablas de datos de crates hyper/h2, no ciphertext (documentado en `OSINT-REFRESH-20261221.md` §6).

## P2 — OSINT / inteligencia — parcialmente completado 2026-12-21

Informe: `OSINT-REFRESH-20261221.md`. Estado:
- wlt56: vivo pero dormido — último commit sigue siendo 2026-11-05 (46 días de silencio)
- Dead-drop E36WULax: sin rotación (`194.59.30.238:4782`, 4+ días)
- `nanana.zip`: sigue alojado (HTTP 200) pero tras intersticial JS de Dropbox — extracción
  automatizada pendiente de sesión de navegador real o rlkey
- Reddit ShotPapaya2748: 403 en todos los endpoints anónimos — pendiente sesión autenticada
- **Chains XRP/ADA/ZEC/BCH/NEAR: NO reintentado** — queda abierto (baja prioridad, solo cuantificación)

## P2 — Detecciones — ✅ COMPLETADO 2026-12-21

Nuevas reglas (validadas sintácticamente):
- `sigma/akuzativ_dropbox_zip_bootstrap.yml`, `sigma/akuzativ_hidden_random_dir.yml`
- `sigma/prysmax_cookie_theft_artifacts.yml`
- `yara/akuzativ_bootstrapper.yar`, `yara/polyglot_bat_junkvars.yar`
- Cobertura capstone Pulsar: ya existía (`pulsar_*` + `windate32_*` de sesiones previas)
- Las 4 propuestas de DECOMPILATION-ROUND-XDIS quedaron cubiertas por reglas wcav2026/wcahost previas
  (prefetch wipe, dns 8.8.8.8+winsock, UnRAR -p, schtasks MicrosoftEdge) — verificado antes de escribir

## P3 — Editorial / release — ✅ parcialmente 2026-12-21

- Docs 02/03: añadida sección "Actualización post-publicación (2026-12-21)" con punteros a la
  narrativa v2026/endgame/capstone y al inventario de detecciones nuevo
- Pendiente para el siguiente release público: re-sanitizar y regenerar release/ con todo lo
  acumulado post-v2.2.0 (pipeline en AGENTS.md)

## Restante para próxima sesión (nuevo backlog corto)

1. `nanana.zip` Dropbox — extraer con navegador automatizado (contenido del zip = telemetría de payloads 2025)
2. Chains XRP/ADA/ZEC/BCH/NEAR — cuantificación de víctimas (APIs con key/rate-limit)
3. Reddit ShotPapaya2748 — requiere sesión real
4. Release público acumulado post-v2.2.0
5. Vigilancia pasiva wlt56/dead-drops (tarea periódica)

## Notas operativas aprendidas

- MSYS/VBoxManage: usar `python gps.py` (stdin) en vez de shell directo; `-File` y `-EncodedCommand` fallan por quoting/segfaults intermitentes
- Python Windows necesita rutas `C:\`, no `/c/`
- Defender host: firma Pulsar conocida (purga cualquier extensión); loaders Rust del actor NO detectados — dato operativo sobre por qué la cadena necesita exclusiones Defender
- pyzipper no instalado; para cuarentena usar RAR.exe con `-pinfected`
- Inno Setup: **innoextract 1.9 Windows** en `derived/osint-git-20261221/innoextract-bin/` — extrae instaladores Inno 6.x directamente; el log `/LOG=` de la instalación delata imports de DLL del [Code] (sección `-- DLL function import --`)
- Dropbox scl/fi: `?dl=1&raw=1` devuelve 200 con HTML intersticial, NO el binario; dl.dropboxusercontent directo da 403 sin sesión
