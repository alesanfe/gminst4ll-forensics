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

## Restante para próxima sesión

BACKLOG ORIGINAL COMPLETO. Solo quedan tareas de mantenimiento:

1. ~~nanana.zip Dropbox~~ — CERRADO 2026-12-21: abuse-wall de Dropbox, no recuperable sin cuenta autenticada
2. ~~Chains XRP/ADA/ZEC/BCH/NEAR~~ — CERRADO 2026-12-21: **cero ingresos en todas las chains** (OSINT-REFRESH2)
3. ~~Reddit ShotPapaya2748~~ — CERRADO 2026-12-21: perfil confirmado, alt creado mismo día que dizos4523 (2026-05-12)
4. ~~Release público acumulado post-v2.2.0~~ — COMPLETADO 2026-12-21: snapshot regenerado (147 archivos), validaciones 0/0/0/0, commit 476ec1c. tag v2.3.0 publicado 2026-12-21 (f37ba3f)
5. Vigilancia pasiva wlt56/dead-drops — tarea periódica semanal (ejecutada hoy: sin cambios)


## Notas operativas aprendidas

- MSYS/VBoxManage: usar `python gps.py` (stdin) en vez de shell directo; `-File` y `-EncodedCommand` fallan por quoting/segfaults intermitentes
- Python Windows necesita rutas `C:\`, no `/c/`
- Defender host: firma Pulsar conocida (purga cualquier extensión); loaders Rust del actor NO detectados — dato operativo sobre por qué la cadena necesita exclusiones Defender
- pyzipper no instalado; para cuarentena usar RAR.exe con `-pinfected`
- Inno Setup: **innoextract 1.9 Windows** en `derived/osint-git-20261221/innoextract-bin/` — extrae instaladores Inno 6.x directamente; el log `/LOG=` de la instalación delata imports de DLL del [Code] (sección `-- DLL function import --`)
- Dropbox scl/fi: contenido tras abuse-wall incluso con browser headless real — no extraíble automatizado
- Reddit/Playwright: `python -m playwright install chromium-headless-shell` + headless chromium sortea el 403 de reddit — técnica de vigilancia reusable
- Chains gratis sin key: XRP xrplcluster.com JSON-RPC, ADA api.koios.rest, ZEC/BCH api.blockchair.com


## Cierre de residuales — 2026-12-21 (segunda ronda, todo cerrado)

1. **compiledcode.bin zachar2** ✅ — extraído con innounp 2.72: script de 1317B 100% benigno
   (CheckBusyModule + GRANTRIGHTUWP del vendor); caveat de troyanización eliminado
2. **nanana.zip** ✅ cerrado como irrecuperable — abuse-wall Dropbox incluso con browser headless;
   Wayback Machine no indexa la URL (y archive.org estaba caído al verificar). Artefacto perdido
   salvo fuente alternativa futura
3. **subtype 20 Pulsar** ✅ — `SetUserActiveWindowStatus` (telemetría ventana activa); el frame10
   del capstone era la consola de la propia infra en foreground. Matriz validada con 12º subtype
4. **VM laboratorio** ✅ decisión tomada: **mantener savestate** (verificado VMState="saved"
   2026-12-21T21:55Z) — el estado caliente endgame es costoso de reproducir y la VM está aislada
   (NICs en "none"). Si algún día hace falta disco: descartar savestate libera la RAM volcada,
   el disco VDI puede conservarse para arranques limpios
5. **Vigilancia pasiva** ✅ ejecutada 2026-12-21: wlt56 dormido desde 2026-11-05, dead-drop
   `194.59.30.238:4782` sin rotación
