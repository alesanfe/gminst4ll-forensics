# Backlog — próxima sesión (generado 2026-12-21)

## P0 — Experimento capstone: despliegue Pulsar vía tasking WinDate32 (~30-45 min)

Todo preparado y verificado. Receta completa en `reports/analysis/PULSAR-ORIGINAL-RECOVERY-20261221.md` §3.

1. Reanudar VM: `VBoxManage startvm gminst4ll-analysis --type headless` (está en savestate con el RAT WinDate32 vivo, pid 1960)
2. Extraer Pulsar del rar cuarentena: `derived/osint-git-20261221/recovered/pulsar/pulsar-quarantine.rar` (pass `infected`, doble nivel: contiene beket-rar.bin que contiene appy.exe). OJO: Defender del host purga el PE extraído en <1 min — trabajar vía pipes o en el guest
3. Ejecutar `scripts/dynamic/patch_pulsar_labcert.py` → `pulsar_appy.exe` parcheado con cert de laboratorio (certs en `derived/lab/pulsar-c2/`)
4. Copiar al guest como `C:\infra\data\pulsar_appy.exe`; verificar/relanzar infra (`derived/lab/dyn/f28-systemsp/relaunch_infra.py` — la infra corre DENTRO del guest como tarea F28Infra)
5. Rebuild `gminst-infra-server.exe` desde `derived/lab/infra-build/gminst_infra_server.py` con el canary del handler `/api/client/` sustituido por el script de despliegue (descargar appy.exe de la infra + ejecutar). Alternativa barata: modificar el handler para leer el tasking de un archivo en DATA_DIR
6. Esperar ciclo de polling (~15 s) → observar descarga+ejecución en Sysmon
7. Verificar connect-back Pulsar al emulador C2 (127.0.0.1:4444; frames previos en `derived/lab/dyn/pulsar-c2-run/`)
8. Colectar evidencia, comparar con ejecución directa del 2026-12-15, informe, commit, savestate

Guest control: `cd derived/lab/dyn/f27-systemsp && python gps.py` lee powershell por stdin (evita quoting MSYS). Creds: analyst/Malware2026!. VBoxManage segfaultea a veces en MSYS — reintentar. Host AV: usar extensión .bin, nunca .exe.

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
