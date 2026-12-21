# Ronda de descompilación xdis — WCA Host caracterizado, clipper completo, zachar stealer (2026-12-21)

> Técnica habilitadora: **xdis 6.3.0** unmarshalla bytecode Python 3.14 cross-version
> (magic 3627/3.14rc3). Los payloads PyInstaller almacenan el code object crudo sin
> cabecera pyc — basta anteponer una cabecera sintética de 16 bytes para `load_module`.
> Esto desbloqueó el desensamblado completo de TODOS los payloads 3.14 de la operación.

## 1. Windows Compatibility Agent Host.exe — la etapa de limpieza/prep (caracterizada)

Recuperado del historial git (alta 2026-04-19), PyInstaller Python 3.14, script `max`.
**No es un downloader — es el preparador del entorno** que precede a la cadena:

1. **Mata procesos** de la cadena anterior y de análisis: `procgov`, `Process Guard Runtime
   Observer`, `System Guard Runtime Monitor`, `Microsoft Edge`, ventanas process.bat/process1.bat
2. **Limpieza anti-forense total**: borra `%TEMP%\*`, `%TMP%\*`, `C:\Windows\Temp\*` y
   **`C:\Windows\Prefetch\*`** — destrucción deliberada de evidencia de ejecución (Prefetch
   es de las fuentes forenses primarias en Windows)
3. Borra restos de la cadena previa: `patchupdate411.flag` (flag Pulsar) y el
   `Windows Compatibility Agent.exe` anterior — higiene de cadena entre iteraciones
4. **Elimina tareas programadas**, incluido barrido de todas las que contienen "MicrosoftEdge"
   (vía parsing de `schtasks /query`) — valida la regla sigma existente
   `wcahost_microsoftedge_task_cleanup.yml` contra la lógica fuente real
5. **Secuestro de DNS defensivo-ofensivo**: fija `8.8.8.8` (Google) en TODAS las interfaces
   (`netsh`), flushdns, registerdns y `netsh winsock reset` — bypass de filtrado DNS del
   entorno/ISP/empresa para garantizar resolución de dead-drops
6. Descarga y ejecuta como admin `Windows Compatibility Agent.exe` desde el repo — encadenamiento

**Comentarios en eslovaco en el propio bytecode** ("žiadne okná, žiadne konzoly, beží úplne
potichu" — sin ventanas, sin consolas, corre completamente en silencio; "LEN KONTROLA - ci
flag subor existuje"; "bude zmazaný") — atribución lingüística consolidada (tercera evidencia
independiente tras max.lua y `akuzativ`).

## 2. max.py v2026 (orquestador miner) — detalles nuevos del desensamblado completo

- **Abuso LOTL de WinRAR**: busca `UnRAR.exe`/`WinRAR.exe` en Program Files y
  `%LOCALAPPDATA%\Programs\WinRAR` — usa la instalación de WinRAR **de la propia víctima**
  para extraer los rar con password (`" x -idq -y "-p`). Living-off-the-land documentado;
  implicación: en sistemas sin WinRAR la cadena de extracción falla (o descarga la herramienta).
- GPU profiling ampliado a datacenter/AI: `l40s`, `h200`, `b100`, `mi350x/mi355x`,
  **`huawei ascend 910b`**, `intel arc a750` — la lista apunta a identificar hardware de
  entrenamiento/inferencia AI, no solo gaming. Lectura: targeting o reventa de acceso a
  infraestructura AI, o simple exhaustividad.
- User-Agent fijo `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` en descargas.

## 3. Clipper max.exe — inventario final completo

- **20 chains** (2 más de las documentadas): **Stellar XLM**
  (`GCRQSLWUBVML...YBMMN`, regex `^G[A-Z2-7]{55}$`) y **Sui**
  (`0xfd82a45a...5768c`, regex 64-hex con 0x). Añadidas a `crypto_wallets.csv`.
- Exfiltración Telegram con **`disable_notification: true`** — mensajes silenciosos para no
  delatar volumen en el dispositivo del operador.
- Función de monitorización: `waitForNewPaste`; notificación por cada evento (` detected`).
- Regexes completas extraídas para las 20 chains — material directo para YARA/ hunting.

## 4. zachar.exe — stealer modular Rust, predecesor del clipper (y anomalía de idioma)

Triage de strings del artefacto de <password-redacted>:

- **Stealer modular en Rust**: `src/modules/telegram/mod.rs` — roba **sesiones de Telegram**,
  contenido del clipboard (`CloseClipboard`/`GetClipboardData` + guardado a archivo) e
  información de sistema (`=== System Information ===`). Es el predecesor conceptual del
  clipper v2026, pero orientado a robo clásico.
- **Anomalía de atribución**: sus mensajes están en **ESPAÑOL** ("Error al crear directorio
  para guardar clipboard", "[+] Clipboard content saved to:") mientras WCA Host/max.lua/akuzativ
  son eslovacos/checos. Hipótesis documentadas: (a) tooling commodity comprado/copiado de
  desarrolladores hispanohablantes (MaaS) — patrón habitual; (b) falsa bandera deliberada;
  (c) operación multilingüe. La evidencia eslovaca es interna (comentarios para sí mismo),
  la española es de depuración visible — se favorece (a): el stealer sería producto de terceros.
- `zachar2.exe` (13,5 MB, casi sin strings): candidato a versión empaquetada/cifrada — pendiente.
- Fixer.exe/usb_file_downloader.exe: blobs b64 internos cifrados (no utf16); usuario build
  **`gogogogogg`** filtrado en Fixer — tercer usuario de build distinto (root, XOSJOJKKSKS44,
  gogogogogg) — patrón de usuarios desechables/VMs.

## 5. Detecciones derivables (propuestas, no implementadas)

- Borrado de `C:\Windows\Prefetch\*` + `%TEMP%\*` en ráfaga — anti-forense casi único
- `netsh interface ip set dns ... 8.8.8.8` en todas las interfaces + winsock reset encadenado
- Invocación de `UnRAR.exe`/`WinRAR.exe` con switch `-p` desde procesos no interactivos
- Tareas eliminadas en masa (`schtasks /delete` repetido + filtrado MicrosoftEdge)

## 6. Pendiente tras esta ronda

1. zachar2.exe — probable packed variant del stealer; requiere análisis de unpacking
2. Fixer/usb_file_downloader — blobs cifrados internos; reversing Rust profundo
3. Implementación de las 4 detecciones propuestas arriba
4. Validación pasiva periódica del repo (rotación de payloads como telemetría de campaña)
EOF
echo done