# appy.exe v2026 — diff del RAT WinDate32 y OPSEC failure del actor (2026-12-20)

> Análisis estático offline de `appy-v2026-7mb.exe.bin` (sha256 `d06ad2da…`, adquirido OSINT pasivo).
> Comparado contra la versión previa (719 KB) y su PowerShell validado dinámicamente en F28.

## 1. Hallazgo principal: build sin strippear — OPSEC failure del actor

El appy v2026 es **10x más grande que la versión previa** (7,7 MB vs 719 KB) NO por nuevas
capacidades sino porque **es un build debug completo sin strippear**. Las secciones numéricas
(`/19` 1,7 MB, `/45` 702 KB, `/70` 2,3 MB, `/92` 550 KB) son debug info DWARF, no payloads:

- **Compilador exacto**: `clang LLVM (rustc version 1.97.1 (8bab26f4f 2026-07-14))`
- **Ruta de build del actor**: `C:\Users\root\Desktop\New folder (4)\appy` + `src\main.rs` —
  usuario `root`, carpeta casual "New folder (4)" — artefacto de atribución por descuido
- **Rust instalado vía chocolatey**: `C:\ProgramData\chocolatey\lib\rust\tools\…`
- **Dependencias mínimas**: solo `base64-0.21.7` y `encoding_rs-0.8.35` — sin crates de red:
  la red se hace por FFI directo a WinAPI. El binario propio es muy pequeño (`src\main.rs`
  prácticamente solo) — la lógica pesada sigue estando en el PowerShell embebido.

Implicación analítica: el debug info DWARF completo (nombres de función, líneas, variables)
está disponible para decompilación asistida si hiciera falta — el coste de reversing de este
binario se desploma respecto a la versión strippeada anterior.

## 2. Diff del PowerShell WinDate32 (v1 F28 → v2026)

Blob base64 en offset `0x15e390` (17.632 chars → 13.222 bytes UTF-16LE). sha256 canónico
`d8d1f71d…` (distinto al `b4c483ae…` validado en F28). Cambios:

### 2.1 Dead-drops: reddit eliminado (4 → 3)

```
https://pastebin.com/raw/E36WULax                                          (sin cambios)
https://steamcommunity.com/profiles/76561198706468067/                     (sin cambios)
https://raw.githubusercontent.com/dizos4523/duk452dukekin/refs/heads/main/New%20Text%20Document.txt
```

El dead-drop GitHub ahora apunta directo al fichero con URL-encoded `New%20Text%20Document.txt`
y formato `refs/heads/main` — el actor refinó la resolución (consistente con lo observado en
OSINT: el contenido vive en ese txt, no en README). **La eliminación de reddit sugiere
problemas operativos con esa plataforma** (¿cuenta/reportes? — `ShotPapaya2748` posiblemente
quemada).

### 2.2 Opsec de red: backoff jittered en contacto inicial

```
v1:  $ping_timer = 15 (fijo); reintentos con sleep 15 fijo
v2:  $ping_timer_min = 120 / max = 360 con Get-RandomPingTime — reintentos del POST
     inicial esperan 2-6 min ALEATORIOS entre intentos
```

Menos ruido de red en la fase más visible (arranque sin C2). **El polling steady-state sigue
siendo 15 s fijos** (`Start-Sleep -Seconds 15` al final del bucle — sin cambios) — la cadencia
documentada en F28 sigue vigente para detección.

### 2.3 Resiliencia: reset de config tras agotar reintentos

Nueva estructura `for attempt 1..5` explícita; tras el 5º fallo `$global:ip_port = ""` y
`exit` si no hay C2 — el RAT re-resuelve dead-drops en el próximo arranque en vez de quedarse
en bucle ciego. Robustez ante C2 caído/rotado.

### 2.4 Sin cambios en el resto del protocolo

- Mismo endpoint `https://<c2>/api/client/<base64-uuid>`, mismo PCINFO JSON inicial
- Mismo tasking: `new_run`/`scripts` + `user_type=new`/`auto_load_script` (b64 → IEX)
- Misma desactivación de validación de certificados (TrustAllCertsPolicy)
- Client-ID sigue siendo el UUID hardware de la máquina

## 3. Capa Rust: sin cambios funcionales detectados

- Mismo directorio de drop `C:\ProgramData\WinDate32` + `script.ps1` + `WinMainTELE.vbs`
- Misma plantilla launcher `WshShell.Run "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -File"`
- String sospechoso nuevo `k%lzmcmdmvm` — posible mutex/marcador aleatorio por build
  (investigable si aparece en detecciones dinámicas futuras)

## 4. Evaluación de la evolución

| Aspecto | v1 (F28) | v2026 |
|---|---|---|
| Tamaño | 719 KB | 7,7 MB (debug no strippeado) |
| Dead-drops | 4 (con reddit) | 3 (sin reddit) |
| Reintentos iniciales | fijo 15 s | jittered 120-360 s |
| Reset tras fallo C2 | no | sí (ip_port="" + exit) |
| Toolchain | desconocido (stripped) | rustc 1.97.1 chocolatey, user root |
| Detección análisis | — | sin anti-VM propio (el anti-VM vive en max.py) |

Lectura estratégica: el actor **itera opsec de red y resiliencia** pero comete errores de
opsec de build (debug sin strip, ruta de build, toolchain fingerprint). La arquitectura
"Rust fino + PowerShell pesado" se consolida — todo el valor analítico está en el ps1.

## 5. Actualización de detecciones e inteligencia

- Las reglas sigma WinDate32 existentes **siguen vigentes** (directorios, artefactos,
  launcher idénticos).
- Nueva oportunidad de detección de red: contacto inicial con **patrón de reintentos
  120-360 s** hacia IP:puerto desconocido seguido de polling a 15 s fijos — cadencia muy
  específica para hunting.
- `k%lzmcmdmvm` como posible artefacto por build (baja confianza — vigilar).
- Artefactos de atribución documentados: rustc 1.97.1, `C:\Users\root\Desktop\New folder (4)`,
  chocolatey rust — huella de toolchain para clustering con otras campañas.
