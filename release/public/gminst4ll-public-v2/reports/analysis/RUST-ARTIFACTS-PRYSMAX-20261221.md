# Artefactos Rust/Delphi del historial git: Prysmax Stealer identificado (2026-12-21)

> Análisis estático profundo de zachar.exe, zachar2.exe, Fixer.exe y
> usb_file_downloader.exe recuperados del historial git del actor.
> Continuación de `GIT-HISTORY-RECOVERY-MISSING-LINK-20261221.md`.

## 1. zachar.exe = Prysmax Stealer v1.0.3 (Rust) — commodity MaaS confirmado

Identificación directa por string `# Prysmax Stealer Cookies v1.0.3` y módulos
`src/modules/cookies.rs`, `src/modules/telegram/mod.rs`. Compilado <password-redacted> 10:06 UTC.

Capacidades observadas en strings/imports:

- **Cookies**: Chrome/Edge (`Prysmax_Cookies_.txt`, `%TEMP%\PrysmaxCookies`), contadores y
  errores en español ("Cookies guardadas exitosamente para", "Total de cookies recolectadas")
- **Tokens Discord**: discordcanary/ptb/development, Edge extension, IndexedDB —
  "Encontrado token encriptado en Discord", "[DISCORD] Se encontraron tokens"
- **Sesiones Telegram** (módulo dedicado)
- **Geolocalización** vía `ipwhois.app/json`
- Stack: reqwest/hyper + native-tls, aes-gcm, bzip2/flate2 (compresión+cifrado de exfiltración),
  ejecución cmd con caracteres de ofuscación
- Sin tokens/c2 en claro en el binario — config cifrada en buildtime (patrón documentado de Prysmax)

### Validación OSINT externa (fuentes públicas)

- **Prysmax es MaaS documentado**: anunciado en Exploit.in (junio 2024) — la v1.0.x en Rust
  es un rewrite del stealer Python original (2022-2023); vende suscripciones stealer/RAT/botnet
  con integración a markets de logs (2easy, Russian Market). CYFIRMA/Cipher Tech/CyberPress.
- Cipher Tech documenta variantes **Prysmax Rust** distribuidas vía loader NodeDecrypter —
  y telegraph posts mencionan detección inicial como "Growtopia stealer" (juego) — consistente
  con el vector de cheats/mods de videojuegos de esta operación.

### Implicación de atribución — resolución de la anomalía de idioma

El actor de esta campaña **no desarrolla el stealer: lo opera como cliente MaaS**. Los strings
españoles son de los autores de Prysmax (mercado hispanohablante), no del operador. La evidencia
de atribución del OPERADOR sigue siendo eslovaca/checa (comentarios internos en WCA Host,
max.lua, naming akuzativ). Arquitectura de la operación: **operador eslovaco que ensambla
tooling commodity (Prysmax) + cadena propia en Rust/Python** — patrón típico de actor de
nivel medio con distribución vía executors/mods de juegos.

## 2. Fixer.exe — launcher con lure de mods de juegos

Compilado 2025-04-21 04:20 UTC, Rust, usuario build **`gogogogogg`**.

- **Lure de ingeniería social**: "Mod File Verification" / "Verifying mod files..." — se
  presenta como verificador de archivos de mods. Confirma el vector de distribución vía
  mods/cheats de videojuegos.
- Cadena: dropper VBS auto-borrante (`DeleteFile WScript.ScriptFullName`) que descarga y ejecuta
  **`maximusz.bat`** desde el repo — es el delivery de la etapa de neutralización Defender.
- Rol en la cadena: entrada → Fixer (lure mod) → maximusz (defensas off) → stealer/payloads.

## 3. usb_file_downloader.exe — downloader temprano de PAROHY1.bat

Compilado 2025-01-14 21:46 UTC (el más antiguo), Rust, usuario `XOSJOJKKSKS44`.

- Descarga `PAROHY1.bat` del repo vía patron VBS (`objShell.Run "cmd.exe /c ", 0, False` —
  ventana oculta).
- El nombre "usb" sugiere distribución/firma pensada para USBs o simple engaño de naming;
  no hay evidencia de autopropagación en strings — documentado como downloader puro.

## 4. zachar2.exe — NO es variante del stealer: binario Delphi con overlay cifrado

Sorpresa de la ronda: las secciones `.itext/.didata/.edata` delatan toolchain **Borland
Delphi/C++Builder** — no Rust. Caracterización:

- `.text` de solo 735 KB en un binario de 13,5 MB — **12,7 MB de overlay** con magic `zlb`
  (compresión estilo Delphi zlib, pero no descomprime con zlib estándar en offsets/wbits
  probados — cifrado o formato custom)
- Strings de curl embebidos (usa libcurl o lo empaqueta)
- Sin relación de código con zachar.exe — el naming similar sugiere rol de "versión 2" o
  herramienta commodity adicional comprada por el operador
- **Requiere análisis dinámico** (sandbox) o reversing Delphi profundo — fuera del alcance
  estático. Documentado como artefacto pendiente de mayor interés: 12,7 MB de contenido
  embebido en una operación que empaqueta payloads en overlays/comprimidos.

## 5. Arquitectura de la operación consolidada

```
DISTRIBUCIÓN: executors Roblox / "mods" (lures Fixer, max.lua)
     │
     ▼
DOWNLOADERS Rust custom (usb_file_downloader→PAROHY1.bat, Fixer→maximusz.bat)
     │
     ▼
NEUTRALIZACIÓN (maximusz.bat: Defender exclusions+MSBuild LOLBIN / WCA Host: cleanup+DNS)
     │
     ▼
PAYLOADS: Prysmax Stealer v1.0.3 (MaaS, commodity) ── histórico
          cadena propia WCA/SystemSP/WinDate32 (custom) ── campaña analizada
          miner wildrig + clipper multichain (custom) ── v2026 actual
          zachar2/Delphi (sin caracterizar)
```

El operador mezcla commodity y custom según conveniencia — la cadena analizada en el
proyecto es su tooling propio más elaborado; el stealer lo externaliza.

## 6. IoCs y detecciones derivables

| Tipo | Valor |
|---|---|
| filename | `Prysmax_Cookies_.txt`, `%TEMP%\PrysmaxCookies` |
| lure | ventana/proceso "Mod File Verification" / "Verifying mod files" |
| red | `ipwhois.app/json` desde proceso no navegador |
| strings | "Cookies guardadas exitosamente", "[DISCORD] Se encontraron" |
| usuarios build | `gogogogogg`, `XOSJOJKKSKS44`, `root` — paths cargo/registry |

Detecciones Prysmax genéricas ya existen en la comunidad (CYFIRMA publica IoCs); el valor
aquí es la **vinculación de Prysmax con ESTA operación concreta** y su lugar en la cadena.

## 7. Pendientes

1. zachar2.exe — overlay zlb de 12,7 MB: análisis dinámico en sandbox (la VM del proyecto
   podría reactivarse para esto en futura sesión) o reversing Delphi.
2. Vigilancia pasiva del repo (rotación de payloads).
3. Release público acumulado post-v2.1.0 con todas las vetas de hoy.
