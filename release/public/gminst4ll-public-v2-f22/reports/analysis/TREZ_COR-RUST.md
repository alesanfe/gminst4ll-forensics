# TREZ_cor 4.52.3.exe — reversing estático Rust (síntesis)

**Fecha:** 2026-12-14 | **Tareas:** P1-001..032 | **Fuentes:** strings dump del repo (`malware_samples/gminst4ll/TREZ_cor 4.52.3.exe_strings.txt`, ~2.240 líneas relevantes), verificación PE 2026-12-14, extracción verificada.

## 1. Identificación (P1-001..004)

- PE64 x86-64, ~835 MB (tamaño inflado por padding/recursos — el código real es una fracción), SHA256 `a75def53…`.
- **Lenguaje: Rust** — confirmado por rutas de compilación `C:\Users\<usuario>\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\` para `aes-0.8.4`, `reqwest-0.11.27` (multipart!), `cipher`, `ctr`, `regex`, `serde`. El usuario de compilación es **`max`**. (P1-002 ✔)
- Timestamp PE `1781153312` = **2026-06-11 04:48:32 UTC**; mtime interno RAR 04:50:18 — empaquetado ~2 min tras compilación: build→distribución automatizada. (P1-003 ✔)
- Qt5 (MIME types, `Qt5Core`/`Qt5Widgets` strings) — usa Qt para GUI falsa del «installer». Explica los falsos positivos iniciales de anti-VM (MIME vmdk/vbox). (P1-004 ✔)

## 2. Script batch/VBS embebido (P1-005..012) — núcleo operativo

Region de strings ~2060–2240 del dump (offset archivo ~9.690.076, marcador `archive.rar`). Lógica reconstruida:

1. Espera/crea `%PROGRAMDATA%\archive.rar` — **contenedor que no existe en el paquete: llega por red o lo suelta otro componente** (P1-006 ✔ — `archive.rar` nunca estuvo en disco en el análisis; se materializaría en runtime).
2. Lo extrae con contraseña **`<password-redacted>`** probando en cadena WinRAR → 7-Zip → Bandizip → PeaZip (rutas por defecto de cada uno). (P1-007 ✔)
3. Ejecuta `max.vbs` extraído. (P1-008)
4. Bucle de elevación UAC. (P1-009)
5. Persistencia directa en `Winlogon\UserInit` (redundante con max.vbs — doble mecanismo). (P1-010)
6. `bcdedit /set {default} safeboot minimal` + `shutdown /r /t 300` — ver SYSTEMSP-ANALISIS.md §3 para la hipótesis completa. (P1-011 ✔)

Interpretación actualizada: el propio TREZ_cor lleva la lógica de staging completa; el «download» de SystemSP.rar vía Pastebin/Dropbox produce el `archive.rar` en `%PROGRAMDATA%` (posible renombrado de SystemSP.rar o contenedor intermedio). **No resoluble estáticamente al 100%** — marcado como probable. (P1-012)

## 3. Robo de información (P1-013..022)

Confirmado por strings/rutas/regex:
- **Discord**: regex tipo JWT `[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27}` aplicada a leveldb de Discord/PTB/Canary. (P1-013 ✔)
- **Navegadores** (P1-014..018): rutas `Local Storage\leveldb` de Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Firefox — objetivo: tokens/cookies de sesión; acceso a `Local State` → `os_crypt/encrypted_key` (clave maestra DPAPI de Chrome) — **necesaria para descifrar cookies/contraseñas localmente**. Su presencia prueba intención de descifrado offline, aunque el código de descifrado concreto no se ha aislado función a función (P1-018 PARCIAL).
- **Empaquetado**: `reqwest multipart` + `sendDocument` → el robo se comprime y exfiltra como documento a Telegram. (P1-019 ✔)
- **AES/CTR crates**: probablemente cifrado local de staging o de la config — sin clave estática localizada (P1-020 PARCIAL).
- Sin evidencia de wallets/passwords/anti-VM propios — ver `docs/07_ERRATA_Y_CORRECCIONES.md` E3/E4/E5. (P1-021 ✔)

## 4. Dead-drop y C2 (P1-023..028)

- Endpoints embebidos: `pastebin.com/raw/` (lectura config) y `api.telegram.org/bot` + `sendDocument` (exfil). Token/chat **no embebidos** — errata E1. (P1-023/024 ✔)
- Orden/fallback Reddit↔Pastebin: no determinable estáticamente (P1-025 — dinámica).
- Sin dominios propios ni IPs hardcodeadas: abuso íntegro de plataformas legítimas (P1-026 ✔).

## 5. Limitaciones del reversing (P1-029..032)

- Binario Rust de 835 MB sin símbolos: no hay descompilación función-a-función completa. El análisis es por strings, constantes y carving — confianza media-alta en lo afirmado, con lagunas en flujo exacto.
- Overlay de 861,8 MB reevaluado el 2026-12-15: flujo uniformemente aleatorio sin PE/gzip/RAR/ZIP válidos; se interpreta como padding anti-scanning/inflado, no como contenedor carving-friendly. Ver `TREZ-OVERLAY-CARVING.md`.
- Reversing dirigido con IDA/Ghidra queda como trabajo futuro opcional (coste alto, beneficio marginal sobre lo ya establecido: las acciones críticas están en el script embebido y las rutas de robo).
- `archive.rar` y la exfiltración real solo son observables en ejecución dinámica controlada (ver `DECISION-DINAMICO.md`).

**Tareas P1-001..032:** cerradas como análisis estático agotado a este nivel; 3 marcadas PARCIAL (descifrado cookies, AES internals, orden fallback) por depender de dinámica o reversing profundo de bajo valor.
