# appy v1 Rust (274 KB) — la versión más temprana del loader WinDate32 (2026-12-21)

> Análisis estático de `derived/osint-git-20261221/recovered/pulsar/appy-078345b084737e392fb2440778e46972cc816d73.exe`
> (blob git `078345b0`, sha256 `0900ed82d552c8f3f6eaa5f5a70e668e8e1245a85068dd8a15e91d6655fd078f`, 274.432 bytes).
> Cierra la serie evolutiva appy: v1 → v2 (APPY-WINDATE32-STATIC) → v2026 (APPY-V2026-WINDATE32-DIFF).

## 1. Identificación y timeline de builds

| versión | blob | bytes | compile timestamp (PE) |
|---|---|---|---|
| **v1** | `078345b0` | 274.432 | **2025-12-27 13:20 UTC** |
| v2 | `5200635095` | 719.360 | 2026-05-13 15:54 UTC |
| v2026 | `c826ce86` | 7.690.101 | 2026-08-02 14:37 UTC |

v1 es ~5 meses anterior a v2 — el loader existía ya a finales de 2025, coetáneo de
usb_file_downloader (2025-01) / Fixer (2025-04) / Prysmax-zachar (2025-03).

## 2. Diferencia clave de opsec: el PowerShell va EN CLARO

v1 **no envuelve el script en base64**: las ~15 constantes `&str` del RAT PowerShell
están literales en `.rdata` (región `0x30a00..0x314ef`, ~2,8 KB), concatenadas por el
compilador. Carving completo: `derived/osint-git-20261221/appy-v1-ps-carved.txt`.
En v2/v2026 el mismo script va como blob base64→UTF-16LE (ofuscación mínima pero
suficiente para romper firmas de strings). La migración a b64 es la única mejora
anti-detección real entre v1 y v2.

## 3. El protocolo C2 ya existe completo en v1

El script embebido es **el mismo RAT WinDate32 en su forma ancestral**:

- `TrustAllCertsPolicy` (desactiva validación TLS), `SecurityProtocol=Tls,Tls11,Tls12,Ssl3`
- Geo vía `hxxps://ip-api.com/json` → PCINFO `{hwid,country_code,hostname,date,lat,lon}`
- `POST https://<c2>/api/client/<base64(uuid-hw)>` inicial + `GET` polling
- Tasking idéntico: `new_run`/`scripts` + `user_type=new`/`auto_load_script`, b64→`Invoke-Expression`
- `$ping_timer = 15` fijo; `Main{Invoke-InitialConnection;while(1){...}}`
- Mismo drop: `C:\ProgramData\WinDate32\script.ps1` + `WinMainTELE.vbs` + stub
  `WshShell.Run "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -File """"", 0, False`
  + `wscript.exe //B`

**El protocolo `/api/client/<b64-uuid>` y el esquema de tasking no han cambiado en
12 meses y 3 versiones** — máxima confianza para las detecciones de red existentes.

## 4. Diff funcional v1 → v2 → v2026 (resolución de C2)

| aspecto | v1 (2025-12-27) | v2 (2026-05-13) | v2026 (2026-08-02) |
|---|---|---|---|
| dead-drops | **1**: `pastebin.com/raw/9V99KMh2` | 4 (pastebin `E36WULax`, steam, reddit, github) | 3 (reddit eliminado) |
| extracción endpoint | **contenido íntegro** `$r.Content.Trim()` | regex `IPv4:puerto` sobre el contenido | igual que v2 |
| caché `settings.txt` | **no existe** (re-resuelve cada arranque) | sí | sí |
| reintentos | sleep fijos 5/10/15 s, bucle infinito | máx 5 reintentos POST | backoff jittered 120-360 s + reset/exit |
| transporte HTTP | `Invoke-WebRequest` | `WebClient` (UA browser) | `WebClient` |
| embedding PS | **plaintext `.rdata`** | b64→UTF-16LE | b64→UTF-16LE |

Lectura evolutiva: v1 depende de UN solo paste con contenido exacto `ip:puerto` —
frágil y ruidoso (cualquier texto extra rompe la resolución, y pastebin es SPOF).
v2 añade rotación multi-plataforma + regex (tolerancia a contenido decorado) +
caché local. v2026 añade sigilo temporal. La constante: **pastebin sigue siendo el
dead-drop primario en las 3 versiones**.

## 5. Nuevo IoC histórico

`pastebin.com/raw/9V99KMh2` — dead-drop original de la campaña (diciembre 2025).
Distinto del `E36WULax` vigente en v2+. Si sigue activo permite fechar la última
rotación de C2 de la era v1; si está borrado/expirado, confirma rotación.
(Verificar en pasada OSINT — backlog P2.)

## 6. Notas de build (atribución)

- `.text` 193 KB, `.rdata` 68 KB, sin overlay, entropías normales — **binario release
  strippeado pero SIN debug info** (opsec correcta, a diferencia del descuido de v2026).
- Sin rutas de usuario, sin PDB path, sin crates de registry embebidos, sin string de
  versión rustc — solo paths `src\*.rs` del std en panics. Toolchain no fingerprintable.
- 2 blobs b64 menores (399 B/174 B decodificados) — tablas/constantes, no payloads.
- La plantilla VBS va con `-File """"` **vacío**: la ruta se interpola en runtime —
  confirma generación dinámica de `WinMainTELE.vbs` igual que en v2.

## 7. Implicación para el modelo de campaña

```
2025-01  usb_file_downloader (PAROHY1.bat)      — downloaders puros
2025-03  zachar = Prysmax v1.0.3 (MaaS)
2025-04  Fixer (lure mods → maximusz.bat)
2025-12  appy v1  — PRIMER WinDate32: 1 dead-drop pastebin, PS en claro
2026-05  appy v2  — multi dead-drop + regex + settings.txt + PS b64
2026-08  appy v2026 — backoff + reset + build debug (descuido OPSEC)
```

El RAT PowerShell precede a la cadena TREZ/SystemSP/WCA: el actor operaba el
canal `/api/client/` meses antes de la distribución vía Safe Mode. La arquitectura
C2 es anterior a la cadena de entrega que la alimenta.
