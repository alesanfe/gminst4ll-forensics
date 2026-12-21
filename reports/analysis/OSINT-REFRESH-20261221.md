# OSINT refresh — vigilancia infraestructura (2026-12-21)

> Pasivo: GitHub API, Dropbox, Reddit, Pastebin. No se contactó el C2.

## 1. Repo `boycots563/wlt56` — silencio continúa (46 días)

- API GitHub 2026-12-21: repo vivo y público (328,9 MB), `pushed_at` sigue en **2026-11-05T00:57:12Z**
  — último commit "Add files via upload". Sin reactividad desde la subida de WCA v2026.
- Lectura de telemetría: la operación lleva 6+ semanas sin rotación de payloads en este repo.
  Hipótesis: (a) infra migrada a otro repo/cuenta tras la exposición; (b) pausa operativa;
  (c) el canal GitHub quedó relegado a backup. Vigilancia pasiva periódica sigue indicada —
  cualquier commit nuevo es una señal de reactivación.

## 2. Dead-drop principal sin rotación

- `pastebin.com/raw/E36WULax` → HTTP 200, contenido **idéntico**: `194.59.30.238:4782`
  (sin cambios desde 2026-12-17, 4+ días). El C2 WinDate32 publicado no ha rotado.

## 3. `nanana.zip` Dropbox — sigue vivo pero no extraíble sin navegador

- `dropbox.com/scl/fi/ib4ot74r724huvdaj1cy6/nanana.zip?dl=1&raw=1` → **HTTP 200** con HTML
  intersticial (242 KB de página JS de preview, no el zip). El archivo **sigue alojado**.
- `dl.dropboxusercontent.com/scl/fi/...` directo → **403** (requiere tokens de sesión/rlkey).
- Conclusión: el enlace del bootstrapper akuzativ sigue operativo a nivel de hosting; la
  extracción automatizada requiere sesión de navegador real (pendiente — véase lección abajo).
- Lección operativa: para assets Dropbox futuros, usar navegador automatizado o la API con
  `rlkey` capturado de la página intersticial.

## 4. Reddit `ShotPapaya2748` — bloqueado en todos los endpoints anónimos

- `reddit.com/user/ShotPapaya2748/about.json` con UA browser → 403; `old.reddit.com` → 403.
  Reddit bloquea scraping anónimo de usuarios desde este origen. Alternativa pendiente:
  sesión autenticada o navegador real.

## 5. Chains XRP/ADA/ZEC/BCH/NEAR — no reintentado en esta ronda

Las APIs públicas de estas redes (xrpscan, blockfrost, zchain, blockchair, nearblocks) requieren
claves o imponen rate-limits que bloquearon el intento anterior; las wallets ya están en
`detection/yara/clipper_multichain_wallets.yar` para cuantificación futura. Queda como ítem
abierto de baja prioridad — el valor marginal es solo cuantificación de víctimas, no TTPs.

## 6. Cierre de hipótesis: "blobs cifrados" de Fixer/usb_file_downloader

Revisión estática en esta sesión: las secuencias tipo-base64 internas de `Fixer.exe` y
`usb_file_downloader.exe` que el análisis XDIS marcó como "blobs cifrados pendientes" son
**falsos positivos** — tablas de datos de crates Rust (hyper/h2: strings de error, tablas de
estado) en cuyo contexto inmediato aparecen `NotFoundPermissionDenied…`, `pool dropped`,
etc. La estructura periódica stride-3 del candidato principal (0x47adaf) es una tabla de
transiciones, no ciphertext. **No hay blobs cifrados pendientes de reversing en estos binarios**;
el ítem del backlog queda cerrado con resultado negativo documentado.
