# Cronología consolidada y actualización OSINT

**Fecha:** 2026-12-14 | **Tareas:** P2-001..014 | Convención: raw + UTC; timestamps manipulables = indicio.

## 1. Cronología UTC (P2-005..008)

| Fecha UTC | Evento | Fuente | Confianza |
|---|---|---|---|
| 2025-07-17 09:43 | compilación `postevak.exe` (crypter) | timestamp PE | indicio |
| 2025-10-17 14:41 | compilación `kamzat`/`WCA` (mismo build) | timestamp PE ×2 | indicio |
| 2026-03-13 22:16 | PDF señuelo creado en Canva | metadato PDF | indicio |
| 2026-04-25 10:30 | compilación `WCA-Host` | timestamp PE | indicio |
| 2026-05-13 15:54 | compilación loader nativo/Rust `rust_executables/appy.exe` | timestamp PE | indicio |
| 2026-06-11 04:48:32 | compilación `TREZ_cor` (Rust) | timestamp PE | indicio |
| 2026-06-11 04:50:18 | empaquetado RAR interno (~2 min después) | mtime RAR | indicio |
| 2026-06-11 | bot Telegram `buchstys4_bot` operativo; pastes activos | OSINT archivado | confirmado (observado) |
| 2026-06-11/12 | distribución activa YouTube/MediaFire | OSINT archivado | confirmado (observado) |
| 2026-06-13 | análisis TXT de capacidades | repo | confirmado |
| posterior | repo GitHub `boycots563/wlt56` eliminado/privado; vídeo YouTube reciclado a «RPG Maker MZ» | OSINT | confirmado (observado) |
| — | timestamp 2084 del ensamblado Pulsar/`appy_patched.exe` (no del loader `rust_executables/appy.exe`) | inválido/manipulado — **excluido de cronología** (errata E9) | — |

Lectura: campaña activa al menos desde **octubre 2025** (postevak incluso julio 2025), empaquetado final del dropper el 11-jun-2026 minutos antes de su distribución. Reciclaje de señuelos posterior = operador activo reutilizando infraestructura. (P2-008 ✔)

## 2. Actualización OSINT (P2-001..004, 009..014)

| Fuente | Estado al archivar | Lección aplicada |
|---|---|---|
| Pastebin `FgUMQ9vE` (token+chat) | archivado en evidencia backup | token ya no verificable en vivo; IoC con ciclo de vida documentado |
| Pastebin `E3s5iTTz` (URL Dropbox) | archivado | — |
| Telegram bot `buchstys4_bot` («buchar»), operador potencial `@<redacted>` | operativo 2026-06-11 | no re-verificado (no interactuar con infra viva desde este entorno) |
| GitHub `boycots563/wlt56` (251 commits) | eliminado/privado; snapshot Wayback preservado en backup | archivado inmediato = práctica correcta del framework |
| YouTube `асьминог` | reciclado a otro señuelo | confirma operador activo post-campaña |
| Dropbox `rlkey=p7btu00r…` (SystemSP) y **`rlkey=sfg2miynn…` (start.zip — NUEVO)** | no verificados en vivo | nuevos IoC registrados en matriz |
| Reddit `Over_Media6257` dead-drop | archivado json | rol exacto en fallback sin resolver (dinámica) |

**Ciclo de vida de IoCs (P2-009):** todos los IoC de plataforma (pastes, repo, Dropbox, bot) son **volátiles y probablemente caducados** — valor histórico/forense, no de bloqueo actual. Los hashes de muestras y artefactos son los IoC duraderos. (P2-010/011 ✔)

## 3. Atribución consolidada (P2-012..014)

Hipótesis: **operador individual centroeuropeo, probablemente eslovaco, alias «<redacted>»**, que compila en Rust y Python, usa plantillas Canva, graba tutoriales (OBS/profile1.ini) y distribuye vía YouTube/Tumblr/MediaFire. Confianza: **media** — indicios convergentes (sa/súbor/žiadne, sk-SK, Nepomenovaný, <usuario>, Eslovaquia-MediaFire, rutas `C:\Users\<usuario>`) pero ninguno es excluyente ni identifica persona real. «David Thompson» descartado como plantilla. No se afirma identidad real en ningún documento.
