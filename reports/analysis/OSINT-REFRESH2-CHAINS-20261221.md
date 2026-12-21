# OSINT refresh 2 — chains clipper, Reddit, Dropbox (2026-12-21 noche)

> Pasivo: APIs públicas sin key, Playwright headless para Reddit/Dropbox.

## 1. Cuantificación del clipper v2026 — resultado: CERO ingresos en todas las chains consultadas

| Chain | Wallet actor | Resultado | Fuente |
|---|---|---|---|
| XRP | `rQ9ZapLeGnCCJ8UHjB8TtXFTRvKQGzrdve` | **Cuenta nunca activada** (actNotFound en ledger validado) — jamás recibió la reserva mínima de 1 XRP | xrplcluster.com JSON-RPC |
| ADA | `addr1q8lunchtfhu2rtkp80967c293vwnv6g7kup0vw6faxk9fkan9zkyvcfhtet6wpk` | **Sin actividad** (array vacío) | api.koios.rest |
| ZEC | `t1eKcbTogqXijSHTE1ZFnUonnrSMt8hfwx1` | **balance 0, received 0, output_count 0** — nunca usada | blockchair |
| BCH | `qrgmruwmqm54ax808f26kl9lvenspdfx0yu26x4x8y` | **balance 0, received 0** — nunca usada | blockchair |
| NEAR | no hay wallet NEAR en los artefactos analizados — el ítem del backlog partía de una hipótesis no confirmada | n/a | — |

**Lectura**: la operación clipper/miner v2026 (desde 2026-09-12) no monetizó por estas vías —
consistente con el silencio del repo desde 2026-11-05. Hipótesis: la cadena clipper fue un
experimento abandonado o las víctimas no mordieron el vector en esa iteración. Las wallets siguen
siendo IoCs de detección de altísimo valor (cualquier hit = esta operación).

## 2. Reddit `ShotPapaya2748` — perfil confirmado vía navegador headless

- Perfil **existe y es visible**: 1 post karma, 0 comment karma, cake day **May 12, 2026** —
  **misma fecha de creación que la cuenta del dead-drop `dizos4523` (2026-05-12)**. Vínculo de
  infraestructura: ambas cuentas-alt creadas el mismo día.
- La API anónima y old.reddit bloquean (403) pero el HTML renderizado con Playwright headless
  chromium sortea el bloqueo — **técnica reusable** para futura vigilancia (script one-shot
  documentado en el historial de esta sesión; HTML en `derived/osint-git-20261221/reddit-shotpapaya.html`).

## 3. `nanana.zip` Dropbox — no extraíble: abuse-wall de Dropbox

- Headless chromium real: la página de Dropbox sirve 606 KB de muro JS/login sin rlkey ni
  enlace directo embebido; `dl.dropboxusercontent` sigue 403 incluso con UA de browser real.
- Conclusión revisada: aunque la URL responde 200, **el contenido está detrás del abuse-wall de
  Dropbox** (probablemente flaggeado). Extracción requeriría cuenta Dropbox autenticada — no
  perseguible por política de no-interacción con servicios en nombre del actor/investigación.
  Item cerrado como **no recuperable**; el zip queda como artefacto perdido salvo fuente alternativa.

## 4. Estado de la vigilancia pasiva (tarea periódica — ejecutada hoy)

- wlt56: sin cambios (último commit 2026-11-05; 46 días de silencio)
- dead-drop pastebin E36WULax: sin rotación (`194.59.30.238:4782`)
- Próxima revisión recomendada: semanal. Si el repo reactiva, cada commit es telemetría de campaña.
