# Errata, correcciones, convenciones de certeza y limitaciones

> **ESTADO DEL DOCUMENTO: histórico / superseded — 2026-12-16.**  
> Errata histórica intermedia. Las limitaciones vigentes están en `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`; varias limitaciones listadas aquí ya fueron cerradas en v2.  
> Si contradice `reports/publication/` o `reports/INFORME-FINAL-GMINST4LL.md`, prevalece la versión editorial vigente.

**Fecha:** 2026-12-14
**Base:** backlog maestro P0-001 a P0-012 (`docs/backlog/`)
**Alcance:** corrige contradicciones de los documentos 01–05, define la terminología de certeza aplicable a todo el expediente y recoge las limitaciones explícitas del análisis.

---

## 1. Errata aplicada (con evidencia)

| # | Afirmación original (incorrecta) | Corrección aplicada | Evidencia |
|---|---|---|---|
| E1 | «Token de bot embebido» en `TREZ_cor` | El binario solo contiene el endpoint `https://api.telegram.org/bot/sendDocument`. El token completo y el chat ID **no** están en el binario: se obtienen dinámicamente del paste `FgUMQ9vE` | `TREZ_cor…strings.txt:2219` (solo endpoint) vs `04_OSINT` §9.1 (paste con token+chat). Verificado 2026-12-14: el literal del token no aparece en el strings dump del binario |
| E2 | ~~«9 criptomonedas»~~ — **RE-RESUELTA 2026-12-14 (2ª pasada):** la decompilación ilspycmd confirma las regex de las 9 monedas en código (clipper real, ver `reports/analysis/PULSAR-NET.md`). La capacidad existe; la activación depende de config C2 no recuperada. La corrección inicial se mantuvo solo para strings: efectivamente no estaban en strings (ConfuserEx las protege) | Solo existe un string con referencia a XMR en strings planos (`WOVrbOWFXnHAYQDSOHOdXMRDxYUx4`); las regex de las 9 monedas **no aparecen** en los strings de la muestra. Las 9 monedas pasan a hipótesis de familia | `appy_patched.exe_strings.txt:719`; `wallet_clipper_analisis.txt`; grep de patrones regex sin resultados |
| E3 | Wallets (Metamask/Trust/Atomic) atribuidos a GMinst4ll | Sin evidencia. Los strings `trust` son autoridades de certificación SSL (D-Trust, TrustAsia, IdenTrust…), no wallets | `p10_wallets_analisis.txt` |
| E4 | Anti-VM en GMinst4ll | Sin evidencia. Los strings `vbox/vmdk/ova` son MIME types de librerías (Qt5), no código de detección. Anti-VM/anti-debug existe solo en Pulsar RAT | `p7_vm_detection_analisis.txt` |
| E5 | «Robo de contraseñas/credenciales» como capacidad general | La evidencia respalda robo de **tokens Discord** (regex JWT), **cookies/sesiones** (rutas LevelDB) y acceso a `os_crypt/encrypted_key` de Chrome. No hay evidencia de extracción de contraseñas guardadas | `passwords_analisis.txt`, `cookies_analisis.txt` |
| E6 | «Todas las tareas estáticas posibles han sido completadas» | Incorrecto: quedaban reversing Rust de `TREZ_cor`, extracción/decompilación PyInstaller, reversing .NET dirigido y análisis de PDF/perfil. Recogido en el backlog maestro | `docs/backlog/` |
| E7 | Inventario de extracción «19 artefactos» | El inventario real contiene **25 entradas**. Ver resolución en `reports/analysis/EXTRACCION-RAR.md` | `derived/extraction/` + verificación |
| E8 | Secuencia safeboot no explicada | `TREZ_cor` activa `safeboot minimal` + reinicio a 300 s; `babuchen.bat` elimina el valor y reinicia a 5 s. Hipótesis coherente: forzar un arranque en modo seguro donde los AV no protegen, ejecutar el killer AV y volver a modo normal | `TREZ_cor…strings.txt:2122-2123`; `babuchen.bat_strings.txt` |
| E9 | Timestamp PE de `appy.exe` (beket) como fecha | El valor raw `0xd78f4e40` → 2084-08-07 es **inválido/manipulado** (futuro). No usar como cronología | verificación PE 2026-12-14 |
| E10 | Mezcla de capacidades entre componentes | Ver matriz componente→capacidad en `docs/08_MATRIZ_CAPACIDADES.md` | — |

Las correcciones E1–E6 ya están editadas inline en `README.md`, `docs/01`, `docs/02`, `docs/03`, `docs/04` y `docs/05` con marca «corregido 2026-12-14».

---

## 2. Convención de certeza (P0-011)

Niveles usados en todo el expediente:

| Nivel | Significado |
|---|---|
| **Confirmado** | Observado directamente en el artefacto (código/script/strings localizables) y reproducible |
| **Indicio** | Metadato o patrón compatible, sin prueba de uso efectivo |
| **Compatible con** | La evidencia no contradice la hipótesis pero tampoco la distingue de alternativas |
| **Probable** | Múltiples indicios convergentes; falta prueba directa |
| **No observado** | Buscado sin encontrarse; no implica ausencia (puede estar cifrado/descargado) |
| **No evaluado** | No se ha podido analizar con los medios disponibles |

Reglas de aplicación:

1. La presencia de una librería **no** implica capacidad funcional (reqwest/AES/Qt/PyCryptodome).
2. Un comando en un script prueba el **intento**, no el **efecto** en un host real.
3. Metadatos (idioma, autor, rutas de usuario, país de subida) son indicios, no atribución.
4. Resultados sobre corpus sintéticos no son eficacia demostrada en producción.
5. Un error de extracción/lectura es `desconocido`, nunca `limpio`.

---

## 3. Limitaciones explícitas del análisis (P0-012)

1. **Ninguna muestra se ha ejecutado** en el análisis que sustenta este expediente. Todo comportamiento descrito procede de análisis estático, extracción controlada en contenedor sin red y OSINT. La persistencia, la exfiltración y el anti-VM son capacidades/intentos observados en código, no efectos verificados en un host.
2. **La configuración C2 de Pulsar RAT no se recuperó.** Los blobs AES-GCM requieren hooking en runtime o memoria; cuatro métodos estáticos fallaron (documentado).
3. **El análisis dinámico es una fase condicional pendiente** que requiere laboratorio aislado con VM Windows (no disponible en el entorno actual; ver decisión en `reports/analysis/DECISION-DINAMICO.md`).
4. **El corpus de validación YARA/Sigma/Suricata es mayoritariamente sintético**; los porcentajes describen ese corpus, no eficacia en producción.
5. **La atribución no es concluyente.** Eslovaquia/centroeuropa, `milan`, `max`, `sk-SK` son indicios débiles convergentes, no identificación.
6. **Parte de la infraestructura original está caída** (repo GitHub eliminado/privado, pastes posiblemente caducados): la evidencia OSINT descansa en capturas y snapshots archivados, no en verificación viva.
7. **Los timestamps PE/RAR son manipulables**; la cronología se apoya en ellos solo como indicio.
8. **Reversing de binarios grandes es parcial por naturaleza**: `TREZ_cor` (835 MB, Rust) se analiza por strings, estructura y carving de scripts embebidos; no existe decompilación completa función a función.

---

## 4. Documentos relacionados

- `docs/08_MATRIZ_CAPACIDADES.md` — matriz componente→capacidad→evidencia→confianza (P0-002)
- `reports/analysis/EXTRACCION-RAR.md` — verificación de extracción y recuento 19/25 (P0-008/014/015/016)
- `docs/backlog/TRACKER.md` — estado de cada tarea del backlog
