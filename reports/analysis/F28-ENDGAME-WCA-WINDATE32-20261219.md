# F28 — Endgame dinámico completo: WCA (max.py), certifi bypass y canal C2 WinDate32 observado en vivo

**Fecha:** 2026-12-19
**Ciclo:** F28 (VM `gminst4ll-analysis`, snapshot limpio + staging frozen)
**Estado:** cadena completa TREZ → SystemSP → rodendron → WCA → appy.exe → WinDate32 → C2 observada end-to-end por primera vez
**Artefactos base:** `derived/lab/dyn/f28-systemsp/` (hits log, memoria, recolecta, evidencias endgame)

---

## 1. Resumen ejecutivo

Este informe documenta la primera ejecución completa observada de la cadena de infección entera en el laboratorio, incluyendo el endgame que ningún ciclo anterior había alcanzado:

1. **WCA (`Windows Compatibility Agent.exe`) es un binario PyInstaller cuyo script de entrada es `max.py`** — no Rust. Fue extraído y desensamblado completamente (Python 3.13, 89 entradas en el archive).
2. `max.py` descarga `start.zip` (AES, contraseña `zoro`) y `appy.exe`; la extracción del zip es condición obligatoria para todo lo demás.
3. **La barrera que impedía la cadena era la validación de certificados de `certifi`** (requests/urllib3), que no usa el almacén de Windows. Se resolvió en vivo parcheando `cacert.pem` en el directorio `_MEI` de extracción del PyInstaller con un watcher de 250 ms.
4. Con el bypass, la cadena corrió sola: `start.zip` → extracción → `Process Guard Runtime Observer.exe` + `appy.exe` → **WinDate32 materializado byte-exacto a la predicción estática** → resolución de dead-drops → **polling C2 activo contra la infra fake cada 15-22 s**.
5. **Corrección respecto al informe preliminar F28**: el `TLSV1_ALERT_UNKNOWN_CA` de las 14:09 NO era rustls — era el stack Python/certifi de max.py. `appy.exe` sí es Rust (confirmado por markers cargo), pero sus dead-drops los resuelve el PowerShell (o usa canal nativo del sistema), y en cualquier caso la validación de certificados del RAT está desactivada por diseño.

---

## 2. Corrección de atribución TLS (importante)

| Afirmación anterior | Realidad verificada |
|---|---|
| "El binario Rust usa rustls/webpki-roots y rechaza la CA del laboratorio" | El `unknown_ca` fue de **max.py (Python requests/certifi)**. WCA es PyInstaller, no Rust. |
| "appy.exe no puede usar el almacén de Windows" | Los dead-drops TLS de la etapa appy/WinDate32 completaron handshake **TLS-OK** contra la infra fake con la CA en el almacén de Windows (y además el RAT PowerShell desactiva validación por diseño). |

La lección general se mantiene pero se precisa: **los binarios Python/PyInstaller con requests validan contra certifi, no contra el almacén del sistema** — esto es resistencia MITM para el operador y una barrera de laboratorio que requiere parcheo del bundle certifi. La afirmación sobre rustls era incorrecta y queda retirada.

---

## 3. Análisis estático completo de WCA (max.py)

Extracción: cookie PyInstaller en offset `12368185` del exe, archive big-endian, TOC de 89 entradas, Python 3.13. El bytecode de `max` (6.216 bytes) fue deserializado con `marshal` y desensamblado con `dis` (host Python 3.13.17 compatible).

Artefactos: `derived/lab/dyn/f28-systemsp/wca-max-disassembly.txt`, `wca-toc.json`, `wca-max.pycraw`.

### 3.1 Lógica completa de `main()`

1. Si existe `%TEMP%\patchupdate411.flag` → sale (anti-repetición).
2. Crea directorio `C:\<10 chars alfanum aleatorios>` y lo oculta con `SetFileAttributesW(FILE_ATTRIBUTE_HIDDEN)`.
3. Descarga `https://www.dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip?rlkey=sfg2miynn83439d9gvulbozpk&st=frudpopu&dl=1` → `<hidden>\start.zip` con `requests.get(stream=True)`.
4. Extrae con `pyzipper.AESZipFile` contraseña **`zoro`**. **Si la extracción falla, el script termina entero** (no hay appy.exe).
5. Crea el flag `patchupdate411.flag`.
6. Busca recursivamente **`Process Guard Runtime Observer.exe`** en el directorio y lo ejecuta con `subprocess.Popen(shell=True)`.
7. Descarga `https://github.com/boycots563/wlt56/raw/main/appy.exe` → `<hidden>\appy.exe` y lo ejecuta igual.
8. Todo el proceso usa logging `[DEBUG]`/`[INFO]` verboso en stdout.

### 3.2 Nuevos IoCs derivados

| Tipo | Valor |
|---|---|
| URL | `https://www.dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip?rlkey=sfg2miynn83439d9gvulbozpk&st=frudpopu&dl=1` |
| URL | `https://github.com/boycots563/wlt56/raw/main/appy.exe` |
| Nombre binario | `Process Guard Runtime Observer.exe` (payload dentro de start.zip) |
| Archivo flag | `%TEMP%\patchupdate411.flag` |
| Contraseña zip | `zoro` (AES, pyzipper) |
| Patrón de directorio | `C:\<10 alfanum aleatorio>` con atributo Hidden |
| UA de descarga | `python-requests/2.32.5` |

**Nota de inteligencia:** el contenido real de `start.zip` (el `Process Guard Runtime Observer.exe` genuino) es desconocido — nunca se descargó del C2 real y no se contacta infraestructura viva. En el laboratorio se sirvió un sustituto sintético de 1.718 bytes preparado previamente. Este es el único eslabón de la cadena que permanece sin caracterizar.

---

## 4. El experimento certifi: bypass dinámico verificado

### 4.1 Problema

`requests` usa `certifi.where()` — un bundle CA propio dentro del PyInstaller — e ignora el almacén de Windows. La CA del laboratorio instalada en Trusted Root no afecta a max.py. Resultado sin parche: `SSLCertVerificationError` en la primera descarga, diálogo modal de excepción no controlada, cadena muerta en el paso 3 (observado en vivo en la primera ejecución: el diálogo quedó abierto horas).

### 4.2 Solución aplicada (reutilizable)

Script `certwatch.ps1` (preservado en `derived/lab/dyn/f28-systemsp/certwatch.ps1`):

1. Exporta la CA fake del Trusted Root del guest a PEM.
2. Bucle de 250 ms durante 6 minutos: detecta cualquier `certifi\cacert.pem` nuevo bajo `%TEMP%\_MEI*` y le añade la CA (marcador `LABCA-MARKER`).
3. La ventana es holgada: el bootloader tarda 2-5 s en extraer y las descargas empiezan ~4-8 s tras el lanzamiento.

### 4.3 Resultado verificado en hits log

```
16:06:19 TLS-OK TLSv1.3 + GET start.zip (ua=python-requests/2.32.5) → 200 bytes=1718 label=startzip-synthetic
16:06:20 TLS-OK + GET appy.exe → 200 bytes=719360 label=pulsar-appy
```

Ambas descargas byte-exactas. La técnica es reutilizable para cualquier malware PyInstaller futuro.

---

## 5. Endgame observado en vivo

### 5.1 Materialización WinDate32 — validación byte-exacta del análisis estático

Tras el lanzamiento de `appy.exe` (16:06:20):

| Artefacto | Dinámico (observado) | Predicción estática F27 | Resultado |
|---|---|---|---|
| `C:\ProgramData\WinDate32\script.ps1` | 6.151 bytes, sha256(utf8-canonical) `b4c483ae6812b9...` | `b4c483ae6812b93f59a72e78156c74ca...` | **IDÉNTICO** |
| `C:\ProgramData\WinDate32\WinMainTELE.vbs` | 170 bytes | stub reconstruido | presente |
| Tarea `Runtime Management Agent` | creada (rodendron) | previsto | confirmado |
| Flag `%TEMP%\patchupdate411.flag` | presente | previsto por max.py | confirmado |
| Directorio oculto | `C:\c6Ve8iQRqm` (y `C:\oww1X7u2EQ` del intento fallido) | patrón aleatorio | confirmado |

La recuperación estática del PowerShell embebido en appy.exe queda validada de la forma más fuerte posible: el artefacto dinámico real es byte-idéntico (en forma canónica UTF-8).

### 5.2 Resolución de dead-drops

Rotación observada en hits log (UA `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`, TLSv1.2, intervalo de reintento ~20-60 s):

1. `pastebin.com/raw/E36WULax`
2. `www.reddit.com/user/ShotPapaya2748/comments/1tbz8xa/s.json`
3. `raw.githubusercontent.com/dizos4523/duk452dukekin/refs/heads/main/New%20Text%20Document.txt`

El dead-drop de Steam (`steamcommunity.com/profiles/76561198706468067/`) **no apareció en los hits** — posible diferencia de implementación respecto al orden documentado estáticamente o fallo de resolución DNS distinto. Detalle abierto menor.

### 5.3 Canal C2 activo — la observación definitiva

Tras servir `127.0.0.1:443` en los dead-drops (endpoint `windate32-deaddrop-c2` añadido a la infra), el RAT:

1. Cacheó el C2 en `C:\ProgramData\WinDate32\settings.txt` — contenido verificado: `127.0.0.1:443`.
2. Inició polling infinito contra el C2 fake, **observado en continuo cada 15-22 segundos** (coherente con `$ping_timer=15`):

```
GET https://127.0.0.1/api/client/RDFCNDQ1NDAtNjlBMy00MUZFLTg1RjAtMzlDREE5NTM5QzdC
```

El blob base64 decodifica a **`D1B44540-69A3-41FE-85F0-39CDA9539C7B`** — el UUID hardware exacto de la VM VirtualBox. El RAT usa el UUID de máquina como identificador de cliente en la URL. UA vacío en el polling C2 (vs. UA navegador en dead-drops — usa stacks/parámetros distintos para cada fase).

Nuevos IoCs de red derivados:
- Patrón URI C2: `/api/client/<base64-hardware-uuid>`
- Intervalo de polling característico: ~15-22 s
- UA vacío en polling, UA `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` en dead-drops

El tasking interactivo (respuestas con comandos) no se implementó — el RAT recibe la respuesta default de 2 bytes y continúa pollando, que es el estado estacionario de evidencia deseado.

---

## 6. Validación de memoria F28 (core de la ventana congelada)

`f28-safemode-freeze.core` (8,7 GB) → rawmem → volatility3:

- `cmd.exe` PID 3096 → `"C:\ProgramData\SystemSP\SystemSP\babuchen.bat"`; hijo `timeout.exe` PID 4068 → `timeout /t 3600 /nobreak` — la sustitución del freeze presente en memoria.
- Ambos procesos con `SAFEBOOT_OPTION=MINIMAL` y `scriptDir=C:\ProgramData\SystemSP\SystemSP\` en envars — misma firma forense que F27.
- Diferencia con F27: **una sola cadena** cmd+timeout (vs. dos en F27) — en este boot el arranque era el boot residual #2 tras poweroff, con la cadena relanzada una vez.
- sysmon64.exe y MsMpEng.exe activos durante la captura — telemetría completa del estado.
- Sin procesos de segunda etapa en la ventana congelada — confirma que el endgame ocurre exclusivamente tras el boot normal, como dicta el diseño del malware.

---

## 7. Cadena de infección completa actualizada (modelo final)

```
TREZ (PyInstaller, e3 HTTP)
 └─ pastebin dead-drop → Dropbox: SystemSP.rar (RAR5, pass "zoroz")
     └─ staging en Safe Mode: dlldll/max/babuchen/rodendron (4 scripts)
         └─ boot normal → rodendron.vbs (RunOnceEx)
             ├─ tarea "Runtime Management Agent" → WinMainTELE.vbs
             ├─ WinStatChecking.bat
             └─ descarga+ejecuta Windows Compatibility Agent.exe (PyInstaller, max.py)
                 ├─ start.zip (AES, pass "zoro") → Process Guard Runtime Observer.exe  ← ÚNICO ESLABÓN NO CARACTERIZADO
                 └─ appy.exe (Rust, 719.360 bytes)
                     └─ drop WinDate32: script.ps1 + WinMainTELE.vbs en C:\ProgramData\WinDate32
                         └─ RAT PowerShell: dead-drops → C2 HTTPS polling /api/client/<uuid-b64>
                             └─ (etapa final probable: Pulsar RAT .NET — análisis previo del proyecto)
```

---

## 8. Lecciones operativas añadidas

1. Malware PyInstaller con `requests`: el bundle certifi del `_MEI` es parcheable en runtime con un watcher — técnica general de laboratorio, script preservado.
2. El diálogo modal de excepción de PyInstaller **congela la muestra indefinidamente** — en análisis manual parece "muestra inactiva" pero es solo un crash esperando click. Revisar siempre la pantalla.
3. La rotación de dead-drops del RAT tiene reintentos persistentes — da ventanas de oportunidad para parchear la infra en caliente y aun así capturar la resolución.
4. `raise_for_status` sin try/except en max.py: cualquier 404/500 mata la cadena entera — la infra debe servir siempre 200 aunque sea con sustitutos.
5. La validación estática de payloads embebidos (F27) quedó confirmada byte-exacta — la metodología es fiable para los eslabones que no se puedan ejecutar.

## 9. Pendientes específicos

- [ ] Caracterizar `Process Guard Runtime Observer.exe` real — único eslabón sin contenido (requeriría muestra externa; no contactar infra viva).
- [x] ~~Detalle menor: determinar si los dead-drops los resuelve appy.exe (Rust) o directamente el PowerShell~~ — RESUELTO en §10.1: los resuelve el PowerShell con WebClient propio (UA exacto coincidente).
- [x] ~~Detalle menor: ausencia del dead-drop Steam en los hits~~ — RESUELTO en §10.1: gap de cobertura DNS de la infra, no comportamiento del implante.
- [ ] Extraer/analizar Sysmon de la recolecta final para la línea de proceso completa del endgame.

---

## 10. Protocolo C2 WinDate32 completo y verificación de tasking interactivo

Añadido tras la primera versión de este informe (misma fecha, sesión continuada).

### 10.1 Protocolo documentado del script.ps1 dinámico

El artefacto dinámico `script.ps1` (byte-idéntico al estático) implementa:

1. **Dead-drops con WebClient propio**: UA explícito `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` — coincide exactamente con lo observado en los hits. La resolución la hace el PowerShell, no el binario Rust.
2. **Check-in inicial**: `POST https://<c2>/api/client/<base64(hwid)>` con JSON `{"PCINFO":{"hwid","country_code","hostname","date","lat","lon"}}`, máximo 5 reintentos.
3. **Tasking**: la respuesta JSON puede llevar `new_run` + `scripts[]` (base64 UTF-8 de PowerShell ejecutado vía `Invoke-Expression`) y `auto_load_script[]` para usuarios nuevos.
4. **Polling**: `GET` al mismo URI cada `$ping_timer` (15 s) en bucle infinito; mismo parsing de tasking.
5. **Caché de C2**: `settings.txt` (UTF-8 con BOM) se escribe tras resolución exitosa y se lee como fallback si todos los dead-drops fallan.
6. El dead-drop Steam está en la rotación pero no apareció en hits: su resolución falla antes de TCP, muy probablemente porque el DNS fake no cubre `steamcommunity.com` — gap de cobertura de infra, no comportamiento del implante.

### 10.2 Telemetría PCINFO capturada en vivo

Dos check-ins iniciales capturados por la infra (guardados en `C:\infra\logs\posts\` del guest):

```json
{"PCINFO":{"lon":"","hostname":"ANALYSIS-VM","hwid":"D1B44540-69A3-41FE-85F0-39CDA9539C7B","date":"12/19/2026 4:08:30 PM","lat":"","country_code":""}}
```

Campos geo vacíos porque `ip-api.com` no devuelve contenido válido en el sandbox — degradación elegante confirmada: el implante opera igualmente.

### 10.3 Tasking interactivo verificado end-to-end

Se añadió a la infra el endpoint `/api/client/` con respuesta de tasking JSON conteniendo un script canario benigno (línea timestamped a `C:\c2-canary-proof.txt` vía `Add-Content`). Verificación:

- El RAT ejecutó el canario **en cada poll**: 6+ líneas en el archivo con timestamps que coinciden al segundo con los hits del polling (16:14:24, 16:14:38, 16:14:54, 16:15:13, 16:15:35).
- Doble ejecución a las 16:14:24 (75 ms de separación): corresponde al tasking del POST inicial + el primer GET.
- Causalidad con precisión de milisegundos: POST 16:14:24.675 → ejecución 16:14:24.674-749.

**Conclusión: el canal de tasking del RAT es ejecutable desde la infra fake — el laboratorio dispone de simulación C2 interactiva completa y bidireccional.** Esto habilita futuras observaciones de comportamiento post-compromiso (por ejemplo, servir el despliegue de la etapa Pulsar como script tasked).

### 10.4 Detalle de reintentos

Los procesos RAT lanzados antes de que la resolución fuera posible agotaron sus 5 reintentos de `Invoke-InitialConnection` y pasaron al bucle de polling GET sin POST inicial. El proceso en ventana de reintento sí completó su POST cuando la resolución empezó a funcionar (16:08:31). Al relanzar el RAT con `settings.txt` ya cacheado, el check-in inicial fue inmediato (16:14:24). Comportamiento íntegramente consistente con el código.
