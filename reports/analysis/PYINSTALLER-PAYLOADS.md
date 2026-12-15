# Análisis PyInstaller de los 4 payloads del repo C2

**Fecha:** 2026-12-14 | **Método:** contenedor `gminst4ll-pyi` (Python 3.13-slim, pyinstxtractor-ng, xdis), sin red, muestras read-only. Extracción + unmarshalling nativo de bytecode + minería de constantes. **Nada se ejecutó.**
**Tareas backlog:** P1-033 a P1-051. **Artefactos:** `derived/pyinstaller/` (árboles extraídos), `derived/pyinstaller/analysis/` (constantes, raw strings, summaries).

---

## 1. Extracción (P1-033..035)

| Muestra | rc | Archivos extraídos | Módulo principal |
|---|---|---|---|
| kamzat.exe | 0 | 653 | `max.pyc` (6,232 bytes) |
| postevak.exe | 0 | 150 | `osy9i65b.pyc` (250,771 bytes) |
| Windows_Compatibility_Agent.exe (WCA) | 0 | 653 | `max.pyc` (6,232 bytes) |
| Windows_Compatibility_Agent_Host.exe (WCA-H) | 0 | 160 | `max.pyc` (magic más reciente) |

pyinstxtractor-ng funcionó en los 4 sin errores. Inventario completo con SHA256 por fichero en `pyi_extraction_report.json`.

## 2. Hallazgo de identidad (P1-036)

**`kamzat.exe` y `WCA` contienen el mismo `max.pyc` byte a byte** (SHA256 `34ae9dcc…24e323` en ambos). Conclusión: no son dos payloads distintos sino **el mismo downloader empaquetado dos veces** con nombres diferentes. Esto corrige la numeración de payloads del informe original: hay **tres** programas distintos, no cuatro:

1. **max.pyc** (kamzat = WCA) — downloader/launcher
2. **osy9i65b.pyc** (postevak) — loader cifrado (crypter stub)
3. **max.pyc v2** (WCA-H) — maintenance/cleanup script en Python con comentarios en eslovaco/checo

## 3. Payload 1: downloader `max.py` (kamzat ≡ WCA) — RECONSTRUIDO (P1-037..041)

Constantes recuperadas del bytecode (39 strings, unmarshalling nativo correcto). Lógica reconstruida:

1. Descarga `start.zip` desde **Dropbox**:
   `https://www.dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip?rlkey=sfg2miynn83439d9gvulbozpk&st=frudpopu&dl=1` — **IoC NUEVO, no presente en el análisis original**.
2. Extrae el ZIP con contraseña **`zoro`** (OJO: `zoro`, no `zoroz` — la contraseña de SystemSP.rar era `zoroz`; son distintas).
3. Descarga `appy.exe` desde `https://github.com/boycots563/wlt56/raw/main/appy.exe`.
4. Genera **nombre de directorio aleatorio** en `C:\` (raíz), le aplica **atributo oculto**.
5. Busca el nombre exacto **`Process Guard Runtime Observer.exe`** entre lo extraído y lo lanza; después lanza `appy.exe`. Confirmado dinámicamente el 15/12.
6. Crea fichero marca **`%TEMP%\patchupdate411.flag`** con texto «This flag prevents the script from running more than once.» — mecanismo de ejecución única. Confirmado dinámicamente el 15/12.
7. Logging verboso `[DEBUG]/[INFO]/[ERROR]` a consola (el autor no depuró el build de producción).

**Respuestas backlog:** sí hay flag de ejecución única (P1-038 ✔); persistencia propia: ninguna en este payload — la persistencia la aporta SystemSP/schtasks (P1-039 ✔); URLs hardcodeadas, no hay fallback ni cifrado de red propio (P1-040 ✔); el nombre `max.py` reutiliza el alias `max` del autor (P1-041 ✔ — ver §7).

## 4. Payload 2: `postevak` = crypter/loader stub (P1-042..045)

`osy9i65b.pyc` (250 KB) es un stub mínimo cuyos únicos símbolos reveladores son: `zlib`, `decompress`, `encrypted`, `exec`, `<lambda>`, `__import__`, `ranger`.

- **Es un loader empaquetador**: descomprime/descifra un blob embebido y lo ejecuta con `exec` en memoria — el payload real nunca toca disco como código legible.
- El blob (≈250 KB) no descomprime con zlib directo: está primero cifrado/transformado (la constante `encrypted` y la ausencia de streams zlib crudos lo indican). La transformación exacta requiere reversing del bytecode instrucción a instrucción — **PARCIAL, pendiente** (P1-044).
- Interpretación en la cadena: `postevak` es probablemente el mecanismo de entrega de un payload adicional ofuscado, coherente con su timestamp más antiguo (2025-07-17) — posiblemente una plantilla reutilizada de otra campaña.

## 5. Payload 3: `WCA-Host` = script de mantenimiento/limpieza (P1-046..050)

El bytecode no desempaqueta con marshal de 3.13 (magic más reciente — compilado con Python posterior, coherente con timestamp PE 2026-04-25), pero **los strings quedan en claro** y revelan el programa completo. Título interno: «System Administration Script - SILENT VERSION», fichero fuente `max.py`.

Funciones identificadas (nombres de función reales en el código):

| Función | Comportamiento |
|---|---|
| `download_and_run_exe` | Descarga `https://github.com/boycots563/wlt56/raw/main/Windows%20Compatibility%20Agent.exe` vía powershell `Invoke-WebRequest` y lo ejecuta con elevación (`runas`, admin) — **bucle de auto-reinstalación del downloader** |
| `force_run_as_admin` | Autoelevación UAC (`ShellExecuteW` runas, `IsUserAnAdmin`) |
| `run_hidden_command` | Ejecución totalmente oculta: `CREATE_NO_WINDOW`, `SW_HIDE`, `DEVNULL`, `STARTF_USESHOWWINDOW` |
| `kill_processes` | Mata: `procgov.exe`, «Process Guard Runtime Observer.exe», «System Guard Runtime Monitor.exe», «Microsoft Edge.exe», `process.bat`, `process1.bat` (vía taskkill, wmic y PowerShell Stop-Process) |
| `remove_schtask` | Enumera `schtasks /query`, filtra «MicrosoftEdge» y **borra todas las tareas MicrosoftEdgeUpdateTaskMachine*** — anti-masquerading de Edge legítimo o limpieza de versiones previas del propio malware |
| `set_google_dns` | Fuerza DNS `8.8.8.8` en **todas** las interfaces («Set Google DNS on ALL interfaces»), `ipconfig /flushdns`, `/registerdns`, `netsh winsock reset` — mismo efecto que `WinStatChecking.bat` de SystemSP |
| `clear_temp_completely` | Borrado agresivo de `%TEMP%`, `%TMP%`, `C:\Windows\Temp`, Prefetch y de los propios artefactos (`patchupdate411.flag`, copias de `Windows Compatibility Agent.exe`) — anti-forense + reseteo de la marca de ejecución única |
| `check_flag_file` | «LEN KONTROLA - ci flag subor existuje (NEVYTVARA)» — solo verifica el flag, no lo crea |

**Comentarios en eslovaco/checo dentro del código** (P1-051 ✔, hallazgo de atribución):

| Comentario | Traducción |
|---|---|
| `len kontroluje` | solo verifica (sk/cz) |
| `LEN KONTROLA - ci flag subor existuje (NEVYTVARA)` | SOLO COMPROBACIÓN — si el fichero flag existe (NO CREAR) |
| `bor sa NIE je vytv…` | [sú]bor sa NIE je vytvorený — el fichero no está creado (eslovaco) |
| `iadne konzoly, be…` / `plne potichu` | žiadne konzoly, bez [okien] / úplne potichu — sin consolas/ventanas, completamente en silencio (eslovaco) |
| `bude zmazan…` | bude zmazaný — será borrado (eslovaco) |

La forma «sa» (reflexivo), «súbor», «žiadne», «zmazaný» apuntan específicamente a **eslovaco** más que checo. Converge con: MediaFire subido desde Eslovaquia, `/Lang (sk-SK)` del PDF, `Nepomenovaný` en profile1.ini.

## 6. IoCs nuevos respecto al análisis original (P1-050)

| IoC | Tipo | Origen |
|---|---|---|
| `dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip?rlkey=sfg2miynn83439d9gvulbozpk&st=frudpopu` | URL descarga | max.pyc |
| `start.zip` / contraseña `zoro` | contenedor stage | max.pyc |
| `patchupdate411.flag` | artefacto host (marca ejecución) | max.pyc y WCA-H |
| directorio aleatorio oculto en `C:\` | comportamiento | max.pyc |
| borrado de tareas `MicrosoftEdgeUpdateTaskMachine*` | comportamiento | WCA-H |
| kill de `procgov.exe` / Process Guard / System Guard Monitor | anti-monitorización | WCA-H |
| DNS forzado 8.8.8.8 + winsock reset (duplicado con SystemSP) | comportamiento | WCA-H |

Nota: `procgov` (Process Governor) y los «Process/System Guard» pueden ser herramientas de análisis/defensa que el malware intenta neutralizar — anti-análisis activo, no presente en ningún otro componente.

## 7. Conexión de autoría `max` (P1-041, transversal)

El alias **max** aparece en cuatro sitios independientes:
1. ruta de compilación Rust `C:\Users\max\.cargo` (TREZ_cor)
2. `max.vbs` (SystemSP)
3. `max.py` → `max.pyc` (kamzat/WCA downloader)
4. `max.py` → `max.pyc` v2 (WCA-Host maintenance)

Hipótesis reforzada: **un mismo autor/operador «max» escribió el downloader Python y probablemente el dropper Rust**, y usa Tumblr `@tutorialsfrommax`. Hipótesis de atribución convergente (confianza media): operador individual eslovaco/centroeuropeo autoidentificado como «max», que recicla su alias en nombres de fichero.

## 8. Limitaciones

- `postevak`: blob cifrado no recuperado (P1-044 PARCIAL). Reversing del bytecode pendiente — 250 KB de bytecode ofuscado.
- `WCA-H`: strings completos pero sin desensamblado estructurado (magic posterior a 3.13); la reconstrucción funcional procede de strings + nombres de función, alta confianza igualmente.
- Librerías en PYZ (requests/pyzipper/pywin32) son inventario de capacidades, no uso probado por sí solas.

---

## 9. Resolución del blob cifrado de `postevak` (15/12/2026)

**Estado:** P1-044 pasa de PARCIAL a **RESUELTO estáticamente**. El blob se recuperó sin ejecutar código usando el script reproducible `scripts/static/postevak_unpack.py`. Artefactos decodificados: `derived/pyinstaller/analysis/postevak-unpacked/`.

### Cadena de empaquetado recuperada

1. `osy9i65b.pyc` contiene una tupla de 50.021 enteros. Las posiciones 24.027 y 27.165 actúan como verificación de clave: `encrypted[24027] ^ key == encrypted[27165]`. La única clave válida en `1..99` es **72 (0x48)**.
2. Se eliminan esas dos posiciones centinela, se aplica XOR 72 al resto y se descomprime zlib. Resultado: `layer1-xor-zlib.py` (66.044 bytes, SHA256 `06bdea487fe805d551e97659d220c007813330086da0e8ad0bab9147df26fb86`).
3. La capa 1 es un wrapper `exec(marshal.loads(zlib.decompress(base64.b64decode(...))))`. Produce `layer2.marshal.bin` (67.632 bytes, SHA256 `f3e1dff8504c0432d795c8c36a0b4a3795cc9029297c9863cc37677e0e0136bd`).
4. La capa marshal divide el siguiente base64 en cuatro strings con padding señuelo (`fire`, `water`, `earth`, `wind`), recorta los márgenes y concatena. Produce `layer3-ip-table.py` (1.891.431 bytes, SHA256 `c477a62029fd74ddb124c2befb62f15fcf0e8ff6764cec821b7711e12f45fe94`).
5. La capa 3 codifica el payload como 248 falsas direcciones IPv4 en `ip_table`; los octetos concatenados forman 992 bytes base64. El resto del archivo es ruido en comentarios. Produce `layer4-final.py` (1.534 bytes, SHA256 `1aa4a1760dcc0ece91061475a3f1f86c14cea181b6194f3bd6386e78efbc6c93`).

### Payload final recuperado

El payload final empieza con el lema `:: prysmax is the best st3al3r ev3r ::`, pero **no es un stealer completo**; es un downloader/launcher pequeño:

1. comprueba admin con `IsUserAnAdmin` y se autoeleva mediante `ShellExecuteW(..., 'runas', ...)`;
2. desactiva la verificación TLS por defecto de Python (`ssl._create_unverified_context`);
3. añade exclusiones de Windows Defender para `C:\`, `cmd.exe`, `conhost.exe`, `cvtres.exe`, `MSbuild.exe`, `powershell.exe` y `wscript.exe` mediante `Add-MpPreference -ExclusionPath`;
4. descarga `https://github.com/boycots563/wlt56/raw/main/kamzat.exe` como `%TEMP%\RuntimeBroker.exe`;
5. ejecuta ese archivo oculto (`creationflags=134217728`, `CREATE_NO_WINDOW`);
6. borra `sys.argv[0]`, es decir, intenta autoborrado del ejecutable/script actual.

### Interpretación en la cadena

`postevak.exe` es un **dropper/reinstalador intermediario** de `kamzat.exe`, no un cuarto payload independiente de capacidades completas. Refuerza la redundancia de la cadena: varios componentes intentan reinstalar o relanzar el mismo downloader `kamzat`/`Windows Compatibility Agent`. La marca `prysmax` es evidencia de familia/plantilla o autoría del crypter, pero el contenido recuperado en esta muestra no implementa robo de credenciales por sí mismo.

### IoCs adicionales confirmados

- `%TEMP%\RuntimeBroker.exe` como nombre/masquerading del downloader reinstalado.
- URL directa `https://github.com/boycots563/wlt56/raw/main/kamzat.exe`.
- Exclusiones Defender amplias, especialmente `C:\` y binarios de ejecución/scripting.
- Autoborrado del ejecutable actual tras lanzar la siguiente etapa.

**Limitación:** solo se decodificó estáticamente; no se ejecutó ni la capa final ni el binario descargado en esta fase.
