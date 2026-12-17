# Análisis consolidado de SystemSP (stage-2)

**Fecha:** 2026-12-14 | **Tareas:** P1-070..084 | **Fuentes:** scripts extraídos verificados (`derived/extraction/systemsp/`, hashes en `EXTRACTION_HASHES.txt`) + strings del repo.

## 1. Rol en la cadena

SystemSP.rar (pwd `<password-redacted>`, cabeceras cifradas) se descarga vía Dropbox cuya URL publica el paste `E3s5iTTz`. Contiene 4 scripts que forman **una sola operación dividida en fases**: persistir → matar defensas → restaurar arranque normal → descargar payloads → envenenar resolución. (P1-070)

## 2. max.vbs — instalador/persistencia (P1-071..073)

- Autoelevación UAC en bucle (`runas` hasta aceptar).
- Persistencia: **concatena** `wscript.exe "<ruta>\max.vbs"` al valor existente de `HKLM\...\Winlogon\UserInit` — no sobrescribe, conserva `userinit.exe,` legítimo. Esto es más sigiloso que Run keys y confirma método exacto. (P1-072)
- Exclusiones Defender: `C:\`, `powershell.exe`, `wscript.exe`, `MSBuild.exe`, procesos `appy.exe` y `Service Runtime Management Agent.exe` — anticipa los nombres de los payloads posteriores. (P1-073)
- Lanza `babuchen.bat`.

## 3. babuchen.bat — killer AV y sabotaje (P1-074..079)

Confirmado en script (intento, no efecto verificado):
- `EnableLUA=0` (desactiva UAC).
- `net stop` + `sc delete` de servicios AV; borrado de directorios de ~15 vendors.
- Destrucción de Windows Update: borra `wuauserv`, `UsoSvc`, `BITS`, `WaaSMedicSvc`; política `NoAutoUpdate=1`; elimina tareas `\Microsoft\Windows\UpdateOrchestrator\*` y `\WindowsUpdate\*`.
- `reagentc /disable` y sabotaje de WinRE — dificulta recuperación.
- Persistencia de `rodendron.vbs` vía `RunOnceEx` (clave titulada con nombre legítimo).
- Bloqueo de la UI de Defender (exclusión de `MsMpEng.exe`/UI).
- **`bcdedit /deletevalue {current} safeboot` + `shutdown /r /t 5`** — reverso del `safeboot minimal` + `shutdown /r /t 300` que activa TREZ_cor. (P1-077/P0-009)

### Hipótesis safeboot — ahora coherente (P1-077)

Secuencia reconstruida: TREZ_cor fuerza arranque en **modo seguro minimal** (donde la mayoría de AV no cargan servicios) y programa reinicio a 300 s. En ese arranque, UserInit ejecuta max.vbs → babuchen.bat corre **con los AV inactivos**, los desinstala/sabotea, elimina el flag safeboot y fuerza reinicio inmediato (5 s) a modo normal ya sin defensas. Explica por qué hay dos reinicios programados con timers opuestos. Confianza: **probable** (consistente con todos los artefactos; no observada en ejecución).

## 4. rodendron.vbs — downloader de payloads (P1-078..080)

- Descarga `Windows Compatibility Agent.exe` desde `github.com/boycots563/wlt56` con espera de completitud de fichero (loop de tamaño).
- Crea tarea **`Runtime Management Agent`** (schtasks) — persistencia del payload.
- Ejecuta `WinStatChecking.bat`.
- Ahora sabemos qué descarga el propio WCA: ver `PYINSTALLER-PAYLOADS.md` §3 (baja `start.zip`+`appy.exe`).

## 5. WinStatChecking.bat — envenenamiento de resolución (P1-081..083)

- Backup de `hosts` → redirige ~60 dominios de vendors AV a `0.0.0.0` (impide actualizaciones de firmas y conexión a cloud AV).
- DNS forzado `8.8.8.8` + `ipconfig /flushdns` — duplicado intencionalmente por WCA-Host (payload Python), redundancia de la misma táctica en dos componentes independientes. (P1-083)

## 6. Nombres inventados (P1-084)

`babuchen`, `rodendron`, `kamzat`, `postevak` no tienen significado eslavo/ruso claro; `kamzat` existe como apellido mayoritariamente africano. Son palabras inventadas o arbitrarias; no aportan atribución. Contrasta con los comentarios en eslovaco reales de WCA-Host, que sí aportan.

## 7. Gaps residuales

- Orden exacto de ejecución de rodendron vs WinStatChecking depende del flujo post-reinicio; solo dinámica lo confirmaría (P1-079, pendiente laboratorio).
- No se puede verificar el efecto real del killer AV sin ejecución.
