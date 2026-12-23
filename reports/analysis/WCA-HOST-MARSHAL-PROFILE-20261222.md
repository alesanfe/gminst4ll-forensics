# Perfil pasivo marshal de Windows Compatibility Agent Host (2026-12-22)

**Estado:** RESUELTO como reversing estático reproducible. El type-`s` que el batch-scan
clasificaba como `binary/unknown` es **marshal crudo Python 3.14** (formato v5, magic
3627 / 3.14rc3) sin cabecera `pyc`. El `marshal` del host Python 3.13 no lo acepta, pero
`xdis` lo reconstruye como `Code311` portable. **Nada fue ejecutado; no se descargaron
etapas externas; no se modificó Defender ni se escribió payload en claro.**

Este informe valida y automatiza la caracterización ya insinuada por las reglas Sigma
v2026 de Host: el valor incremental es que el pipeline `/old/pyi-batch` ahora parsea el
blob, extrae capacidades/IOCs, reconstruye control flow y queda cubierto por regresión.

## Artefacto y payload

| Campo | Valor |
|---|---|
| Artefacto | `Windows_Compatibility_Agent_Host.exe` |
| SHA256 artefacto | `3e686426821ad5f84300717bc3eeaa11810a2e23d9dfef2ea95758a692938bef` |
| Tamaño artefacto | 8.455.126 bytes |
| PyInstaller | Python 3.14, 26 entradas TOC, PYZ con 135 módulos |
| Entrada type-`s` | `max` |
| Tamaño comprimido / lógico | 5.640 / 12.400 bytes |
| SHA256 payload desenvuelto | `093fce0851be5e1806ec6d83196c92b01ee9e4525c9d5a469d461384c00b4328` |
| Formato | marshal crudo Python 3.14 v5, cargado pasivamente con `xdis` magic 3627 |

Las primeras constantes identifican el script como `System Administration Script - SILENT VERSION`
y contienen comentarios en eslovaco sobre no mostrar ventanas ni consola. No hay crypter de
capas: el blob empieza directamente como code object marshal (`TYPE_CODE`).

## Funciones reconstruidas

El módulo define estas funciones, todas recuperadas pasivamente:

- `is_admin`
- `run_hidden_command`
- `kill_processes`
- `clear_temp_completely`
- `remove_schtask`
- `set_google_dns`
- `check_flag_file`
- `force_run_as_admin`
- `download_and_run_exe`
- `run_all_operations`
- `main`

`run_all_operations` queda reconstruido con `xdis` en este orden conceptual:

```text
check_flag_file()
kill_processes()
clear_temp_completely()
remove_schtask()
set_google_dns()
download_and_run_exe()
```

`main` relanza el propio ejecutable con `ShellExecuteW(..., "runas", ...)` si no tiene
administrador y luego llama a `run_all_operations`. No crea la marca `patchupdate411.flag`;
solo comprueba si existe antes de operar.

## Comportamiento reconstruido

### 1. Ejecución totalmente oculta

`run_hidden_command` construye `STARTUPINFO` con `STARTF_USESHOWWINDOW`/`SW_HIDE`, usa
`CREATE_NO_WINDOW = 134217728` y redirige salida a `DEVNULL`. El mismo patrón se usa para
PowerShell, `netsh`, `schtasks`, borrados y descargas.

### 2. Terminación de procesos

`kill_processes` intenta terminar, con `taskkill`, WMI y PowerShell `Stop-Process -Force`,
procesos asociados a etapas previas o interferencias:

- `procgov.exe`
- `Process Guard Runtime Observer.exe`
- `System Guard Runtime Monitor.exe`
- `Microsoft Edge.exe`
- `process.bat`
- `process1.bat`

Esto parece limpieza/preparación de la cadena WCA y supresión de instancias anteriores, no
un protector de la muestra. La presencia de `Microsoft Edge` concuerda con la limpieza de
tareas Edge descrita abajo.

### 3. Borrado anti-forense agresivo

`clear_temp_completely` intenta vaciar completamente:

- `%TEMP%`
- `%TMP%`
- `C:\Windows\Temp`
- `C:\Windows\Prefetch`

Además borra explícitamente `patchupdate411.flag` y copias temporales de
`Windows Compatibility Agent.exe`. La enumeración/borrado es recursiva y silenciosa. Esta
es una señal anti-forense muy fuerte: el Host prepara una instalación limpia destruyendo
evidencia de ejecuciones anteriores y artefactos de staging.

### 4. Eliminación de tareas programadas

`remove_schtask` borra explícitamente:

- `MicrosoftEdgeMonitor`
- `MicrosoftEdgeUpdateTaskMachine`
- `MicrosoftEdgeUpdateTaskMachineCore`
- `MicrosoftEdgeUpdateTaskMachineUA`

También consulta `schtasks` buscando entradas que contengan `MicrosoftEdge` y las elimina
en bucle, usando un archivo temporal `tasks.txt` que luego borra.

### 5. Manipulación DNS/red

`set_google_dns` enumera interfaces conectadas con `netsh interface show interface` y fija
DNS estático `8.8.8.8` en todas ellas, añadiéndolo además como DNS secundario. Después ejecuta:

- `ipconfig /flushdns`
- `ipconfig /registerdns`
- `netsh winsock reset`

Esto puede servir para evitar DNS controlados/filtrados por la red local o para estabilizar
la descarga de la siguiente etapa.

### 6. Descarga y ejecución elevada de la siguiente etapa

`download_and_run_exe` construye `%TEMP%\Windows Compatibility Agent.exe` y descarga desde:

```text
https://github.com/boycots563/wlt56/raw/main/Windows%20Compatibility%20Agent.exe
```

Usa `urllib.request.urlretrieve` con contexto TLS no verificado y fallback PowerShell
`Invoke-WebRequest`. Si el archivo existe y tiene tamaño distinto de cero, lo ejecuta con
`force_run_as_admin`, primero mediante `ShellExecuteW`/`runas` y con fallback
`Start-Process -Verb RunAs -WindowStyle Hidden`.

No se descargó esta URL en el análisis; el artefacto local `Windows Compatibility Agent.exe`
ya caracterizado en `WCA-MARSHAL-PROFILE-20261222.md` es la etapa esperada por nombre,
pero la igualdad de contenido solo puede afirmarse para la copia local, no para la URL viva.

## Capacidades automáticas nuevas

`/old/pyi-batch` ahora muestra para este payload:

- `dropper-download-execute`
- `single-run-flag`
- `uac-elevation`
- `hidden-command-execution`
- `process-kill-cleanup`
- `antiforensic-temp-prefetch-wipe`
- `dns-hijack-google-dns`
- `edge-task-cleanup`

La etiqueta `single-run-flag` aquí debe interpretarse con precisión: el Host comprueba la
marca, pero no la crea; la creación corresponde a la cadena WCA posterior.

## IOCs/configuración extraídos

| Tipo | Valor | Contexto |
|---|---|---|
| URL | `https://github.com/boycots563/wlt56/raw/main/Windows%20Compatibility%20Agent.exe` | descarga de siguiente etapa |
| dominio | `github.com` | entrega wlt56 |
| ruta | `%TEMP%\Windows Compatibility Agent.exe` | staging de siguiente etapa |
| archivo local | `%TEMP%\patchupdate411.flag` | marca comprobada/borrada |
| ruta anti-forense | `C:\Windows\Prefetch` | borrado silencioso |
| DNS | `8.8.8.8` | DNS estático Google |
| proceso objetivo | `Process Guard Runtime Observer.exe` | terminación por etapa previa |
| proceso objetivo | `System Guard Runtime Monitor.exe` | terminación por etapa previa |
| proceso objetivo | `procgov.exe` | terminación por etapa previa |
| tarea objetivo | `MicrosoftEdgeMonitor` / `MicrosoftEdgeUpdateTaskMachine*` | limpieza de persistencia/ruido Edge |

## Relación con la cadena WCA

- `Windows_Compatibility_Agent_Host.exe` es un **preparador/descargador anti-forense**, no
  el loader GPU completo.
- Su siguiente etapa nominal es `Windows Compatibility Agent.exe`, ya perfilado como loader
  Python 3.14 con exclusiones Defender, `lulilo.rar/roro`, `start.zip/zoro`, minería GPU y
  persistencia `WinCompUpdateTask`.
- La relación respaldada es `Host -> Windows Compatibility Agent.exe` de tipo
  `descarga-a`: URL directa, nombre de archivo idéntico y ejecución elevada tras limpieza.
- El uso compartido de `patchupdate411.flag` conecta tradecraft, pero con semántica distinta:
  el Host la comprueba/borra; los loaders WCA la usan como marca de instalación.

## Valor defensivo

Señales de alta especificidad:

- vaciado de `%TEMP%`, `%TMP%`, `C:\Windows\Temp` y especialmente `C:\Windows\Prefetch`;
- `netsh interface ip set dns ... 8.8.8.8` seguido de `netsh winsock reset`;
- borrado de tareas `MicrosoftEdgeUpdateTaskMachine*` por un proceso no relacionado con Edge;
- terminación de `procgov.exe`/`Process Guard Runtime Observer.exe` antes de descargar WCA;
- `Invoke-WebRequest` oculto hacia `Windows%20Compatibility%20Agent.exe` seguido de
  `Start-Process -Verb RunAs`.

Implementado en este incremento: regla YARA `WCA_Host_AntiForensics_Downloader` en
`detection/yara/wca_python_loader.yar`, efectiva sobre marshal desenvuelto, memoria o
extracciones. El contenedor PyInstaller crudo permanece comprimido y correctamente negativo.

## Robustez del analizador

El trabajo destapó una regla operativa importante: los code objects Python 3.14 cargados por
el `marshal` nativo de Python 3.13 son objetos potencialmente inconsistentes. Consultar
campos incompatibles como `co_code` o pasarlos al `dis` nativo puede producir excepciones o
incluso violación de acceso del intérprete. El pipeline quedó endurecido así:

- objetos nativos: solo `types.CodeType`, sin duck typing peligroso sobre `co_code`;
- objetos portables `xdis`: identificados por clase `xdis.codetype` y desensamblados solo
  con `xdis`/`opcode_314`;
- `profile_marshal_payload` no vuelve a invocar `dis` nativo sobre objetos portables;
- `_load_xdis_code_object` carga marshal v5 3.14 sin ejecutar bytecode.

## Reproducibilidad

- Batch-scan: `/old/pyi-batch` clasifica ahora Host como `marshal-code` y expone el formato
  `xdis-python314-marshal-3627`.
- Regresión: `test_xdis_python314_reconstructs_host_antiforensic_flow` valida el orden de
  `run_all_operations`, la URL de descarga y las cadenas Prefetch/flag.
- Regresión batch: `test_pyinstaller_batch_scan_finds_prysmax_variants_safely` valida hash,
  formato marshal, capacidades e IOC del Host.
- Detección: `test_wca_python_loader_rules_match_unwrapped_variants_not_containers` valida
  positivo Host, negativos de variantes no-Host y negativos de contenedores crudos.

## Limitaciones

- `xdis` parsea el marshal sin ejecutar bytecode, pero la correspondencia de magic usa la
  familia Python 3.14; en esta muestra magic 3627 (3.14rc3) es suficiente y reproducible.
- No se recuperó el contenido actual de la URL externa. La relación con
  `Windows Compatibility Agent.exe` local se apoya en nombre, ruta y cadena operativa.
- El borrado de Prefetch/temporales es intención reconstruida desde comandos literales; no
  se observó su ejecución real en una VM en este incremento.
