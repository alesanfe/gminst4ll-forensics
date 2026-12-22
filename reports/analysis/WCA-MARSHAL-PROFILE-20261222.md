# Perfil pasivo marshal de kamzat/WCA y Windows Compatibility Agent (2026-12-22)

**Estado:** RESUELTO como reversing estático reproducible de alto nivel. Método: extracción
PyInstaller en memoria, inspección de constantes marshal y desensamblado pasivo Python 3.14
con `xdis`/`opcode_314` cuando el `dis` del host Python 3.13 no es compatible. **Nada fue
ejecutado; no se modificó Defender ni se escribió payload en claro.**

Este informe valida y hace reproducible la caracterización manual previa de
`WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md`: el valor incremental es automatizar el
perfil en `/old/pyi-batch`, reconstruir el control flow 3.14 con regresión y cerrar la
comparación contra el payload común kamzat/Windows_Compatibility_Agent.

## Payloads analizados

| Artefacto | Entrada | Final marshal SHA256 | Tamaño | Relación |
|---|---|---|---:|---|
| `kamzat.exe` | `max` | `b6be41fcf6f97d3f0c0aaceb4164dee22eda7a2c7bfbef2833d10bdcb4b447eb` | 6.216 | idéntico a `Windows_Compatibility_Agent.exe` |
| `Windows_Compatibility_Agent.exe` | `max` | mismo hash | 6.216 | idéntico a `kamzat.exe` |
| `Windows Compatibility Agent.exe` | `max` | `d833ae70ba10cc76f60ba78e6a1c01cadf3aed39bde33f18a33c135e4d921e15` | 22.678 | sucesor/variante mucho más capaz, Python 3.14 |

## 1. Payload común kamzat/Windows_Compatibility_Agent

El code object Python 3.13 es desensamblable con el `dis` del host. La función `main`
reconstruye esta cadena:

1. comprueba `%TEMP%\\patchupdate411.flag`; si existe, sale sin repetir instalación;
2. genera un nombre aleatorio de 10 caracteres y crea `C:\\<aleatorio>`;
3. marca ese directorio como oculto con `SetFileAttributesW(..., 2)`;
4. descarga `start.zip` desde Dropbox;
5. lo extrae con contraseña **`zoro`** usando `pyzipper.AESZipFile` y fallback `zipfile`;
6. si la extracción funciona, escribe la marca `patchupdate411.flag`;
7. busca y ejecuta `Process Guard Runtime Observer.exe` con `subprocess.Popen(..., shell=True)`;
8. después descarga `appy.exe` desde `github.com/boycots563/wlt56` y también lo ejecuta.

No hay persistencia en este payload de 6.216 bytes: es un dropper/chain-loader de una sola
ejecución. La persistencia observada en la campaña debe venir de etapas posteriores.

Capacidades automáticas nuevas: `dropper-download-execute`,
`password-protected-archive-stage`, `hidden-install-directory`, `single-run-flag`.

## 2. Windows Compatibility Agent Python 3.14

El payload de 22.678 bytes no puede desensamblarse con seguridad mediante el `dis` nativo
de Python 3.13: los code objects 3.14 producen `IndexError` y, en funciones anidadas,
podían tumbar el intérprete. `xdis` con `opcode_314` sí permite reconstruir el control
flow pasivamente. Las primeras operaciones de `main` son inequívocas:

```text
run_as_admin()
set_low_priority()
add_defender_exclusions()
time.sleep(45)
powercfg ... VIDEOIDLE 0 / activar esquema
```

### Cadena reconstruida

1. **Elevación y sigilo**: comprueba `IsUserAnAdmin` y relanza con `ShellExecuteW`/`runas`;
   baja prioridad del proceso y oculta la consola.
2. **Tampering defensivo**: ejecuta PowerShell con `Add-MpPreference` para excluir rutas y
   procesos asociados a `%APPDATA%\\VLCManager\\`, `wildrig.exe`, `VLCManager.exe`,
   `%PROGRAMDATA%\\SystemHostSvc\\` y `Process Guard Runtime System.exe`.
3. **Anti-sleep orientado a minería**: desactiva el apagado por inactividad de vídeo con
   `powercfg` en AC/DC y reactiva el esquema.
4. **Marca de una sola ejecución**: usa `%TEMP%\\patchupdate411.flag` y una espera aleatoria
   corta antes de continuar.
5. **Directorio oculto persistente**: crea `%PROGRAMDATA%\\SystemHostSvc` y lo oculta.
6. **Primera etapa RAR**: descarga `lulilo.rar` desde
   `raw.githubusercontent.com/dingomakido-web/lulioooo/.../lulilo.rar`; si supera 1 KiB,
   la extrae en `%TEMP%\\lulilo_<timestamp>` con contraseña **`roro`** abusando del
   WinRAR/`UnRAR.exe` instalado en la víctima. Busca `max.exe`, lo mueve como
   `System Host Service System Host Service.exe`, lo ejecuta elevado y limpia el RAR.
7. **Segunda etapa ZIP**: descarga el mismo `start.zip` de Dropbox del payload común y lo
   extrae con contraseña **`zoro`** en `SystemHostSvc`.
8. **Selección por GPU**: enumera `Win32_VideoController` con PowerShell, normaliza modelos,
   descarta adaptadores virtuales/remotos (`parsec`, `vmware`, `virtualbox`, `hyper-v`,
   `qemu`, etc.) y compara contra una lista amplia de GPUs Nvidia/AMD/Intel/profesionales.
   Escribe `gpu_detect.json`. Si hay GPU soportada busca y ejecuta
   `Process Guard Runtime System.exe`; si no, busca y ejecuta
   `Process Guard Runtime Observer.exe`.
9. **Tercera etapa común**: descarga `appy.exe` desde `github.com/boycots563/wlt56` y la
   ejecuta elevada.
10. **Persistencia**: crea `WinCompUpdate.vbs` para lanzar el exe movido a
    `SystemHostSvc`, ejecuta ese VBS con `wscript.exe` sin ventana y crea la tarea
    **`WinCompUpdateTask`** con `schtasks /create` o `Register-ScheduledTask` a logon con
    privilegios altos. Finalmente escribe `done` en la marca local.

### Interpretación

No es solo un “compatibility agent”: es un loader/instalador multietapa con evasión de
Defender, persistencia y lógica de selección de GPU compatible con despliegue de minería.
La exclusión explícita de `wildrig.exe` es la señal más fuerte de minería, aunque el binario
final no está incluido en este payload y no se afirma su contenido sin recuperarlo.

Capacidades automáticas nuevas: `dropper-download-execute`,
`password-protected-archive-stage`, `hidden-install-directory`, `single-run-flag`,
`uac-elevation`, `defender-exclusion-tampering`, `gpu-aware-miner-staging`,
`scheduled-task-persistence`.

## IOCs/configuración extraídos

| Tipo | Valor | Contexto |
|---|---|---|
| URL | `https://www.dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip?rlkey=sfg2miynn83439d9gvulbozpk&st=frudpopu&dl=1` | `start.zip`, contraseña `zoro` |
| URL | `https://github.com/boycots563/wlt56/raw/main/appy.exe` | descarga directa de `appy.exe` |
| URL | `https://raw.githubusercontent.com/dingomakido-web/lulioooo/d25f14ee128b05a6a09eebe45d137312000a2cf6/lulilo.rar` | `lulilo.rar`, contraseña `roro` |
| dominio | `www.dropbox.com` | dead-drop ZIP |
| dominio | `github.com` / `raw.githubusercontent.com` | entrega de etapas |
| archivo/registro local | `%TEMP%\\patchupdate411.flag` | marca de instalación única |
| ruta | `%PROGRAMDATA%\\SystemHostSvc` | instalación oculta/persistente |
| tarea | `WinCompUpdateTask` | persistencia a logon |
| script | `WinCompUpdate.vbs` | launcher oculto mediante `wscript.exe` |
| proceso excluido | `wildrig.exe`, `VLCManager.exe`, `Process Guard Runtime System.exe` | tampering de Defender |
| JSON local | `gpu_detect.json` | resultado de inventario/selección GPU |

## Relaciones respaldadas

- `kamzat.exe` ↔ `Windows_Compatibility_Agent.exe`: mismo marshal final byte a byte.
- Ambos descargan y ejecutan `appy.exe` desde wlt56.
- `Windows Compatibility Agent.exe` comparte con ellos `patchupdate411.flag`, Dropbox
  `start.zip`/`zoro` y la descarga de `appy.exe`, pero añade la cadena `lulilo.rar`/`roro`,
  tampering de Defender, selección GPU y persistencia. Es una evolución/variante de la
  misma operación, no el mismo payload.
- `Windows Compatibility Agent.exe` también descarga/ejecuta `appy.exe`.

## Valor defensivo

Señales de alta especificidad para Sigma/YARA/memoria:

- `Add-MpPreference` junto a `wildrig.exe`, `VLCManager` o `SystemHostSvc`;
- creación de `%PROGRAMDATA%\\SystemHostSvc` seguida de `WinCompUpdate.vbs`;
- tarea `WinCompUpdateTask` invocando `wscript.exe`;
- `powercfg` con `VIDEOIDLE 0` en el mismo proceso/periodo que descarga de ZIP/RAR;
- extracción WinRAR con `-p roro` o ZIP AES con `zoro`;
- escritura de `gpu_detect.json` junto a enumeración `Win32_VideoController` y filtrado de
  adaptadores virtuales.

Implementado en este incremento: `detection/yara/wca_python_loader.yar`, con una regla para
el dropper común `start.zip/zoro/appy` y otra para la variante GPU/persistente. Ambas son
efectivas sobre marshal desenvuelto, memoria o extracciones; los contenedores PyInstaller
crudos permanecen comprimidos y correctamente negativos. Las reglas Sigma v2026 ya existentes
cubren las acciones observables de Defender, powercfg, UnRAR y persistencia.

## Reproducibilidad

- Batch-scan: `/old/pyi-batch` muestra ahora estas capacidades en las tres entradas.
- `old_workspace.xdis_function_instructions(..., "main")` devuelve instrucciones JSON
  serializables de Python 3.14 sin ejecutar el code object.
- Regresión: `test_xdis_python314_reconstructs_wca_main_control_flow` valida orden inicial,
  espera de 45 s, comandos `powercfg`, nombres de archivos/etapas, contraseñas y tarea.

## Limitaciones

- `xdis` es dependencia opcional del entorno; si falta, el perfil por constantes sigue
  funcionando pero sin control flow 3.14.
- Las tablas `opcode_314` reconstruyen correctamente la secuencia principal, aunque algunas
  instrucciones especializadas de 3.14 aparecen fusionadas o con `argrepr` incompleto. Las
  conclusiones se apoyan además en constantes y nombres, no solo en el desensamblado.
- No se descargaron `start.zip`, `lulilo.rar` ni `appy.exe` en esta fase; se documenta el
  comportamiento programado del loader, no el contenido actual de esas URLs.
