# F26 — Intento de captura en modo seguro: resultados parciales y lecciones operativas

Fecha: 2026-12-17 (tercera reproducción del ciclo)
Estado: **evidencia preservada en disco de la VM, recolección pendiente**. NO restaurar snapshot `clean-tooled` hasta extraer `C:\tools\f26collect` o, si no se creó, `C:\ProgramData\*` y los evtx directamente.

## 1. Lo confirmado

- Segundo despliegue limpio del ciclo con telemetría corregida: **Sysmon log ampliado a 512 MB** (`maxSize: 536870912` verificado) — el rollover que destruyó la telemetría de F24 no aplicará.
- Tercera reproducción del staging original: `archive.rar` descargado, `dlldll.bat/.vbs` escritos, `bcdedit safeboot` activado — la cadena del batch embebido íntegro vuelve a dispararse (18:03:27 guest, ciclo lanzado bajo e3dbg pasivo).

## 2. Lo que falló — lecciones operativas duras

1. **`dumpvmcore` durante la transición de reboot cuelga VBoxManage indefinidamente** (sin producir archivo) y, peor, pausa la VM a mitad del modo seguro sin reanudarla. La captura de memoria debe esperar a `VMState=running` estable y nunca lanzarse durante reset/boot.
2. **guestcontrol NO funciona en modo seguro**: VBoxService no está en SafeBoot\Minimal, así que las sondas mueren en cuanto la VM entra en safe mode — el diseño del monitor basado en "2 fallos de sonda = reboot" era correcto como detector, pero imposibilita cualquier acción dentro del modo seguro vía guestcontrol. Para captura en safe mode la única vía es temporización externa (screenshot + dumpvmcore en ventana estable).
3. Los procesos en background de MSYS (`nohup`/`&`) mueren con el shell padre — el monitor Python murió al cerrarse su shell; usar `exec` con `timeout: 0` o shells persistentes.
4. Matar procesos VBoxManage colgados deja el frontend guestcontrol degradado para esa VM hasta power cycle completo.
5. Sondas manuales concurrentes con monitor automático saturan el canal (VERR_DUPLICATE/starting) — una sola fuente de sondas por VM.

## 3. Estado de la VM al cierre de sesión

- El ciclo quedó interrumpido en modo seguro por la captura colgada; tras power cycle la máquina probablemente re-arrancó en safe mode y la persistencia auto-completó el ciclo (diseño del propio malware), o sigue en esa ventana. guestcontrol no responde (consistente con safe mode — VBoxService no carga ahí).
- **En disco de la VM debe existir**: Sysmon evtx de 512 MB con el ciclo COMPLETO incluyendo actividad en modo seguro (sysmon64 sí estaba registrado en SafeBoot\Minimal — esa parte del diseño era correcta), artefactos SystemSP, `e3dbg-f26.jsonl` con la cadena de staging.
- Valor pendiente de extracción: la primera telemetría completa de proceso/registry/red de la fase de modo seguro jamás capturada (F23 arrancó tarde, F24 rollover).

## 4. Procedimiento de recuperación para la próxima sesión

1. Esperar boot a modo normal (si safeboot sigue activo, babuchen lo quita y reinicia solo; si la VM está wedged, power cycle y esperar 2-3 min).
2. Si guestcontrol no vuelve en modo normal: extraer evidencia montando el VDI offline o usando snapshots de solo lectura.
3. Copiar `C:\tools\f26collect\*` (si el collect alcanzó a correr) o directamente: `C:\ProgramData\SystemSP\*`, `dlldll.*`, `archive.rar`, evtx de Sysmon/System/Application, `C:\tools\e3dbg-f26.jsonl`.
4. Solo entonces restaurar `clean-tooled`.
5. Convertir el evtx Sysmon a XML/JSON y reconstruir la línea temporal de modo seguro: proceso a proceso.

## 5. Diseño corregido para F27 (cuando se intente de nuevo)

- Monitor como proceso foreground de shell persistente, no background MSYS.
- Sin sondas durante la ventana crítica: usar SOLO screenshots host-side (no requieren guestcontrol) para detectar reboot y timing.
- Captura de memoria: lanzar `dumpvmcore` solo cuando screenshot confirme escritorio de safe mode estable (fondo negro, texto "Modo seguro" en esquinas), no por temporización ciega.
- Alternativa más robusta: desactivar el reboot automático del batch en UNA variante de harness (mantener safeboot pero sin `shutdown /r /t 5` final de babuchen) para congelar la ventana de modo seguro indefinidamente y capturar sin prisa — documentado como modificación de harness, no de lógica.

## 6. Recuperación posterior de evidencia (misma fecha, sesión de continuación)

Estado actualizado: **evidencia recuperada offline y memoria de Safe Mode capturada con éxito**. La VM quedó apagada controladamente; el snapshot `clean-tooled` sigue sin restaurarse a la espera de decisión explícita.

### 6.1 Captura de memoria sí conseguida

La VM seguía en ejecución y una captura de pantalla host-side confirmó escritorio de **Safe Mode estable** (“Safe Mode” en las cuatro esquinas). Con esa condición —la que el diseño corregido exigía— se lanzó `dumpvmcore` sin colgar VirtualBox:

- Core: `derived/lab/dyn/f26-systemsp/recovery/f26-safemode-20261217.core`
- Tamaño: 8.730.319.180 bytes
- SHA256: `fa2875185dc4c17773ca2ccbc4810d0e38c327183c3bdd9c07ffb24deccf14af`
- Convertido a flat raw: `f26-safemode-20261217.rawmem` (9.126.805.504 bytes) con `scripts/dynamic/vboxcore2raw.py`
- SHA256 rawmem: `914f66ba0d133cb34002d77728cc05375bea0ce6db29cbf6066478e84c051dc3`
- Volatility 3 identifica la captura como Windows 10 19041 x64, 2 vCPU, `SystemTime=2026-12-17 20:16:13+00:00` en reloj de guest.

Hallazgo clave de memoria (`windows.pslist`, `windows.psscan`, `windows.cmdline`):

```text
sysmon64.exe PID 1264/1880       activo desde el arranque seguro
userinit.exe PID 596             19:58:41, terminó 19:59:06
wscript.exe PID 1444             wscript.exe "C:\ProgramData\dlldll.vbs" (activo)
cmd.exe PID 1680                 "C:\Windows\System32\cmd.exe" /c C:\ProgramData\dlldll.bat (activo)
timeout.exe PID 1948             timeout /t 2, creado exactamente a las 20:16:13
```

Es decir: **el core no solo es de Safe Mode; contiene la cadena viva del batch en su bucle de espera**. Es la primera captura de memoria útil de esta ventana en el proyecto.

Un escaneo de strings físicos (`f26-memory-string-counts.json`) confirma alta presencia de `dlldll.bat` (597 ocurrencias UTF-16LE), `dlldll.vbs` (52) y `timeout` (16.643 UTF-16LE). Las cadenas `max.vbs`/`SystemSP` también aparecen, pero en este contexto son esperables como texto estático dentro del propio batch cargado en memoria; no constituyen evidencia de extracción o ejecución de SystemSP. La evidencia de disco/procesos demuestra que esa extracción no ocurrió.

### 6.2 Extracción offline de disco

Tras la captura se apagó la VM por ACPI (apagado controlado), se clonó la cadena VDI completa a RAW y se extrajo evidencia con `scripts/dynamic/extract_disk_evidence.py`/`pytsk3`, sin montar el disco en el host:

- Imagen RAW: `derived/lab/dyn/f26-systemsp/recovery/f26-disk-20261217.raw`
- Tamaño exacto: 64.424.509.440 bytes
- SHA256 RAW: `32a92198925b0b521a5170827ba5fba950ed44829819033ba7e1452763f0cd7c`
- Extracción: 220 ficheros OK, 0 incompletos, 3 rutas explícitamente ausentes (`TXT2`, `SystemSP.rar`, TaskScheduler Operational)
- `C:\tools\f26collect` no existía; `C:\ProgramData\SystemSP` no existía.
- Sysmon EVTX recuperado: 207.687.680 bytes, SHA256 `ce44affce2a35e1c0ea17a3c2c4d38746fe176a2bd70e62b92e3c7c5ed8e37a1`
- EVTX parseado: **156.503 registros**, desde `2026-12-17T17:59:29Z` hasta `2026-12-17T20:21:21Z` (reloj guest), sin rollover en la ventana F26.

Artefactos relevantes recuperados:

| artefacto | SHA256 / estado |
|---|---|
| `archive.rar` | `a50e078598a08faa5ec554c36e58cf201f167e5f272b39f5107fffc6c44369f8` — coincide con F24/original servido |
| `dlldll.bat` | `7fcc04fe04bc23d23d3a36baf744e028c5cd7dcedf4ea08905c80ac6bd85eb8d` — coincide con batch original íntegro |
| `dlldll.vbs` | `33a4b1806a4f05e0e19633113b0ace5dd4b63f39e8e39e6e2ef18a2c64fadcd0` |
| `TXT1` | presente, contenido `Timestamp: Thu 12/17/2026 19:58:42.55` |
| `TXT2` | ausente |
| `e3dbg-f26.jsonl` | `8602cc9d9f561994b9ba44351028cfa94714e293236306ab761902e48519c9ae` |
| `infra.zip` guest | `4732501c5570c5ace3f055624eeb3e62508ef78fa8d9d2ccee4e1c55dd6a134f` |

### 6.3 Resultado principal: el ciclo no se autocompletó porque la extracción era imposible

La hipótesis inicial de que “la persistencia auto-completaría el ciclo” queda corregida por la evidencia. El batch sí entró en la rama de Safe Mode, pero nunca pudo extraer SystemSP:

1. `wscript.exe dlldll.vbs` arrancó por UserInit a las 19:58:41.
2. `cmd.exe /c C:\ProgramData\dlldll.bat` arrancó a las 19:58:42.
3. `sc query Themes` no encontró Themes en ejecución — rama Safe Mode correcta.
4. **Nunca se lanzó ningún extractor**: cero procesos `UnRAR.exe`, `WinRAR.exe`, `7z.exe`, `Bandizip.exe` o `peazip.exe` en Sysmon.
5. `C:\Program Files\WinRAR` existe pero está vacío.
6. `C:\infra\support` no existe; `infra.zip` tampoco contiene `support/` ni `UnRAR.exe`.
7. Por tanto `max.vbs` nunca apareció y el batch entró en `:wait_loop` indefinido: **623 lanzamientos de `timeout /t 2`** entre 19:58:43 y 20:21:19.

La causa raíz operativa es doble:

- Regresión en `f26-prep.ps1`: copiaba desde `C:\infra\UnRAR.exe`, mientras F24 usaba `C:\infra\support\UnRAR.exe`.
- Más importante: el `infra.zip` efectivamente desplegado en F26 **no contiene `support/` ni `UnRAR.exe` en ninguna ruta**, así que incluso la ruta de F24 habría fallado.

Conclusión: la persistencia no “falló” por diseño del malware; el harness dejó la máquina congelada deliberadamente en el bucle de espera del propio batch porque faltaba una precondición de víctima realista (extractor RAR).

### 6.4 Telemetría de Safe Mode recuperada

La telemetría confirma que la preparación de Sysmon fue correcta:

```text
18:02:08 CreateKey HKLM\System\CurrentControlSet\Control\SafeBoot\Minimal\sysmon64
18:02:08 SetValue  ...\sysmon64\(Default) = Service
```

Y en el boot seguro posterior:

```text
19:58:31 smss/wininit/services/lsass y resto de arranque
19:58:31 sysmon64.exe PID 1264
19:58:37 sysmon64.exe -z syscliprpc... PID 1880
19:58:41 userinit.exe
19:58:41 wscript.exe "C:\ProgramData\dlldll.vbs"
19:58:42 cmd.exe /c C:\ProgramData\dlldll.bat
19:58:42 sc query Themes
19:58:43 primer timeout /t 2 del wait_loop
20:21:18-20:21:21 terminación por apagado ACPI
```

No existe hueco de telemetría dentro del segundo boot seguro: los eventos llegan hasta el apagado controlado. Sí hay un hueco entre `18:08:48` y `19:58:31` en reloj guest, explicado por el crash del proceso VirtualBox durante el primer reset y el posterior arranque manual de la VM.

### 6.5 Corrección de reloj guest/host

El reloj del guest quedó desplazado aproximadamente **+1 hora** respecto al UTC real del host durante Safe Mode, porque VBoxService/time-sync no estaba activo allí. Correlación práctica:

- Boot seguro en log de VirtualBox: `2026-12-17T18:57:34Z` host.
- Primeros eventos Sysmon del boot seguro: `19:58:31Z` en reloj guest.
- Captura de memoria: `20:16:13` reloj guest ≈ `19:16 UTC` host / `20:16` hora local del host.

Por tanto, los eventos de Safe Mode deben interpretarse como “guest UTC skewed +1h”, no como UTC real del host.

### 6.6 Confirmación independiente del staging original

Sysmon, infra y e3dbg coinciden en la cadena previa:

```text
18:02:04 f26-prep.ps1
18:02:08 Sysmon log ampliado + sysmon64 en SafeBoot Minimal
18:03:13 gminst-infra-server.exe arrancado
18:03:27 e3dbg.exe lanza TREZ_nearorig.exe
18:03:33 TREZ_nearorig.exe creado
18:03:34 tasklist /FO CSV /NH
18:03:35 dlldll.bat/.vbs escritos por TREZ
18:03:35 GET Pastebin E3 y Dropbox SystemSP.rar en infra local
18:03:38 UserInit reescrito
18:03:38 bcdedit /set {default} safeboot minimal
18:03:38 shutdown /r /t 300
18:08:48 último evento pre-reset recuperado
```

`e3dbg-f26.jsonl` recorre la máquina de estados completa esperada: scan, `txt_checks_start`, archive, Dropbox, endgame, fetch E3 y response parsing. El proceso terminó por timeout pasivo del depurador tras 90 s, no por fallo del staging.

### 6.7 Artefactos de análisis generados

- `scripts/dynamic/extract_disk_evidence.py` — extractor offline pytsk3 para discos Windows RAW.
- `scripts/dynamic/analyze_sysmon_timeline.py` — parser de EVTX Sysmon a CSV/JSONL; usa backend rápido `evtx.PyEvtxParser` si está disponible.
- `scripts/dynamic/inspect_windows_hives.py` — inspección offline de hives SOFTWARE/SYSTEM/NTUSER.
- `derived/lab/dyn/f26-systemsp/recovery/sysmon-analysis-fast/` — tablas `sysmon-processes.csv`, `sysmon-files.csv`, `sysmon-registry.csv`, `sysmon-network.csv`, `sysmon-timeline.jsonl`, resumen y eventos clave.
- `derived/lab/dyn/f26-systemsp/recovery/f26-vol-pslist.txt`, `f26-vol-psscan.txt`, `f26-vol-cmdline.txt`, `f26-vol-windows-info.txt`.
- `derived/lab/dyn/f26-systemsp/recovery/registry-inspection.json`.

### 6.8 Requisito corregido para F27

Antes de cualquier nuevo intento:

1. Verificar en el propio guest que `C:\Program Files\WinRAR\UnRAR.exe` existe y es ejecutable; no asumirlo por el script.
2. Rehacer el paquete `infra.zip` para incluir `support/UnRAR.exe` o copiar el extractor por canal independiente.
3. Mantener la corrección de F24 (`reg add ... /ve`) aunque en F26 el valor `(Default)=Service` sí quedó finalmente correcto.
4. Si se desea observar el ciclo completo, no basta con capturar antes: hay que desbloquear la extracción; de lo contrario el comportamiento esperado y repetible es el bucle infinito documentado aquí.
5. Conservar el método usado en esta recuperación: screenshot para confirmar Safe Mode estable, `dumpvmcore` solo entonces, ACPI poweroff, clonado RAW y extracción offline.
