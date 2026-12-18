# F27 — análisis profundo de memoria Safe Mode y comparación con F26

**Fecha de análisis:** 2026-12-18
**Imagen principal:** `derived/lab/dyn/f27-systemsp/f27-safemode-recapture.rawmem`
**Imagen comparativa:** `derived/lab/dyn/f26-systemsp/recovery/f26-safemode-20261217.rawmem`
**Estado:** análisis dirigido completado
**Advertencia de contexto:** la imagen F27 analizada procede de la **recaptura instrumental** documentada en `F27-SYSTEMSP-SAFEMODE-20261217.md`: el reboot final fue congelado mediante parcheo para obtener una ventana estable. No debe tratarse como telemetría pristine del reboot final.

---

## 1. Resumen ejecutivo

El análisis profundo confirma que el core de recaptura F27 contiene una ventana real de Safe Mode con la cadena `babuchen.bat` activa y congelada en su pausa instrumental:

```text
cmd.exe /c "C:\ProgramData\SystemSP\SystemSP\babuchen.bat"
└── timeout.exe /t 3600 /nobreak
```

La cadena aparece duplicada porque `UserInit` ejecuta tanto `dlldll.vbs` como `max.vbs`, y ambas acaban lanzando `babuchen.bat`:

- `cmd.exe` PID 2012 → `timeout.exe` PID 2524.
- `cmd.exe` PID 1556 → `timeout.exe` PID 2292.

Los cuatro procesos comparten variables heredadas decisivas:

```text
SAFEBOOT_OPTION=MINIMAL
scriptDir=C:\ProgramData\SystemSP\SystemSP\
```

Esto prueba simultáneamente:

1. que los procesos pertenecen al arranque seguro capturado;
2. que proceden del entorno creado por `babuchen.bat`/`dlldll.bat`;
3. que la congelación ocurrió mientras `timeout.exe` seguía vivo como hijo directo de cada `cmd.exe`.

La comparación con F26 muestra una inversión cualitativa clara: F26 estaba dominado por el bucle de espera de `dlldll.bat`, mientras que F27 está dominado por `babuchen.bat` y sus etapas posteriores. La memoria F27 no contiene el comando original `shutdown /r /t 5 /f` en ASCII, coherente con el parche instrumental aplicado, y sí contiene abundantemente la línea sustituta `timeout /t 3600 /nobreak`.

No se encontraron procesos vivos de `powershell.exe`, `wscript.exe` ejecutando `rodendron.vbs`, ni `Windows Compatibility Agent.exe` en el estado capturado. Las cadenas `WinDate32`/`WinMainTELE.vbs`/`Windows Compatibility Agent` presentes en memoria física son residuales o pertenecen a memoria no atribuible a procesos userland activos; no constituyen ejecución demostrada de la segunda etapa.

---

## 2. Evidencia y herramientas utilizadas

### Imágenes

- F27: `derived/lab/dyn/f27-systemsp/f27-safemode-recapture.rawmem`
- F26: `derived/lab/dyn/f26-systemsp/recovery/f26-safemode-20261217.rawmem`

### Artefactos derivados principales

F27:

- `derived/lab/dyn/f27-systemsp/memory-deep/f27-envars-targeted.txt`
- `derived/lab/dyn/f27-systemsp/memory-deep/f27-handles-targeted.txt`
- `derived/lab/dyn/f27-systemsp/memory-deep/f27-memmap-{pid}.txt`
- `derived/lab/dyn/f27-systemsp/memory-deep/pid.{pid}.userland.dmp`
- `derived/lab/dyn/f27-systemsp/memory-deep/f27-pid{pid}-userland-string-scan.json`
- `derived/lab/dyn/f27-systemsp/memory-deep/f27-memory-string-scan.json`

F26:

- `derived/lab/dyn/f26-systemsp/recovery/memory-deep/f26-envars-targeted.txt`
- `derived/lab/dyn/f26-systemsp/recovery/memory-deep/f26-handles-targeted.txt`
- `derived/lab/dyn/f26-systemsp/recovery/memory-deep/f26-memmap-{pid}.txt`
- `derived/lab/dyn/f26-systemsp/recovery/memory-deep/pid.{pid}.userland.dmp`
- `derived/lab/dyn/f26-systemsp/recovery/memory-deep/f26-pid{pid}-userland-string-scan.json`
- `derived/lab/dyn/f26-systemsp/recovery/f26-memory-string-scan-v2.json`

### Tooling nuevo

- `scripts/dynamic/scan_memory_strings.py`: scanner literal ASCII/UTF-16LE para imágenes grandes, con muestreo contextual.
- `scripts/dynamic/extract_memmap_userland.py`: reconstruye un subdump userland usando la tabla de `windows.memmap`.

Ambos scripts compilan correctamente con `python -m py_compile`.

---

## 3. Hallazgo metodológico crítico: los dumps `windows.memmap` incluían memoria fuera de userland

La primera pasada sobre los volcados por proceso produjo falsas atribuciones. La tabla de `windows.memmap` mostró que cada dump crudo de proceso tenía solo unos 4–5 MB userland, pero más de **440 MB adicionales** en rangos con direcciones fuera del espacio userland canónico, por ejemplo `0x9c07...`.

Ejemplo F27:

| PID | Proceso | Filas userland | Bytes userland | Bytes fuera de userland en el dump crudo |
|---:|---|---:|---:|---:|
| 2012 | cmd.exe | 1.057 | 4.751.360 | ~448,6 MB |
| 1556 | cmd.exe | 1.071 | 4.784.128 | ~448,6 MB |
| 2524 | timeout.exe | 944 | 4.194.304 | ~448,6 MB |
| 2292 | timeout.exe | 950 | 4.198.400 | ~448,6 MB |

Consecuencia: escanear `pid.<pid>.dmp` completo contamina la atribución con memoria física/kernel/cache no perteneciente al proceso. Por eso se creó `extract_memmap_userland.py` y todos los resultados de atribución por proceso de este informe usan los archivos `pid.<pid>.userland.dmp`.

Esta corrección es especialmente importante para `scriptDir`, `WinMainTELE.vbs` y `Windows Compatibility Agent`: algunos hits iniciales desaparecieron al restringir el análisis a userland, lo que impidió una conclusión falsa de ejecución activa.

---

## 4. Confirmación directa de la cadena congelada F27

### 4.1 Procesos y parentesco por handles

`windows.handles` muestra handles de proceso que confirman la relación padre/hijo:

```text
cmd.exe PID 2012 → handle Process a timeout.exe PID 2524
cmd.exe PID 1556 → handle Process a timeout.exe PID 2292
```

Además:

```text
userinit.exe PID 672 → handles Process a cmd.exe PID 1556 y cmd.exe PID 2012
```

Esto refuerza la interpretación de que ambas cadenas proceden del arranque de sesión mediante `UserInit`, no de una ejecución manual posterior.

### 4.2 Variables de entorno heredadas

Los cuatro procesos congelados tienen exactamente:

```text
SAFEBOOT_OPTION=MINIMAL
scriptDir=C:\ProgramData\SystemSP\SystemSP\
```

La presencia en `timeout.exe` es significativa porque `timeout.exe` no necesita esas variables para funcionar; las hereda del entorno del batch padre. Es una huella fuerte de la cadena completa.

### 4.3 Línea de comando exacta en userland

Los userland dumps de los dos `timeout.exe` contienen el comando exacto con doble espacio observado en `cmdline`:

```text
timeout  /t 3600 /nobreak
```

Conteos dirigidos por proceso:

| PID | ASCII | UTF-16LE | Interpretación |
|---:|---:|---:|---|
| 2524 | 1 | 2 | comando exacto residente |
| 2292 | 1 | 2 | comando exacto residente |

En los dos procesos también aparecen `SAFEBOOT_OPTION` y `scriptDir` tanto en ASCII como UTF-16LE.

### 4.4 Restos del batch en `cmd.exe`

Los userland dumps de `cmd.exe` 2012/1556 contienen múltiples fragmentos repetidos y solapados de las líneas finales del batch:

```text
timeout /t 3600 /nobreak >nul
echo TXT2 > "%ProgramData%\TXT2" 2>nul
del "%ProgramData%\TXT1" /f /q >nul 2>&1
bcdedit /deletevalue {current} safeboot >nul 2>&1
```

Los fragmentos aparecen como ventanas solapadas/circulares, un patrón plausible del parser de batch de `cmd.exe` al mantener contexto de lectura/ejecución. No hace falta interpretarlos como copias completas estructuradas del archivo.

Conteos relevantes en userland:

| Indicador | cmd 2012 | cmd 1556 | timeout 2524/2292 |
|---|---:|---:|---:|
| `timeout /t 3600 /nobreak` ASCII | 66 | 66 | 0 con un espacio; 1 con doble espacio exacto |
| `timeout /t 3600 /nobreak` UTF-16LE | 1 | 1 | 0 con un espacio; 2 con doble espacio exacto |
| `SAFEBOOT_OPTION` ASCII | 2 | 2 | 3 por proceso |
| `scriptDir` UTF-16LE | 6 | 6 | 3 por proceso |
| `C:\ProgramData\SystemSP` UTF-16LE | 27 | 29 | 3–4 por proceso |

La diferencia de espaciado importa: el batch contiene `timeout /t ...` con un espacio, mientras que la línea de comando real de `timeout.exe` registrada por Windows usa `timeout  /t ...` con doble espacio.

---

## 5. Comparación F26 versus F27 en memoria física completa

Los conteos siguientes proceden de una pasada literal rápida sobre memoria física completa. Sirven como comparación de dominancia contextual, no como estadística forense exacta de instancias: la memoria física incluye kernel, cache, páginas compartidas, restos de arranques anteriores y datos no atribuibles.

| Indicador UTF-16LE salvo nota | F26 | F27 | Lectura |
|---|---:|---:|---|
| `dlldll.bat` | 597 | 27 | F26 dominado por wait-loop de `dlldll` |
| `dlldll.vbs` | 52 | 20 | launcher presente en ambos |
| `max.vbs` | 58 | 65 | referencias comparables |
| `babuchen.bat` | 1 | 160 | F27 alcanza etapa posterior |
| `rodendron.vbs` | 1 | 57 | F27 contiene etapas posteriores del script, no ejecución viva demostrada |
| `WinStatChecking.bat` | 1 | 26 | mismo matiz: contenido/residuo, no proceso vivo |
| `timeout /t 3600 /nobreak` ASCII | 0 | 134 | parche instrumental F27 muy presente |
| `shutdown /r /t 5 /f` ASCII | 0 | 0 | coherente con sustitución del reboot final en F27 |
| `TXT1` | 47 | 53 | marcador del flujo en ambos |
| `TXT2` | 0 | 51 | F27 alcanzó la rama posterior que escribe TXT2 |
| `appy.exe` | 6 | 77 | binario/staging muy presente en F27 |
| `Windows Compatibility Agent` | 0 | 1 | residual/no atribuido |
| `WinDate32` | 0 | 1 | residual/no atribuido |
| `WinMainTELE.vbs` | 0 | 1 | residual/no atribuido |
| `Runtime Management Agent` | 0 | 7 | probablemente tarea/comandos residualmente presentes |
| `start.zip` | 0 | 0 | sin evidencia en memoria capturada |
| `194.59.30.238` | 0 | 0 | C2 no presente como literal UTF-16LE |

### Interpretación

F26 confirma la hipótesis ya documentada: `cmd.exe` seguía en el bucle de espera de `dlldll.bat`, esperando `archive.rar`/`SystemSP` extraído, sin progresión real.

F27, en cambio, contiene una progresión posterior inequívoca:

1. `dlldll` deja de dominar la memoria.
2. `babuchen` domina claramente.
3. `TXT2` aparece de forma abundante.
4. las líneas finales del batch están presentes en los `cmd.exe` activos.
5. los procesos congelados son precisamente la pausa instrumental.

La presencia de `rodendron.vbs` y `WinStatChecking.bat` en memoria física **no** implica que estuvieran ejecutándose en el instante del core: no hay procesos vivos asociados ni handles abiertos a esos archivos. Lo prudente es interpretarlos como texto residual del batch y/o memoria no reutilizada tras ejecuciones anteriores dentro de la misma sesión de arranque.

---

## 6. Comparación userland F26 versus F27

### F26 — cadena confirmada

F26 tenía:

```text
wscript.exe PID 1444: dlldll.vbs
└── cmd.exe PID 1680: dlldll.bat
    └── timeout.exe PID 1948: timeout  /t 2
```

Los handles confirman:

```text
wscript.exe 1444 → Process handle a cmd.exe 1680
cmd.exe 1680 → Process handle a timeout.exe 1948
```

El userland de F26 muestra:

- `wscript.exe` 1444 contiene referencias a `dlldll.vbs` y `dlldll.bat`.
- `cmd.exe` 1680 contiene abundantemente el texto del wait-loop:
  - `dlldll.vbs` UTF-16LE: 22.
  - `max.vbs` UTF-16LE: 56.
  - `safeboot` UTF-16LE: 44.
  - `C:\ProgramData\SystemSP` UTF-16LE: 50.
- `timeout.exe` 1948 contiene el comando exacto:
  - `timeout  /t 2` ASCII: 1.
  - `timeout  /t 2` UTF-16LE: 2.
  - `SAFEBOOT_OPTION` ASCII/UTF-16LE presente.

Matiz importante: en F26, la presencia de `max.vbs`, `SystemSP` o `safeboot` dentro de `cmd.exe` no prueba ejecución de `max.vbs`; son líneas estáticas del propio `dlldll.bat`, que contenía condicionales y comandos posteriores aunque nunca se alcanzaran. La evidencia fuerte de F26 es el `timeout /t 2` vivo y la ausencia de progresión.

### F27 — cadena confirmada

F27 tenía:

```text
userinit.exe PID 672
├── cmd.exe PID 2012: babuchen.bat
│   └── timeout.exe PID 2524: timeout  /t 3600 /nobreak
└── cmd.exe PID 1556: babuchen.bat
    └── timeout.exe PID 2292: timeout  /t 3600 /nobreak
```

El userland de F27 muestra:

- los `cmd.exe` contienen líneas finales del batch y variables Safe Mode;
- los `timeout.exe` contienen el comando exacto y heredan `scriptDir`;
- no hay `wscript.exe`/`powershell.exe` vivo en la cadena en el instante capturado.

La duplicación es compatible con `UserInit` ejecutando simultáneamente `dlldll.vbs` y `max.vbs`. La memoria por sí sola no permite asignar qué rama concreta corresponde a cada PID sin correlación Sysmon, pero la estructura duplicada coincide con el arranque observado.

---

## 7. Segunda etapa WinDate32: conclusión de memoria

En la imagen completa aparecen conteos muy bajos de:

- `Windows Compatibility Agent` UTF-16LE: 1.
- `WinDate32` UTF-16LE: 1.
- `WinMainTELE.vbs` UTF-16LE: 1.
- `Runtime Management Agent` UTF-16LE: 7.

Sin embargo:

1. no existen procesos vivos de PowerShell oculto ni `Windows Compatibility Agent.exe`;
2. no existen handles abiertos a `WinDate32` en los procesos congelados;
3. los hits desaparecen al restringir el análisis a memoria userland de los procesos activos;
4. Sysmon ya mostró que la descarga del agente no se materializó;
5. la tarea `Runtime Management Agent` pudo registrarse anticipadamente sin que el payload existiera.

Por tanto, la conclusión forense correcta es:

> La memoria F27 no demuestra ejecución de la segunda etapa WinDate32. Los literales observados son residuales/no atribuidos y deben correlacionarse con Sysmon/disco antes de usarse como evidencia de ejecución.

La capacidad de esa segunda etapa ya quedó caracterizada estáticamente en `APPY-WINDATE32-STATIC-20261217.md`; este análisis de memoria no añade ejecución dinámica de dicha etapa.

---

## 8. Limitaciones

1. La imagen F27 es instrumental, no pristine: el `shutdown /r /t 5 /f` final fue sustituido por `timeout /t 3600 /nobreak` para congelar la ventana.
2. Los conteos de memoria física completa no son atribución de proceso. Solo los resultados userland filtrados permiten atribución razonable.
3. El scanner rápido por defecto no pretende contar todos los solapamientos internos; los conteos físicos se usan como comparación contextual. Las comprobaciones decisivas por proceso se hicieron con literales exactos y filtros userland.
4. La memoria residual puede mezclar fases anteriores dentro del mismo boot y restos de arranques previos si páginas físicas fueron reutilizadas sin limpieza.
5. No se ejecutó un `filescan`/análisis exhaustivo de todos los procesos del sistema; el análisis fue dirigido a la cadena relevante.

---

## 9. Lecciones operativas consolidadas

1. **Nunca escanear un `pid.dmp` crudo de `windows.memmap` sin validar rangos.** En este entorno incluye cientos de MB fuera de userland.
2. **Usar `extract_memmap_userland.py` antes de atribuir strings a procesos.**
3. **Distinguir contenido estático del batch de ejecución real.** `cmd.exe` puede contener líneas posteriores del archivo aunque no se hayan ejecutado.
4. **Correlacionar strings de memoria con procesos/handles/Sysmon.** Especialmente para artefactos de segunda etapa.
5. **Respetar espaciado exacto en líneas de comando.** `timeout  /t` con doble espacio no coincide con `timeout /t` de un solo espacio.
6. **El parche instrumental se verificó en memoria:** abundante `timeout /t 3600`, ausencia del `shutdown /r /t 5 /f` original en la imagen analizada.

---

## 10. Conclusión

El objetivo del backlog queda cumplido: el análisis profundo de `f27-safemode-recapture.rawmem` confirma que F27 capturó una ventana auténtica y técnicamente atribuible de SystemSP en Safe Mode, con dos cadenas `cmd.exe`/`timeout.exe` vivas y variables heredadas que demuestran tanto Safe Mode como el directorio de despliegue.

La comparación con F26 es concluyente: F26 quedó bloqueado en el wait-loop de extracción; F27 progresó hasta la fase final de `babuchen.bat`. Al mismo tiempo, el análisis evita una sobreinterpretación peligrosa: la segunda etapa WinDate32 no queda demostrada como ejecución activa en memoria, a pesar de la presencia residual de algunos literales.

El hallazgo metodológico sobre contaminación kernel/no-userland en dumps `windows.memmap` es tan importante como el resultado del caso: sin la extracción userland, la atribución por proceso habría sido inválida.
