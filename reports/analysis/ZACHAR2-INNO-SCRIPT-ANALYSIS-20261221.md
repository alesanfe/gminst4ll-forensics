# zachar2.exe — análisis estático del instalador Inno: script Pascal y contenido (2026-12-21)

> Cierre del ítem pendiente del análisis dinámico (`ZACHAR2-HUDSIGHT-DYNAMIC-20261221.md` §4):
> determinar si el instalador Inno lleva scripting Pascal custom y qué hace. Método: extracción
> completa con **innoextract 1.9** + análisis del formato overlay zlb + evidencia del log de
> instalación (`derived/osint-git-20261221/zlog.txt`) de la detonación previa.

## 1. El instalador SÍ tiene script Pascal [Code] — evidencia decisiva del log

Aunque el contenido script compilado (`compiledcode.bin`) no se decompiló, el log Inno de la
instalación `/VERYSILENT` demuestra su existencia y delimita su comportamiento observable:

```
-- DLL function import --
Function name: CheckBusyModule
DLL name: setup:files:InnoInstallPlugin.dll
Extracting temporary file: ...\is-ER9JM.tmp\InnoInstallPlugin.dll
Successfully imported the DLL function. Delay loaded? No
Found 11 files to register with RestartManager.
Calling RestartManager's RmGetList.
RestartManager found no applications using one of our files.
```

Las líneas `-- DLL function import --` **solo existen cuando un [Code] Pascal importa funciones
de una DLL plugin** — zachar2 tiene sección [Code]. Pero en toda la instalación se observa
**una única importación** (`CheckBusyModule`) en el arranque, integrada con el Restart Manager
de Windows: la lógica estándar de "cerrar la aplicación si está corriendo antes de
sobrescribir sus DLLs" — imprescindible en un overlay de juegos que inyecta DLLs en procesos.
Sin más imports, sin ejecución de comandos, sin descargas, sin escrituras fuera del inventario.

## 2. Inventario completo extraído (innoextract) — sin archivos ajenos al producto

80 entradas, todas consistentes con HudSight 2 genuino:

- `app\HudSightApp64.exe` (10,1 MiB), `HudSightEditor64.exe` (1,3 MiB), `Mirror2Desktop64.exe` (332 KiB)
- `app\hooks\` — hudsight32/64.exe+dll (crosshair injection), hudsightvk32/64.dll (Vulkan layer), `oldsign\` variantes firmadas
- `app\InnoInstallPlugin.dll` (74,5 KiB) — plugin Delphi de utilidad de instalación
- 20 ficheros de locales, imágenes UI (crosshairs/botones), licencias en/ru — nada más

**Ningún archivo extraño al producto**: ni payloads, ni scripts sueltos, ni binarios de staging.
Si la distribución estuviera troyanizada a nivel de archivo, el inventario mostraría adiciones;
no las hay. Timestamps internos coherentes (build 2025-01-31).

## 3. InnoInstallPlugin.dll — herramienta del propio vendor, no implantación del actor

76240 bytes, Delphi RTL (formatos de fecha Borland), strings embebidos del authenticode con
referencias a **hudsight.com** y **playclaw.com** — PlayClaw es el otro producto del mismo autor
(Eduard Kozadaev). La DLL implementa la lógica "Close process or you'll have to restart Windows
to complete installation" exportando `CheckBusyModule`. Es tooling de instalación del vendor,
coherente con un instalador Inno genuino — no un artefacto de la campaña.

## 4. Formato overlay (documentado para reuso)

El overlay del exe usa framing propio de Inno 6.x observado empíricamente:

- Tabla `rDlPtS`+6 magic bytes en 0xcdc04: `Offset1=0xcec00` (stream de datos de archivos),
  `Offset0=0xc09900` (stream de cabecera, con firma plaintext `Inno Setup Setup Data (6.1.0) (u)`)
- Stream de archivos: bloques `zlb\x1a` + props LZMA1 (`5d 00 00 80 00` = lc3lp0pb2, dict 8 MB)
  + stream LZMA1-raw con end-marker — verificado: primer bloque decodifica exactamente
  `InnoInstallPlugin.dll` (76240 B). Bloques stored (contenido ya comprimido) llevan datos raw
- Scripts de parseo en `derived/osint-git-20261221/`: `unpack_zlb.py`, `scan_zlb2.py`, `parse_inno*.py`
- Nota operativa: **innoextract 1.9 maneja todo el formato correctamente** — para futuros
  instaladores Inno, usarlo directamente en vez de parseo manual (`innoextract-bin/` queda en derived)

## 5. Veredicto

| Pregunta del backlog | Respuesta |
|---|---|
| ¿Scripting Pascal custom? | **Sí existe** ([Code] con un import de plugin) |
| ¿Es malicioso? | **No observado** — comportamiento acotado a close-apps vía RestartManager; ni red, ni comandos, ni staging en instalación |
| ¿Inventario troyanizado? | **No** — 80/80 archivos corresponden al producto legítimo |
| ¿Rol de zachar2? | Lure legítimo (instalador HudSight 2 genuino o mínimamente repackeado) en el ecosistema de distribución orientado a gamers |

Caveat residual documentado: `compiledcode.bin` no se decompiló (innounp no disponible,
innoextract no lo extrae); lógica condicional que no se active en el entorno de lab no puede
excluirse al 100 %. La evidencia disponible — import único y benigno, inventario limpio,
dinámica sin IoCs — no sostiene ninguna hipótesis de troyanización de esta muestra.


## 6. Cierre definitivo: CompiledCode.bin extraído y caracterizado (2026-12-21, segunda pasada)

Con **innounp 2.72** (`derived/osint-git-20261221/innounp2-bin/`, descargado del autor original
rathlev-home.de) se extrajo `embedded/CompiledCode.bin` (1317 bytes) y `install_script.iss`
reconstruido (`derived/osint-git-20261221/zachar2-innounp/`). Resultado: **script mínimo y benigno
al 100%** — el caveat residual queda eliminado:

- `CompiledCode.bin` es diminuto (1,3 KB) y sus strings exhaustivos muestran TODO su contenido
  funcional: importación `dll:setup:files:InnoInstallPlugin.dll → CheckBusyModule`, evento
  `INITIALIZESETUP`, helper `GRANTRIGHTUWP` (ajuste de permisos para que los hooks Vulkan funcionen
  con juegos UWP — lógica de producto legítimo) y builtins estándar (`EXEC`, `STRTOINT`,
  `EXPANDCONSTANT`, `ISWIN64`). **Sin URLs, sin descargas, sin comandos ocultos, sin lógica
  condicional de entorno** — coincide exactamente con lo observado en el log dinámico.
- Detalle de precisión corregido: en `[Files]`, `InnoInstallPlugin.dll` lleva flag **`dontcopy`**
  — no se instala en `{app}`; solo se extrae al temp del instalador para uso del script (la
  copia observada en la extracción de innoextract es el archivo empaquetado, no artefacto instalado).
- `install_script.iss` reconstruido confirma setup estándar del vendor: AppId `HUDSIGHT_V2`,
  copyright Eduard Kozadaev 2018-2024, compression=lzma, sin secciones `[Run]`/`[Registry]` maliciosas.

Veredicto final sin caveats: zachar2.exe es el instalador genuino de HudSight 2, sin scripting
malicioso — el [Code] es tooling estándar del vendor.
