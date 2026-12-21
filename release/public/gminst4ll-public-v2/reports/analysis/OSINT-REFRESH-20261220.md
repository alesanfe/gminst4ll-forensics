# OSINT refresh de campaña — infraestructura viva (2026-12-20)

> Todo pasivo: GitHub API / raw, lectura de pastebin público. **No se contactó el C2.**
> Complementa `reports/publication/06-OSINT-NORMALIZADO.md` y corrige una conclusión de junio.

## 1. Corrección mayor: la infraestructura del actor está VIVA y mantenida

El análisis de 2026-06-13 (`malware_samples/github_c2/osint_actor_boycots563.txt`) concluyó
que `boycots563/wlt56` "probablemente fue eliminado o es privado". **Incorrecto a día de hoy**:

- El repo **existe y es público** (GitHub API, 2026-12-20): 328 MB, 9 archivos en raíz.
- Historial de commits **2025-11-02 → 2026-11-05** — más de un año de mantenimiento activo,
  con rotación frecuente de payloads ("Delete appy.exe" + re-upload repetidos).
- La cuenta `boycots563` fue creada el **2024-12-30** — la infraestructura **predata en ~6 meses**
  la campaña analizada (GMinst4ll de junio 2026).
- La cuenta del dead-drop `dizos4523` fue creada el 2026-05-12; repo `duk452dukekin` con
  descripción "holsor 45" y el dead-drop en `New Text Document.txt` (no en README — por eso
  un 404 en README no indica dead-drop muerto: lección para verificación futura).

Lección metodológica: la búsqueda web indexada no es verificación de existencia; comprobar
URLs directas vía API.

## 2. Dead-drops sirviendo C2 hoy mismo

| Dead-drop | Estado 2026-12-20 | Contenido |
|---|---|---|
| `pastebin.com/raw/E36WULax` | HTTP 200 | `194.59.30.238:4782` |
| github `dizos4523/duk452dukekin` → `New Text Document.txt` | HTTP 200 | `194.59.30.238:4782` |

**Mismo IP:puerto documentado el 2026-12-17** — sin rotación en 3 días. El C2 de la cadena
WinDate32 sigue operativo según la configuración publicada en dead-drops (no verificado
directamente por política de no contacto).

## 3. TTP nuevo: el README es una cover story

El README del repo es un disclaimer de "Security Research & Proof of Concept Repository"
con instrucciones de seguridad — **coartada de distribución** clásica para que GitHub y
visitantes ocasionales toleren el repo. Documentado como TTP de defensa de infraestructura.

## 4. Nuevos droppers documentados: PROMOTIO.BAT y maximusz.bat

`PROMOTIO.BAT` (1.676 bytes, archivado en `derived/osint-live-20261220/`):

- **Bucle de auto-elevación UAC**: reintenta el prompt indefinidamente hasta que el usuario acepta.
- **Desactiva UAC por completo**: `reg add ...\Policies\System /v EnableLUA /d 0` — TTP nuevo no
  documentado en la matriz de capacidades.
- Persistencia: tarea **`Runtime Management Agent`** → `%APPDATA%\SubDir\Service Runtime Management Agent.exe`
  (nuevos nombres de artefacto: directorio `SubDir`, binario `Service Runtime Management Agent.exe`).
- Descarga `kamzat.exe` directo del repo a `%TEMP%` y lo ejecuta ya elevado.

Implicación: la campaña tiene **vectores de entrada alternativos** al documentado (no solo
GMinst4ll.rar): scripts batch distribuidos directamente que tiran del mismo repo.

## 5. Nuevas versiones de payloads adquiridas (cuarentena)

Descargadas a `derived/osint-live-20261220/` con extensión `.bin` (sin ejecutar, sin extraer):

| Archivo repo | Tamaño | sha256 (prefijo) | Comparación con muestra previa |
|---|---|---|---|
| `Windows Compatibility Agent.exe` | 17.666.572 | `adf6975c2cc60e8f…` | **NUEVA VERSIÓN** (previa: 12.368.273 bytes) |
| `appy.exe` | 7.690.101 | `d06ad2daa9543f70…` | **NUEVA VERSIÓN** (previa: 719.360 bytes — 10x menor) |
| `beket.rar` | 1.666.942 | `90a4e3651ce2fd6f…` | **idéntico** byte a byte al ya analizado |
| `kamzat.exe` | 12.429.713 | — | mismo tamaño que la muestra previa |
| `postevak.exe` | 7.936.431 | — | mismo tamaño que la muestra previa |
| `WCA Host.exe` | 8.455.126 | — | mismo tamaño que la muestra previa |

Triage rápido de las versiones nuevas:

- **WCA v2026**: sigue siendo PyInstaller (markers `pyi-`/`_MEIPASS`). Los strings fuente
  (`start.zip`, `<password-redacted>`, `appy`) no aparecen en claro — esperado: el bytecode va comprimido
  (misma lección que la versión anterior). Los +5,3 MB de crecimiento sugieren dependencias
  ampliadas o etapas adicionales — requiere extracción del archive para comparar con `max.py`.
- **appy v2026**: sigue siendo Rust (~1500 markers cargo) y sigue conteniendo `WinDate32` +
  `WinMainTELE` — misma familia, build evolucionado. Los dead-drops no aparecen en claro
  porque van dentro del blob PowerShell embebido (consistente con la versión anterior).

## 6. Oportunidades de análisis abiertas (priorizadas)

1. **Extraer el archive PyInstaller del WCA v2026** y comparar `max` con la versión anterior:
   ¿misma cadena start.zip/<password-redacted>? ¿el contenido adicional incluye el `Process Guard Runtime
   Observer.exe` real (el único eslabón no caracterizado)? — **esta es la vía más prometedora
   para cerrar ese gap sin contactar infraestructura viva**.
2. Extraer el blob WinDate32 del appy v2026 y comparar dead-drops/protocolo con la versión anterior.
3. `maximusz.bat` (2.134 bytes) archivado sin analizar en profundidad.
4. Vigilancia periódica pasiva: rotación de dead-drops (¿cambia `194.59.30.238:4782`?) y
   actividad de los repos — el actor sigue operativo.

## 7. Nota de seguridad operativa

Los binarios descargados son malware vivo de versiones posiblemente no detectadas por las
firmas actuales. Están en `derived/` (ignorado por git) con extensión `.bin` para impedir
ejecución accidental. Cualquier análisis estático debe hacerse con las mismas precauciones
del resto de muestras; el dinámico, solo en la VM aislada.
