# Recuperación del historial git del actor — eslabón perdido caracterizado (2026-12-21)

> Fuente: clonado pasivo del repo público `boycots563/wlt56` (252 MB, 262 commits,
> 2024-12-30 → 2026-11-05). Cuarentena: `derived/osint-git-20261221/` (no en el release
> público; los binarios no se ejecutaron en ningún momento).

## 1. ESLABÓN PERDIDO CARACTERIZADO: Service Runtime Observer.exe = `akuzativ`

Recuperado de objetos git (commit `e765ac2`, alta 2025-05-13). Es PyInstaller Python 3.13
(8,5 MB) con script principal **`akuzativ`** — "acusativo" en checo/eslovaco. Deserialización
completa del bytecode (4,8 KB — Python 3.13 legible por el host). Lógica íntegra:

```
akuzativ — bootstrapper de extracción recursiva de zips
├── descarga https://www.dropbox.com/scl/fi/ib4ot74r724huvdaj1cy6/nanana.zip (dl=1)
├── generate_random_dirname() — directorio aleatorio en C:\
├── make_hidden() — SetFileAttributesW FILE_ATTRIBUTE_HIDDEN
├── recursive_zip_extraction() — desempaqueta zips ANIDADOS recursivamente
├── find_exe() — localiza el payload final dentro
└── subprocess.Popen — ejecución
```

Implicaciones:

1. **El tradecraft de zips anidados queda explicado** — la extracción recursiva es una
   capacidad explícita del bootstrapper, no un accidente.
2. **Dropbox confirmado como proveedor de alojamiento** — se suma a GitHub/Pastebin/Steam.
   La URL de `nanana.zip` responde hoy HTTP 200 pero con HTML intersticial — contenido no
   servible directamente (retirado o restringido).
3. Es el **predecesor directo de la lógica max.py/start.zip** de WCA — la cadena moderna
   heredó el patrón completo (directorio aleatorio oculto + zip + exe interno).
4. Nombre funcional engañoso: "Service Runtime Observer" suena a defensa/telemetría;
   es un downloader puro. El nombre fue reutilizado luego para artefactos de la cadena
   minera (`Process Guard Runtime System/Observer`) — tradecraft de naming consistente.

## 2. Línea temporal completa de la operación (altas en el repo)

| Fecha | Artefacto | Lectura |
|---|---|---|
| 2024-12-30 | creación cuenta + primer commit | infraestructura inicial |
| 2025-01-02 | bathman.exe | primera ola |
| 2025-01-04 | PAROHY.exe/bat | dropper temprano |
| 2025-01-14 | usb_file_downloader.exe | componente USB (Rust) |
| 2025-02-11 | maximusz.bat | neutralización Defender |
| 2025-03-04 | zachar.exe/zachar2.exe | artefactos no caracterizados aún |
| 2025-04-23 | Fixer.exe | artefacto no caracterizado aún |
| 2025-05-13 | **Service Runtime Observer.exe + kamzat.exe** | maduración de la cadena zip-bootstrap |
| 2025-06-15 | **max.lua** | ¡script test de executor Roblox! |
| 2025-07-17 | postevak.exe | etapa conocida de la campaña analizada |
| 2025-09-10 | appy.exe | primera versión WinDate32 Rust |
| 2025-09-17 | PROMOTIO.BAT | elevación UAC + persistencia |
| 2025-11-04 | Windows Compatibility Agent.exe | WCA con nombre completo |
| 2026-02-08 | beket.rar | contenedor de la campaña TREZ analizada |
| 2026-04-19 | Windows Compatibility Agent Host.exe | iteración WCA |
| 2026-09-12 | (repo externo) lulilo.rar/max.exe clipper | pivote a cryptomining |
| 2026-11-05 | WCA v2026 (compilado y subido el mismo día) | última iteración conocida |

La campaña analizada (junio 2026) es una foto intermedia de **casi dos años de evolución
continua** de la misma operación.

## 3. Señales de atribución consolidadas (nuevas)

| Señal | Evidencia | Fuerza |
|---|---|---|
| **Idioma checo/eslovaco** | `max.lua`: "Testovací skript max.lua **úspešne spustený**" (eslovaco/checo); script `akuzativ` (terminología gramatical checa/eslovaca); nombres de payloads (parohy=astas, beket, kamzat=? ) | media-alta — consistente en múltiples artefactos independientes |
| **Vector Roblox** | `max.lua` usa API `game.StarterGui:SetCore` — script de prueba de executor Roblox. La distribución encaja con ejecutores de cheats de Roblox troyanizados | alta — explica el naming GMinst4ll y la demografía de víctimas |
| Usuario build `root` | ruta DWARF `C:\Users\root\Desktop\New folder (4)\appy` (appy v2026) | media |
| Usuario build `XOSJOJKKSKS44` | PDB path `.cargo\registry` en usb_file_downloader.exe — aleatorio, posible VM/desechable | media |
| **Timezone commits: CET con DST exacto** | los commits de 2024-12/2025-01 van a -08:00 (posible VPN inicial), pero desde 2025-02 todos alternan +01:00/+02:00 **siguiendo el horario de verano europeo al día** (+02 abril-octubre, +01 noviembre-febrero, en 2025 y 2026) — nadie falsifica esa alternancia: es una máquina real en **Europa Central** | **alta** — corrobora la evidencia lingüística eslovaca/checa |
| rustc 1.97.1 vía chocolatey | appy v2026 | técnica |
| Python 3.13→3.14 | actualización de toolchain en v2026 | técnica |
| Timestamps PE reales | build→deploy mismo día (max.exe 2026-09-12 = creación repo; WCA 2026-11-05 = último commit) — ciclo operativo rápido | alta — hábito operacional |

## 4. Artefactos recuperados pendientes de análisis profundo

En `derived/osint-git-20261221/recovered/`:

| Archivo | Tamaño | Tipo | Estado |
|---|---|---|---|
| Service_Runtime_Observer.exe.bin | 8,5 MB | PyInstaller 3.13 | **CARACTERIZADO** (akuzativ) |
| Windows_Compatibility_Agent_Host.exe.bin | 8,4 MB | PE (posible PyInstaller) | pendiente extracción |
| usb_file_downloader.exe.bin | 5,4 MB | Rust | triage: PDB leak documentado |
| zachar.exe / zachar2.exe.bin | 4,7/13,5 MB | Rust | pendiente |
| Fixer.exe.bin | 5,7 MB | Rust | pendiente |
| maximusz.exe.bin | 5,6 MB | sin identificar | pendiente |

## 5. IoCs nuevos

- URL Dropbox: `dropbox.com/scl/fi/ib4ot74r724huvdaj1cy6/nanana.zip` (nanana.zip)
- Usuario build: `XOSJOJKKSKS44`
- Script: `akuzativ` — nombre de entrada PyInstaller del Observer
- Roblox lua: patrón `ChatMakeSystemMessage` + naming checo como hunting de familia

## 6. Próximos pasos de mayor valor

1. Extracción PyInstaller de `Windows Compatibility Agent Host.exe` — la iteración intermedia
   WCA con nombre completo puede documentar la transición a la cadena moderna.
2. Análisis Rust de zachar/zachar2/Fixer — posibles etapas desconocidas de la operación.
3. Watch pasivo del repo: el actor rota payloads; nuevos commits son telemetría de campaña.
