# zzzzz.exe / UBSER — extracción pasiva PyInstaller (2026-12-22)

Metodo: parseo pasivo de cookie MEI + TOC del CArchive y zlib-decompress en memoria
del script `UBSER` (typecode `s`, 5.894 bytes). Nada ejecutado ni escrito en claro.
El blob marshalled es compatible con python 3.13 y se inspecciono recursivamente
sin instanciar ejecucion (marshal no es pickle).

## Capacidades identificadas en el codigo

- **Persistencia**: creacion de tarea programada con `schtasks /Create /TN /TR /SC ONLOGON`
  (funcion `add_to_startup`).
- **Descarga de payload**: `Photos_2024.exe` desde
  `https://github.com/boycots563/wlt56/raw/main/Photos_2024.exe` — confirma la
  relacion zzzzz.exe → Photos_2024.exe dentro del ecosistema wlt56 y explica la
  presencia de Photos_2024.exe en la cadena (ver TRIAGE wave-1).
- **Exfiltracion**: webhook de Discord
  `https://discord.com/api/webhooks/1232305676852658228/aFbBJ4WOI5jsbNchMEkNvNhXaPB-mMLYL_UMnfVdzuzBZiCcXK37-pzOQ`
  con envio de "USB files downloaded. IP: <ip>".
- **Propagacion USB**: enumeracion de `disk_partitions`, deteccion de medios
  `removable`, funciones `count_file_occurrences`/`check_file_in_random_subdirs`
  para verificar copias en subdirectorios aleatorios.
- **Ocultacion**: `GetConsoleWindow`+`ShowWindow`(0) y `CREATE_NO_WINDOW` para
  ejecucion sin ventana; manejo de `CalledProcessError`/`ImportError` defensivo.
- **Recon**: obtencion de IP externa ("Unknown IP" como fallback), serializa con `json`.

## IOCs extraidos (pasivos)

| tipo | valor | contexto |
|---|---|---|
| url | `https://github.com/boycots563/wlt56/raw/main/Photos_2024.exe` | descarga de payload |
| url | `https://discord.com/api/webhooks/1232305676852658228/...` | exfiltracion C2 |
| mutex/tarea | entrada `schtasks` ONLOGON | persistencia |
| comportamiento | copia a unidades removibles | propagacion USB |

## Relaciones confirmadas

- zzzzz.exe —[descarga-a]→ Photos_2024.exe (hecho, este documento)
- zzzzz.exe —[misma-infraestructura]→ ecosistema wlt56/boycots563 (hecho, URL hardcodeada)

Reproducible desde la consola: `/old/pyi/<sha256-zzzzz>/entry/UBSER`.
