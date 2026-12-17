# Informe de extracción RAR y verificación de custodia

**Fecha:** 2026-12-14
**Método:** contenedor Docker `gminst4ll-extract` (Ubuntu 22.04, unrar 6.11 beta 1), `--network none`, muestras montadas solo-lectura, salida a `derived/extraction/`. Ninguna muestra se ejecutó; solo expansión de archivos.
**Script:** `derived/docker-build/extract_all.sh` — reproducible con la misma imagen.

---

## 1. Resultado de verificación (P0-014)

**25/25 entradas verificadas — 0 missing, 0 mismatch, 0 extra** contra el inventario de referencia del framework (`extraction-inventory.json`, backup 2026-11-11). Los hashes recalculados en esta sesión son idénticos a los registrados previamente: la extracción es reproducible y la evidencia íntegra.

Hashes completos en `derived/extraction/EXTRACTION_HASHES.txt`.

## 2. Resolución de la discrepancia 19/25 (P0-008, P0-015)

El inventario real tiene **25 entradas**, no 19. Desglose por grupo y categoría:

| Grupo | Nº | Categoría | Contenido |
|---|---|---|---|
| `gminst4ll-inner/` | 18 | archivos contenidos (payload stage-1) | TREZ_cor 4.52.3.exe, 14 DLLs señuelo, PDF señuelo, abg.ico, profile1.ini |
| `beket/` | 1 | archivo contenido (payload stage-3) | appy.exe = Pulsar RAT 1.6.6.0 |
| `systemsp/` | 4 | archivos contenidos (stage-2) | max.vbs, babuchen.bat, rodendron.vbs, WinStatChecking.bat |
| `gminst4ll/` | 2 | contenedor/wrapper | RAR interno anidado, PASSWORD - <password-redacted>.txt |
| **Total** | **25** | | |

La cifra «19 artefactos» de CoC-001 coincide con el subconjunto **18 (inner) + 1 (beket/appy.exe)** — es decir, los binarios/contenido malicioso extraído de los contenedores anidados, excluyendo los 4 scripts SystemSP y los 2 ficheros wrapper del RAR externo. Es una lectura posible pero arbitraria y mal documentada en CoC-001.

**Resolución:** el recuento canónico es **25 entradas de extracción**. La cifra 19 queda explicada como subconjunto (inner+beket) pero no se usa más; defecto de documentación registrado. El inventario maestro clasifica cada entrada por categoría (`inventory-master.json` + tabla anterior).

## 3. Extracción nueva incorporada al expediente (P0-016)

| Contenedor | Contraseña | Cabeceras | Contenido clave |
|---|---|---|---|
| `GMinst4ll 2.03.rar` externo | `<password-redacted>` | sin cifrar (lista visible) | RAR interno + PASSWORD txt; ratio ~100% (almacenado) |
| `GMinst4ll 2.03.rar` interno | `<password-redacted>` | **cifradas** | 18 ficheros: TREZ_cor, DLLs, PDF, ini, ico |
| `SystemSP.rar` | `<password-redacted>` | **cifradas** | 4 scripts vbs/bat |
| `beket.rar` | sin contraseña | sin cifrar | appy.exe (Pulsar RAT) |

Herramienta: unrar 6.11 beta 1 (Ubuntu 22.04). Reproducible: `docker run` con los mismos volúmenes y `extract_all.sh`.

Nota de método: el cifrado de cabeceras (`-hp` implícito en la creación) oculta los nombres de archivo sin contraseña; el cifrado de contenido protege los datos. En los tres RAR con contraseña ambos niveles están activos.

## 4. PDF señuelo integrado (P0-017)

| Campo | Valor |
|---|---|
| Ruta origen | `gminst4ll-inner/IF IT DOESNT WORK.pdf` (contenido en RAR interno) |
| SHA256 | `0c53162d9fffaaffa5d72e56f4fd4b5fa3d3f49e54c04bfc3a560fe2b3a3c9d2` |
| Tamaño | 1,309,334 bytes |
| ID evidencia | ver índice maestro `evidence/inventory/` |
| Análisis | `reports/analysis/PDF-SEÑUELO.md` |

## 5. `profile1.ini` integrado (P0-018)

| Campo | Valor |
|---|---|
| Ruta origen | `gminst4ll-inner/Profiles/profile1.ini` |
| SHA256 | `ee4cc1fb6ec11370bfbcf85e2f48ec1c36b193ce913bcda47681e021fd22bfb2` |
| Tamaño | 1,782 bytes |
| Análisis | `reports/analysis/PROFILE1-INI.md` |

## 6. Herramientas y versiones (P0-019)

| Herramienta | Versión | Uso | Fecha |
|---|---|---|---|
| unrar | 6.11 beta 1 (Ubuntu 22.04) | extracción RAR/RAR5 | 2026-12-14 |
| Docker | 29.7.2 | contenedor aislado `--network none` | 2026-12-14 |
| Python | 3.13.17 (host) / 3.13 (slim, contenedor) | inventarios, análisis, unmarshalling pyc | 2026-12-14 |
| pefile | pip actual (host) | análisis PE | 2026-12-14 |
| pyinstxtractor-ng | pip actual (contenedor) | extracción PyInstaller | 2026-12-14 |
| git / git-lfs | — | custodia/transporte de muestras | — |
| strings (binutils) | contenedor | extracción de strings | 2026-06 análisis original |

## 7. Tiempos y zonas horarias (P0-020)

Convención: se conserva el valor raw y se añade UTC normalizado. No se confunden:
- **timestamp PE** (campo de cabecera, manipulable — ej. `0xd78f4e40` = año 2084, inválido),
- **mtime interno RAR** (metadato del contenedor),
- **fecha de captura OSINT** (cuando se observó la fuente),
- **fecha de análisis** (cuando se procesó).

Ver `reports/analysis/TIMELINE.md` para la cronología consolidada.

## 8. Procedencia de evidencias derivadas (P0-021)

Todo artefacto en `derived/` declara: artefacto padre (RAR/muestra), herramienta+versión, transformación aplicada y hash. Índice en `evidence/inventory/PROVENANCE.md`.

## 9. Estructura de separación (P0-022)

```
gminst4ll-forensics/
├── malware_samples/   # ORIGINALES (solo lectura conceptual, git LFS, no se tocan)
├── derived/           # copias de trabajo y extracciones (gitignored, regenerables)
├── evidence/          # inventarios, cadena de custodia, índices
├── reports/           # informes de análisis generados
├── docs/              # documentación del caso (incl. backlog/tracker)
└── scripts/           # utilidades reproducibles
```

Regla: ningún análisis escribe en `malware_samples/`; todo trabajo sobre copias en `derived/`.

## 10. Defecto documental registrado

CoC-001 (framework backup) afirmaba «19 artefactos» sin definir el subconjunto. Resuelto en §2. El recuento canónico es 25 con clasificación por categoría.
