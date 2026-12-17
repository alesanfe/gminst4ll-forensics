# TREZ_cor — carving y evaluación del overlay de 861,8 MB

**Fecha:** 2026-12-15 | **Alcance:** reversing defensivo estático, sin ejecución | **Script:** `scripts/static/carve_overlay_signatures.py` | **Evidencia JSON:** `derived/triage/out/trez-overlay-signatures.json`

## Resultado ejecutivo

El overlay completo (offset `0xd49200`, tamaño `0x335e8c00` = 861.834.240 bytes, 98,41% del fichero) es un flujo uniforme de bytes estadísticamente aleatorios hasta EOF. **No se confirma ningún contenedor PE/gzip/RAR/ZIP/7z/SQLite/PNG válido en su interior.** La interpretación más parsimoniosa es **padding aleatorio de inflado/anti-scanning o anti-sandbox**, no un bundle de payloads recuperable por carving.

## Evidencia cuantitativa

- Entropía por bloques de 1 MiB: **822/822 bloques con entropía ≈8,0**; ningún bloque cercano a cero ni región estructurada.
- Distribución de bytes en los primeros 8 MiB: chi² `250,79` con 255 grados de libertad, compatible con uniforme; proporción de NULs `0,003906` ≈ 1/256.
- Correlación serial adyacente aproximada `0,00106`; sin patrones lineales evidentes.
- 822 bloques alineados de 4 KiB muestreados cada MiB: **0 duplicados SHA256**.
- `MZ`: 13.401 ocurrencias crudas (esperable en ruido aleatorio por firma de 2 bytes); **0 con cabecera PE válida** tras validar `e_lfanew`, firma `PE\0\0`, máquina y número de secciones.
- `gzip`: 47 ocurrencias crudas de `1f 8b 08`; **0 streams válidos** en prueba de descompresión. Errores típicos: flags desconocidos, CRC de cabecera inválido, longitudes inválidas.
- RAR4/RAR5/ZIP/7z/PNG/SQLite: 0 ocurrencias de firma completa.
- `%PDF`: 1 ocurrencia a offset relativo `571.756.216`, pero seguida de bytes aleatorios (`%PDF\x9f\xf0...`), sin `%PDF-1.x`; falso positivo estadístico.
- No hay cabecera, tabla, footer ni estructura de longitudes al inicio/final del overlay; el flujo aleatorio llega exactamente hasta EOF.
- No se localizaron referencias directas en el PE principal a las constantes de offset/tamaño del overlay (`0xd49200`, `0x335e8c00`, tamaño total) como datos inmediatos. Esto no prueba ausencia absoluta de acceso calculado, pero sí desmonta la hipótesis de un contenedor con cabecera/offset estático simple.

## Corrección a la interpretación previa

El triage inicial contabilizaba “55 MZ / 55 gzip / 38 RAR-like” como posibles artefactos. La revisión completa muestra que eran coincidencias estadísticas o substrings insuficientes en ruido de alta entropía. Las cabeceras válidas son cero. Por tanto:

1. **Descartado como contenedor PyInstaller/CArchive** — ya se sabía por ausencia de magic `MEI`.
2. **Descartado como colección carving-friendly de payloads** — no hay objetos válidos.
3. **No demostrado que sea un contenedor cifrado operativo** — no se observa header/footer ni referencia directa de parseo; si lo fuera, requeriría reversing profundo de lectura del propio fichero y descifrado. A día de hoy no hay evidencia que lo sustente.
4. **Confirmado como región uniformemente aleatoria de inflado** con altísima confianza estadística. Esta es la explicación operativa mínima y la que debe usarse en el informe final.

## Impacto en la cadena

El tamaño inflado no parece contener SystemSP ni payloads recuperables. SystemSP se descarga por red (URL Dropbox hardcoded) y `archive.rar` se materializa en `%PROGRAMDATA%`, coherente con la telemetría y el batch embebido. El overlay debe tratarse como anti-análisis/anti-scanning y no como fuente prioritaria de artefactos.
