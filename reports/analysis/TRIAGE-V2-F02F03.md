# Triage técnico v2 — Fases 02/03 (parcial automatizado)
Fecha: 2026-12-15. Herramientas: pefile 2024/python-tlsh en Docker `gminst-triage`. Corpus: 10 artefactos. Evidencia raw: `derived/triage/out/*.pe.json`, `inventory.json`.

## F03 — hallazgos PE nuevos (no constaban en v1)

### TREZ_cor 4.52.3.exe — dos artefactos de atribución interna críticos
1. **PDB path: `token_extractor.pdb`** — nombre interno del proyecto. Confirma en artefacto (nivel 1 de certeza) la función stealer de tokens y aporta el nombre en clave del desarrollo: "token_extractor".
2. **TLS callback en `0x1408f2040`** — código que se ejecuta ANTES del entry point. Toda evaluación de comportamiento debe considerar inicialización pre-main (posible ubicación de chequeos anti-análisis o descifrado temprano).
3. **Overlay de 861.834.240 bytes (98,41% del archivo)** a partir de offset 13.931.008. Entropía alta en cabecera. Escaneo completo (821 MB): 55 coincidencias MZ, 55 gzip, 38 substrings 'Rar' sin cabecera RAR válida, 1 falso positivo PDF. No es CArchive PyInstaller estándar (sin magic MEI). Hipótesis ordenadas: (a) contenedor cifrado propio con el payload/runtime embebido — coherente con el diseño dropper autocontenido; (b) bundle custom tipo PyInstaller modificado. La extracción requiere reversing del stub loader (fase 04) — documentado como límite técnico.
4. Timestamp 2026-06-11T04:48:32Z consistente con empaquetado inmediato previo a distribución.

### rust_executables/appy.exe — artefacto DISTINTO del Pulsar
- **PDB: `base64_loader.pdb`** y TLS callback `0x14004e1e0` — es un loader Rust independiente, no el RAT .NET. Dos artefactos con el mismo nombre de fichero y roles distintos en el corpus — corregir cualquier confusión documental previa. Timestamp 2026-05-13T15:54:14Z.

### PyInstaller payloads — confirmación estructural
- kamzat/postevak/WCA/WCAH: overlays 95-97% — layout PyInstaller onefile confirmado estructuralmente (F03 corrobora F06).
- `.rsrc` entropía 7.55 en kamzat — recursos comprimidos/cifrados.
- Sin TLS callbacks en los PyInstaller (coherente con loader estándar).

## F02 — estado de similitud
- Matriz TLSH: error de memoria en contenedor al procesar TREZ (835MB) — repetir con límite de lectura por fichero (pendiente técnica menor).
- ssdeep: sin binding python disponible; firmas vía CLI en siguiente iteración.

## Inventario de hashes (F02-001/003)
`derived/triage/out/inventory.json` — SHA256 + magic bytes de los 10 artefactos principales.
