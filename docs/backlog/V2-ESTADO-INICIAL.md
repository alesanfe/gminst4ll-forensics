# Backlog v2 — estado inicial tras mapeo con trabajo previo (2026-12-15)

El backlog v2 (567 tareas) conserva las 204 del v1 (172 DONE/21 PARCIAL/11 DIFERIDO) y añade 363 tareas de fase.
Mapeo honesto de las nuevas fases contra evidencia ya existente:

| Fase v2 | Estado heredado | Evidencia |
|---|---|---|
| 00 alcance/hipótesis | PARCIAL | glosario de certeza ya aplicado en docs/07 y errata; falta registro formal de hipótesis |
| 01 preservación | HECHO-PARCIAL | inventario 25/25 hashes verificados, cadena de custodia (P0 v1) |
| 02 triage | PARCIAL | fichas parciales por muestra; falta ssdeep/TLSH, ADS, overlay, capa |
| 03 PE/formatos | PARCIAL | PE info básica; falta TLS callbacks, rich header, load config |
| 04 reversing Rust TREZ | PARCIAL | análisis strings/bloque embebido; reversing profundo pendiente |
| 05 SystemSP | HECHO | informe completo scripts/persistencia/sabotaje |
| 06 PyInstaller | HECHO | max.pyc decompilado, IoC Dropbox nuevo, kamzat≡WCA |
| 07 Pulsar .NET | HECHO-PARCIAL | ilspycmd + clipper 9 monedas confirmado; falta config C2 |
| 08 PDF/INI | HECHO | informe señuelos sk-SK/milan/Canva |
| 09 OSINT | HECHO-PARCIAL | fuentes archivadas en backup framework |
| 10–12 endpoint/memoria/red | CONDICIONAL | no hay fuente víctima — correcto como condicional |
| 13 dinámico | EN CURSO ROTO TECHO | **lab operativo + ejecución validada** (ver DINAMICO-LAB) |
| 14 correlación | PARCIAL | timeline preliminar existe |
| 15–18 detecciones | PARCIAL | reglas recuperadas a detection/; falta validación contra telemetría dinámica REAL ya disponible en la VM |
| 19 framework | PARCIAL | recuperación selectiva hecha |
| 20–21 informe/release | PENDIENTE | — |

## Ventaja clave disponible ahora
La VM `gminst4ll-analysis` tiene los procesos vivos y FakeNet activo: muchas tareas de fases 13/16/17 pueden cerrarse con evidencia real en la próxima sesión (captura fr.txt pendiente en guest, procdump de pulsar para config C2, clipper test).

## Nota de continuidad
Sesión anterior agotada tras construir el laboratorio. Para ejecutar v2 sistemáticamente: continuar en sesión fresca empezando por (1) completar capturas dinámicas pendientes en la VM, (2) fase 02 triage técnico automatizable, (3) cierres formales fases 00/14/15-18.

---

## Actualización sesión 12/15 (continuación dinámica + triage F02/F03)

### Ejecutado y commiteado

**F02/F03 triage técnico y PE profundo** (parcial sustancial):
- 7 ejecutables parseados completos: timestamps, TLS callbacks, overlays, Rich headers, PDBs.
- **`TREZ_cor 4.52.3.exe`: PDB `token_extractor.pdb`** + TLS callback `0x1408f2040` + overlay de
  **861.834.240 bytes (98,4% del archivo)** con 55 firmas PE, 55 gzip, 38 RAR-like internas.
- **`rust_executables/appy.exe` es un loader DISTINTO del Pulsar .NET**: PDB `base64_loader.pdb`,
  TLS callback, nativo — no confundir con `pulsar_appy.exe`.
- Similitud TLSH cuantificada: **kamzat↔WCA diff 15** (casi idénticos — confirma hallazgo pyc);
  resto de la familia PyInstaller 130–177 (parentesco estructural).
- Salidas en `derived/triage/` + `derived/lab/` (carving overlay en curso).

**F13 infraestructura dead-drop reconstruida** (`reports/analysis/DINAMICO-INFRA-DEADDROP.md`):
- FakeNet personalizado sirviendo contenido real de los pastebins/Dropbox/GitHub documentados.
- Vía HTTP validada end-to-end. Bloqueo único identificado: listener TLS de FakeNet 3.5.
- REQUESTS_CA_BUNDLE configurado; CA fakenet en almacén raíz del guest.
- 5 PCAPs en la VM pendientes de extracción (SNIs de intentos del malware).

### Estado vivo del laboratorio

- VM `gminst4ll-analysis` **encendida** con: fakenet custom operativo (HTTP), CA instalada,
  tooling en `C:\tools` (procdump, scripts clipper/persistencia), staging en `C:\stage`,
  volcados `kamzat_full.dmp`/`pulsar_full.dmp` ya en host (`derived/lab/dyn/dumps/`).
- Snapshots: `clean-tooled` (válido), `infected-chain-live` (NO fiable — incompleto).

### Bloqueantes concretos para próxima sesión (en orden)

1. Resolver listener TLS FakeNet (o pivot a mitm host-side en 192.168.56.1).
2. Relanzar cadena completa → observar progresión real, persistencia, clipper.
3. Extraer PCAPs (SNI evidence) — copyfrom necesita sintaxis corregida.
4. Carving overlay TREZ (55 PEs embebidos), blob cifrado postevak, loader base64.
