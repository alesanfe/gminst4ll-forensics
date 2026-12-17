# F02/F03 — Triage técnico consolidado del corpus

**Fecha:** 2026-12-15/16. **Método:** análisis estático read-only sobre `derived/triage/samples/`; ninguna muestra se ejecutó para esta fase. Artefactos máquina-legibles: `derived/triage/out/artifact-cards.{json,csv}`, `ssdeep.csv`, `tlsh_matrix.json`, `capa/*.capa.json`.

## Corrección overlay 2026-12-15

Revisión de carving completa 2026-12-15: 13.401 ocurrencias crudas MZ pero **0 PE válidos**, 47 ocurrencias gzip pero **0 streams válidos**, 0 RAR/ZIP/7z/PNG/SQLite, 1 `%PDF` seguido de ruido. Entropía aproximada 8,0 en 822/822 MiB y sin cabecera/footer. La interpretación correcta es padding aleatorio de inflado/anti-scanning; no un contenedor recuperable por carving. Detalle: `reports/analysis/TREZ-OVERLAY-CARVING.md`.

## 1. Inventario y hashes

| Artefacto | Tamaño | SHA-256 | Rol/procedencia |
|---|---:|---|---|
| `GMinst4ll 2.03.rar` | 884.475.081 | `d70c31b02f88ad239507c47c9fbde3353b5b93b6892e48bf5ba25322aa667e77` | contenedor señuelo inicial |
| `TREZ_cor 4.52.3.exe` | 875.765.248 | `a75def5353a7d9cb08949f144bebcdb894650ff75c941d9713eb40433c9d580a` | dropper/stealer Rust extraído del contenedor |
| `SystemSP.rar` | 4.014 | `a50e078598a08faa5ec554c36e58cf201f167e5f272b39f5107fffc6c44369f8` | segunda etapa Dropbox, password `<password-redacted>` |
| `rodendron.vbs` | 1.873 | `493b1137f016c03f7d0037fa5e190a01aca7dcd05074d36518499b98f706bed4` | componente SystemSP extraído |
| `kamzat.exe` | 12.429.713 | `4c6284337a4065cb397d02a8a67c460d0f1eee56f6a5af79534521606c695840` | downloader PyInstaller |
| `Windows_Compatibility_Agent.exe` | 12.368.273 | `2a867741dd5193e34df41a1af1f9d85e3f7d26287d4810b03b261e9b012c990a` | copia/reempaquetado del downloader kamzat |
| `Windows_Compatibility_Agent_Host.exe` | 8.455.126 | `3e686426821ad5f84300717bc3eeaa11810a2e23d9dfef2ea95758a692938bef` | mantenimiento/limpieza PyInstaller |
| `postevak.exe` | 7.936.431 | `ea9ca99f7fd90071074649b1de5a004362f4aa3265809a26b48fa3b1017c90e2` | dropper multicapa/reinstalador kamzat |
| `appy.exe` | 719.360 | `e5c606aebddf2f6f52d66c1667cd1790ca89e7d49ce206422a8d2375c3d7d176` | loader nativo de Pulsar (`base64_loader.pdb`) |
| `beket.rar` | 1.666.942 | `90a4e3651ce2fd6f7f3808c2c511d1f0c078932e44bea97ee4a32f2e04aecdd6` | contenedor origen Pulsar/appy |

Nota de identidad: `kamzat.exe` y `Windows_Compatibility_Agent.exe` no son el mismo PE byte a byte, pero contienen el mismo `max.pyc` byte a byte y presentan similitud ssdeep 99/100.

## 2. Similitud fuzzy TLSH/ssdeep

TLSH relevante (`derived/triage/out/tlsh_matrix.json`):

| Par | TLSH diff | Interpretación |
|---|---:|---|
| `kamzat.exe` ↔ `Windows_Compatibility_Agent.exe` | 15 | prácticamente mismo build/lógica PyInstaller |
| `postevak.exe` ↔ `Windows_Compatibility_Agent_Host.exe` | 130 | misma familia de empaquetado PyInstaller, no mismo payload |
| `kamzat.exe` ↔ `postevak.exe` | 145 | empaquetado común, payload distinto |
| `kamzat.exe` ↔ `WCA-Host.exe` | 175 | relación de builder/framework, no identidad |
| `GMinst4ll 2.03.rar` ↔ `TREZ_cor` | 262 | relación contenedor/contenido, no similitud directa útil |

ssdeep calculado con ssdeep 2.14.1 en contenedor. Resultados completos en `derived/triage/out/ssdeep.csv`; la única coincidencia de directorio significativa fue:

```text
kamzat.exe matches Windows_Compatibility_Agent.exe (99)
```

Esto valida independientemente la conclusión PyInstaller: mismo downloader/lógica principal con envoltura o recursos no idénticos.

## 3. PE profundo, mitigaciones y Authenticode

| Ejecutable | Arq. | Timestamp PE | Mitigaciones `DllCharacteristics` | GuardFlags / LoadConfig | Authenticode | PDB/TLS |
|---|---|---|---|---|---|---|
| `TREZ_cor` | x64 | 2026-06-11 04:48:32 | HIGH_ENTROPY_VA, DYNAMIC_BASE, NX, TS-aware | `0x100` | **no firmado** | `token_extractor.pdb`; 1 TLS callback |
| `appy.exe` | x64 | 2026-05-13 15:54:14 | HIGH_ENTROPY_VA, DYNAMIC_BASE, NX, TS-aware | `0x100` | **no firmado** | `base64_loader.pdb`; 1 TLS callback |
| `kamzat.exe` | x64 | 2025-10-17 14:41:58 | HIGH_ENTROPY_VA, DYNAMIC_BASE, NX, CFG, TS-aware | `0x10017500` | **no firmado** | sin PDB; sin TLS |
| `Windows_Compatibility_Agent.exe` | x64 | 2025-10-17 14:41:58 | idénticas a kamzat | `0x10017500` | **no firmado** | sin PDB; sin TLS |
| `Windows_Compatibility_Agent_Host.exe` | x64 | 2026-04-25 10:30:43 | idénticas a kamzat | `0x10017500` | **no firmado** | sin PDB; sin TLS |
| `postevak.exe` | x64 | 2025-07-17 09:43:39 | idénticas a kamzat | `0x10017500` | **no firmado** | sin PDB; sin TLS |

Observaciones:

- Ningún ejecutable tiene certificado Authenticode incrustado (`IMAGE_DIRECTORY_ENTRY_SECURITY` vacío). Esto no prueba ausencia de firma en alguna copia original descargada, pero sí en todas las copias preservadas del corpus.
- Los cuatro PyInstaller comparten perfil de mitigaciones y `GuardFlags`; es coherente con el mismo builder/toolchain PyInstaller.
- `appy.exe` no tiene CLR header en el PE nativo. La designación «.NET» de informes antiguos debe leerse con precisión: **el binario preservado es un loader nativo** que materializa el ensamblado Pulsar .NET; el decompilado IL procede del payload materializado/variante extraída, no del CLR header directo de este PE.
- `TREZ_cor` y `appy.exe` comparten perfil simple de binario nativo x64 con CRT Visual C++ y un TLS callback; ambos conservan nombres PDB reveladores.

## 4. Entropía y estructura de secciones

- `TREZ_cor`: secciones convencionales de entropía moderada, pero overlay de ~822 MiB con entropía casi perfecta. Ese overlay no es payload carvable; es padding aleatorio/anti-scanning.
- `appy.exe`: `.rdata` 7,003 bits/byte aproximadamente, compatible con datos embebidos codificados/empaquetados; coherente con loader `base64_loader`.
- PyInstaller (`kamzat`, `WCA`, `WCA-H`): `.rsrc` relativamente alta (5,1–7,5) por el archivo PYZ/overlay de PyInstaller; no indica cifrado por sí sola.
- `postevak`: `.rsrc` baja (2,146) y payload principal en `osy9i65b.pyc`; la ofuscación real está en las capas XOR/zlib/base64/marshal resueltas en `PYINSTALLER-PAYLOADS.md`.

## 5. ADS, Zone.Identifier y MOTW

No se pudo leer `Zone.Identifier` en ninguna copia preservada bajo `malware_samples/` ni `derived/triage/samples/`. Interpretación correcta:

- **no confirmado**, no «ausente» en origen;
- las copias de trabajo probablemente perdieron ADS al extraerse/copiarse;
- por tanto MOTW queda como limitación permanente salvo que aparezca una fuente original con ADS intacto.

## 6. CAPA y validación manual de capacidades

Se preparó una imagen reproducible `gminst-capa:7.4.0` con `flare-capa==7.4.0`, reglas `capa-rules` tag `v7.4.0` y firmas FLIRT de `capa` tag `v7.4.0`. Las salidas máquina-legibles se depositan en `derived/triage/out/capa/`. CAPA se aplicó a los ejecutables pequeños/PyInstaller; no se considera útil ejecutar CAPA contra el padding de 836 MiB de `TREZ_cor` como medida de capacidad principal, porque la mayor parte del archivo es ruido y el reversing dirigido Rust es más preciso.

Validación manual consolidada:

| Artefacto | Capacidades validadas manualmente |
|---|---|
| `TREZ_cor` | scan AV por `tasklist`; robo/lectura de secretos de navegadores/Discord; dead-drops Reddit/Pastebin; exfiltración Telegram implementada; descarga Dropbox SystemSP; marcador anti-reinfección `seksys7netsy`; diálogo falso `System Exception` |
| `kamzat`/`WCA` | descarga Dropbox `start.zip` password `<password-redacted>`; descarga GitHub `appy.exe`; directorio oculto aleatorio; flag `patchupdate411.flag`; ejecución de `Process Guard Runtime Observer.exe` y `appy.exe` |
| `postevak` | autoelevación UAC; desactivación verificación TLS Python; exclusiones Defender; descarga `kamzat.exe` como `%TEMP%\RuntimeBroker.exe`; ejecución oculta; autoborrado |
| `WCA-Host` | autoelevación; reinstalación del downloader; terminación de monitores/procesos; borrado tareas MicrosoftEdge*; DNS forzado 8.8.8.8/winsock reset; limpieza TEMP/Prefetch/flag anti-forense |
| `appy.exe`/Pulsar | loader nativo que materializa Pulsar; Pulsar incorpora keylogger, clipboard/clipper, HVNC/remote desktop/shell, webcam/audio, gestión de ficheros/registro/procesos y anti-análisis; clipper BTC validado dinámicamente |
| SystemSP scripts | extracción RAR password `<password-redacted>`; persistencia UserInit/RunOnceEx; sabotaje Defender/AV/Windows Update/WinRE; hosts/DNS; safeboot/reinicio; descarga/ejecución posterior según scripts |

## 7. Fichas normalizadas por artefacto

### 7.1 `GMinst4ll 2.03.rar`
Contenedor RAR distribuido como supuesto minero/instalador. Tamaño anómalo (844 MiB) inflado por el propio TREZ embebido. Rol: vector inicial. IoC duradero: hash.

### 7.2 `TREZ_cor 4.52.3.exe`
Binario Rust x64 enorme por padding aleatorio. PDB `token_extractor.pdb`. Robo de tokens/credenciales y staging SystemSP mediante dead-drops. Overlay no carvable. No firmado. Rol: dropper/stealer principal.

### 7.3 `SystemSP.rar`
RAR5 pequeño protegido por `<password-redacted>`. Contiene `max.vbs`, `babuchen.bat`, `rodendron.vbs`, `WinStatChecking.bat`. Rol: segunda etapa de persistencia/sabotaje/descarga.

### 7.4 `kamzat.exe` / `Windows_Compatibility_Agent.exe`
PyInstaller x64. Mismo `max.pyc`; ssdeep 99; TLSH diff 15. Descargador redundante de `start.zip`/`appy.exe`. Rol: loader intermedio.

### 7.5 `Windows_Compatibility_Agent_Host.exe`
PyInstaller x64. Mantenimiento/limpieza y reinstalación del downloader. Comentarios internos eslovacos. Rol: persistence-helper/anti-forense.

### 7.6 `postevak.exe`
PyInstaller x64. Stub cifrado multicapa ya resuelto; finalmente reinstala kamzat como RuntimeBroker y se autoborra. Rol: dropper/reinstaller.

### 7.7 `appy.exe` / `beket.rar`
`beket.rar` es contenedor de procedencia. `appy.exe` es loader nativo x64 con PDB `base64_loader.pdb`; materializa Pulsar RAT .NET. Rol: payload RAT/clipper/keylogger.

### 7.8 `rodendron.vbs`
Componente script de SystemSP. En el laboratorio se recuperó una variante neutralizada; la versión original está asociada a descarga/persistencia de «Windows Compatibility Agent».

## 8. Grafo de procedencia

```mermaid
graph TD
  A[GMinst4ll 2.03.rar] --> B[TREZ_cor 4.52.3.exe]
  B -->|Reddit/Pastebin/Dropbox| C[SystemSP.rar]
  C --> D[max.vbs]
  C --> E[babuchen.bat]
  C --> F[rodendron.vbs]
  C --> G[WinStatChecking.bat]
  F --> H[Windows Compatibility Agent.exe]
  B -->|GitHub/redundancia| H
  H -->|mismo max.pyc| I[kamzat.exe]
  H -->|Dropbox| J[start.zip]
  H -->|GitHub| K[appy.exe]
  L[postevak.exe] -->|reinstala como RuntimeBroker.exe| I
  M[beket.rar] --> K
  K --> N[Pulsar RAT .NET materializado]
  H --> O[WCA-Host maintenance/cleanup]
```

## 9. Limitaciones

1. No hay ADS/MOTW preservado.
2. `start.zip` original no está disponible; solo se conoce por código/telemetría y sustitutos de laboratorio.
3. CAPA es complementaria: en PyInstaller tiende a caracterizar el loader/empaquetador; la validación de payload real procede de bytecode/decompilado/reversing dirigido.
4. Los timestamps PE son indicios manipulables, no pruebas de fecha real.
5. El análisis no incluye endpoint víctima real; todo lo dinámico procede del laboratorio autorizado.

## 10. Resultados CAPA observados

CAPA 7.4.0 completó correctamente tras alinear reglas `v7.4.0` y firmas FLIRT. Salidas: `derived/triage/out/capa/*.capa.json`.

| Muestra | Reglas CAPA | Señales destacadas |
|---|---:|---|
| `appy.exe` | 23 | `compiled with rust`, Base64, XOR, RC4 PRGA, parseo PE, runtime-linking masivo, mutex, ficheros/directorios/procesos |
| `kamzat.exe` | 33 | runtime-linking, XOR, zlib, parseo PE, procesos/ficheros, anti-VM strings Qemu/Xen, analysis-tools strings |
| `Windows_Compatibility_Agent.exe` | 33 | prácticamente idéntico a kamzat, coherente con mismo builder/payload |
| `postevak.exe` | 32 | mismas señales PyInstaller/zlib/XOR/anti-VM strings Qemu/Xen |
| `WCA-Host.exe` | 31 | mismas señales de loader PyInstaller; menos reglas que downloader |

Interpretación:

- En PyInstaller, CAPA caracteriza principalmente el bootstrap/entorno incrustado. Las cadenas anti-VM Qemu/Xen y zlib no demuestran por sí solas que el payload Python implemente anti-VM o compresión maliciosa; son también dependencias de runtime. La atribución de capacidades concretas se basa en el bytecode/decompilado validado manualmente.
- En `appy.exe`, CAPA aporta evidencia independiente de loader Rust/nativo, resolución dinámica extensa, codificación Base64/XOR/RC4 y parseo de PE. Esto es coherente con `base64_loader.pdb` y con materialización de payload en memoria.
- No se afirma que CAPA sustituya al reversing; se usa como validación ortogonal y para detectar capacidades genéricas.
