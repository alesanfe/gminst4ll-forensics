# Validación de detecciones WCA v2026 (2026-12-20)

> Artefactos: 4 reglas sigma nuevas `wcav2026_*` + 1 YARA `clipper_multichain_wallets.yar`,
> derivadas del análisis `WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md`.

## 1. YARA — compilación y true positive

| Test | Resultado |
|---|---|
| Compilación yara-python 4.5.4 (5/5 reglas del repo) | OK |
| Match contra bytecode descomprimido de `max` (clipper stage2) | **MATCH** `GMinst4ll_Clipper_Multichain_Stage2` |
| Match contra `max.exe` PE completo | sin match — **esperado**: el bytecode va zlib-comprimido en el PE (misma lección que F28). La regla es efectiva sobre memoria de proceso, extracciones `_MEI` y bytecode descomprimido — documentado en meta |
| FP contra appy v2026 | sin match — correcto |

## 2. Sigma — schema/backend

Conversión `sigma-cli 4.1.2` a splunk (pipeline `splunk_windows`): **6/6 OK** (las 4
`wcav2026_*` + las 2 `wca_maxpy_*` de la sesión anterior — no se había registrado su
conversión). Nota operativa: el backend splunk exige `-p splunk_windows`; sin pipeline el
CLI aborta con error de uso confuso.

## 3. Validación negativa contra Sysmon F28 (404 process-create, 1458 file-create)

Los artefactos son de la cadena NUEVA, así que se esperaban 0 hits en telemetría de la
cadena antigua:

| Regla | Hits | Evaluación |
|---|---|---|
| `wcav2026_miner_artifacts` | 0 | OK — sin falsos positivos |
| `wcav2026_defender_exclusions` | 0 | OK |
| `wcav2026_powercfg_mining_persistence` | 0 | OK |
| `wcav2026_gpu_profiling_persistence` | 3 | **NO son FP — son true positives de familia** (ver hallazgo) |

### Hallazgo de validación: tradecraft compartido entre versiones

Los 3 hits corresponden a `schtasks /create /tn "Runtime Management Agent"` y sus queries —
la cadena ANTIGUA (F28) ya usaba ese nombre de tarea apuntando a `WinMainTELE.vbs`. La v2026
(PROMOTIO.BAT) reutiliza el mismo nombre apuntando a `Service Runtime Management Agent.exe`:

1. El nombre de tarea es **artefacto de actor consistente entre versiones** — la regla
   retro-detecta la cadena antigua (valida su eficacia real).
2. La regla preexistente `windate32_runtime_management_task.yml` exige `WinMainTELE.vbs` en
   la línea — **no detectaría la variante v2026**; la regla nueva cubre ese hueco (solapamiento
   intencional y documentado en la descripción).
3. Bono de detección observado en telemetría: el propio malware ejecuta `schtasks /query /tn`
   sobre su tarea — patrón create→query repetido aprovechable para hunting de familia.

## 4. Validación positiva contra strings reales de `max.py` v2026

| Selector | String real presente |
|---|---|
| defender_exclusions (Add-MpPreference + VLCManager/wildrig/SystemHostSvc) | OK — la línea completa extraída del bytecode contiene los cuatro |
| powercfg `SUB_VIDEO VIDEOIDLE 0` | OK |
| gpu_detect.json / WinCompUpdate.vbs / WinCompUpdateTask | OK |
| miner names (wildrig/VLCManager/Process Guard Runtime System) | OK |

## 5. Inventario final de detecciones

- Sigma: **21 reglas** en `detection/sigma/` (17 previas + 4 wcav2026).
- YARA: **5 reglas** en `detection/yara/` (4 previas + clipper_multichain_wallets).
- Cobertura de la evolución: staging oculto, payloads, miner, clipper, exclusiones Defender,
  powercfg, perfilado GPU, persistencia renovada — toda la cadena v2026 tiene cobertura de
  detección implementada salvo el tráfico C2 del clipper Telegram (cubierto por IoC de red
  `api.telegram.org/bot8104772997` en CSVs).
