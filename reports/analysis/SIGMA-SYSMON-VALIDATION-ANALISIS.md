# Validación Sigma contra telemetría Sysmon — análisis y correcciones

Fecha: 2026-12-16  
Estado: validación offline contra la telemetría disponible; no es medición de falsos positivos en producción

## Resumen ejecutivo

Se construyó un validador offline reproducible, `scripts/detection/validate_sigma_sysmon.py`, y se contrastaron las 12 reglas Sigma del repositorio contra **37.631 eventos Sysmon** disponibles en tres fuentes locales:

| Entrada | Eventos | SHA256 |
|---|---:|---|
| `derived/lab/dyn/seedexp-20261215/sysmon-relevant.jsonl` | 232 | `fb93d509094f7465512d488965d5cfc6dd2194517145cda0613f6d0a97b50524` |
| `derived/lab/dyn/systemsp-evidence/sysmon-first-1-3-11-12-13-22.xml` | 9.814 | `0eb71b49d16164f542103e061c130e9666df9e7ea447496c9b38d6b02c3dfe3d` |
| `derived/lab/dyn/systemsp-v2-evidence/sysmon-v2-1-3-11-12-13-22.xml` | 27.585 | `f13467675ba058a16155fed80e7f4e8eff7e29bce3aa55f88637e557202c823b` |

Resultado neto:

- **2 reglas quedan validadas con verdaderos positivos** en la telemetría disponible:
  - `trez_execution_marker.yml`: 2 coincidencias.
  - `trez_av_scan_tasklist.yml`: 4 coincidencias tras corregir un falso negativo real.
- **1 regla original fue corregida por falso positivo de diseño**:
  - `systemsp_directory_creation.yml` coincidía con artefactos copiados por el analista a `C:\tools\systemsp-v2-evidence`, no con creación malware bajo `C:\ProgramData\SystemSP`.
- Las demás reglas no tuvieron coincidencias porque la telemetría disponible no cubre sus campañas o porque la creación original quedó fuera de la ventana Sysmon; **no deben interpretarse como refutadas**.

La salida machine-readable está en `reports/analysis/sigma-sysmon-validation.json` y la matriz generada en `reports/analysis/SIGMA-SYSMON-VALIDATION.md`.

## Corrección 1 — falso negativo de `trez_av_scan_tasklist`

### Hallazgo

La telemetría contiene inequívocamente la secuencia de discovery de TREZ:

```text
C:\tools\TREZ_cor*.exe
  → cmd.exe /C "tasklist /FO CSV /NH"
      → tasklist.exe  tasklist  /FO CSV /NH
```

Ejemplos validados:

- `sysmon-relevant.jsonl` records `16312` y `16360`.
- `sysmon-first-1-3-11-12-13-22.xml` records `312947` y `313005`.

Sin embargo la regla original no coincidía. Tenía dos problemas:

1. Exigía `Image: C:\Windows\System32\tasklist.exe`, por lo que ignoraba el wrapper `cmd.exe` que también es evidencia útil.
2. Excluía `ParentImage` terminado en `cmd.exe`/`powershell.exe`. Ese filtro eliminaba exactamente la cadena usada por TREZ, porque el `tasklist.exe` hijo tiene como padre a `cmd.exe`.

### Corrección aplicada

La regla ahora tiene dos selecciones:

- `selection_tasklist`: proceso `tasklist.exe` con `/FO CSV` y `/NH`.
- `selection_cmd_wrapper`: `cmd.exe` cuyo comando contiene `tasklist`, `/FO CSV` y `/NH`.
- Condición: `selection_tasklist or selection_cmd_wrapper`.

El filtro de shell fue eliminado deliberadamente. El falso positivo esperado es inventario administrativo legítimo; filtrar shells no es aceptable aquí porque reproduce el mismo patrón del implante.

### Validación posterior

`trez_av_scan_tasklist.yml` produce **4 coincidencias**: wrapper e hijo en cada una de las dos campañas TREZ disponibles. Estado: **validada**.

## Corrección 2 — falso positivo de `systemsp_directory_creation`

### Hallazgo

La regla original usaba:

```yaml
TargetFilename|contains: 'SystemSP'
```

En la exportación `systemsp-v2` generó **9 coincidencias**, pero los ejemplos eran eventos como:

```text
Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
TargetFilename=C:\tools\systemsp-v2-evidence
TargetFilename=C:\tools\systemsp-v2-evidence\SystemSP-neutralized.log
```

Es decir, el analista copiando evidencia, no la cadena malware creando artefactos. La regla era demasiado amplia y además su título decía “directory creation” aunque Sysmon EID 11 está siendo usado como creación de archivo/artefacto.

### Corrección aplicada

La regla quedó restringida a:

```yaml
TargetFilename|startswith: 'C:\ProgramData\SystemSP\'
```

y se renombró como `SystemSP Artifact Creation` para reflejar mejor lo que detecta.

### Validación posterior

La regla corregida produce **0 coincidencias** en la telemetría disponible. Esto es mejor que la validación aparente anterior: elimina el falso positivo documental. No significa que el comportamiento no exista; los artefactos `TXT1`, `TXT2`, `max.vbs`, `babuchen.bat` y `WinStatChecking.bat` existen como evidencia recuperada, pero su creación original no aparece en la ventana Sysmon exportada, probablemente por la laguna/reinicio de telemetría ya documentada.

Estado: **precisión mejorada; no validada positivamente por ausencia del evento original**.

## Reglas validadas positivamente

| Regla | Coincidencias | Interpretación |
|---|---:|---|
| `trez_execution_marker.yml` | 2 | creación real de `%TEMP%\seksys7netsy` por `C:\tools\TREZ_cor*.exe` |
| `trez_av_scan_tasklist.yml` | 4 | wrapper `cmd.exe` y proceso hijo `tasklist.exe` en dos campañas TREZ |

## Reglas sin coincidencias y causa correcta de interpretación

| Regla | Interpretación |
|---|---|
| `postevak_runtimebroker_temp_execution.yml` | no hay EVTX de la ejecución postevak/kamzat con `%TEMP%\RuntimeBroker.exe`; los muchos `RuntimeBroker.exe` presentes son legítimos bajo `C:\Windows\System32` y no cumplen la selección |
| `pulsar_patchupdate411_flag.yml` | no hay exportación Sysmon de la campaña Pulsar que contenga ese artefacto |
| `pulsar_process_guard_observer.yml` | no hay exportación Sysmon de la ejecución del loader Pulsar con ese binario |
| `suspicious_wscript_execution.yml` | la cadena SystemSP se ejecutó neutralizada y/o fuera de la ventana capturada; no hay proceso `wscript.exe` con `max.vbs` en los eventos disponibles |
| `systemsp_marker_or_archive.yml` | los artefactos existen, pero su creación original en `C:\ProgramData` no fue capturada; las menciones en comandos PowerShell del analista no son coincidencias `TargetFilename` válidas |
| `systemsp_safeboot_modification.yml` | no hay `bcdedit safeboot minimal` capturado; el payload final era neutralizado y la ventana tiene laguna de reinicio |
| `wcahost_microsoftedge_task_cleanup.yml` | no hay EVTX de la campaña WCA-Host |
| `wcahost_monitor_process_kill.yml` | no hay EVTX de la campaña WCA-Host |
| `winlogon_userinit_modification.yml` | no hay modificación `UserInit` capturada; el payload destructivo final fue neutralizado |

## Validación de schema/backend

Tras las correcciones:

- las 12 reglas parsean correctamente como YAML;
- `sigma convert -t splunk -p splunk_windows detection/sigma --skip-unsupported` termina con código 0;
- el validador offline no reporta errores de condición/modificadores para las 12 reglas.

## Limitaciones

1. El validador implementa el subconjunto Sigma usado por este repositorio (`exact`, `contains`, `startswith`, `endswith`, `contains|all` y condiciones booleanas simples). No sustituye a pySigma ni a un SIEM.
2. La validación usa las fuentes Sysmon disponibles, incluida una JSONL ya filtrada por relevancia para `seedexp` y exports XML filtrados por event IDs. No constituye replay completo de todos los EVTX byte a byte.
3. No hay corpus independiente de falsos positivos ni telemetría de producción; las tasas TPR/FPR operativas siguen sin medir.
4. La evidencia del laboratorio está contaminada por acciones del analista. Esta validación precisamente detectó uno de esos falsos positivos y lo corrigió.

## Impacto en backlog

- `P2-028` queda sustantivamente avanzado: las reglas Sigma existentes fueron revisadas contra campos y comportamiento real; dos defectos concretos fueron corregidos.
- `P2-029` queda parcialmente cerrado: existe validación documentada contra 37.631 eventos disponibles, pero no contra producción ni contra todas las campañas ausentes.
- `F19-014` queda reforzado en la parte Sigma: schema YAML, conversión backend Splunk y evaluación offline reproducible.

## Reproducibilidad

Comando usado:

```bash
python scripts/detection/validate_sigma_sysmon.py \
  --out-json reports/analysis/sigma-sysmon-validation.json \
  --out-md reports/analysis/SIGMA-SYSMON-VALIDATION.md \
  derived/lab/dyn/seedexp-20261215/sysmon-relevant.jsonl \
  derived/lab/dyn/systemsp-evidence/sysmon-first-1-3-11-12-13-22.xml \
  derived/lab/dyn/systemsp-v2-evidence/sysmon-v2-1-3-11-12-13-22.xml
```

Hash del validador en esta ejecución: `e4a657ea3a55182551a90436f14c0b7f2d007a96077d5820c7e62c82189a71bf`  
Hash del JSON de resultados: `c50949006669e536d70618a0dc26041102a77d293de8e127ce6e64065e9186de`
