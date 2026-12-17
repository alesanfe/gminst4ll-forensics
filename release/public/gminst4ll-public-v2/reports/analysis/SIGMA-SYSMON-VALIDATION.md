# Validación offline Sigma-Sysmon

## Entradas

- `derived\lab\dyn\seedexp-20261215\sysmon-relevant.jsonl`: 232 eventos
- `derived\lab\dyn\systemsp-evidence\sysmon-first-1-3-11-12-13-22.xml`: 9814 eventos
- `derived\lab\dyn\systemsp-v2-evidence\sysmon-v2-1-3-11-12-13-22.xml`: 27585 eventos

## Matriz de reglas

| Regla | Coincidencias | Estado |
|---|---:|---|
| `postevak_runtimebroker_temp_execution.yml` — GMinst4ll Postevak - RuntimeBroker Masquerade in Temp | 0 | sin coincidencias |
| `pulsar_patchupdate411_flag.yml` — GMinst4ll Pulsar Loader - Patchupdate Execution Marker | 0 | sin coincidencias |
| `pulsar_process_guard_observer.yml` — GMinst4ll Pulsar Loader - Process Guard Runtime Observer Execution | 0 | sin coincidencias |
| `suspicious_wscript_execution.yml` — GMinst4ll Stealer - Suspicious WScript Execution | 0 | sin coincidencias |
| `systemsp_directory_creation.yml` — GMinst4ll Stealer - SystemSP Artifact Creation | 0 | sin coincidencias |
| `systemsp_marker_or_archive.yml` — GMinst4ll SystemSP - Marker or Archive Staging | 0 | sin coincidencias |
| `systemsp_safeboot_modification.yml` — GMinst4ll SystemSP - Safeboot Persistence Modification | 0 | sin coincidencias |
| `trez_av_scan_tasklist.yml` — GMinst4ll TREZ - AV Scan Through Tasklist | 4 | validada |
| `trez_execution_marker.yml` — GMinst4ll TREZ - Seksys Execution Marker | 2 | validada |
| `wcahost_microsoftedge_task_cleanup.yml` — GMinst4ll WCA-Host - MicrosoftEdge Scheduled Task Cleanup | 0 | sin coincidencias |
| `wcahost_monitor_process_kill.yml` — GMinst4ll WCA-Host - Monitoring Process Termination | 0 | sin coincidencias |
| `winlogon_userinit_modification.yml` — GMinst4ll Stealer - Winlogon UserInit Modification | 0 | sin coincidencias |

## Ejemplos

### postevak_runtimebroker_temp_execution.yml
- Sin coincidencias en las entradas procesadas.

### pulsar_patchupdate411_flag.yml
- Sin coincidencias en las entradas procesadas.

### pulsar_process_guard_observer.yml
- Sin coincidencias en las entradas procesadas.

### suspicious_wscript_execution.yml
- Sin coincidencias en las entradas procesadas.

### systemsp_directory_creation.yml
- Sin coincidencias en las entradas procesadas.

### systemsp_marker_or_archive.yml
- Sin coincidencias en las entradas procesadas.

### systemsp_safeboot_modification.yml
- Sin coincidencias en las entradas procesadas.

### trez_av_scan_tasklist.yml
- `derived\lab\dyn\seedexp-20261215\sysmon-relevant.jsonl` record `16312` EID `1` `2026-12-15 15:56:48.110203+00:00`: UtcTime=2026-12-15 15:56:48.100; Image=C:\Windows\System32\cmd.exe; CommandLine="cmd" /C "tasklist /FO CSV /NH"; ParentImage=C:\tools\TREZ_cor_systemsp_safe.exe
- `derived\lab\dyn\seedexp-20261215\sysmon-relevant.jsonl` record `16360` EID `1` `2026-12-15 15:56:48.180700+00:00`: UtcTime=2026-12-15 15:56:48.172; Image=C:\Windows\System32\tasklist.exe; CommandLine=tasklist  /FO CSV /NH; ParentImage=C:\Windows\System32\cmd.exe
- `derived\lab\dyn\systemsp-evidence\sysmon-first-1-3-11-12-13-22.xml` record `312947` EID `1` `2026-12-15T11:22:41.9189610Z`: UtcTime=2026-12-15 11:22:41.911; Image=C:\Windows\System32\cmd.exe; CommandLine="cmd" /C "tasklist /FO CSV /NH"; ParentImage=C:\tools\TREZ_cor.exe
- `derived\lab\dyn\systemsp-evidence\sysmon-first-1-3-11-12-13-22.xml` record `313005` EID `1` `2026-12-15T11:22:41.9822990Z`: UtcTime=2026-12-15 11:22:41.975; Image=C:\Windows\System32\tasklist.exe; CommandLine=tasklist  /FO CSV /NH; ParentImage=C:\Windows\System32\cmd.exe

### trez_execution_marker.yml
- `derived\lab\dyn\seedexp-20261215\sysmon-relevant.jsonl` record `16134` EID `11` `2026-12-15 15:56:47.895882+00:00`: UtcTime=2026-12-15 15:56:47.882; Image=C:\tools\TREZ_cor_systemsp_safe.exe; TargetFilename=C:\Users\<usuario>\AppData\Local\Temp\seksys7netsy
- `derived\lab\dyn\systemsp-evidence\sysmon-first-1-3-11-12-13-22.xml` record `312728` EID `11` `2026-12-15T11:22:41.8019836Z`: UtcTime=2026-12-15 11:22:41.798; Image=C:\tools\TREZ_cor.exe; TargetFilename=C:\Users\<usuario>\AppData\Local\Temp\seksys7netsy

### wcahost_microsoftedge_task_cleanup.yml
- Sin coincidencias en las entradas procesadas.

### wcahost_monitor_process_kill.yml
- Sin coincidencias en las entradas procesadas.

### winlogon_userinit_modification.yml
- Sin coincidencias en las entradas procesadas.
