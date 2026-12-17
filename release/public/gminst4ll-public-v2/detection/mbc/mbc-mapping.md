# MBC — Malware Behavior Catalog mapping final

**Alcance:** comportamientos confirmados por reversing estático, decompilado o dinámica de laboratorio. Se indica evidencia y nivel. Las entradas MBC usan nombres/IDs tal como aparecen en capa-rules cuando están disponibles.

| Objetivo/comportamiento MBC | Artefacto | Evidencia | Estado |
|---|---|---|---|
| Credential Access::Credentials from Password Stores::Credentials from Web Browsers `<password-redacted>]` | TREZ | PDB `token_extractor`, rutas Chromium/Discord, DPAPI, mutex `ChromiumBrowserM` | implementado/observado parcial |
| Collection::Clipboard Data `[T1115]` | Pulsar | monitoreo portapapeles + clipper; protobuf `SetUserClipboardStatus` | observado dinámicamente |
| Collection::Keylogging `[F0002]` | Pulsar | módulo keylogger y consulta `GetKeyloggerLogsDirectory` | implementado; consulta remota observada, captura real no probada |
| Collection::Screen Capture `[E1113]` | Pulsar | namespaces/comandos HVNC/desktop | implementado, no ejercitado |
| Collection::Video Capture `[T1125]` | Pulsar | módulo webcam en ensamblado | implementado, no ejercitado |
| Collection::Audio Capture `[T1123]` | Pulsar | módulo microphone/audio en ensamblado | implementado, no ejercitado |
| Discovery::System Information Discovery `[E1082]` | Pulsar/TREZ | `GetSystemInfo` ejecutado por C2; scan AV/tasklist TREZ | observado dinámicamente |
| Defense Evasion::Virtualization/Sandbox Evasion `[T1497]` | Pulsar | checks de VM/debugger/analysis tools en decompilado | implementado; no bloqueó VM VirtualBox |
| Anti-Behavioral Analysis::Debugger Detection `[B0001]` | Pulsar | `Debugger.IsAttached`, WMI `Win32_ComputerSystem`, análisis tools | implementado |
| Defense Evasion::Obfuscated Files or Information `[E1027]` | postevak/Pulsar/TREZ | XOR+zlib+base64+marshal; AES-GCM config Pulsar; padding TREZ | confirmado |
| Defense Evasion::Obfuscated Files or Information::Dynamic API Resolution `[T1027.007]` | appy | capa confirma runtime-linking masivo | confirmado CAPA |
| Defense Evasion::Hide Artifacts::Hidden Window `[T1564.003]` | postevak/kamzat/SystemSP | ejecución PowerShell/wscript/cmd con ventana oculta | implementado/observado |
| Defense Evasion::Hide Artifacts `[T1564]` | kamzat/WCA/postevak | directorio aleatorio oculto, nombres legítimos, atributos hidden | implementado |
| Defense Evasion::Impair Defenses `[T1562]` | SystemSP/WCA-Host | exclusiones Defender, `EnableLUA=0`, borrado AV, kill monitors | intención confirmada; efectos dañinos no aplicados por neutralización |
| Defense Evasion::Impair Defenses::Disable or Modify Tools `[T1562.001]` | SystemSP/WCA-Host | scripts Defender/AV y procesos de monitorización | intención confirmada |
| Defense Evasion::Impair Defenses::Safe Mode Boot `[T1562.009]` | SystemSP batch | configuración `safeboot minimal network`, flujo en modo seguro | implementado estático; no ejecutado real |
| Defense Evasion::Modify Registry `[T1112]` | SystemSP/WCA-Host | UserInit, EnableLUA, DNS, exclusiones | intención confirmada; no aplicado real por neutralización |
| Persistence::Boot or Logon Autostart Execution::Winlogon Helper DLL `[T1547.004]` | SystemSP | `UserInit` concatenado en Winlogon | implementado estático; no aplicado real |
| Persistence::Registry Run Keys / Startup Folder `[F0012]` | Pulsar/WCA/SystemSP | `TaskServiceUpdate`, RunOnceEx, tareas programadas | implementado/parcialmente observado |
| Execution::Command and Scripting Interpreter `[E1059]` | SystemSP/WCA/postevak | cmd, batch, VBS, PowerShell | observado dinámicamente en laboratorio |
| Command and Control::Ingress Tool Transfer `[T1105]` | TREZ/kamzat/postevak/SystemSP | Dropbox/GitHub raw y transferencia de RAR/ZIP/exe | observado en laboratorio simulado |
| Command and Control::Encrypted Channel | Pulsar/TREZ | TLS pin/self-signed en Pulsar; HTTPS dead-drops/Telegram | implementado/observado |
| Impact::Service Stop `[T1489]` | SystemSP | borrado/parada de servicios AV en scripts | implementado estático; no ejecutado real |
| Impact::System Shutdown/Reboot `[T1529]` | SystemSP batch | reinicio programado hacia safeboot | observado en ejecución neutralizada controlada; intención dañina estática |
| Impact::Data Destruction / anti-recovery | SystemSP/WCA-Host | WinRE deshabilitado, Windows Update sabotaje, limpieza Temp/Prefetch | intención confirmada; no aplicado real |
| Exfiltration::Exfiltration Over Web Service | TREZ | multipart Telegram implementado, canales Reddit/Pastebin/Dropbox | implementado; exfiltración real no observada |
| Exfiltration::Exfiltration Over C2 Channel | Pulsar | protobuf-net framing y C2 emulado | observado para comandos/telemetría |

## Comportamientos no confirmados

- Destrucción de datos masiva, ransomware o wipers: no observado.
- Inyección de proceso avanzada: no necesaria para explicar la cadena; `appy.exe` materializa/ejecuta su payload, pero no se ha demostrado inyección en proceso externo como comportamiento principal.
- Captura real de keylogger/webcam/audio: módulos implementados, comandos no ejercitados.
- Evasión VM efectiva: implementada pero no impidió ejecución en VirtualBox.

## Nota de uso

MBC es una taxonomía de comportamientos, no una prueba de autoría. Las técnicas marcadas como “intención confirmada” están en código/scripts, pero sus efectos destructivos no se observaron porque la validación final usó variantes neutralizadas para no dañar la VM.
