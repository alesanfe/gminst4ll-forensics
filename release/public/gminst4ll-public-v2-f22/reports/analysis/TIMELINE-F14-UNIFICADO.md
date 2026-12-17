# F14 — Timeline unificado y correlación de evidencia

**Fecha de cierre:** 2026-12-16. Todas las horas dinámicas son UTC salvo indicación. Los timestamps PE/RAR/PDF son indicios manipulables; no equivalen a fechas reales de operación.

## 1. Cronología de construcción/distribución

| Fecha UTC | Evento | Fuente | Certeza |
|---|---|---|---|
| 2025-07-17 09:43 | Timestamp PE `postevak.exe` | PE | indicio |
| 2025-10-17 14:41 | Timestamp PE `kamzat`/`Windows_Compatibility_Agent` | PE | indicio |
| 2026-03-13 22:16 | PDF señuelo creado en Canva | metadatos PDF | indicio |
| 2026-04-25 10:30 | Timestamp PE `WCA-Host` | PE | indicio |
| 2026-05-13 15:54 | Timestamp PE loader `appy.exe` | PE | indicio |
| 2026-06-11 04:48:32 | Timestamp PE `TREZ_cor` | PE | indicio |
| 2026-06-11 04:50:18 | Empaquetado RAR interno minutos después | mtime RAR | indicio |
| 2026-06-11/12 | Distribución YouTube/MediaFire y pastes/bot activos | OSINT archivado | confirmado observado |
| posterior | GitHub retirado/privado y señuelo YouTube reciclado | OSINT archivado | confirmado observado |

## 2. Cronología dinámica de laboratorio (15/12/2026)

| Hora UTC | Evento | Evidencia | Certeza |
|---|---|---|---|
| 07:28–07:38 | DNS/TLS simulado hacia `pastebin.com` y `www.dropbox.com` | EV-DYN-PCAP-20261215-01 | observado dinámicamente; atribución por correlación |
| 07:48–08:50 | DNS/TLS simulado hacia `www.dropbox.com`; a las 08:48 también `github.com` | EV-DYN-PCAP-20261215-02 | observado dinámicamente; atribución por correlación |
| ventana Pulsar | `appy.exe` resuelve paste `H2JvSRJP`, conecta TLS loopback al C2 de laboratorio y envía `ClientIdentification` | infra_hits, Sysmon EID3, memoria | observado dinámicamente |
| ventana Pulsar | `SetUserClipboardStatus` → `DoGetAddress(BTC)` → `DoSendAddress` → sustitución controlada del portapapeles | framing protobuf-net y `clipper-validation.txt` | observado dinámicamente |
| 15:56:48.022 | TREZ seeding: DNS Pastebin | infra/Sysmon | observado dinámicamente |
| 15:56:48.063 | GET `pastebin.com/raw/FgUMQ9vE` → token-paste | infra_hits | observado dinámicamente |
| 15:56:48.090 | TREZ carga `dpapi.dll` | Sysmon EID7/pila | observado dinámicamente |
| 15:56:48.100/172 | `cmd /C tasklist /FO CSV /NH` y `tasklist.exe` | Sysmon EID1 | observado dinámicamente |
| 15:56:48.644 | TREZ PID 5608 termina sin Telegram/E3/Dropbox | Sysmon EID5 + ausencia infra | observado dinámicamente |
| 16:40:12–16:40:13 | Repetición seeding corregido: Reddit 403 → Pastebin token 200; salida rápida | monitor/infra | observado dinámicamente |
| 17:19:32 | Variante forcescanpass ejecuta `cmd`/`tasklist` | Sysmon EID1 | observado dinámicamente |
| 17:30:17 | forceendgame alcanza DNS `www.dropbox.com` pero no HTTP | infra_hits | observado dinámicamente |
| 17:32:37 | WerFault para forceendgame; crash lab-only por rama forzada/inicialización incompleta | Sysmon/WerFault | observado dinámicamente |
| 17:43:48.051 | forceendgame3: DNS/HTTPS Reddit con UA Chrome → 403 intencional | infra_hits | observado dinámicamente |
| 17:43:48.175–.290 | DNS/HTTPS Pastebin `FgUMQ9vE` → 200 token-paste | infra_hits | observado dinámicamente |
| 17:43:50.433 | DNS `www.dropbox.com` | infra_hits | observado dinámicamente |
| 17:43:50.485 | GET Dropbox SystemSP.rar → 200, 2398 bytes | infra_hits | observado dinámicamente |
| 17:43:50 | `%PROGRAMDATA%\archive.rar` creado | artefacto EV-DYN-ENDGAME | observado dinámicamente |
| 17:43:52 | `%PROGRAMDATA%\TXT1` creado | artefacto EV-DYN-ENDGAME | observado dinámicamente |
| 17:43:53 | Diálogo falso `System Exception`; extracción SystemSP presente | clicker/monitor/filesystem | observado dinámicamente |
| 17:43:55 | `max.vbs` neutralizado arranca | `SystemSP-neutralized.log` | observado dinámicamente, payload neutralizado |
| 17:43:56 | `babuchen`, `rodendron`, `WinStatChecking` neutralizados; `TXT2`; reboot controlado | log neutralizado | observado dinámicamente, payload neutralizado |
| 17:43–17:46 | VM reinicia; UserInit/safeboot sin cambios dañinos reales | postcheck | observado dinámicamente/limitación neutralizada |

## 3. Matriz cruzada de corroboración

| Hecho | Estático/strings | Memoria/decompilado | Sysmon | Infra/PCAP | Estado |
|---|---|---|---|---|---|
| kamzat/WCA descarga Dropbox `start.zip` | URL y password `<password-redacted>` en `max.pyc` | — | EID22 Dropbox en campañas | DNS/TLS Dropbox | confirmado como comportamiento de descarga; contenido original no disponible |
| kamzat descarga GitHub `appy.exe` | URL en `max.pyc` | — | — | DNS/TLS GitHub 08:48 | confirmado en laboratorio simulado |
| Pulsar usa paste `H2JvSRJP` | config cifrada descifrada | string UTF-16 en dump | EID22 Pastebin | conexión/dead-drop lab | confirmado |
| Pulsar clipper BTC | regex 9 monedas IL | strings experimento | no aplica | subtypes 59/60 protobuf | confirmado dinámicamente para BTC |
| TREZ consulta Reddit/Pastebin | reversing dead-drop | — | EID22/EID3 | DNS/HTTP infra | confirmado |
| TREZ ejecuta scan AV | strings `tasklist` y reversing | — | EID1 cmd/tasklist + pila | — | confirmado |
| TREZ descarga SystemSP | URL hardcoded Dropbox | — | — | DNS/HTTP Dropbox + archive.rar | confirmado en variante instrumentada lab-only |
| SystemSP extrae/ejecuta scripts | batch embebido/RAR | — | laguna parcial | filesystem/log neutralizado | confirmado con limitación de neutralización |
| Telegram exfiltra | reversing/URLs/token | — | — | sin hit Telegram | capacidad implementada, evento no observado |
| safeboot/AV-killer real | scripts/batch | — | — | no aplicado por neutralización | intención confirmada, efecto dañino no observado |

## 4. Interpretación final de la cadena

1. **Distribución:** señuelo GMinst4ll/RAR y enlaces públicos.
2. **TREZ:** robo/preparación de secretos, dead-drop config, scan AV, staging SystemSP y exfiltración Telegram implementada.
3. **SystemSP:** persistencia/sabotaje y apertura de vía para payloads posteriores.
4. **kamzat/WCA/postevak:** redundancia de descarga/reinstalación; `postevak` reinstala kamzat como `RuntimeBroker.exe`.
5. **appy/Pulsar:** RAT con keylogger, control remoto y clipper; comunicación C2 con certificado/firma pinneados.
6. **WCA-Host:** mantenimiento, reinstalación, limpieza anti-forense y contramedidas de monitorización.

La cadena es redundante por diseño: varios componentes pueden reinstalar o invocar otros. Esta redundancia explica nombres repetidos (`max`, `Windows Compatibility Agent`) y la superposición de funciones.

## 5. Limitaciones de correlación

- No hay endpoint víctima ni logs reales de red/proxy.
- La infraestructura era simulada; los códigos 403/200 fueron decisiones del laboratorio.
- La validación endgame usó payloads neutralizados y dos parches lab-only.
- La causa exacta del sentinel `E3s5iTTz` permanece inferida, aunque la dependencia de esa precondición está confirmada.
- Las fechas PE/RAR/PDF no prueban autoría ni fecha real; solo acotan la línea temporal si se aceptan como indicios.
