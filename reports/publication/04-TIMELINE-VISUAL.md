# Timeline visual — campaña, construcción y laboratorio

**Convención:** todas las horas son UTC. Los timestamps PE/RAR/PDF son indicios manipulables, no prueban fecha real ni autoría. Los eventos de laboratorio son observaciones controladas y no equivalen a actividad de víctima real.

## 1. Timeline visual consolidado

```mermaid
timeline
    title GMinst4ll — construcción, distribución y análisis
    2025-07-17 : Timestamp PE postevak.exe : indicio manipulable
    2025-10-17 : Timestamp PE kamzat/WCA : indicio manipulable
    2026-03-13 : PDF señuelo creado en Canva : indicio de metadatos
    2026-04-25 : Timestamp PE WCA-Host : indicio manipulable
    2026-05-13 : Timestamp PE loader appy.exe : indicio manipulable
    2026-06-11 : Compilación TREZ_cor 04:48:32 : RAR interno 04:50:18 : indicios convergentes
    2026-06-11 : Bot/pastes activos y distribución observada : OSINT archivado
    2026-06-12 : Distribución YouTube/MediaFire observada : OSINT archivado
    2026-06-13 : Análisis inicial de capacidades : documentación histórica
    posterior : Repo GitHub eliminado o privado : señuelo YouTube reciclado : operador activo
    2026-12-14 : Errata, inventario y OSINT normalizados : reversing dirigido
    2026-12-15 : Laboratorio dinámico TREZ/SystemSP/Pulsar : PCAP/Sysmon/infra simulada
    2026-12-16 : Validación Sigma/YARA/STIX/Suricata : cierre técnico v2
```

## 2. Construcción y distribución

| Fecha UTC | Evento | Fuente | Confianza | Nota |
|---|---|---|---|---|
| 2025-07-17 09:43 | Timestamp PE `postevak.exe` | metadato PE | indicio | manipulable |
| 2025-10-17 14:41 | Timestamp PE `kamzat`/`WCA` | metadato PE ×2 | indicio | mismo build lógico |
| 2026-03-13 22:16 | PDF señuelo creado en Canva | metadato PDF | indicio | no atribuye identidad |
| 2026-04-25 10:30 | Timestamp PE `WCA-Host` | metadato PE | indicio | manipulable |
| 2026-05-13 15:54 | Timestamp PE loader `appy.exe` | metadato PE | indicio | no confundir con timestamp inválido de ensamblado Pulsar |
| 2026-06-11 04:48:32 | Timestamp PE `TREZ_cor` | metadato PE | indicio | coherente con empaquetado posterior |
| 2026-06-11 04:50:18 | RAR interno empaquetado | mtime RAR | indicio | minutos después de compilación declarada |
| 2026-06-11 | Bot/pastes operativos | OSINT archivado | confirmado observado | estado histórico, no necesariamente vigente |
| 2026-06-11/12 | Distribución YouTube/MediaFire | OSINT archivado | confirmado observado | infraestructura pública volátil |
| posterior | GitHub eliminado/privado; YouTube reciclado | OSINT archivado | confirmado observado | indica reutilización/limpieza |

**Timestamp excluido:** el valor 2084 del ensamblado Pulsar/`appy_patched.exe` se considera inválido/manipulado y no forma parte de la cronología.

## 3. Timeline dinámico de laboratorio — 15/12/2026

| Hora UTC | Evento | Fuente | Confianza |
|---|---|---|---|
| 07:28–07:38 | DNS/TLS simulado hacia Pastebin/Dropbox | PCAP + infra | observado en laboratorio |
| 07:48–08:50 | DNS/TLS simulado hacia Dropbox; 08:48 también GitHub | PCAP + infra | observado en laboratorio |
| ventana Pulsar | `appy.exe` resuelve paste de configuración y conecta al C2 emulado | infra/Sysmon/memoria | observado en laboratorio |
| ventana Pulsar | `SetUserClipboardStatus` → `DoGetAddress(BTC)` → `DoSendAddress` → sustitución controlada | protobuf-net + log clipper | observado en laboratorio |
| 15:56:48.022 | seeding TREZ: DNS Pastebin | infra/Sysmon | observado |
| 15:56:48.063 | GET paste de token/configuración | infra hits | observado |
| 15:56:48.090 | TREZ carga `dpapi.dll` | Sysmon EID7/pila | observado |
| 15:56:48.100/172 | `cmd /C tasklist` y `tasklist.exe` | Sysmon EID1 | observado |
| 15:56:48.644 | TREZ termina sin Telegram/E3/Dropbox | Sysmon + ausencia infra | observado con límite de ventana |
| 16:40:12–13 | repetición: Reddit 403 → Pastebin 200 → salida rápida | monitor/infra | observado |
| 17:19:32 | variante forcescanpass ejecuta scan | Sysmon | observado en variante lab-only |
| 17:30:17 | forceendgame alcanza DNS Dropbox sin HTTP | infra hits | observado en variante lab-only |
| 17:32:37 | WerFault en forceendgame | Sysmon/WerFault | crash lab-only |
| 17:43:48.051 | forceendgame3: Reddit 403 intencional | infra hits | observado en laboratorio |
| 17:43:48.175–.290 | Pastebin token 200 | infra hits | observado |
| 17:43:50.433 | DNS Dropbox | infra hits | observado |
| 17:43:50.485 | GET SystemSP.rar 200 | infra hits | observado |
| 17:43:50 | `%PROGRAMDATA%\archive.rar` creado | artefacto | observado |
| 17:43:52 | `%PROGRAMDATA%\TXT1` creado | artefacto | observado |
| 17:43:53 | diálogo falso y extracción SystemSP | monitor/clicker/filesystem | observado |
| 17:43:55–56 | scripts neutralizados arrancan y generan `TXT2` | log neutralizado | observado con payload neutralizado |
| 17:43–17:46 | reinicio controlado sin daño real | postcheck | observado; efecto destructivo no probado |

## 4. Matriz de interpretación

| Hecho | Estado temporal | Interpretación correcta |
|---|---|---|
| Compilación de componentes | 2025–2026 por timestamps | indicio de desarrollo/prolongación de campaña, no prueba absoluta |
| Distribución activa | junio 2026 observada | confirmada por OSINT archivado |
| Reciclaje posterior | posterior a junio | operador o tercero reutiliza infra/señuelo |
| Cadena TREZ/SystemSP | diciembre 2026 laboratorio | validada con simulación/neutralización; no incidente real |
| Pulsar clipper | diciembre 2026 laboratorio | comportamiento validado en condiciones controladas |
| Timestamp Pulsar 2084 | inválido | excluido |

## 5. Advertencias de uso

- No usar fechas PE/RAR/PDF como prueba judicial de autoría o actividad real.
- No interpretar códigos HTTP de la infra simulada como estado real de los servicios.
- No asumir que una ventana sin eventos prueba ausencia absoluta; puede haber laguna de Sysmon/PCAP o gates internos.
- La infraestructura de red observada es histórica y volátil; los artefactos host y hashes son mejores pivotes de hunting.

Fuentes primarias: `reports/analysis/TIMELINE-Y-OSINT.md` y `reports/analysis/TIMELINE-F14-UNIFICADO.md`.
