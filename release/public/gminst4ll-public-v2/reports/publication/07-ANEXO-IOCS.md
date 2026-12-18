# Anexo de IoCs — GMinst4ll v2

**Estado:** normalizado y desduplicado para publicación controlada.  
**Advertencia:** los indicadores de red basados en servicios públicos son históricos/volátiles. No deben bloquearse sin validación contextual. Los valores exactos de URLs, handles, token/chat y parámetros sensibles están en la versión restringida y en `detection/iocs/`; aquí se priorizan indicadores duraderos y categorías operativas.

## 1. Prioridad defensiva

| Prioridad | Indicador | Tipo | Contexto | Estado | Fuente |
|---|---|---|---|---|---|
| alta | `d70c31b02f88ad239507c47c9fbde3353b5b93b6892e48bf5ba25322aa667e77` | SHA-256 | `GMinst4ll 2.03.rar` | duradero | inventario |
| alta | `a75def5353a7d9cb08949f144bebcdb894650ff75c941d9713eb40433c9d580a` | SHA-256 | `TREZ_cor 4.52.3.exe` | duradero | informe final/inventario |
| alta | `a50e078598a08faa5ec554c36e58cf201f167e5f272b39f5107fffc6c44369f8` | SHA-256 | `SystemSP.rar` | duradero | inventario |
| alta | `4c6284337a4065cb397d02a8a67c460d0f1eee56f6a5af79534521606c695840` | SHA-256 | `kamzat.exe` | duradero | inventario |
| alta | `2a867741dd5193e34df41a1af1f9d85e3f7d26287d4810b03b261e9b012c990a` | SHA-256 | `Windows_Compatibility_Agent.exe` | duradero | inventario |
| alta | `3e686426821ad5f84300717bc3eeaa11810a2e23d9dfef2ea95758a692938bef` | SHA-256 | `Windows_Compatibility_Agent_Host.exe` | duradero | inventario |
| alta | `ea9ca99f7fd90071074649b1de5a004362f4aa3265809a26b48fa3b1017c90e2` | SHA-256 | `postevak.exe` | duradero | inventario |
| alta | `e5c606aebddf2f6f52d66c1667cd1790ca89e7d49ce206422a8d2375c3d7d176` | SHA-256 | loader `appy.exe` | duradero | inventario |
| alta | `90a4e3651ce2fd6f7f3808c2c511d1f0c078932e44bea97ee4a32f2e04aecdd6` | SHA-256 | `beket.rar` | duradero | inventario |
| alta | `eabe4c16caa0ad6e2228e10664a5add26202d5c68ce9a8ebd30481b7daded699` | SHA-256 | `appy_patched.exe`/Pulsar preservado | duradero | custodia |

## 2. Artefactos de host

| Indicador | Rol | Contexto/advertencia | Fuente |
|---|---|---|---|
| `%TEMP%\seksys7netsy` | marcador TREZ ejecución/anti-reinfección | puede causar falsos negativos si no se limpia en pruebas | reversing/dinámica |
| `%TEMP%\patchupdate411.flag` | marcador ejecución única kamzat/WCA | hunting de alta especificidad | `max.pyc`/WCA-Host |
| `%TEMP%\RuntimeBroker.exe` | reinstalación postevak/kamzat | masquerading de nombre sistema | postevak final |
| `%PROGRAMDATA%\archive.rar` | SystemSP descargado/staging | validado en laboratorio | dinámica TREZ |
| `%PROGRAMDATA%\TXT1` | marcador/staging SystemSP | artefacto host | SystemSP |
| `%PROGRAMDATA%\TXT2` | marcador de finalización SystemSP | artefacto host | SystemSP |
| `%PROGRAMDATA%\SystemSP\SystemSP\max.vbs` | launcher SystemSP extraído | ruta de instalación | SystemSP |
| `%PROGRAMDATA%\WinDate32\script.ps1` | cliente PowerShell/RAT de segunda etapa | recuperado estáticamente de `appy.exe` Rust | `APPY-WINDATE32-STATIC-20261217.md` |
| `%PROGRAMDATA%\WinDate32\WinMainTELE.vbs` | launcher VBS oculto de la segunda etapa | persistido por tarea `Runtime Management Agent` | `appy.exe` Rust/`rodendron.vbs` |
| `%PROGRAMDATA%\WinDate32\settings.txt` | cache local del endpoint C2 | contiene `IPv4:puerto` resuelto desde dead-drops | PowerShell WinDate32 |
| `dlldll.bat`, `dlldll.vbs` | staging/extracción SystemSP | artefactos intermedios | dinámica |
| `max.vbs`, `babuchen.bat`, `rodendron.vbs`, `WinStatChecking.bat` | scripts SystemSP | nombres específicos del paquete | SystemSP.rar |
| `Process Guard Runtime Observer.exe` | nombre usado por payload/Pulsar | masquerading | reversing |
| `Service Runtime Management Agent.exe` | nombre de instalación Pulsar | masquerading | config/reversing |
| tarea `Runtime Management Agent` | persistencia WinDate32 | ejecuta `WinMainTELE.vbs` en logon con privilegios altos | `rodendron.vbs`/F27 |
| tarea `TaskServiceUpdate` | persistencia/camuflaje | validar contexto antes de bloquear | reversing |

## 3. Mutex y objetos de sincronización

| Indicador | Componente | Estado | Advertencia |
|---|---|---|---|
| `126cc3d8-6874-4a8f-8938-217d6f35d25e` | Pulsar | duradero | alta especificidad en este corpus |
| `Global\{TOKEN-EX-}` | TREZ/campaña | indicio | prefijo/string; validar contexto completo en reversing |

## 4. Red e infraestructura histórica

| Categoría | Rol | Estado | Advertencia operativa |
|---|---|---|---|
| Pastebin raw de configuración | dead-drop token/config | histórico | paths exactos en versión restringida; no asumir activo |
| Pastebin raw de gate SystemSP | dead-drop URL payload | histórico | dependencia crítica TREZ; no asumir activo |
| Reddit dead-drop | fallback/configuración | histórico | 403/estado depende de plataforma y experimento |
| Dropbox SystemSP | hosting stage-2 | histórico | URL exacta y parámetros sensibles restringidos |
| Dropbox `start.zip` | hosting stage-3 | histórico | contenido original ausente |
| GitHub payload repository | hosting ejecutables | eliminado/privado | snapshot OSINT restringido |
| Dead-drops Pastebin/Steam/Reddit/GitHub WinDate32 | resolución mutable de C2 | activos al 2026-12-17 en tres fuentes | rutas exactas restringidas; ver `detection/iocs/urls.csv` |
| Telegram Bot API | exfiltración/C2 ligero | implementado, no observado | token/chat exactos solo restringidos |
| MediaFire/YouTube/Tumblr | distribución/engaño | histórico/reciclado | no usar dominio completo como IoC de bloqueo |

### Regla de interpretación de red

- `pastebin.com`, `dropbox.com`, `github.com`, `reddit.com` y otros dominios genéricos **no son maliciosos por sí solos**.
- La detección útil es la **secuencia y contexto**: proceso sospechoso + path exacto + temporalidad + artefactos host.
- En producción TLS, reglas HTTP no ven paths sin inspección/proxy; complementar con DNS/TLS-SNI y telemetría de endpoint.

## 5. IPs y valores normalizados

| Valor | Interpretación | Advertencia |
|---|---|---|
| `8.8.8.8` | DNS forzado/check de conectividad | no es C2 ni indicador malicioso aislado |
| `127.0.0.1` / puerto local Pulsar | binding local observado en reversing/lab | no bloquear loopback; usar contexto de proceso |
| `194.59.30.238:4782` | endpoint C2 WinDate32 observado en dead-drops activos | volátil; no se sondeó; validar antes de bloqueo/retrohunt; fuente `APPY-WINDATE32-STATIC-20261217.md` |

## 6. Tabla de uso recomendado

| Uso | Indicadores preferidos |
|---|---|
| Bloqueo de ficheros | hashes SHA-256 |
| Hunting EDR/Sysmon | rutas `%TEMP%`/`%PROGRAMDATA%`, nombres de scripts, tareas, mutex |
| Detección de red | DNS/TLS-SNI + correlación temporal; nunca dominio público aislado |
| Inteligencia/amenaza | URLs/handles históricos en versión restringida |
| Publicación externa | hashes, artefactos host, descripciones defangadas/redactadas |

## 7. Archivos operativos

- `detection/iocs/hashes.csv`
- `detection/iocs/artifacts.csv`
- `detection/iocs/mutex.csv`
- `detection/iocs/domains.csv`
- `detection/iocs/ips.csv`
- `detection/iocs/urls.csv` — contiene URLs exactas en versión restringida

Estos CSV son la fuente operativa normalizada. Este anexo explica contexto y advertencias sin sustituir la revisión de cada regla antes de producción.
