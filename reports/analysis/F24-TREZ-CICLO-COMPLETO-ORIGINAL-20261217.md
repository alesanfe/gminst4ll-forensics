# F24 — Ciclo completo de TREZ casi-original: safeboot -> safe mode -> SystemSP

Fecha: 2026-12-17
Entorno: VM VirtualBox `gminst4ll-analysis`, NIC `intnet`, snapshot limpio, infra local.
Clasificación: evidencia dinámica de laboratorio / no víctima real.

## 1. Objetivo

Superar la limitación principal de F23: reproducir el comportamiento del **batch embebido original de TREZ** —sin desarmar la sección admin— incluyendo el ciclo completo diseñado por el operador:

```text
modo normal -> persistencia UserInit + safeboot minimal + reboot
           -> modo seguro -> extracción SystemSP -> ejecución destructiva
           -> safeboot eliminado -> reboot normal -> persistencia post-boot
```

## 2. Variante utilizada

`TREZ_cor_nearorig_e3http_dropboxhttp.exe` — SHA256 `4bb2fa51003a5e72016f45b4c203885e84fbad09cae1f98e537d8b6bd22be468`

Difiere del binario original **únicamente en dos parches de esquema URL** (ambientales, necesarios porque el laboratorio no puede emular TLS válido para rustls/webpki):

```text
0x93da10  https://pastebin.com/raw/E3s5iTTz  ->  http://pastebin.com/raw/E3s5iTTz/
0x93eb88  https://www.dropbox.com/           ->  http://www.dropbox.com//
```

Verificado byte a byte que permanecen intactos: chequeo `RUNNING` de Themes, `NET SESSION`, bucle UAC, `reg add UserInit`, `bcdedit safeboot minimal` y `shutdown /r /t 300`. El `dlldll.bat` recuperado tras la ejecución (SHA256 `7fcc04fe04bc23d23d3a36baf744e028c5cd7dcedf4ea08905c80ac6bd85eb8d`) confirma el batch original íntegro.

Modificaciones de harness documentadas (no alteran lógica del malware): autologon para que el modo seguro complete logon sin intervención, Sysmon añadido a SafeBoot\Minimal, redirección hosts a infra local, UnRAR como precondición realista de víctima, ejecución bajo e3dbg pasivo (ver sección 6).

## 3. Timeline reconstruido (UTC, filesystem + System event log)

| hora | evento |
|---|---|
| 15:45:54 | TREZ lanzado bajo e3dbg (t0) |
| 15:46:18 | `archive.rar` (4014 bytes, original), `dlldll.bat`, `dlldll.vbs` escritos; GET paste E3 y Dropbox SystemSP.rar en infra log |
| ~15:46-47 | sección admin del batch: UserInit persistence, safeboot minimal, `shutdown /r /t 300` |
| 15:50:43 | event log service stopped — reboot #1 |
| 15:51:13 | **boot en modo seguro** (uptime 59s a las 15:52:12) |
| 15:52:28 | **extracción SystemSP en safe mode** — max.vbs/babuchen/rodendron/WinStatChecking creados |
| 15:52:55 | **TXT2 escrito — babuchen.bat completado en 27 segundos** |
| 15:53:03 | event log stopped — reboot #2 (`shutdown /r /t 5` de babuchen) |
| 15:53:12 | boot final modo normal (safeboot ya eliminado por babuchen) |
| 15:53:30+ | consumo de persistencia post-boot |

El ciclo completo duró **~7 minutos** desde el lanzamiento. La fase destructiva en modo seguro se completó en menos de 30 segundos desde la extracción.

## 4. Evidencia de efectos finales

- **UserInit encadenado completo** (nuevo respecto a F23): `C:\Windows\system32\userinit.exe,wscript.exe "C:\ProgramData\dlldll.vbs",wscript.exe "C:\ProgramData\SystemSP\SystemSP\max.vbs"` — la persistencia del batch embebido seguida de la de SystemSP, exactamente como diseñado.
- Exclusiones Defender presentes incluyendo **`C:\` completo**, cmd.exe, powershell.exe, wscript.exe, MSbuild.exe, conhost.exe, cvtres.exe y procesos `appy.exe`/`Service Runtime Management Agent.exe`.
- **Hosts envenenado** con dominios de vendors AV (`0.0.0.0 pcmatic.com`, vipre, zemana, iobit, forticlient, ashampoo...) — prueba ejecución de `WinStatChecking.bat`, evidencia no confirmada en F23.
- Servicios `wuauserv`, `UsoSvc`, `WaaSMedicSvc` eliminados; `BITS` sobrevivió (igual que F23).
- `safeboot` ausente en bcdedit final — babuchen lo eliminó según diseño.
- `TXT1` ausente / `TXT2` presente — consistente con F23: los scripts eliminan TXT1.
- `%TEMP%\Windows Compatibility Agent.exe` no descargado — barrera TLS del laboratorio para GitHub (misma limitación ambiental ya documentada).

## 5. Captura de memoria

`f24-safemode-window.core` (8,2 GB) capturado 15:56:38-15:58:50. La reconstrucción temporal posterior demuestra que **no** corresponde al modo seguro: el ciclo fue más rápido de lo estimado y el core captura el **boot final en modo normal durante el logon**, con la cadena de persistencia UserInit procesándose. Valor: analizar ejecución de persistencia (dlldll.vbs/max.vbs/rodendron) en el arranque post-compromiso. Lección operativa: para capturar la ventana de modo seguro hay que congelar la VM inmediatamente al detectar el primer reboot, no al aparecer la pantalla de logon.

## 6. Hallazgo adicional: stall en ejecución libre

Antes de la corrida válida, el mismo binario lanzado **sin depurador** (`Start-Process` directo) permaneció 10+ minutos con 2 hilos, CPU=0, sin ventana, sin hijos, sin red y sin artefactos. Bajo e3dbg la cadena arrancó en segundos con el mismo binario y entorno. Causas candidatas no resueltas: scan-lock de Defender sobre la imagen de 836 MB (MsMpEng acumuló 23s CPU), chequeo anti-análisis/timing, o dependencia sutil del entorno de creación del proceso. Es un hallazgo defensivo potencialmente relevante (posible evasión/anti-ejecución) pendiente de análisis con los cores o reversing dirigido.

## 7. Limitaciones residuales

1. Eventos Sysmon de las fases críticas **perdidos por rollover** del log (64 MB circular, 38k registros en minutos por ruido de registry). La cronología se reconstruyó por timestamps NTFS y System event log —para futuras corridas: aumentar log a 512 MB+ o deshabilitar ID12/13 parcialmente.
2. La memoria del modo seguro no se capturó (ver sección 5).
3. Ejecución bajo depurador pasivo por el stall de la sección 6 — no se descarta que el stall sea comportamiento anti-análisis del propio malware.
4. La descarga de la segunda etapa GitHub sigue bloqueada por TLS de laboratorio.
5. Autologon es conveniencia de harness; en víctima real el operador depende de que el usuario inicie sesión en modo seguro (lo habitual al arrancar el PC).
6. Sin AV de terceros: los comandos `net stop` contra AV comunes siguen siendo evidencia de intento, no eficacia.

## 8. Artefactos y hashes

| artefacto | SHA-256 |
|---|---|
| `TREZ_cor_nearorig_e3http_dropboxhttp.exe` | `4bb2fa51003a5e72016f45b4c203885e84fbad09cae1f98e537d8b6bd22be468` |
| `archive.rar` (original servido) | `a50e078598a08faa5ec554c36e58cf201f167e5f272b39f5107fffc6c44369f8` |
| `dlldll.bat` (batch original íntegro) | `7fcc04fe04bc23d23d3a36baf744e028c5cd7dcedf4ea08905c80ac6bd85eb8d` |
| `TXT2` | `dda2cd6ddfcbac06f0676855a4c3c4a1211393124b5309903f4c0ea7567b13ed` |
| `e3dbg-f24.jsonl` | `cf9ccc8f58998f858fabd470bdb5b0c9ec8c1c2d57c660b7a9e430f9d943ac52` |
| `f24-sysmon.xml` (post-boot final, pre-reboot perdido por rollover) | `0bdacc4cfd0f37ebdeff70b3071dcca409d0089f409aa621413446b8c872bb1e` |

Core: `derived/lab/dyn/f24-systemsp/f24-safemode-window.core` (hash en `f24-core-hash.txt`).

## 9. Conclusión

F24 reproduce por primera vez el **ciclo operativo completo diseñado por el operador** con la lógica del batch embebido intacta: el malware arma persistencia, fuerza reboot a modo seguro —donde las defensas no arrancan—, despliega SystemSP en menos de 30 segundos, limpia safeboot y vuelve a modo normal con doble persistencia encadenada, Defender neutralizado por exclusiones y Windows Update/WinRE sabotajeados. Combinado con F23 (efectos de scripts originales) y F22 (máquina de estados/gate TLS), la cadena TREZ/SystemSP queda validada end-to-end en laboratorio salvo la segunda etapa GitHub y eficacia contra AV de terceros.
