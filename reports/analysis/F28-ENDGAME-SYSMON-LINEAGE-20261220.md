# F28 — Análisis Sysmon profundo del endgame (2026-12-20)

> Complemento de `F28-ENDGAME-WCA-WINDATE32-20261219.md`. Fuente: `sysmon-endgame.evtx`
> (530 MB, extraído del guest antes del savestate), exportado con Get-WinEvent nativo a
> CSVs en `derived/lab/dyn/f28-systemsp/endgame-evidence/` (404 process-create,
> 1458 file-create, 226 network-connect, 22 dns-query). Tiempos en UTC del evento
> (una hora más que el hits log local de la infra).

## 1. Lineage de procesos del endgame — cadena completa documentada

Secuencia causal exacta con relaciones padre-hijo (filtro de ruido: los
`VBoxService.exe → powershell.exe -EncodedCommand` son las sondas guestcontrol del
propio análisis):

```
17:06:18.417  powershell.exe        → Windows Compatibility Agent.exe   (relanzamiento manual)
17:06:18.708  Windows Compat…exe    → Windows Compatibility Agent.exe   (fork bootloader PyInstaller)
17:06:19.917  Windows Compat…exe    → cmd.exe /c "C:\c6Ve8iQRqm\Process Guard Runtime Observer.exe"
17:06:20.112  cmd.exe               → Process Guard Runtime Observer.exe
17:06:20.341  Windows Compat…exe    → cmd.exe /c "C:\c6Ve8iQRqm\appy.exe"
17:06:20.487  cmd.exe               → appy.exe
17:06:20.528  appy.exe              → wscript.exe //B C:\ProgramData\WinDate32\WinMainTELE.vbs
17:06:20.953  wscript.exe           → powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File …
```

Observaciones forenses:

1. **WCA lanza ambos payloads vía `cmd.exe /c`** — consistente con `subprocess.Popen(shell=True)`
   del `max.py` desensamblado. El shell wrapper es un artefacto de ejecución reproducible.
2. **appy.exe materializa WinDate32 y lanza `wscript //B WinMainTELE.vbs` a los 41 ms de
   arrancar** — el RAT PowerShell es el proceso superviviente; appy.exe actúa como
   stager efímero.
3. El relanzamiento manual del RAT para el experimento de tasking quedó registrado a las
   17:14:07 (misma cadena wscript→powershell).
4. La ventana termina a las 17:33:08 con el `wevtutil epl` de la propia exportación de evidencia.

## 2. Validación de las dos reglas Sigma nuevas contra Sysmon real

### `wca_maxpy_hidden_staging.yml` — VALIDADA (3 hits, uno por selector)

```
17:06:19.800  Windows Compatibility Agent.exe  creó  C:\c6Ve8iQRqm\start.zip
17:06:19.808  Windows Compatibility Agent.exe  creó  C:\c6Ve8iQRqm\Process Guard Runtime Observer.exe
17:06:20.324  Windows Compatibility Agent.exe  creó  C:\c6Ve8iQRqm\appy.exe
```

### `wca_maxpy_payload_launch.yml` — VALIDADA (4 hits; los 3 selectores disparan)

```
17:06:19.917  shell_wrapper          cmd.exe /c "C:\c6Ve8iQRqm\Process Guard Runtime Observer.exe"
17:06:20.112  direct+observer_any…   Process Guard Runtime Observer.exe
17:06:20.341  shell_wrapper          cmd.exe /c "C:\c6Ve8iQRqm\appy.exe"
17:06:20.487  direct                 appy.exe
```

**Corrección aplicada durante la validación**: el selector `shell_wrapper` llevaba el
regex anclado al inicio (`^C:\\…`), pero el cmd.exe real envuelve el payload como
`cmd.exe /c "C:\<dir>\…"` — la ruta no está al inicio de la línea y el ancla impedía
cualquier disparo. Desanclado; verificado con los hits reales. Lección: validar siempre
selectores contra el tradecraft observado, no contra la intuición.

## 3. Hallazgo DNS: el fallo de steamcommunity/ip-api es selectivo, no de cobertura

Eventos EID22 de la ventana endgame (mismo proceso `powershell.exe` del RAT):

```
17:06:22.853  pastebin.com               → ::ffff:127.0.0.1   (resuelto)
17:06:23.944  steamcommunity.com         → (VACÍO)            (fallo)
17:06:28.663  www.reddit.com             → ::ffff:127.0.0.1   (resuelto)
17:06:29.863  raw.githubusercontent.com  → ::ffff:127.0.0.1   (resuelto)
17:08:18.348  ip-api.com                 → (VACÍO)            (fallo)
17:14:09.760  ip-api.com                 → (VACÍO)            (fallo)
```

El DNS fake es wildcard (`answer_a` para cualquier qtype A/ANY), así que la cobertura no
explica el fallo: **las queries se hicieron y volvieron vacías segundos antes/después de
resoluciones exitosas en el mismo proceso**. Candidatos documentados en el backlog:
respuestas vacías a qtype AAAA interpretadas como negativo del nombre completo en ciertos
estados de caché/timing del resolver de Windows; race en el loop UDP secuencial del fake
DNS ante las queries A+AAAA paralelas; o respuesta malformed para ciertos nombres.

Consecuencia ya conocida: la geo del PCINFO sale vacía (ip-api sin resolver) y el dead-drop
Steam nunca aparece en los hits. No afecta a la validez del endgame (pastbin/reddit/github
sí resolvieron y la cadena se validó con ellos).

## 4. Estadísticas de la ventana

| Tipo de evento | Total | Comentario |
|---|---|---|
| ProcessCreate (EID1) | 404 | incluye ruido de sondas guestcontrol |
| FileCreate (EID11) | 1458 | staging, artefactos WinDate32, flags |
| NetworkConnect (EID3) | 226 | dead-drops, polling C2, tasking |
| DnsQuery (EID22) | 22 | ver sección 3 |

## 5. Lecciones operativas añadidas

- **Get-WinEvent nativo exporta 530 MB de evtx en ~2 min; python-evtx superaba los 10 min
  sin terminar** — preferir la exportación nativa por EventID para análisis dirigido y
  reservar python-evtx para patrones transversales.
- Los CSV exportados con `Export-Csv` llevan BOM y primera cabecera entrecomillada
  (`\ufeff"Time"`) — normalizar claves al consumir con pandas/csv.
- Los timestamps Sysmon del evtx van en UTC; el hits log de la infra va en hora local del
  guest (UTC+1 en este laboratorio) — sumar una hora al correlacionar.
