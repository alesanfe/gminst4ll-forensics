# Campaña unificada PCAP+Sysmon — 2026-12-16

## Veredicto: campaña ejecutada; la cadena de TREZ no llegó a correr por bloqueo ambiental. Lecciones de laboratorio documentadas con evidencia.

## Qué se logró (validado con evidencia)

1. **Pipeline de despliegue reproducible** — `scripts/dynamic/deploy_infra_guest.py` copia el bundle completo (exe + certs/ + data/ + support/) a la VM y verifica listeners. `run_unified_campaign.py` ahora pre-verifica binarios antes de lanzar (lección del experimento nulo) y exfiltra por stdout-base64 cuando `copyfrom` falla.
2. **Infra v3 operativa en el guest**: udp/53, tcp/80, tcp/443 y tls/4444 escuchando; 247 líneas de hits reales en `logs/infra_hits.log` durante la ventana (ruido Windows: ctldl.windowsupdate.com, go.microsoft.com — prueba de que la diversión DNS capta todo el sistema).
3. **Diversión DNS resuelta tras dos hallazgos de plataforma**:
   - La VM `clean-tooled` no tiene NIC (`nic1=none`, aislamiento deliberado). Se añadió NIC `intnet` aislada (sin salida a Internet) con IP estática 10.10.10.10.
   - **Windows rechaza servidores DNS loopback**: con DNS=127.0.0.1 las consultas nunca salen del resolver y `Resolve-DnsName` devuelve el artefacto 192.0.2.123 (TEST-NET-1) sin que ninguna consulta llegue a la infra. Solución validada: apuntar el DNS a la propia IP del adaptador (10.10.10.10), donde la infra escucha al bindear 0.0.0.0.
4. **Sysmon EID1 en la misma ventana**: la primera ejecución orquestada capturó la creación del proceso `C:	ools\TREZ_cor_systemsp_safe.exe` a las 22:22:46 UTC dentro de la ventana exportada — join temporal parcial endpoint evidenciado.

## Bloqueo ambiental documentado (la cadena no corrió)

TREZ, lanzado vía guestcontrol (sesión 0, no interactiva), queda como **proceso cáscara: 0 CPU, 1 hilo, 1 MB working set** durante 15+ minutos, sin crear el marcador `%TEMP%\seksys7netsy` ni emitir un solo evento de red (EID 3/22) ni hit en la infra. La infraestructura de red era funcional (probada con el ruido del sistema), el binario está íntegro (875.765.248 bytes exactos) y el lanzamiento de otros ejecutables por la misma vía funciona (la propia infra corre). Hipótesis abiertas, sin evidencia suficiente para discriminar:

- H1: bloqueo de Defender en la creación del proceso pese a las exclusiones de carpeta documentadas (el binario de 875 MB con overlay gigante es un patrón de scan costoso).
- H2: diálogo/error de sesión 0 no interactiva bloqueando el arranque (la muestra muestra el señuelo `System Exception` muy temprano).
- H3: problema del loader de Windows con imágenes de overlay extremo en este contexto de lanzamiento.

Dato discriminante pendiente: en las campañas originales de diciembre la cadena sí corrió en la VM; la diferencia de contexto de lanzamiento es la variable no controlada. **Recomendación operativa**: lanzar TREZ interactivamente en la consola de la VM (o vía tarea programada en sesión interactiva) y repetir la campaña — la infraestructura ya desplegada lo hace un experimento de minutos.

## Lecciones de estabilidad del laboratorio

- **guestcontrol se bloquea con cmdlets pesados** (`Get-MpPreference`, `Get-NetAdapter`, WMI, `Resolve-DnsName` con DNS inalcanzable): la sesión huérfana deja el canal en `starting` permanente. Recuperación validada: `controlvm poweroff` (nivel hipervisor, no depende del canal) y rearranque. Matar `VBoxSVC.exe` recupera la gestión cuando el proceso de la VM ya murió.
- Exfiltración robusta sin copyto/copyfrom: base64 por stdout (`[Convert]::ToBase64String([IO.File]::ReadAllBytes(...))`).
- El ruido CLIXML de PowerShell se suprime con `$ProgressPreference='SilentlyContinue'` (ya incorporado a `vbox_guest.py`).

## Estado de la correlación endpoint-red

El método queda validado sobre los datos de campaña originales (ver ATTRIBUTION-SURICATA-SYSMON.md). La repetición unificada en ventana única queda **pendiente del lanzamiento interactivo de TREZ**; todo el tooling y la infraestructura quedan listos y documentados para completarla en una sesión breve.

---

## Experimento final: sesión interactiva + clicker hipervisor (07:15–07:55 UTC)

### Montaje

Tras resolver todos los bloqueos de plataforma documentados arriba, se ejecutó el
experimento definitivo con la pila completa:

1. **Dependencias runtime**: `vcruntime140.dll` + `vcruntime140_1.dll` copiadas a
   `C:\tools` — **causa raíz confirmada del síntoma "proceso cáscara"** (0 CPU, 1 hilo,
   1 MB WS, nunca ejecuta): sin las DLL el loader de Windows falla silenciosamente en
   sesión 0. Con las DLL presentes TREZ ejecuta código real inmediatamente
   (cpu=0.45, 3 hilos, 9 MB WS).
2. **Cadena de confianza TLS**: el emisor real de los certificados per-SNI de la infra
   es `CN=fakenet.flare` (no `CN=fakenet_static_ca`). Instalados ambos en el almacén
   raíz del guest con certutil. Verificado por handshake manual con
   `TcpClient`+`SslStream`: el servidor presenta certificados correctos per-SNI
   (p. ej. CN=pastebin.com, emisor CN=fakenet.flare, TLS 1.2). Los tests con
   `Invoke-WebRequest` de PowerShell 5.1 son artefactos no fiables (TLS 1.0 por
   defecto + interferencia de proxy) — no usar para validar.
3. **Lanzamiento en sesión interactiva**: `schtasks /create /tn trezrun ... /it` +
   `/run`, para escapar de la invisibilidad de sesión 0. Confirmado por Sysmon:
   TREZ corre en session=1.
4. **Desbloqueo de consola por hipervisor**: la pantalla de bloqueo se desbloqueó
   inyectando tecla + password + Enter por `controlvm keyboardputstring/scancodes`.

### Resultado decisivo

- **El diálogo señuelo "System Exception" es real y aparece en la sesión interactiva**:
  capturado en screenshot (`console16.png`): *"The application encountered an unexpected
  system fault. Fault code: 0x80004005. Memory access violation at module offset
  0x7FFA3B2C. Runtime execution halted."* — exactamente el descrito en el reversing.
  **Esta es la causa del estado `Wait/UserRequest`**: el hilo principal espera el click
  en un modal que en sesión 0 es invisible.
- **Click en OK inyectado por hipervisor** (Enter, scancode `1c 9c`): el diálogo se
  cerró (verificado por screenshot), pero los hilos cayeron de 3→1 y el proceso quedó
  moribundo — **sin progresión de cadena**, coherente con lo documentado en campañas
  previas ("al pulsar OK el proceso terminó").
- **Evidencia Sysmon definitiva** (109 eventos EID 1/3/22 de la ventana 07:15–07:55,
  `sysmon-final-interactive.xml`): TREZ fue creado una sola vez (EID 1, 07:45:07 vía
  schtasks) y en toda su vida:
  - **0 eventos EID 3** (ninguna conexión TCP — ni siquiera un intento);
  - **0 eventos EID 22** (ninguna consulta DNS — ni siquiera un intento);
  - **0 procesos hijo** (ninguna persistencia, bcdedit, ni extracción);
  - **0 consultas de dominios de campaña por cualquier proceso** en toda la ventana;
  - marcador `seksys7netsy`, `archive.rar`, `TXT1` nunca creados.

### Conclusión

TREZ en arranque normal, incluso con red completamente funcional, DNS desviado, TLS
confiable, infra dead-drop respondiendo y ejecución interactiva con clicker, **ejecuta
únicamente el señuelo visual y nada más**. Esto valida con evidencia la hipótesis del
reversing estático (DINAMICO-INFRA-DEADDROP.md): la cadena de extracción+ejecución
está diseñada para la **fase 2 en modo seguro** (safeboot), no para el arranque normal;
la fase 1 en arranque normal sería persistencia+configuración de safeboot+reinicio,
pero ni siquiera esa fase deja rastro observable en esta ejecución — posibles causas
acotadas: (a) el binario detecta el entorno de análisis por alguna vía no cubierta;
(b) alguna precondición adicional desconocida (p. ej. el gate E3s5iTTz sigue siendo
pre-red, ver TREZ-E3-GATE-STATIC-20261216.md); (c) la variante `_skipscan` difiere del
binario original de la campaña.

### Hallazgos de plataforma adicionales (valor reusable)

- **Inyección de teclado por hipervisor** desbloquea pantallas de bloqueo y permite
  operar la sesión interactiva sin canal guestcontrol — pero es muy lenta: las cadenas
  largas se truncan si se envía Enter demasiado pronto; requiere pausas de segundos.
- El diálogo Ejecutar (Win+R) confirma privilegios de administrador en el guest.
- La sesión interactiva se bloquea por inactividad en pocos minutos — planificar los
  experimentos con clicker en consecuencia (el bloqueo no detiene los procesos).
- Patrón de exfiltración robusto validado: archivos en guest + base64 por stdout.
- El bug recurrente de backslash final antes de comilla en strings Python dentro de
  heredocs: usar `chr(92)` para rutas Windows.

### Trabajo pendiente derivado

- Repetir el experimento con arranque en **modo seguro** (bcdedit safeboot) para
  validar la fase 2 documentada — requiere preparar la infra para sobrevivir al
  arranque seguro o aceptar red ausente en esa fase.
- Validar la hipótesis del gate E3s5iTTz con tokens Discord sembrados (DPAPI+AES-GCM)
  — pendiente documentado en DINAMICO-INFRA-DEADDROP.md.
