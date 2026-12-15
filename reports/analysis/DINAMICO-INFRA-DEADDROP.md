# Reconstrucción de infraestructura dead-drop en laboratorio aislado (F13/Fase dinámica v2)

> Experimento de reconstrucción de la infraestructura de mando y control de GMinst4ll
> dentro del laboratorio VirtualBox `gminst4ll-analysis` usando FakeNet-NG con
> respuestas personalizadas que replican el contenido real documentado de los dead-drops.

## 1. Motivación

La cadena de infección es dirigida por configuración externa (dead-drop resolver):
los payloads no llevan C2 embebido sino que lo leen de pastebins en ejecución.
Sin respuestas válidas, el malware permanece dormido — lo observado en la primera
campaña dinámica. Este experimento reconstruye esa infraestructura dentro del lab.

## 2. Contenido servido (fuentes: docs/04 OSINT + decompilación PyInstaller)

| Endpoint reconstruido | Contenido servido | Fuente del dato |
|---|---|---|
| `pastebin.com/raw/FgUMQ9vE` | `7675556882:AAFm…<redacted>` + chat ID `6820…<redacted>` | OSINT documentado (paste activo) |
| `pastebin.com/raw/E3s5iTTz` | URL Dropbox SystemSP.rar completa con rlkey/st | OSINT documentado |
| `dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar` | SystemSP.rar **real** (4.014 bytes, evidencia preservada) | muestra original |
| `github.com/boycots563/wlt56/.../Windows Compatibility Agent.exe` | payload real (12,37 MB) | muestra original |
| `.../Windows_Compatibility_Agent_Host.exe` | payload real (8,46 MB) | muestra original |

Implementación: `GminstProvider.py` (provider dinámico FakeNet, `HttpDynamic`) +
`custom_gminst.ini` asociado a HTTPListener80/443 vía directiva `Custom` en `default.ini`.
El provider registra cada hit en `provider_hits.log` — telemetría de endpoints exactos.

## 3. Hallazgos de ingeniería de laboratorio (lecciones)

1. **FakeNet responde DNS por defecto con `192.0.2.123`** (TEST-NET-1, no enrutable) y
   depende del driver WinDivert para redirigir. En esta VM el driver no interceptó el
   tráfico directo — solución: `ResponseA: 127.0.0.1` en `[DNS Server]` para que los
   clientes conecten directamente a los listeners locales.
2. **`copyto` de guestcontrol NO sobrescribe archivos existentes** y falla en silencio —
   patrón fiable: borrar en guest antes de copiar, o copiar directorio recursivo y aplanar.
3. Las secciones custom de FakeNet exigen `HttpHosts`/`HttpURIs` aunque uses provider dinámico.
4. **FakeNet instala su CA (`fakenet.flare`) en el almacén raíz de Windows** — los clientes
   que validan contra el almacén del sistema (.NET/Pulsar, rustls-native) confían en la
   interceptación TLS. Python-requests requiere `REQUESTS_CA_BUNDLE` (variable de entorno
   que requests sí honra) — configurada a nivel Machine en la VM.
5. ~~El listener TLS de FakeNet 3.5 está completamente roto~~ **CORREGIDO 15/12:** el
   listener TLS sí completa handshakes y sirve respuestas. Los fallos iniciales eran una
   mezcla de artefacto de prueba PowerShell, validación de revocación Schannel y certificados
   generados sin extensiones exigidas por OpenSSL. El bloqueo posterior real fue el diverter
   WinDivert (`WinError 87`) con datagramas loopback grandes, no el handshake TLS.

## 4. Validación end-to-end (12/15/2026 ~00:28)

```
GET http://pastebin.com/raw/FgUMQ9vE → HTTP 200:
7675556882:AAFm…<redacted>
6820…<redacted>
```

La cadena completa de interceptación HTTP funciona: DNS fake → listener → provider →
contenido real del dead-drop. HTTPS interceptado pendiente por el fallo del listener TLS.

## 5. Resultados de la ejecución de la cadena contra la infraestructura

(ver sección de resultados — completada tras la observación)

### Resultados observados (sesión 12/15/2026 00:23–00:40 UTC)

- **Validación de la vía HTTP: EXITOSA.** La petición de prueba a `pastebin.com/raw/FgUMQ9vE`
  devolvió exactamente el token y chat ID servidos — DNS fake, listener, provider y contenido
  funcionan end-to-end.
- **La cadena no progresa porque el malware usa exclusivamente HTTPS** y el handshake TLS
  contra el listener de FakeNet falla en esta build (32-bit frozen). TREZ_cor muere en
  segundos al no obtener configuración — comportamiento consistente en todos los lanzamientos.
- `provider_hits.log` confirma que **ningún proceso malware alcanzó a completar una petición** —
  mueren en la fase TLS. Este es el bloqueo único y preciso identificado.
- Se configuró `REQUESTS_CA_BUNDLE`/`SSL_CERT_FILE` a nivel Machine apuntando a la CA de
  FakeNet (requests/python la honrarían si el listener TLS funcionase), y la CA ya está en
  el almacén raíz de Windows (clientes .NET/schannel quedarían cubiertos).
- 5 PCAPs capturadas en `C:\fakenet\packets_*.pcap` dentro de la VM (pendiente extracción;
  los ClientHello/SNI de los intentos del malware son evidencia de endpoints exactos).

### Puntos de continuación documentados (próxima sesión)

1. **Depurar el listener TLS de FakeNet**: probar `openssl s_client -connect 127.0.0.1:443`
   dentro del guest para ver el error del lado servidor; revisar si la build 3.5 frozen tiene
   el bug conocido con TLS en Windows y valorar FakeNet-NG Linux-style o versión Python viva.
2. **Arquitectura alternativa más robusta**: servir la infraestructura desde el HOST en la red
   host-only (192.168.56.1) con un mitm propio en Python (mitmproxy o servidor TLS manual con
   la CA de fakenet). Control total, logging nativo, sin dependencias del guest.
3. **Extraer las PCAPs** (`copyfrom` requiere investigar el flag correcto — falló con error 5×).
4. Tras resolver TLS: relanzar cadena y observar descarga de SystemSP.rar, ejecución de
   rodendron/max.vbs, cadena babuchen, instalación de Pulsar, persistencia UserInit/safeboot,
   activación del clipper (test de portapapeles preparado en `C:\tools`).
5. Volcar memoria de Pulsar **tras** obtener configuración — la config C2 descifrada debería
   materializarse en memoria (el intento previo con malware dormido fue negativo, coherente).

### Artefactos host-side del experimento

- `derived/lab/fakenet-custom/GminstProvider.py` — provider de la infra reconstruida
- `derived/lab/fakenet-custom/custom_gminst.ini` — wiring de listeners
- `derived/lab/fakenet-custom/default.ini` — config FakeNet corregida (ResponseA 127.0.0.1 + Custom)
- `derived/lab/fakenet-custom/` — payloads reales servidos (SystemSP.rar, WCA, WCA-Host, pulsar)

### Conclusión probatoria

Aunque la cadena completa no progresó por el bloqueo TLS, el experimento demuestra y documenta:
(1) la arquitectura dead-drop del malware es exactamente la documentada estáticamente — los
procesos mueren sin configuración externa; (2) la infraestructura es reconstruible en lab con
el contenido real preservado; (3) el punto único de fallo está acotado al listener TLS de
FakeNet, con dos vías de resolución definidas.

---

## 6. Actualización decisiva (15/12/2026 07:28–09:15 UTC)

### 6.1 Diagnóstico TLS corregido

El servidor TLS de FakeNet **sí funciona**. `curl --ssl-no-revoke` recibió `HTTP/1.0 200 OK`;
el fallo de curl validador era Schannel `0x80092012` (revocación), no un handshake roto.
`requests` reveló el defecto real de los certificados dinámicos: `Missing Authority Key
Identifier`. Se generó y desplegó una CA estática de laboratorio con hojas SAN/SKID/AKID,
KeyUsage y EKU correctos. Huella CA SHA256:
`4df0265cb2bc1db66fba31c62e495faac06260fc3390a72282ef4219a1c099b7`.

Con esa CA, `kamzat` validó HTTPS y alcanzó el endpoint reconstruido de Dropbox. La descarga
del cuerpo falló después por el problema real de transporte:

```text
[Diverter] ERROR: Failed to send outbound loopback TCP packet
[Diverter] [WinError 87] The parameter is incorrect.
```

Es el problema conocido de pydivert/WinDivert con buffer de 1500 bytes. Un ZIP pequeño de
755 bytes progresó hasta la siguiente fase; la descarga grande de `appy.exe` quedó truncada.
`DivertTraffic: No` tampoco es utilizable en esta build: FakeNet termina con
`UnboundLocalError: fn_addr` antes de abrir listeners.

### 6.2 Infraestructura autónoma sin WinDivert

Se implementó `scripts/dynamic/gminst_infra_server.py` como servidor de laboratorio stdlib-only:

- DNS UDP/53 → `127.0.0.1` para registros A;
- HTTP/80 y HTTPS/443 con certificados estáticos por SNI;
- respuestas Pastebin/Dropbox/GitHub/Telegram;
- logging de método, host, path, tamaño/hash de POST y User-Agent.

Validación: el paste HTTPS respondió 200/114 bytes y `appy.exe` respondió 200 con exactamente
1.950.208 bytes sin resets. Es una sustitución controlada de laboratorio, no una emulación
completa de FakeNet: no genera PCAP WinDivert ni cubre todos los protocolos.

### 6.3 Progresión dinámica completa de kamzat/WCA

Tras borrar la marca de ejecución única, la ejecución capturada confirma:

```text
[DEBUG] Generated random directory name: tY72hv6bsl
[DEBUG] Download completed and saved to: C:\tY72hv6bsl\start.zip
[DEBUG] Extraction successful
[DEBUG] Flag file created at: C:\Users\analyst\AppData\Local\Temp\patchupdate411.flag
[DEBUG] Searching for EXE 'Process Guard Runtime Observer.exe'
[DEBUG] Found EXE: C:\tY72hv6bsl\Process Guard Runtime Observer.exe
[DEBUG] Launching EXE: C:\tY72hv6bsl\Process Guard Runtime Observer.exe
[DEBUG] Download completed and saved to: C:\tY72hv6bsl\appy.exe
[DEBUG] Launching appy.exe: C:\tY72hv6bsl\appy.exe
[DEBUG] appy.exe launched successfully
```

Correcciones de alto valor:

1. La marca anti-repetición está en **`%TEMP%\patchupdate411.flag`**, no en `C:\`.
2. El binario esperado en `start.zip` es exactamente **`Process Guard Runtime Observer.exe`**.
3. `start.zip` original sigue sin estar preservado. Se usó AES-ZIP sintético (`zoro`) con un
   marker benigno; valida flujo, no contenido original.
4. `appy.exe` servido es Pulsar real SHA256
   `5B20CB36ABBACC69EE5D0C7008F1AD081DB2767625659B4BB8EBA6ECC511BD2A`.

El marker benigno escribió `C:\synthetic_start_marker.log`, confirmando ejecución del stage
extraído. Directorio oculto y hashes quedaron en
`derived/lab/dyn/infra-run/kamzat-infra-run.named.final.log`.

### 6.4 Pulsar vivo, dead-drop y memoria

`appy.exe` quedó residente (14 hilos, ~53 MB) y consultó sin User-Agent:

```text
GET https://pastebin.com/raw/H2JvSRJP
```

La respuesta servida fue provisional (`OK`) porque el contenido real de ese paste no está
preservado. No se observaron otras conexiones TCP salientes del proceso en la ventana.

Volcado completo del proceso vivo:

- `derived/lab/dyn/dumps/appy_live_config.dmp`
- 180.655.332 bytes
- SHA256 `04744a709cb417644a76100845ae29ffc25918b08dfe10188e965f03a473aafa`

Carving inicial (`appy_live_config_carve.json`) recuperó cadenas UTF-16 contiguas coherentes
con configuración materializada:

```text
1.6.6
https://pastebin.com/raw/H2JvSRJP
SubDir
Service Runtime Management Agent.exe
126cc3d8-6874-4a8f-8938-217d6f35d25e
TaskServiceUpdate
Logs
```

Esto confirma el dead-drop dinámico y la configuración en memoria; no demuestra conexión C2
exitosa. No se observaron entradas Run/RunOnce ni instalación de `Service Runtime Management
Agent.exe` en la ventana — probablemente dependen de respuesta válida/C2.

### 6.5 Clipper

Dos pruebas BTC canario no mostraron sustitución del portapapeles. Resultado: **no observado**,
no refutación; la activación puede depender de configuración/C2.

### 6.6 Evidencias y herramientas persistentes

- `scripts/dynamic/gminst_infra_server.py` — infraestructura autónoma DNS/HTTP(S);
- `scripts/dynamic/parse_fakenet_pcap.py` — parser reproducible PCAP DLT_RAW;
- `derived/lab/dyn/evidence-20261215-fakenet/pcap-summary.{json,md}`;
- `derived/lab/dyn/infra-run/infra_hits.final.log`;
- `derived/lab/dyn/infra-run/kamzat-stdout-named.log`;
- `derived/lab/dyn/infra-run/synthetic_start_marker.log`;
- `derived/lab/dyn/dumps/appy_live_config.dmp` + `appy_live_config_carve.json`.

### 6.7 Próximo bloqueo real

Ya no es TLS. Los siguientes bloqueos son: reconstruir/inferir el contenido de
`pastebin.com/raw/H2JvSRJP`, emular el C2 de Pulsar si procede, observar persistencia tras una
respuesta válida y depurar TREZ/SystemSP como vector independiente. TREZ siguió residente pero
sin red/progresión atribuible en esta campaña.

## 7. C2 Pulsar emulado y clipper activado (15/12/2026, 10:05 UTC)

### 7.1 Parche controlado del pin criptográfico

Para emular el C2 sin alterar la lógica del cliente se generó una variante de laboratorio de
`pulsar_appy.exe` que sustituye dos blobs cifrados de configuración: el certificado pinneado y la
firma RSA asociada. El parche preserva tamaño y estructura del user-string heap de .NET.

Hallazgo clave: la firma no se genera sobre `SHA256(masterKey)` como mensaje ya hasheado, sino
sobre `masterKey` usando RSA/SHA256; `VerifyHash` recibe el digest precalculado
`SHA256(masterKey)`. La primera iteración firmó el hash y produjo doble hash, por lo que el cliente
salía antes de resolver el dead-drop. La corrección se validó verificando también la firma original
contra la clave pública original.

Artefactos de laboratorio:

- patcher: `scripts/dynamic/patch_pulsar_labcert.py`;
- binario parcheado final SHA256 `fb021688cd2e89495faabcf026a2426114e8fd22e5c51d47a07eb1552ed5ea95`;
- certificado laboratorio SHA256 `d5b1f49c9fa3ded2e450a1d206f95a1100ce6f466fa306c848a34ad1cfbbf9c4`;
- firma laboratorio SHA256 `f6d612e59e327be671ae886557b88f42c49800eb061640ff1a7eb4bfaa7acc8a`.

El binario original SHA256 `5b20cb36abbacc69ee5d0c7008f1ad081db2767625659b4bb8eba6ecc511bd2a`
permanece preservado; la variante parcheada solo se usa para ejecución controlada.

### 7.2 Dead-drop y conexión TLS C2

El contenido mínimo suficiente del dead-drop dinámico quedó validado experimentalmente como una
lista `host:puerto` en texto claro. En laboratorio se sirvió:

```text
127.0.0.1:4444
```

`kamzat` repitió la cadena completa y lanzó la variante parcheada desde
`C:\SbR0hoXIYa\appy.exe`. El cliente estableció conexión TLS persistente:

```text
TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384
127.0.0.1:57558 -> 127.0.0.1:4444
```

En el frame de identificación de 714 bytes se observaron versión `1.6.6`, Windows 10 Pro 64 Bit,
cuenta `Admin`, país `United States/US`, ID
`3074EB62BF86B16C040E0E7B9C649EE151AED66BD3768A6F60E7A0C722CC7577B`, usuario `analyst`, equipo
`ANALYSIS-VM`, tag `HAX1` y clave `73DFD4EE13E7B50468F7BC26F31DD5F1B55A8173`.

### 7.3 Tipos protobuf-net confirmados dinámicamente

La numeración inferida del orden de clases en Pulsar.Common quedó validada por los frames recibidos:

- subtype 13 `SetStatus` — mensajes de error/telemetría;
- subtype 20 `SetUserActiveWindowStatus` — frame vacío de 3 bytes en la ventana observada;
- subtype 21 `SetUserClipboardStatus` — texto del portapapeles;
- subtype 36 `ClientIdentification` — identificación inicial;
- subtype 37 `ClientIdentificationResult` — respuesta de aceptación enviada por laboratorio;
- subtype 59 `DoGetAddress` — solicitud clipper de dirección de reemplazo;
- subtype 60 `DoSendAddress` — respuesta clipper con dirección controlada.

El servidor laboratorio responde ahora `ClientIdentificationResult(Result=true)` con frame subtype37
y responde a `DoGetAddress` con `DoSendAddress` subtype60.

### 7.4 Clipper activado dinámicamente — resultado positivo

Prueba controlada:

```text
portapapeles inicial: 1NEWCLIPT3STABCDEFGHIJKLMNOP
después de 8 s:       1LABCLIPT3ST11111111111111111111
después de 15 s:      1LABCLIPT3ST11111111111111111111
```

Telemetría C2 correspondiente:

```text
C2-FRAME subtype21 ClipboardText=1NEWCLIPT3STABCDEFGHIJKLMNOP
C2-FRAME subtype59 Type=BTC
C2-CLIPPER-REQUEST type=BTC replacement=1LABCLIPT3ST11111111111111111111
C2-TX DoSendAddress len=37
C2-FRAME subtype21 ClipboardText=1LABCLIPT3ST11111111111111111111
```

Esto confirma dinámicamente el flujo completo del clipper: monitor `WM_CLIPBOARDUPDATE`, regex BTC,
envío del contenido al C2, solicitud `DoGetAddress(BTC)`, recepción `DoSendAddress` y sustitución
local del portapapeles. La dirección de reemplazo es sintética y controlada por laboratorio. El
comportamiento observado es de la lógica original del cliente, ejecutada con certificado/firma
sustituidos para emulación.

### 7.5 Persistencia en esta build

No aparecieron `AppData\Roaming\SubDir`, `Service Runtime Management Agent.exe`, valores Run/RunOnce
ni tarea `TaskServiceUpdate`. Esto no es una ausencia de capacidad: la configuración descifrada muestra
que esta build tiene desactivadas las flags de instalación/persistencia (`6mlKoJy774BXI=false`,
`KFnu2wW0aq=false`). Los nombres `SubDir`, `Service Runtime Management Agent.exe` y
`TaskServiceUpdate` sí forman parte de la configuración, pero la muestra observada no estaba
configurada para instalarlos.

### 7.6 Evidencias persistidas

- `derived/lab/dyn/pulsar-c2-run/` — frames protobuf-net capturados, log C2 y validación clipboard;
- `derived/lab/dyn/pulsar-c2-run/infra_hits_after_clipper.log`;
- `derived/lab/dyn/pulsar-c2-run/clipper-validation.txt`;
- `scripts/dynamic/gminst_infra_server.py` — ahora incluye listener C2 y respuestas protobuf-net;
- `scripts/dynamic/patch_pulsar_labcert.py` — parche controlado certificado+firma.

Limitaciones: la ejecución usó certificado/firma de laboratorio y `start.zip` sintético; el C2 real,
contenido original del paste y wallets reales del operador siguen sin estar preservados.

### 7.7 Comandos C2 benignos ejercitados

Tras aceptar la identificación, la infraestructura envió dos comandos de solo lectura para validar
procesamiento C2 más allá del clipper:

- subtype96 `GetSystemInfo`;
- subtype54 `GetKeyloggerLogsDirectory`.

El cliente respondió correctamente:

- subtype11 `GetSystemInfoResponse`, frame de 577 bytes, con CPU `Intel(R) Core(TM) i7-10700F`,
  RAM `8191 MB`, GPU `VirtualBox Graphics Adapter (WDDM)`, usuario `analyst` y equipo `ANALYSIS-VM`;
- subtype14 `GetKeyloggerLogsDirectoryResponse`, frame de 41 bytes, con ruta
  `C:\Users\analyst\AppData\Roaming\Logs`.

Esto confirma que el cliente acepta y ejecuta comandos protobuf-net del servidor emulado. No se
ejercitaron comandos intrusivos ni destructivos. Se exportaron 500 eventos recientes de Sysmon a
`derived/lab/dyn/pulsar-c2-run/sysmon-recent.txt`; esa ventana posterior no contenía coincidencias
útiles para `appy.exe`/kamzat y el análisis EVTX completo queda pendiente.

### 7.8 GetProcesses/GetDrives y volcado autenticado

Se ejercitaron además `GetProcesses` subtype94 y `GetDrives` subtype123. El cliente respondió:

- subtype95 `GetProcessesResponse`, frame de 2446 bytes, con inventario de procesos activos;
- subtype124 `GetDrivesResponse`, frame de 190 bytes, con unidades `A:\`, `C:\`, `D:\` (VBox GAs),
  `E:\` (STAGE) y `F:\` (TOOLS).

Esto amplía la validación de ejecución C2 a cuatro comandos benignos. Se generó en la VM un volcado
completo del proceso autenticado `appy.exe` PID 1940 en `C:\infra\logs\appy_c2_authenticated.dmp`
(191.498.864 bytes). La copia al host no se completó en esta sesión por limitaciones operativas de
`guestcontrol`; el artefacto sigue disponible dentro de la VM. Se copió `sysmon-eid1.txt` y se
confirmó telemetría de las acciones de análisis lanzadas mediante VBoxService; la extracción EID3/EID22
y el análisis EVTX completo quedan pendientes. No se observaron procesos TREZ/SystemSP vivos en la
consulta posterior.

### 7.9 Sysmon EID3 y extracción de memoria

El análisis dirigido Sysmon EID3 confirmó conexiones de `C:\SbR0hoXIYa\appy.exe` a
`127.0.0.1:4444` y `127.0.0.1:80` en las ventanas 10:12/10:18 UTC, corroborando de forma
independiente la telemetría del listener C2. Artefacto: `sysmon-eid3.txt`. EID22 no produjo eventos
útiles en la consulta dirigida. El volcado autenticado fue comprimido en la VM a
`appy_c2_authenticated.zip` (~71 MB); su extracción/copia completa al host quedó en curso al cierre
de esta iteración. No se ejercitaron comandos C2 intrusivos o destructivos por decisión operativa.
TREZ/SystemSP no mostró procesos vivos ni progresión atribuible.

## 8. Memoria autenticada y Sysmon dirigido (15/12/2026, 11:45 UTC)

### 8.1 Volcado autenticado extraído y analizado

El volcado comprimido sí fue extraído al host y descomprimido:

- `derived/lab/dyn/pulsar-c2-run/appy_c2_authenticated.zip` — 71.145.477 bytes;
- `derived/lab/dyn/pulsar-c2-run/appy_c2_authenticated.dmp` — 191.498.864 bytes;
- SHA256 dump `b980a0ca6484fd1a10d16e314aeb8548a270d71a7bf70fa2d8228711de393e4b`;
- carving `derived/lab/dyn/pulsar-c2-run/appy_c2_authenticated_carve.json`.

El carving confirma en memoria del proceso autenticado:

- dead-drop `https://pastebin.com/raw/H2JvSRJP` UTF-16 en offset aproximado 8325060;
- host reconstruido `127.0.0.1:4444` en ASCII/UTF-16;
- configuración `1.6.6`, `HAX1`, `SubDir`, `Service Runtime Management Agent.exe`,
  `TaskServiceUpdate`, `Logs` y mutex `126cc3d8-6874-4a8f-8938-217d6f35d25e`;
- clave maestra `73DFD4EE13E7B50468F7BC26F31DD5F1B55A8173`;
- cadenas de comandos/tipo `ClientIdentification`, `GetSystemInfo`, `DoSendAddress`;
- ambas cadenas del experimento clipper `1NEWCLIPT3STABCDEFGHIJKLMNOP` y
  `1LABCLIPT3ST11111111111111111111`, corroborando en memoria la recepción/sustitución;
- material del certificado de laboratorio `labc2`.

### 8.2 Sysmon dirigido

Se exportaron y copiaron artefactos dirigidos:

- `sysmon-eid1-1200.txt`;
- `sysmon-eid11-1200.txt`;
- `sysmon-eid12-1200.txt`;
- `sysmon-eid13-1200.txt`;
- `sysmon-eid3.txt`;
- `sysmon-systematic-events.json` y `sysmon-systematic-summary.md`.

La ventana EID1 disponible en las exportaciones recientes no alcanzó la creación original de
`kamzat`/`appy.exe`; sí quedaron confirmados eventos EID3 de `C:\SbR0hoXIYa\appy.exe` hacia
`127.0.0.1:4444` y `127.0.0.1:80` en las ventanas 10:12/10:18 UTC. EID22 no produjo eventos útiles.
Las consultas por rango horario con `Get-WinEvent`/XPath no devolvieron resultados por problemas de
interpretación horaria/filtrado; el análisis completo del EVTX sigue siendo una mejora pendiente,
aunque la conexión C2 ya está corroborada por Sysmon EID3 e infra_hits.

## 9. TREZ/SystemSP: decisión dinámica de seguridad

El vector SystemSP ya está resuelto estáticamente en `SYSTEMSP-ANALISIS.md`: `max.vbs` modifica
UserInit y exclusiones de Defender, `babuchen.bat` desinstala/sabotea AV, desactiva Windows Update,
altera recuperación y fuerza reinicio, y `WinStatChecking.bat` envenena hosts/DNS. Por ello no se
ejercitó la cadena SystemSP en la VM viva actual: no es un comando benigno y causaría cambios
destructivos aunque la VM sea desechable. TREZ/SystemSP no mostró procesos vivos ni progresión
atribuible en la ventana analizada. La progresión dinámica segura requeriría snapshot limpio,
artefactos sustituidos por markers y desactivación controlada de las acciones destructivas.

## 7. Campaña neutralizada TREZ/SystemSP desde snapshot limpio (2026-12-15, segunda ventana)

Se restauró `clean-tooled` y se preparó la infraestructura para el vector SystemSP. Resultados verificados:

1. El archivo servido en guest como `C:\infra\data\SystemSP.rar` coincide exactamente con el RAR neutralizado local, SHA256 `3195bd100511b167a03e02b87caf661ab2609d693c94d8bcb28f0e37a1bbfe0f`.
2. La sospecha de omisión de `max.vbs` quedó descartada: `Rar.exe l -pzoroz` lista cuatro archivos (`max.vbs`, `babuchen.bat`, `rodendron.vbs`, `WinStatChecking.bat`). Las cabeceras están cifradas, por eso los nombres no aparecen en texto claro.
3. La causa inicial de dormancia de TREZ fue trivial pero decisiva: el snapshot limpio no tenía `VCRUNTIME140.dll`. VirtualBox screenshot mostró el error `The code execution cannot proceed because VCRUNTIME140.dll was not found`. El proceso quedaba con un hilo/CPU≈0 detrás de un diálogo modal.
4. La DLL copiada desde el host (123.472 bytes) no fue suficiente de forma consistente. La DLL `VCRUNTIME140.dll` incluida en el payload PyInstaller de la infraestructura (178.616 bytes) sí permitió ejecución reproducible.
5. Tras corregir el runtime, TREZ creó el marcador `%TEMP%\seksys7netsy` y realizó la secuencia de red inicial: DNS de `www.reddit.com` y fallback HTTPS a `https://pastebin.com/raw/FgUMQ9vE`, servido con 57 bytes (`token-paste`). No se observó HTTP a Reddit porque la infraestructura no tenía certificado estático específico para `www.reddit.com`.
6. No se observó solicitud a `api.telegram.org`, ni descarga de `SystemSP.rar`, ni acceso a `E3s5iTTz` atribuible a TREZ durante las ventanas ejecutadas. El bloqueo exacto queda en la fase stealer/exfiltración; los tokens Discord sembrados artificialmente no bastaron para forzar exfiltración.
7. El snapshot limpio no tenía ningún extractor soportado (`WinRAR`, `7-Zip`, `Bandizip`, `PeaZip`). Se copió `UnRAR.exe` a `C:\Program Files\WinRAR\UnRAR.exe` como dependencia controlada.
8. Al pre-posicionar el RAR neutralizado como `%PROGRAMDATA%\archive.rar` y relanzar TREZ, apareció `%PROGRAMDATA%\TXT1` (longitud 0 en la ventana observada). Esto confirma que TREZ alcanzó al menos el inicio de la lógica batch embebida que crea el log diagnóstico.
9. No se observó extracción de `%PROGRAMDATA%\SystemSP\SystemSP\max.vbs` ni ejecución de los scripts neutralizados. La reinterpretación estática indica que la comprobación `sc query Themes | find RUNNING` bifurca a `normal_mode` en arranque normal y la extracción parece reservada al flujo de modo seguro; por tanto pre-posicionar el archivo no basta en modo normal.
10. Como medida de seguridad se ejecutó `shutdown /a` y `bcdedit /deletevalue {default} safeboot`. Después `bcdedit` no mostró `safeboot` y `UserInit` permaneció como `C:\Windows\system32\userinit.exe,`. Aun así, la VM debe seguir tratándose como contaminada.

Evidencias principales:

- `derived/lab/dyn/screens/trez_screen.png` — error inicial VCRUNTIME.
- `derived/lab/dyn/screens/trez_system_exception.png` — señuelo `System Exception`.
- `derived/lab/dyn/systemsp-evidence/systemsp-evidence.zip` — EVTX Sysmon completo exportado (~64 MB sin comprimir) e `infra_hits.log`.
- `derived/lab/dyn/systemsp-evidence/infra_hits_final.log` — hits finales de infraestructura.
- `derived/lab/systemsp-neutralized/SystemSP-neut.rar` — RAR neutralizado verificado.

Conclusión: la dinámica SystemSP quedó sustancialmente acotada, pero no completada. Se confirmaron bloqueantes ambientales concretos (VC runtime ausente, extractor ausente) y el inicio de la lógica batch (`TXT1`), pero no se completó descarga/extracción/ejecución neutralizada. El siguiente experimento debe usar un snapshot limpio con `VCRUNTIME140.dll` y WinRAR preinstalados, certificado para `www.reddit.com`, seeding de tokens validado por Sysmon, y preferiblemente arranque controlado en modo seguro o parche/neutralización del propio TREZ para impedir `bcdedit`/persistencia antes de llegar al flujo de extracción.

## 10. Campaña TREZ/SystemSP v2 y análisis EVTX offline (15/12/2026, 13:10 UTC)

### 10.1 Infraestructura v3 desplegada

Se desplegó en la VM la infraestructura v3 reconstruida desde `scripts/dynamic/gminst_infra_server.py`.
Hash del ejecutable en host y guest:

```text
36378557CEC7EA364ABB928041932E938D6049D51B7175A69BD0A4F423CA6BFA
```

La variante v3 sirve explícitamente `403 blocked` para el dead-drop Reddit documentado. Esto no es un fallo del laboratorio: reproduce el estado real observado del dead-drop y obliga a ejercitar el fallback Pastebin del implante. La secuencia observada en `infra_hits_v2.log` fue:

1. DNS `www.reddit.com` → loopback;
2. HTTPS Reddit con UA Chrome-like → `403`, 7 bytes, label `reddit-blocked-fallback`;
3. HTTPS `pastebin.com/raw/FgUMQ9vE` sin User-Agent → `200`, 57 bytes, label `token-paste`.

Esto confirma que TREZ alcanzó y procesó el control de red inicial hasta el fallback. No se observaron solicitudes posteriores a `api.telegram.org`, `pastebin.com/raw/E3s5iTTz` ni Dropbox/SystemSP.

### 10.2 TREZ parcheado y prueba pre-posicionada

Se incorporó `scripts/dynamic/patch_trez_systemsp_safe.py`, que crea una copia de laboratorio sin modificar el original. La copia usada fue `C:\tools\TREZ_cor_systemsp_safe.exe` y aplicó seis parches de igual longitud:

- `RUNNING` → `XXXXXXX` para forzar la rama de extracción;
- `NET SESSION` → `exit /b` para terminar antes de la sección administrativa;
- neutralización defensiva de autoelevación, `UserInit`, `bcdedit safeboot` y `shutdown`.

Con `C:\infra\data\SystemSP.rar` pre-posicionado como `C:\ProgramData\archive.rar`, TREZ creó `C:\ProgramData\TXT1` y quedó residente con ventana `System Exception`. Al pulsar el botón `OK` del señuelo, el proceso terminó. No se observó extracción automática ni ejecución automática de `max.vbs`.

La extracción manual con el mismo comando/documento de dependencia sí funcionó:

```text
C:\Program Files\WinRAR\UnRAR.exe x -y -pzoroz C:\ProgramData\archive.rar C:\ProgramData\SystemSP\SystemSP\
```

Resultado: `max.vbs`, `babuchen.bat`, `rodendron.vbs` y `WinStatChecking.bat` extraídos correctamente. Por tanto el RAR, la contraseña `zoroz` y el extractor no eran el bloqueo.

### 10.3 Validación controlada de los scripts SystemSP neutralizados

Tras la extracción manual se ejecutó controladamente:

```text
wscript.exe C:\ProgramData\SystemSP\SystemSP\max.vbs
```

Esto validó el subsistema SystemSP neutralizado, aunque **no** constituye prueba de que TREZ llegara a invocarlo automáticamente. `C:\ProgramData\SystemSP-neutralized.log` registró:

- inicio de `max.vbs`;
- simulación de persistencia `UserInit` sin modificar el valor real;
- simulación de exclusiones Defender;
- lanzamiento de `babuchen.bat`;
- simulación de desactivación AV/Windows Update/WinRE y persistencia RunOnceEx;
- lanzamiento de `rodendron.vbs` y `WinStatChecking.bat`;
- creación de `C:\ProgramData\TXT2`;
- reinicio controlado tras 5 segundos.

Estado posterior verificado:

- `UserInit` permaneció normal: `C:\Windows\system32\userinit.exe,`;
- no apareció valor `safeboot` en `bcdedit`;
- la VM arrancó correctamente tras el reinicio;
- las acciones destructivas quedaron sólo registradas como simuladas.

Evidencia exportada: `derived/lab/dyn/systemsp-v2-evidence.zip` (3.987.715 bytes), con EVTX Sysmon, logs, markers y scripts extraídos.

### 10.4 Análisis offline del EVTX de la primera campaña

El EVTX `derived/lab/dyn/systemsp-evidence/sysmon-systemsp.evtx` fue analizado offline mediante exportación XML nativa de Windows (`wevtutil /lf:true`). El volcado filtrado quedó en:

```text
derived/lab/dyn/systemsp-evidence/sysmon-first-1-3-11-12-13-22.xml
derived/lab/dyn/systemsp-evidence/sysmon-first-relevant-compact.txt
```

Hallazgos Sysmon relevantes de la primera campaña:

- EID1: lanzamiento de `C:\tools\TREZ_cor.exe`;
- EID1: proceso hijo `cmd.exe /C "tasklist /FO CSV /NH"`;
- EID11: creación de `%TEMP%\seksys7netsy` por TREZ;
- EID22: consulta DNS `www.reddit.com` atribuida a TREZ;
- EID3: conexión de TREZ a `127.0.0.1:443`;
- EID12: acceso/apertura de claves `Tcpip\Parameters`, `SCHANNEL` y `SystemCertificates`;
- EID13: telemetría BAM de ejecución, sin valor forense adicional de configuración.

No aparecieron en esa ventana eventos de extracción UnRAR, ejecución `wscript` ni creación de `SystemSP`. Esto corrobora independientemente que la primera campaña llegó a red inicial pero no completó la cadena.

### 10.5 Limitación del EVTX v2

El EVTX exportado tras la campaña v2 (`sysmon-systemsp-v2.evtx`) contiene miles de eventos, pero el subconjunto EID1/3/11/12/13/22 no contiene eventos TREZ/wscript de la ventana anterior al reinicio. Sí contiene la recolección posterior de evidencia. Por tanto no puede usarse para afirmar ausencia o presencia de syscalls/procesos en la ventana v2; es una laguna de cobertura temporal de Sysmon en esa sesión. La evidencia v2 principal sigue siendo `infra_hits_v2.log`, los artefactos de filesystem y el log neutralizado.

### 10.6 Conclusión acotada

La campaña v2 resolvió el bloqueo de infraestructura Reddit/Pastebin y demostró que TREZ ejecuta el fallback Pastebin. También validó que el paquete SystemSP neutralizado y sus scripts funcionan cuando son extraídos/ejecutados manualmente. Sin embargo, la integración automática TREZ → exfiltración/condición intermedia → descarga/extracción → ejecución de `max.vbs` no quedó demostrada. El bloqueo restante se sitúa antes de la invocación automática de la lógica final, probablemente en la fase stealer/exfiltración o en una condición interna posterior al fallback Pastebin.

## Reversing estático del gate TREZ (post-backlog, sesión continuación)

### Orquestador principal `0x140007e10..0x140008232` (llamado desde main thunk `0x14000d690`)

Flujo reconstruido con .pdata + Capstone:

1. Llama `marker` (`0x14001ba50`): construye `%TEMP%\seksys7netsy`; si el archivo **existe** devuelve 1 y el orquestador **sale inmediatamente** (anti-reinfección); si no existe lo crea y continúa.
2. Construye `%PROGRAMDATA%\TXT1` y `%PROGRAMDATA%\TXT2` y comprueba existencia (`0x14000a0c0` = Path::exists). **Si cualquiera de los dos existe → sale sin hacer nada más.**
3. Llama `config-resolver` (`0x14001ad80`): primero `reddit_fetch` (`0x14001ca50`); si falla (Err) → `pastebin_fetch` (`0x14001d510`). Confirma Reddit primario/Pastebin fallback.
4. Si resolver Ok → scan orquestador (`0x14001c570`) que invoca browser scan (`0x14001dcc0`) y discord scan (`0x14001ee60`).
5. Si scan **no vacío** → exfiltración Telegram (`0x14001bbe0`). Si vacío → se salta Telegram.
6. **En TODAS las rutas terminales** (resolver Err, scan vacío, post-Telegram) llama endgame thunk (`0x14001ae00` → `0x140008740`), que invoca `0x1400164f0` registrando dos punteros de código (`0x14000d7xx` region, combinadores de futures tokio) → la descarga SystemSP es parte de la cadena async de main.

### Descargador SystemSP `0x140006b90` (via thunk `0x14002e240`, invocado desde `0x14000d720` en la composición async de main)

- URL **hardcoded**: `https://www.dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar?rlkey=p7btu00r5x0gxiqnfafb5py44&st=qpo45q9p&dl=1` — NO requiere el paste `E3s5iTTz` para descargar (el paste puede ser mecanismo de actualización/backup).
- Cliente HTTP con UA `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`, Accept `*/*`, timeout 30s.
- Descarga a `%PROGRAMDATA%\archive.rar` en chunks de 1000 bytes.

### Batch embebido completo (extraído de rdata, archivo `derived/lab/systemsp-neutralized/embedded_batch_full.txt`)

Lógica de DOS FASES confirmada:
- `sc query Themes | find "RUNNING"` → errorlevel 0 (arranque normal) → `:normal_mode` → elevación UAC en bucle → `:admin_section` → persistencia UserInit + `bcdedit safeboot minimal` + `shutdown /r /t 300`. **NO extrae nada en arranque normal.**
- errorlevel 1 (safe mode, Themes detenido) → extracción de `%PROGRAMDATA%\archive.rar` con UnRAR/WinRAR/7z/Bandizip/PeaZip (`-pzoroz`) → espera `max.vbs` → lo ejecuta.
- El batch **no descarga nada**: la descarga la hace el binario Rust.
- `TXT1` se crea al inicio del batch (`echo System diagnostic log`); `TXT2` es marcador de finalización: si existe, el batch sale.
- **El parche RUNNING→XXXXXXX invierte correctamente la decisión**: fuerza la rama de extracción en arranque normal.

### Implicación dinámica

El diseño real: fase 1 normal = persistencia + safeboot + reinicio; fase 2 safe mode = extracción + ejecución. La observación de "TXT1 sin extracción" en campañas previas es **comportamiento esperado** en arranque normal, no un fallo. La descarga Dropbox nunca se observó: hipótesis de que la cadena async se bloquea aguas arriba (diálogo modal "System Exception" en el thread principal, o scan de tokens vacío/branch no completada). Experimento de seeding de tokens Discord cifrados realistas (DPAPI+AES-GCM) en curso para validar la hipótesis del gate de exfiltración.

Artefactos de reversing: `derived/lab/systemsp-neutralized/main_orchestrator.asm`, `endgame.asm`, `embedded_batch_full.txt`, `seed_master.ps1`.

### Hipótesis final del gate de descarga (pendiente de validación dinámica)

Evidencia clave de campaña 1: el batch alcanzó `admin_section` (shutdown armado, UserInit modificado) **sin hit Dropbox en la infra**. Explicación más probable: en campaña 1 FakeNet interceptaba todo, la "descarga" resolvió contra el dropbox falso de FakeNet (contenido basura), y el batch se ejecutó igual porque **la descarga, escritura y ejecución del batch están encadenadas dentro de la función `0x140006b90` o la composición async de main sin validación del contenido**. En campaña v2 (infra v3 real, sin FakeNet) la descarga nunca se inició: ni siquiera DNS de dropbox. Hipótesis abiertas para la próxima sesión:

1. El código Rust espera (`await`) a que el proceso batch termine; el batch en rama extracción entra en `wait_loop` infinito si falta `archive.rar`/`max.vbs` → deadlock que impide la descarga posterior (orden batch→descarga) o la cadena queda bloqueada en el diálogo modal.
2. La descarga está condicionada al resultado del scan de tokens (hipótesis gate exfiltración) — experimento de seeding DPAPI+AES-GCM preparado en `derived/lab/systemsp-neutralized/seed_master.ps1` + `seed_key.bin`/`seed_logline.txt`, no llegó a ejecutarse por agotamiento de sesión y fallo de credenciales guestcontrol tras el reinicio (resuelto: password real `Malware2026!` documentado en `derived/lab/vbox-lib.sh` como `$GP`).
3. Falta leer las líneas 240-482 de `endgame.asm` (post-descarga: escritura y ejecución del batch) para determinar el orden exacto descarga↔batch.

**Nota operativa crítica**: tras el reinicio del experimento SystemSP, las credenciales guestcontrol dejaron de funcionar temporalmente; la VM arrancó normal (verificado por screenshot). La contraseña correcta es `Malware2026!`. La ejecución del seeding quedó pendiente de verificación porque `seedexp.log` no se creó — probablemente el copyto/launch falló silenciosamente; reintentar en próxima sesión con verificación de `C:\infra\seed_master.ps1` presente en guest.

## 11. Experimento de seeding Discord/DPAPI y reversing del orden endgame (15/12/2026, 16:10 UTC)

### 11.1 Corrección operativa previa

El primer intento heredado de `seed_master.ps1` no era válido: el archivo contenía caracteres de control literales (`BEL`, `NUL`, `TAB`) producidos al generarlo con escapes no deseados (`C:\ProgramData\archive.rar`, `000005.log`, `C:\tools`). Además, tras el arranque de la VM los listeners 53/80/443 pertenecían a dos instancias de `fakenet.exe`, no al servidor autónomo v3. Se documenta también una incidencia operativa: al cerrar sesiones `guestcontrol` colgadas, VirtualBox devolvió `RPC_S_CALL_FAILED` y la VM pasó a `aborted`; la ejecución viva se perdió, pero los artefactos principales ya estaban extraídos y la VM era desechable/contaminada.

Acciones correctivas aplicadas:

- script reproducible corregido en `scripts/dynamic/seed_discord_trez.ps1` (sin caracteres de control; SHA256 inicial `07B977D817E340C0616D72DBC7EB7387609C506AAE9D0507ED766A75D819D899`);
- helper reproducible `scripts/dynamic/vbox_guest.py` para evitar corrupción de quoting MSYS en `guestcontrol`;
- FakeNet detenido y `C:\infra\gminst-infra-server.exe` v3 lanzado correctamente; PID listener confirmado en 53/80/443/4444;
- Sysmon64 confirmado `Running` antes del lanzamiento en ambas iteraciones.

### 11.2 Seeding y resultado dinámico

Iteración 1 (15:56:46–15:56:57 UTC): el seeding creó `%APPDATA%\discord\Local State` con `os_crypt.encrypted_key` DPAPI y un `.log` leveldb sintético con token cifrado sin prefijo `v10`. TREZ parcheado fue lanzado a las 15:56:47.855. La infraestructura registró:

```text
15:56:47.920 DNS www.reddit.com
15:56:47.999 HTTPS Reddit dead-drop -> 403 reddit-blocked-fallback, UA Chrome-like
15:56:48.022 DNS pastebin.com
15:56:48.063 HTTPS pastebin.com/raw/FgUMQ9vE sin UA -> 200, 57 bytes token-paste
```

No hubo `api.telegram.org`, `pastebin.com/raw/E3s5iTTz`, DNS/HTTPS Dropbox, `%PROGRAMDATA%\archive.rar`, `TXT1/TXT2` ni proceso TREZ residente a t+10s.

Iteración 2 (16:04:02–16:04:13 UTC): se sembraron simultáneamente tres formatos en el `.log`: token cifrado crudo `nonce||ciphertext`, token cifrado Chromium `v10||nonce||ciphertext` y token Discord/JWT sintético en claro. El formato `v10` se validó localmente por AES-GCM con la clave sembrada y descifró el token de 24/7/27 caracteres. El resultado de red fue idéntico: Reddit 403 → Pastebin token 200 y salida del proceso antes de t+10s, sin Telegram/Dropbox/E3s5iTTz/marcadores.

Conclusión dinámica acotada: **la simple ausencia de tokens Discord sembrados no explica por sí sola el bloqueo**. Quedan las hipótesis fuertes de (a) el scan no acepta la estructura leveldb/DPAPI sintética o exige otro formato exacto; (b) el scan/exfiltración aborta la ejecución antes del endgame; o (c) existe una condición anterior adicional no dependiente del contenido de tokens. El experimento no refuta completamente el gate stealer, pero sí descarta la versión más simple de “no progresa porque no hay ningún token”.

### 11.3 Orden estático descarga↔batch ya determinado

El reversing dirigido de `.pdata`/xrefs/desensamblado (`scripts/static/trez_reversing_utils.py`, salidas `keyfuncs.asm`, `async_glue.asm`, `staging_aux.asm`, `interesting_xrefs.pkl`) permitió separar las operaciones:

- `0x140006b90`: downloader SystemSP. Usa la URL Dropbox hardcoded con `rlkey`, UA Chrome-like y `Accept: */*`; referencias directas a `dl=0`/`dl=1` y a `archive.rar`.
- `0x140004100`: fetch independiente de `https://pastebin.com/raw/E3s5iTTz`, probable actualización/respaldo de la URL SystemSP.
- `0x140004640`: escribe el batch embebido (`0x14093f2b0`, longitud `0xec8`) en un `.bat` aleatorio bajo `%PROGRAMDATA%`.
- `0x140005a40`: genera el launcher VBS mediante prefijo `objShell.Run "cmd.exe /c %PROGRAMDATA%\"` + nombre aleatorio + sufijo `", 0, True...`.
- `0x140005f60`: monta y ejecuta `wscript //B <launcher>.vbs` de forma oculta.
- `0x140009130`: muestra el señuelo modal `System Exception`/`0x80004005` si no existe el marcador `TXT2`.

La composición de futures corrobora la secuencia funcional: `0x140016620` invoca el thunk del downloader (`0x14000d720 → 0x14002e240 → 0x140006b90`); `0x140016230` invoca staging (`0x14000d630 → 0x14002e230 → 0x140005f60`); `0x1400162c0` invoca el diálogo (`0x14000d660 → 0x14002e280 → 0x140009130`). En el flujo de `0x140004d30`, la evaluación del downloader aparece antes de la escritura del batch/VBS y del lanzamiento `wscript`. Por tanto, el orden diseñado es **descarga/validación de `archive.rar` → escritura batch+VBS → ejecución wscript → lógica batch**, no “batch primero y descarga después”. La hipótesis de deadlock por `wait_loop` impidiendo una descarga posterior queda debilitada: el `wait_loop` solo se alcanza después de que el downloader haya tenido oportunidad de crear `archive.rar`.

Además, el orquestador principal `0x140007e10` llama al thunk endgame (`0x14001ae00`) en todas las rutas terminales observadas: resolver erróneo, scan vacío y post-exfiltración. Esto indica que el endgame **no está condicionado estáticamente de forma simple a scan no vacío**; la interrupción probablemente ocurre antes, durante scan/exfiltración u otra comprobación temprana.

### 11.4 Evidencia generada

- `derived/lab/dyn/seedexp-20261215/seedexp.final.log` y `seedexp.v10.partial.log`
- `derived/lab/dyn/seedexp-20261215/infra_hits.final.log` y `infra_hits.v10.partial.log`
- `derived/lab/dyn/seedexp-20261215/sysmon-seedexp.evtx` (export completo, 66 MB; análisis automatizado en curso)
- `derived/lab/systemsp-neutralized/keyfuncs.asm`, `async_glue.asm`, `staging_aux.asm`, `interesting_xrefs.pkl`
- `scripts/static/trez_reversing_utils.py`, `scripts/dynamic/vbox_guest.py`, `scripts/dynamic/seed_discord_trez.ps1`


### 11.5 Sysmon de la iteración 1: punto exacto de salida

El parseo de `sysmon-seedexp.evtx` (`scripts/dynamic/parse_sysmon_evtx.py`, salida `sysmon-relevant.jsonl`) añade un dato crítico: TREZ no desapareció por inanición del monitor ni por ausencia de Sysmon. El proceso PID 5608 terminó con EID5 a las `15:56:48.644` UTC, ~0,78 s después de iniciarse. Antes de terminar:

- cargó `dpapi.dll` a las `15:56:48.090`, evidencia de que el flujo alcanzó la etapa de materialización/uso DPAPI;
- lanzó `"cmd" /C "tasklist /FO CSV /NH"` a las `15:56:48.100`, con `tasklist.exe` a las `15:56:48.172`;
- no creó `%PROGRAMDATA%\TXT1`, `TXT2`, `archive.rar`, `.bat` ni `.vbs` antes del EID5.

La pila Sysmon del `CreateProcess` de `cmd` contiene offsets internos muy relevantes: `...+0x8b35` dentro del scanner AV `0x140008980`, `+0x2e201` en su wrapper, `+0x88c8` en el adaptador async `0x140008830`, `+0x4d5c` dentro de `0x140004d30`, y `+0x1ae09` en el caller endgame. Esto demuestra dinámicamente que el scan de procesos no es una rutina aislada: se ejecuta como parte temprana de la cadena endgame/orquestación. Por tanto la salida inmediata ocurre después de Reddit/Pastebin y después/alrededor del scan AV, antes de que el downloader Dropbox produzca tráfico.

Corrección de interpretación respecto a la subsección 11.3: la composición async es más compleja que una secuencia lineal “download→batch”. `0x140004d30` comienza evaluando un future del scanner (`tasklist`) y después construye/comprueba rutas `%PROGRAMDATA%`, `TXT2`, `TXT1` y `archive.rar`; la existencia de `archive.rar` parece condicionar la generación del batch/VBS. La relación exacta entre el downloader `0x140006b90` y esta comprobación sigue abierta, pero ya no debe afirmarse sin matices que la descarga necesariamente precede a todo el staging.

### 11.6 Correcciones y experimento lab-only `skipscan` (15/12/2026, 16:40 UTC)

Dos precisiones importantes sobre la interpretación anterior:

1. En la pila Sysmon, el offset `+0x88c8` pertenece a `0x1400088b0` (scanner), no a `0x140008830` (downloader), porque `0x140008830` termina en `0x1400088a3`. La cadena correcta es: scanner `0x140008980` → wrapper → thunk → adaptador `0x1400088b0` → `0x140004d30` → endgame.
2. La iteración 2 del seeding **no llegó a sembrar realmente la variante Chromium `v10`**: en `scripts/dynamic/seed_discord_trez.ps1` la variable quedó como literal `$tokenLineV10 = '$line'` por un defecto de generación/quoting. El archivo `derived/lab/systemsp-neutralized/seed_logline_v10.txt` sí contiene una variante `v10` válida generada aparte, pero no fue la escrita en el `.log` de la VM. Por tanto el experimento no descarta formalmente el gate stealer; solo demuestra que la variante cruda y el token en claro insertado no bastaron.

Reversing adicional:

- `0x140030db0` comprueba `[obj+0x10] == 0`, coherente con “lista de procesos AV encontrados vacía”. En `0x140004d30`, lista vacía permite continuar; lista no vacía produce salida. El scan apunta a `avgnt.exe`, `avgsvc.exe`, `avastui.exe`, `avastsvc.exe`.
- `0x14001bbc0` invoca la cadena `0x140008450 → 0x140016230 → ... → 0x140005f60`. `0x140005f60` comprueba `%PROGRAMDATA%\archive.rar` y `%PROGRAMDATA%\SystemSP`; parece ser la rutina de aprovechamiento/extracción si el archivo ya existe, no el downloader.
- `0x140008830 → 0x140016620 → 0x140006b90` es la cadena del downloader Dropbox. La invocación es síncrona/catch-unwind, por lo que si realmente se alcanzara debería aparecer DNS/HTTPS Dropbox salvo fallo anterior interno.

Experimento lab-only adicional: se creó `TREZ_cor_systemsp_safe_skipscan.exe` (SHA256 `291b01823826c899facc62478f088f5d3dd181da8d9d5eb555c0410ec86fbe5b`) copiando la variante neutralizada y cambiando en `.text` offset raw `0x414b` la llamada de `0x140004d4b` por `jmp 0x140004db0` (`e9 60 00 00 00`), para omitir la evaluación inicial del scanner. La copia en guest fue verificada por tamaño y hash. Al lanzarla con marcadores limpios, el proceso siguió residente más de 60 segundos (PID 440), pero no produjo hits nuevos ni siquiera Reddit/Pastebin, ni creó `TXT1/TXT2/archive.rar`. Interpretación: el parche cambia profundamente el comportamiento y demuestra que la evaluación inicial influye en la salida rápida, pero no permite aún concluir la causa; posiblemente la variante queda bloqueada antes de la fase de red o la alteración de la máquina de estados impide la progresión normal. No usar este resultado como evidencia de la cadena real sin análisis adicional.

### 11.7 Iteración 3 con `v10` real validado (15/12/2026, 16:40 UTC)

Se corrigió `scripts/dynamic/seed_discord_trez.ps1` para insertar la variante real de `derived/lab/systemsp-neutralized/seed_logline_v10.txt`. Validación local independiente: el blob tiene longitud 91, prefijo `v10`, nonce `e23943c47278ba81c5aa2ea6` y AES-GCM con la clave sembrada descifra exactamente `MTIzNDU2Nzg5MDEyMzQ1Njc4.XayFFdQ.kxHpjv8wjnMxASBFqBoXypJLBLG` (partes de 24/7/27 caracteres, dentro del regex token observado). El script copiado a la VM fue verificado sin NUL ni caracteres de control.

La ejecución comenzó `16:40:11`, confirmó infra PIDs 1180/4028 y Sysmon `Running`, escribió `enckey len 356` y lanzó TREZ a las `16:40:12.953`. Resultado: Reddit 403 → Pastebin token 200 a las `16:40:13`; a t+10/t+20 no había proceso TREZ, marcadores, `archive.rar`, `max.vbs`, Telegram, `E3s5iTTz` ni Dropbox. Es la misma salida rápida reproducible.

Esto refuerza la refutación del gate stealer en su forma simple, aunque todavía no la cierra formalmente: la implantación leveldb es sintética y puede diferir de una base real, y hay que confirmar estáticamente si el malware acepta el prefijo `v10` o exige otra disposición exacta de clave/registro. Hallazgo estático complementario: la muestra contiene tanto `.log` como `.ldb`, el regex `dQw4w9WgXcQ:([A-Za-z0-9+/=]+)` y un regex de token tipo JWT con longitudes aproximadas 23–26/5–7/26–38. El token sembrado cumple ese formato.

### 11.8 Experimento lab-only `forcescanpass` y cautela de interpretación (15/12/2026, 16:50 UTC)

Para separar “omitir el scanner” de “forzar su resultado”, se creó en guest `TREZ_cor_systemsp_safe_forcescanpass.exe` copiando la variante neutralizada y sustituyendo en raw offset `0x4206` (`0x140004e06`) la carga del resultado por `mov al,1; nop*4` (`b0 01 90 90 90 90`). Así el scanner `tasklist` se ejecuta, pero la rama posterior se comporta como si la lista de AV estuviera vacía. La variante quedó residente más de 60 segundos (PID 1464), sin hits Reddit/Pastebin/E3s5iTTz/Dropbox y sin artefactos. El incremento de infra observado fue ruido CryptoAPI/Windows Update, no actividad del implante.

Comparación con `skipscan`: ambas variantes que hacen progresar/omitir la compuerta inicial quedan residentes pero aparentemente bloqueadas antes incluso del dead-drop Reddit. Esto sugiere que la máquina de estados de `0x140007e10` no es una secuencia lineal trivial y que los parches actuales alteran el equilibrio de rutas por error/pending de los futures. No deben usarse como reproducción fiel del flujo original. Además, las corridas se hicieron tras los experimentos de seeding, por lo que la VM debe considerarse contaminada; para la próxima iteración conviene restaurar snapshot limpio o reconstruir el estado base y verificar que no existan artefactos residuales.

Dato adicional verificado: no hay procesos `avgnt.exe`, `avgsvc.exe`, `avastui.exe` ni `avastsvc.exe` en la VM; solo aparece `MsMpEng.exe` en una búsqueda amplia. Por tanto el scanner AV no debería detectar una coincidencia real en este laboratorio.

### 11.9 Reconstrucción estática del gate de staging (15/12/2026, 17:55 UTC)

El reversing dirigido posterior aclaró la máquina de estados principal. La secuencia relevante no es “scan → endgame” de forma lineal, sino:

1. `main`/orquestador `0x140007e10` inicializa el mutex de ejecución `%TEMP%\seksys7netsy` mediante `0x14001ba50`. Si ya existe, sale; si no, continúa.
2. Comprueba `%PROGRAMDATA%\TXT1` y `%PROGRAMDATA%\TXT2`; si alguno existe, lo procesa/elimina y sale. Solo sin marcadores entra en la cadena de robo/dead-drop (`0x14001ad80`/`0x14001c570`/`0x14001bbe0`).
3. Al terminar esa cadena llama `0x14001ae00` → `0x140008740` → `0x1400164f0`, que encapsula en `catch_unwind` la función `0x14000d7c0` → `0x14002e2a0` → **`0x140004d30`**, es decir, staging SystemSP/batch. Esto explica por qué el `tasklist` aparece después de Reddit/Pastebin.
4. `0x140004d30` ejecuta primero el scan AV (`0x140022fa0` → `0x1400088b0` → `0x140008980`). La lista real es exactamente `avgnt.exe`, `avgsvc.exe`, `avastui.exe`, `avastsvc.exe`; el comando construido es válido: `cmd /C tasklist /FO CSV /NH`. Si el vector de coincidencias no está vacío, retorna antes de cualquier red de staging.
5. Si el scan está vacío, `0x140004d30` vuelve a comprobar TXT1/TXT2. Después invoca `0x14001bbc0` → `0x14002e230` → `0x140005f60`: esta rama maneja el caso de `archive.rar` ya existente/extracción local. Si no hay archive, devuelve false y permite continuar.
6. Sin archive local, `0x140004d30` invoca `0x14001c550` → `0x140008830` → `0x14000d720` → `0x14002e240` → **`0x140006b90`**, el descargador Dropbox. Solo si esa función devuelve true se escribe/ejecuta el batch/VBS.
7. `0x140006b90` inicializa primero `0x14001abd0`; si ese resultado es sentinel/error retorna false antes incluso de construir la petición Dropbox. Si continúa, construye directamente la URL Dropbox hardcoded con UA Chrome y timeout de 30 s, descarga a memoria y crea `%PROGRAMDATA%\archive.rar`. La petición `E3s5iTTz` vive en `0x140004100`, alcanzable por la cadena asíncrona `0x14001abd0` → `0x1400085a0` → `0x140016560` → `0x14000d840` → `0x14002e210` → `0x140004100`.

Conclusión estática nueva: la ausencia de hits `E3s5iTTz`/Dropbox tiene dos explicaciones candidatas ya separables dinámicamente: (a) el scan AV devuelve nonempty por lógica/entorno y `0x140004d30` retorna en `0x140004e12` antes de staging; o (b) el scan pasa pero `0x14001abd0`/la inicialización de red async falla antes de emitir tráfico y `0x140006b90` retorna false. El experimento `forcescanpass` apuntaba a (b) o a contaminación de estado, pero fue inconcluyente porque no se hizo sobre VM limpia ni con verificación completa de marcadores/infra en cada iteración.

Artefactos estáticos nuevos en `derived/lab/systemsp-neutralized/`: `scan_init.asm`, `spawn_gates.asm`, `spawn_tail.asm`, `gate_download.asm`, `e3_wrapper.asm`, `file_exists.asm`, `orchestrator_missing.asm`.

### 11.10 Resolución dinámica del gate SystemSP (15/12/2026, 17:43–17:46 UTC)

**Resultado:** endgame alcanzado y validado en la VM aislada con una variante lab-only instrumentalizada. La cadena completa quedó observada como: Reddit 403 → fallback Pastebin `FgUMQ9vE` → scan `tasklist` → descarga `SystemSP.rar` → `archive.rar` → batch/VBS → extracción en `%PROGRAMDATA%\SystemSP\SystemSP` → ejecución neutralizada de `max.vbs`/`babuchen.bat`/`rodendron.vbs`/`WinStatChecking.bat` → `TXT1`/`TXT2` → reinicio controlado.

#### Causas reales de los falsos negativos anteriores

1. **Marcador `%TEMP%\seksys7netsy`.** `0x14001ba50` comprueba este archivo antes de todo. Si no existe lo crea y devuelve false; si ya existe muestra el cuadro falso `System Exception` mediante `0x140022fc0 → 0x1400087b0 → 0x140009130 → MessageBoxW` y devuelve true, con lo que el orquestador sale. Por tanto, cualquier relanzamiento sin eliminar el marcador no ejercita la cadena: solo presenta el diálogo falso y termina al pulsar OK. Esto invalidó varias comparaciones anteriores.
2. **El scan AV no era el bloqueo principal.** La variante `forcescanpass` sí ejecutó `cmd /C tasklist /FO CSV /NH` (Sysmon, PID hijo confirmado) y aun así no emitió `E3s5iTTz` ni Dropbox en una ejecución limpia. La lista AV reconstruida es `avgnt.exe`, `avgsvc.exe`, `avastui.exe`, `avastsvc.exe`.
3. **Precondición `E3s5iTTz`.** `0x140006b90` llama primero `0x14001abd0`; si el resultado es el sentinel `0x8000000000000000`, retorna false antes de cualquier DNS/HTTP Dropbox. La cadena de la petición Pastebin secundaria es `0x14001abd0 → 0x1400085a0 → 0x140016560 → 0x14000d840 → 0x14002e210 → 0x140004100`. En la VM esa inicialización termina en error/sentinel sin tráfico `E3s5iTTz`. La hipótesis técnica más consistente es fallo de inicialización async/Tokio/reqwest capturado por `catch_unwind` (hay string `there is no reactor running, must be called from the context of a Tokio 1.x runtime`), aunque la línea exacta sigue marcada como inferida, no probada.
4. **Problema ambiental TLS del laboratorio.** Al forzar la precondición apareció DNS `www.dropbox.com`, pero no HTTP HTTPS. La causa era local: Schannel devolvía `0x80092012` (“revocation function was unable to check revocation”) para el certificado de laboratorio. No era una decisión del implante. Para aislar la validación lógica se cambió la URL hardcoded a `http://` en la variante lab-only.

#### Variante lab-only `forceendgame3`

Solo para instrumentación defensiva en VM aislada; no altera el artefacto original ni representa una capacidad nueva del malware:

- parche scan en raw `0x4206` (`mov al,1` + NOPs) para forzar scan vacío;
- salto en raw `0x5fe5` hacia un code cave en padding `int3` de `.text` (`0x1402610c8`);
- el cave construye un `String` Rust válido y owned de la URL Dropbox hardcoded usando `0x14086a9f0`, evitando el sentinel de `E3s5iTTz`;
- la URL hardcoded se reescribió de `https://...&dl=1` a `http://...&dl=1&` preservando exactamente 114 bytes, para evitar el fallo de revocación TLS del laboratorio.

#### Timeline observado con `forceendgame3`

- `17:43:48.051` DNS `www.reddit.com`; GET Reddit con UA Chrome; respuesta intencional `403 label=reddit-blocked-fallback`.
- `17:43:48.175–.290` DNS/HTTPS `pastebin.com/raw/FgUMQ9vE`; respuesta `200 label=token-paste`.
- `17:43:50.433` DNS `www.dropbox.com` (dos consultas).
- `17:43:50.485` **HTTP GET** `www.dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar?rlkey=p7btu00r5x0gxiqnfafb5py44&st=qpo45q9p&dl=1&` con UA Chrome; respuesta `200 bytes=2398 label=systemsp-rar`.
- `17:43:50` `%PROGRAMDATA%\archive.rar` creado, 2398 bytes.
- `17:43:52` `%PROGRAMDATA%\TXT1` creado (67 bytes: “System diagnostic log / Timestamp …”).
- `17:43:53` aparece el cuadro falso `System Exception`; el clicker de laboratorio pulsa OK.
- `17:43:55` `max.vbs` neutralizado arranca desde `%PROGRAMDATA%\SystemSP\SystemSP\max.vbs`.
- `17:43:56` `babuchen.bat`, `rodendron.vbs` y `WinStatChecking.bat` neutralizados registran su flujo simulado; `TXT2` (7 bytes, contenido `TXT2`) se escribe; se programa reinicio controlado.
- `17:43–17:46` la VM reinicia. Tras el arranque no persisten cambios dañinos reales: `UserInit` sigue siendo `C:\Windows\system32\userinit.exe,`, no hay `safeboot` activo y los payloads recuperados son las variantes neutralizadas del laboratorio.

#### Artefactos preservados

Directorio host: `derived/dynamic/endgame-20261215/`.

| Artefacto | Tamaño | SHA-256 |
|---|---:|---|
| `archive.rar` | 2398 | `3195bd100511b167a03e02b87caf661ab2609d693c94d8bcb28f0e37a1bbfe0f` |
| `dlldll.bat` | 3911 | `ca9960c5c27d6cbf571fc4fb5c413e77fe31764c5e1c409a240bf0741efff4c9` |
| `dlldll.vbs` | 127 | `33a4b1806a4f05e0e19633113b0ace5dd4b63f39e8e39e6e2ef18a2c64fadcd0` |
| `max.vbs` | 1444 | `2fed949e6de18a76c5bf8d611619b0618feb47d3a5a49f57d03be07bc6da97d9` |
| `babuchen.bat` | 1037 | `99cb8b0f10adfd2912d30335a40faeb4065f57726d153ef09632bbc5cabedb4d` |
| `rodendron.vbs` | 705 | `881e3130a2b62f9f67f888453c44ba6a04df4871e129d61d1366c19644f3e3c6` |
| `WinStatChecking.bat` | 265 | `5413b17e2222b1fa7e3672063416e5d18a0b0a0abfd7ae88918a961a88c2dde5` |
| `SystemSP-neutralized.log` | 3430 | `add3f67fc87cee1c4b28adc3bb9433c38fa126380de65b051b5471241718e034` |
| `TXT1` | 67 | `c67dda48e105be9207bfa0cb5d6cd5179555b9821222bdcc3ea6f1bf937c3506` |
| `TXT2` | 7 | `dda2cd6ddfcbac06f0676855a4c3c4a1211393124b5309903f4c0ea7567b13ed` |
| `forceendgame3_monitor.log` | 3916 | `ef55cb6f341b87f386e5001eb4c4f59d41bbee3e48a74aff79399cdcbcc14f65` |

#### Conclusión de certeza

- **Confirmado:** el gate de staging no depende del seeding de tokens Discord. La cadena de robo/dead-drop y la de SystemSP se concatenan, pero la descarga SystemSP requiere superar la precondición de inicialización/lectura asociada a `E3s5iTTz`.
- **Confirmado:** `%TEMP%\seksys7netsy` es marcador de ejecución/reinfección y produce el falso `System Exception`; no es simple ausencia de actividad.
- **Confirmado:** cuando esa precondición se satisface instrumentalmente, el binario sí descarga `archive.rar`, escribe batch/VBS y ejecuta la fase SystemSP.
- **Inferido:** la causa interna del fallo `E3s5iTTz` es inicialización async/Tokio fuera de contexto o fallo equivalente capturado antes de DNS; falta pseudocódigo fino para cerrar la línea exacta.
- **Limitación:** el contenido `SystemSP.rar` servido era el payload neutralizado del laboratorio; la validación prueba la máquina de ejecución del implante, no los efectos dañinos reales del payload original.

## 12. Cierre dinámico F13 (16/12/2026)

### 12.1 PCAPs

Las PCAPs pendientes ya fueron extraídas y analizadas con `scripts/dynamic/parse_fakenet_pcap.py`. Evidencia consolidada:

- `packets_20261215_072817.pcap` — 587 paquetes, ventana `07:28:29–07:38:24` UTC, SHA256 `dc9355e536486b58e740a57b8eb7b2b377e60ae735d77b66e2d4c02985c2937a`. Contiene DNS/ClientHello para `pastebin.com` y `www.dropbox.com` hacia infraestructura simulada.
- `packets_20261215_074631.pcap` — 747 paquetes, ventana `07:48:10–08:50:14` UTC, SHA256 `508e7fd1dcc24f021cd505c1b5cedbbb3c59336a0d4e484b69c56039b5b62d04`. Contiene DNS/ClientHello para `www.dropbox.com` y `github.com`; el tráfico HTTP en claro dominante es CryptoAPI/OCSP/CRL de validación TLS, no C2.

Resumen reproducible: `derived/lab/dyn/evidence-20261215-fakenet/pcap-summary.{json,md}`. Limitación metodológica: los PCAP no atribuyen procesos por sí mismos; la atribución usa correlación con Sysmon, logs de infraestructura y tiempos de lanzamiento.

### 12.2 Sysmon

- La laguna Sysmon v2 quedó documentada y no se usa como prueba negativa: el EVTX v2 no cubre de forma fiable la ventana previa al reinicio.
- El experimento de seeding corrigió esa laguna con Sysmon verificado `Running` antes de lanzar. EID1/EID5 muestran inicio y terminación rápida de TREZ; EID1 también confirma ejecución real de `cmd /C tasklist /FO CSV /NH` y `tasklist.exe` incluso en variantes de scan forzado.
- La campaña forceendgame3 aporta evidencia de filesystem/infra y artefactos recuperados; la cadena de procesos exacta no se afirma más allá de lo visible en los artefactos porque la extracción Sysmon post-reinicio fue ruidosa/incompleta.

### 12.3 Snapshots y estado final

Snapshots documentados:

- `clean-tooled` — estado limpio inicial con herramientas.
- `post-pulsar-c2-20261215` — estado tras campaña Pulsar/C2/clipper, evidencia copiada.
- `final-analysis-20261215` — snapshot final verificado como actual (`*`, UUID `044c7d0b-e01d-4afb-9236-b91508b5ab41`). La operación live quedó temporalmente estancada en `livesnapshotting`, pero se desbloqueó sin apagar la VM: `controlvm pause` hizo transicionar la máquina a `onlinesnapshotting` y luego a `running`; `CurrentSnapshotName` quedó en `final-analysis-20261215`.

No se revierte automáticamente a `clean-tooled` en este cierre porque la reversión destruiría el estado final contaminado que aún contiene artefactos auxiliares no exportados. La reversión queda autorizada y documentada como paso posterior cuando ya no se necesite la VM: `VBoxManage snapshot gminst4ll-analysis restore clean-tooled`.

### 12.4 Limitación permanente `start.zip`

`start.zip` original no está preservado ni disponible en las fuentes del caso. Solo se conoce por el código de `max.pyc`, la telemetría de descarga Dropbox y sustitutos sintéticos de laboratorio. Esta limitación queda cerrada como **permanente salvo nueva fuente**. No se deben inferir contenidos internos de `start.zip` más allá de lo confirmado: presencia esperada de `Process Guard Runtime Observer.exe` y uso de contraseña `zoro`.

### 12.5 Cierre F13

F13 queda cerrada con las siguientes salvedades explícitas: atribución PCAP por correlación, laguna Sysmon v2 documentada, payload SystemSP neutralizado en la validación final, `start.zip` ausente y VM final preservada en snapshot contaminado. No queda trabajo dinámico obligatorio sin nueva evidencia.

## Addendum 2026-12-16 — precisión sobre causa E3

El reanálisis en `reports/analysis/TREZ-E3-GATE-STATIC-20261216.md` confirma que `0x140004100` construye/ejecuta la petición `pastebin.com/raw/E3s5iTTz` y que `catch_unwind` normaliza panics al mismo sentinel opaco usado para errores ordinarios. Por tanto, el fallo queda fuertemente acotado como pre-red dentro del gate E3, pero `there is no reactor running`/Tokio sigue siendo hipótesis no probada, no causa línea-proven.

## Addendum 2026-12-16 — dead-drop inicial reconstruido

`reports/analysis/TREZ-DEADDROP-FALLBACK.md` completa el análisis del selector `0x14001ad80` ya apuntado en la sección 11: Reddit es el dead-drop primario, `pastebin.com/raw/FgUMQ9vE` es fallback condicional, el contrato de salida son dos strings consumidos por el emisor Telegram, y `FgUMQ9vE` no debe confundirse con la etapa posterior `E3s5iTTz`→Dropbox/SystemSP. La observación dinámica Reddit 403 → Pastebin 200 queda así explicada como ejercicio real del fallback, no como descarga paralela redundante.
