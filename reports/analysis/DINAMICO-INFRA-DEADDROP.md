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
| `pastebin.com/raw/FgUMQ9vE` | `7675556882:AAFmXL2ulANf1nvaIiWfB6rSypRdsGFqrtU` + chat ID `6820575341` | OSINT documentado (paste activo) |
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
7675556882:AAFmXL2ulANf1nvaIiWfB6rSypRdsGFqrtU
6820575341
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
