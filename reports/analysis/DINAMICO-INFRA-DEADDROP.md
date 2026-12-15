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
5. El listener TLS de FakeNet 3.5 acepta conexiones TCP pero **el handshake TLS falla**
   (`unexpected error on send`) incluso con validación desactivada y TLS 1.2 forzado —
   limitación pendiente de depurar (posible problema de la build frozen 32-bit).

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
