# F25 — Eficacia de defensas: SystemSP/TREZ contra Avast Free Antivirus

Fecha: 2026-12-17
Entorno: VM `gminst4ll-analysis` (intnet, sin internet), Avast Free Antivirus instalado desde instalador offline completo (1,02 GB, firmas embebidas de build reciente), todos los servicios activos: `avast! Antivirus`, `aswbIDSAgent`, `avast! Firewall`, `avast! Tools`.
Clasificación: evidencia dinámica de laboratorio / no víctima real.

## 1. Objetivo

Superar la limitación de F23/F24: los comandos anti-AV de SystemSP (`net stop` contra servicios de antivirus) eran evidencia de intento, no de eficacia. Se midió el resultado real de esas técnicas contra un AV de terceros instalado y activo, y la ejecución del TREZ casi-original bajo protección real.

## 2. Resultados decisivos

### 2.1 Autoprotección de Avast neutraliza la técnica anti-AV de SystemSP

| técnica del malware | resultado contra Avast | evidencia |
|---|---|---|
| `net stop "avast! Antivirus"` (como admin) | **FALLO** — `The requested pause, continue, or stop is not valid for this service` (NET HELPMSG 2191) | comando directo en la VM |
| `sc.exe stop aswbIDSAgent` (como admin) | **FALLO** — `ControlService FAILED 5: Access is denied` | comando directo en la VM |
| estado post-intento | los 5 servicios Avast permanecieron `Running` | verificado |

Conclusión: incluso ejecutando como administrador (el malware eleva vía UAC-loop antes de esta fase), **los comandos `net stop` de los scripts no detienen Avast**. La autoprotección de servicios de un AV consumer moderno invalida esta técnica de los años del diseño del malware. En F23/F24 estos mismos comandos "tenían éxito" solo porque no había AV instalado —la eficacia real es nula contra AV con autoprotección.

Implicación para la cadena: la fase destructiva de SystemSP puede seguir ejecutando el resto de su payload (exclusiones Defender, persistencia, etc.), pero **no desactiva Avast**, que permanece escaneando en modo normal.

### 2.2 Ejecución de TREZ bajo Avast: mismo patrón de stall

- `TREZ_nearorig.exe` (875.765.248 bytes) escrito íntegro en el guest **sin ser cuarentenizado** — Avast no lo detectó como amenaza conocida al escribirse ni en los primeros minutos.
- Al ejecutarlo: proceso vivo a los 25+ segundos, 3 hilos, CPU ~0, sin ventana — **el mismo patrón de stall observado en F24 con solo Defender**.
- Observación clave: el stall se reproduce con dos AV distintos (Defender en F24, Avast en F25) y desaparece bajo el depurador pasivo. Hipótesis reforzada: scan-lock del motor AV sobre la imagen de 836 MB en el arranque del proceso (el scanner retiene la lectura mientras analiza el binario enorme). Hipótesis alternativa no descartada: comportamiento anti-análisis/espera interna del propio malware.
- La recolección fina de esta fase quedó incompleta por inestabilidad crónica de `guestcontrol` de VirtualBox (no del malware); no se pudo confirmar si el staging completó tras el scan ni si Avast disparó detección comportamental posterior. Registrado como pendiente.

## 3. Lo que esto cambia en la evaluación global

| afirmación anterior | actualización F25 |
|---|---|
| "comandos contra AV prueban intento, no eficacia" | contra Avast la eficacia es **nula**: autoprotección bloquea stop/delete de servicios |
| stall de ejecución libre sin explicar | se reproduce con 2 AV distintos; consistente con scan-lock de AV sobre imagen de 836 MB — paradójicamente el tamaño anti-análisis del malware lo hace más visible/lento ante AV real |
| safeboot como bypass universal de AV | sigue siendo el mecanismo correcto del operador: dado que `net stop` no funciona contra AV modernos, **el reboot a modo seguro es la única fase que realmente neutraliza al AV**, porque los servicios AV no arrancan en SafeBoot Minimal salvo registro explícito (pendiente verificar claves SafeBoot específicas de Avast) |

Nota defensiva clave: el diseño safeboot del operador es precisamente la respuesta a la autoprotección de AV modernos — en modo seguro el AV no protege nada. La defensa efectiva debe por tanto centrarse en: (1) detectar el staging antes del reboot, (2) impedir la escritura de `bcdedit safeboot`/UserInit, (3) Tamper Protection y control de integridad de arranque.

## 4. Limitaciones de esta fase

1. Sin internet: las firmas son las embebidas en el instalador (recientes pero sin actualización cloud/reputación). La detección real en víctima conectada podría ser mayor.
2. No se completó la observación del staging post-scan ni detección comportamental por inestabilidad del canal de control (artefacto de laboratorio).
3. Un solo AV probado (Avast); otros productos pueden diferir en autoprotección y comportamiento en modo seguro.
4. No se verificó la presencia de drivers Avast en arranque SafeBoot (la VM se restauró antes por estabilidad del laboratorio).

## 5. Artefactos

- Instalador usado: `derived/lab/av-test/avast_offline.exe` (993-1021 MB, MZ válido, descargado de `bits.avcdn.net` oficial).
- Transcripciones de comandos en este informe; VM restaurada a `clean-tooled` tras la fase.
