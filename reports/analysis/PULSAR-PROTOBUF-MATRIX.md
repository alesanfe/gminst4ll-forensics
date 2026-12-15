# Pulsar — matriz completa de subtypes protobuf-net

**Fecha:** 2026-12-16. **Alcance:** reconstrucción estática validada dinámicamente de los identificadores de mensaje `IMessage` usados por Pulsar. Artefactos máquina-legibles: `detection/protocols/pulsar_protobuf_matrix.{csv,json}`. Script reproducible: `scripts/static/extract_pulsar_message_matrix.py`.

## 1. Método y por qué el orden es correcto

`TypeRegistry` no usa atributos `ProtoInclude` estáticos. En cambio:

1. recorre los tipos `IMessage` disponibles por reflexión;
2. llama `RuntimeTypeModel.Default[parent].AddSubType(++_typeIndex, type)`;
3. asigna IDs incrementales empezando en 1.

El orden depende del orden de metadatos/reflexión de los tipos en `Pulsar.Common.dll`. El decompilado `pulsar.common.decompiled.cs` conserva ese orden con suficiente fidelidad y la matriz coincide exactamente con todos los subtypes validados en laboratorio:

| Subtype | Mensaje | Validación dinámica |
|---:|---|---|
| 11 | `GetSystemInfoResponse` | respuesta a consulta benigna |
| 14 | `GetKeyloggerLogsDirectoryResponse` | consulta benigna de directorio keylogger |
| 21 | `SetUserClipboardStatus` | telemetría clipboard enviada por cliente |
| 36 | `ClientIdentification` | identificación inicial cliente |
| 37 | `ClientIdentificationResult` | aceptación/respuesta C2 |
| 59 | `DoGetAddress` | solicitud clipper BTC cliente→C2 |
| 60 | `DoSendAddress` | respuesta clipper BTC C2→cliente |
| 94 | `GetProcesses` | consulta benigna procesos |
| 95 | `GetProcessesResponse` | respuesta procesos |
| 123 | `GetDrives` | consulta benigna drives |
| 124 | `GetDrivesResponse` | respuesta drives |

Esta coincidencia 11/11 convierte la matriz completa en una inferencia fuerte, no una enumeración especulativa.

## 2. Resumen operativo

- **Total:** 126 mensajes.
- **Núcleo C2:** identificación, ping, estado, reconexión, desconexión, desinstalación.
- **Consulta/telemetría:** sistema, procesos, drives, directorios, startup, conexiones, monitores.
- **Vigilancia intrusiva:** keylogger, passwords, webcam, audio, escritorio remoto/HVNC, clipboard.
- **Control remoto:** shell, procesos, ficheros, registro, proxy reverso, ejecución de scripts/programas.
- **Persistencia/elevación:** startup, UAC, WinRE.
- **Disruptivo/burla:** BSOD, wallpaper, taskbar, GDI, shutdown.

## 3. Bloques de mensajes por rango

| Rango | Namespace/función | Mensajes principales |
|---|---|---|
| 1 | `Pulsar.Common.Models` | `KematianZipMessage` — propósito exacto no confirmado |
| 2–22 | mensajes core/legacy | transferencia, registry/startup tempranos, responses, ping, estados usuario |
| 23–33 | UserSupport/QuickCommands | visitar web, chat, messagebox, scripts, task manager |
| 34–35 | preview | imagen de preview/telemetría visual |
| 36–38 | identificación | `ClientIdentification`, resultado y `StartProcessOnMonitor` |
| 39–42 | webcam | enumeración y frames webcam |
| 43–44 | virtual monitor | instalar/desinstalar monitor virtual |
| 45–50 | remote desktop | input teclado/ratón/dibujo y frames escritorio |
| 51–54 | query/keylogger | browsers, passwords, directorio logs keylogger |
| 55–58 | HVNC | input HVNC, frames y proceso dentro de HVNC |
| 59–61 | clipboard/clipper | `DoGetAddress`, `DoSendAddress`, `SendClipboardData` |
| 62–67 | FunStuff/GDI | BSOD, wallpaper, taskbar, mouse swap, GDI |
| 68–76 | client management/UAC/WinRE | disconnect/uninstall/elevate/UAC/WinRE |
| 77–84 | audio | micrófono y dispositivos de salida |
| 85–87 | TCP connections | cerrar/enumerar conexiones |
| 88–96 | task/system manager | dump/end/start/suspend procesos, system info |
| 97–98 | startup manager | enumeración startup |
| 99–102 | reverse proxy | connect/response/data/disconnect |
| 103–104 | remote shell | ejecución shell y salida |
| 105–114 | registry editor | CRUD completo registro |
| 115–125 | file manager | delete/rename/zip/upload/download/drives/directorio |
| 126 | actions | shutdown/reboot/acción energía |

## 4. Comandos de alto impacto no ejercitados

La decisión defensiva previa se mantiene: no se ejercitaron en laboratorio comandos que podían causar daño, exposición o intrusión innecesaria. La matriz los confirma como capacidad implementada:

- vigilancia: `GetPasswords` (53), `GetKeyloggerLogsDirectory` (54), HVNC 55–58, webcam 39–42, audio 77–84, escritorio remoto 45–50;
- control intrusivo: `DoShellExecute` (103), proxy reverso 99–102, `DoProcessDump` (88), `DoProcessEnd` (90), `DoSuspendProcess` (93);
- persistencia/elevación: WinRE 71–73, UAC 74–76, startup add/remove 9–10;
- disruptivo: `DoBSOD` (62), `DoShutdownAction` (126), uninstall 69, GDI/FunStuff 62–67;
- robo de datos: `GetPasswordsResponse` (15), file transfer 2/115–125, browsers 51–52.

No ejercitarlos no reduce la confianza en su existencia: los tipos y namespaces están implementados en el ensamblado común y los procesadores existen en el cliente; simplemente no hay observación dinámica de efecto.

## 5. Correcciones de dirección relevantes

- `DoGetAddress` (59) es **cliente→servidor** pese al prefijo `Do`: el cliente solicita al C2 la dirección de reemplazo cuando detecta una wallet.
- `DoSendAddress` (60) es **servidor→cliente**: el C2 responde con la dirección controlada.
- `SendClipboardData` (61) y `SetUserClipboardStatus` (21) son telemetría cliente→servidor.
- `SetStatusFileManager` (125) es telemetría cliente→servidor.
- Los `*Response` son normalmente cliente→servidor, salvo que una implementación concreta diga lo contrario.

## 6. Uso defensivo

La matriz permite:

1. decodificar framing protobuf-net sin depender de nombres ofuscados;
2. clasificar si una sesión solo hizo reconocimiento o si recibió comandos intrusivos;
3. priorizar reglas de red/host para clipper (59/60), identificación (36), heartbeat/estado (21), shell (103) y proxy reverso (99–102);
4. contrastar dumps de memoria: una cadena de comando no implica ejecución, pero un frame con subtype sí indica que el mensaje fue serializado.

## 7. Limitaciones

- `KematianZipMessage` (1) queda sin propósito confirmado.
- Algunas direcciones de proxy/file transfer son inherentemente bidireccionales; la tabla marca esa ambigüedad.
- La matriz describe tipos de mensaje, no si el operador remoto tiene interfaz UI para cada capacidad.
- La ordenación depende de la build concreta de `Pulsar.Common`; queda validada para esta muestra por los 11 IDs dinámicos.
