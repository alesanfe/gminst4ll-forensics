# Informe principal consolidado — GMinst4ll Forensics v2

**Fecha:** 2026-12-16  
**Estado:** informe editorial v2 consolidado  
**Alcance:** análisis defensivo del corpus preservado, reversing estático, OSINT archivado, validación dinámica en VM aislada y validación de detecciones

> Este documento sustituye como referencia principal a los informes iniciales de junio. La bitácora y los documentos `docs/01..06` se conservan como historial de investigación, pero las conclusiones actuales son las de este informe y los anexos de `reports/publication/`.

## 1. Alcance y criterio de certeza

El análisis cubre el archivo `GMinst4ll 2.03.rar`, sus contenidos extraídos, payloads secundarios preservados, ejecutables Python/Rust/.NET relacionados, documentación OSINT archivada, validación dinámica en laboratorio y artefactos de detección generados.

No se usaron endpoints víctimas ni infraestructura real del actor. Las ejecuciones se limitaron a una VM aislada con servicios simulados. Las variantes parcheadas o neutralizadas se tratan como instrumentación de laboratorio, nunca como evidencia original.

La convención de certeza completa está en `docs/07_ERRATA_Y_CORRECCIONES.md` y se resume así:

- **confirmado:** observado directamente en código, artefacto o ejecución controlada;
- **implementado:** la capacidad existe en código aunque no se haya observado el efecto;
- **observado en laboratorio:** visto en VM/infra simulada bajo condiciones documentadas;
- **indicio:** compatible pero manipulable o no excluyente;
- **no observado:** buscado sin encontrarse, sin afirmar ausencia absoluta.

## 2. Visión general del ecosistema

El corpus no es una sola cadena lineal. Es un ecosistema redundante de staging, persistencia, robo de credenciales, control remoto y monetización:

1. **Distribución:** enlaces públicos y señuelo de instalador/minero.
2. **TREZ_cor:** primera etapa Rust; robo/preparación de secretos, dead-drop resolver, scan AV, Telegram implementado y staging SystemSP.
3. **SystemSP:** scripts de persistencia, safeboot, sabotaje de defensas y despliegue posterior.
4. **kamzat / Windows_Compatibility_Agent / postevak:** vía redundante de descarga, reinstalación y mantenimiento.
5. **appy.exe / Pulsar RAT:** control remoto, robo de información, HVNC/keylogger/webcam/audio/files/registry y clipper cripto.
6. **WCA-Host:** reinstalación, limpieza anti-forense y contramedidas contra herramientas de monitorización.

La redundancia explica nombres repetidos y rutas paralelas: si una vía falla, otra puede restaurar o descargar componentes.

## 3. Cadena de infección consolidada

```text
Señuelo público / enlaces de distribución
└─ GMinst4ll 2.03.rar
   └─ TREZ_cor 4.52.3.exe (Rust)
      ├─ robo/preparación de tokens/cookies/sesiones
      ├─ dead-drops Reddit/Pastebin para configuración
      ├─ exfiltración Telegram implementada, no observada
      └─ descarga SystemSP.rar cuando se satisface el gate
         ├─ max.vbs: persistencia y exclusiones
         ├─ babuchen.bat: sabotaje de defensas y RunOnceEx
         ├─ rodendron.vbs: descarga posterior desde GitHub
         └─ WinStatChecking.bat: hosts/DNS y comprobaciones

kamzat.exe ≈ Windows_Compatibility_Agent.exe
├─ descarga start.zip y appy.exe desde servicios públicos
└─ crea marcador patchupdate411.flag

postevak.exe
└─ reinstala kamzat como %TEMP%\RuntimeBroker.exe y se autoborra

appy.exe / Pulsar RAT
├─ keylogger, HVNC, shell, webcam, audio, archivos, registry
├─ clipper cripto validado dinámicamente para BTC
└─ C2 TLS/protobuf-net con validación de certificado

Windows_Compatibility_Agent_Host.exe
└─ reinstalación, limpieza y contramedidas de monitores
```

Los diagramas formales y el nivel de evidencia por arista están en `reports/publication/03-DIAGRAMAS-CADENA-Y-ARQUITECTURA.md`.

## 4. Hallazgos por componente

### 4.1 TREZ_cor / GMinst4ll

**Confirmado**

- GUI/señuelo de instalador y overlay de gran tamaño.
- Robo o preparación de robo de tokens Discord y datos de navegadores Chromium.
- Consulta de dead-drops y dependencia de configuración externa.
- Ejecución de `tasklist` como scan de seguridad.
- Exfiltración Telegram implementada mediante endpoint de bot.
- Descarga/staging SystemSP validado con infra simulada y variante instrumentada.
- `%TEMP%\seksys7netsy` funciona como marcador anti-reinfección.

**Correcciones importantes**

- El token Telegram completo no está embebido en el binario; se obtiene del dead-drop.
- El overlay enorme no contiene payload carvable: es padding aleatorio.
- No hay evidencia de wallets ni anti-VM propios en TREZ/GMinst4ll.
- No hay evidencia suficiente de descifrado efectivo de contraseñas guardadas; sí hay acceso a material de sesión/cookies y clave maestra Chromium.

**Incertidumbre residual**

El fallo `E3s5iTTz` está acotado como pre-red dentro del gate, pero la causa exacta a nivel de línea Rust no quedó probada. Experimentos posteriores con variantes forzadas muestran que la progresión depende de condiciones muy específicas y/o interferencia del entorno; no se presenta la cadena como ejecución dañina completa del binario original.

### 4.2 SystemSP

SystemSP contiene cuatro scripts que operan como una sola operación:

- `max.vbs`: persistencia UserInit, exclusiones y ejecución posterior.
- `babuchen.bat`: sabotaje de defensas, Windows Update/WinRE y RunOnceEx.
- `rodendron.vbs`: descarga de payloads desde GitHub.
- `WinStatChecking.bat`: poisoning de hosts/DNS y comprobaciones.

Los efectos dañinos están confirmados en código. En la corrida F27 se ejecutó el paquete original byte-idéntico en la VM aislada: safeboot real, extracción completa en Safe Mode, ejecución de los scripts originales, sabotaje de servicios/registro como comandos y reinicio final quedaron observados en Sysmon (informe F27). Lo que sigue sin evaluarse es la eficacia destructiva real contra antivirus de terceros o datos de víctima, ausentes en la VM limpia; campañas previas a F27 usaron variantes neutralizadas.

### 4.3 kamzat, WCA y postevak

- `kamzat.exe` y `Windows_Compatibility_Agent.exe` son esencialmente el mismo downloader: mismo `max.pyc`, ssdeep 99 y TLSH diff 15.
- Descargan `start.zip` y `appy.exe` desde servicios públicos.
- Validado dinámicamente end-to-end en F28 (2026-12-19): descarga byte-exacta, extracción AES `<password-redacted>`, flag `patchupdate411.flag`, directorio oculto aleatorio y lanzamiento de ambos payloads, todo observado en hits log y artefactos guest. La <password-redacted> TLS del downloader Python (certifi, no el almacén Windows) quedó caracterizada y documentada.
- Crean `%TEMP%\patchupdate411.flag` como marcador de ejecución única.
- `postevak.exe` quedó completamente desempaquetado: XOR 72, zlib/base64/marshal y payload final que reinstala `kamzat` como `%TEMP%\RuntimeBroker.exe` antes de autoborrarse.
- `Windows_Compatibility_Agent_Host.exe` implementa mantenimiento, reinstalación, limpieza de artefactos y terminación de herramientas de monitorización.

`start.zip` original no está disponible; cualquier inferencia sobre su contenido exacto está limitada.

### 4.4 appy.exe y Pulsar RAT

- `appy.exe` materializa o conduce a Pulsar RAT .NET.
- F28 confirmó dinámicamente la materialización de WinDate32 byte-exacta y observó el canal C2 del RAT PowerShell en vivo: check-in POST con telemetría PCINFO, polling GET cada 15-22 s a `/api/client/<base64-hwid>` y tasking por scripts Base64/IEX verificado bidireccionalmente contra infraestructura simulada.
- Pulsar implementa keylogger, HVNC, shell, webcam, audio, archivos, registry, proxy y clipboard/clipper.
- La validación de laboratorio confirmó identificación de cliente, procesamiento de comandos benignos y flujo clipper BTC mediante subtypes protobuf-net 59/60.
- La configuración C2 está protegida con AES-GCM y certificado/firma pinneados.
- No se ejercitaron comandos intrusivos; capacidades como webcam, shell o HVNC se reportan como implementadas, no observadas en operación real.
- El mutex `126cc3d8-6874-4a8f-8938-217d6f35d25e` es un indicador relevante de Pulsar.

### 4.5 PDF, perfil y señuelo

El PDF y `profile1.ini` aportan contexto de ingeniería social y atribución débil. Los metadatos de Canva, rutas de usuario y nombres/idioma son indicios, no identidad. El contenido detallado está en `reports/analysis/PDF-Y-PERFIL.md` y se resume en `reports/publication/06-OSINT-NORMALIZADO.md`.

## 5. OSINT, campaña y atribución

La campaña estuvo activa al menos desde octubre de 2025 si se aceptan timestamps PE como indicios, con empaquetado final del dropper en junio de 2026 minutos antes de su distribución observada. Las plataformas públicas usadas para distribución, configuración y payloads son volátiles; gran parte está caída, eliminada, privada o reciclada.

La hipótesis de atribución es **operador individual centroeuropeo, probablemente eslovaco, alias max**, con confianza media. Los indicios convergentes incluyen idioma/formatos, rutas, plantillas, plataforma de distribución y reutilización de alias. Ninguno es excluyente ni identifica a una persona real. No se afirma identidad real en este informe.

La documentación OSINT normalizada está en `reports/publication/06-OSINT-NORMALIZADO.md` y la cronología visual en `reports/publication/04-TIMELINE-VISUAL.md`.

## 6. Matriz resumida de capacidades

| Componente | Capacidades principales | Estado |
|---|---|---|
| TREZ/GMinst4ll | stealer Chromium/Discord, dead-drop resolver, Telegram, scan AV, staging SystemSP | confirmado/implementado; Telegram no observado |
| SystemSP | persistencia, safeboot, sabotaje AV/Update/WinRE, hosts/DNS, despliegue posterior | ejecución original observada en F27 (safeboot, extracción Safe Mode, reinicio); eficacia destructiva no evaluable sin AV/víctima |
| kamzat/WCA | descarga `start.zip`/`appy.exe`, marcador de ejecución única | confirmado |
| postevak | crypter multicapa y reinstalación de kamzat como RuntimeBroker | confirmado estáticamente |
| WCA-Host | mantenimiento, reinstalación, anti-forense, anti-monitorización | confirmado en código |
| Pulsar RAT | RAT completo, keylogger, HVNC, webcam/audio, shell, archivos, registry, clipper | capacidad confirmada; clipper BTC observado en lab |

La matriz completa con evidencia y confianza por fila está en `reports/publication/05-MATRIZ-CAPACIDADES.md`.

## 7. Indicadores y detección

Los IoCs duraderos son hashes, mutex, nombres/rutas de artefactos y patrones de ejecución. Las URLs de plataformas públicas son históricas y no deben tratarse como IoCs de bloqueo vigente sin verificación.

Prioridades de hunting:

- `%TEMP%\seksys7netsy`, `%TEMP%\patchupdate411.flag`, `%TEMP%\RuntimeBroker.exe`
- `%PROGRAMDATA%\archive.rar`, `%PROGRAMDATA%\TXT1`, `%PROGRAMDATA%\TXT2`
- `%PROGRAMDATA%\SystemSP\SystemSP\` y scripts `max.vbs`, `babuchen.bat`, `rodendron.vbs`, `WinStatChecking.bat`
- `Process Guard Runtime Observer.exe`, `Service Runtime Management Agent.exe`
- mutex `126cc3d8-6874-4a8f-8938-217d6f35d25e` y tarea `TaskServiceUpdate`
- modificaciones en `UserInit`, `EnableLUA`, safeboot, hosts/DNS y tareas programadas
- secuencia temporal Pastebin/Reddit → Dropbox/GitHub en telemetría DNS/TLS-SNI cuando no corresponda al perfil del host

El anexo de indicadores es `reports/publication/07-ANEXO-IOCS.md`; el de reglas y validación es `reports/publication/08-ANEXO-DETECCIONES.md`.

## 8. Impacto y riesgo

**Riesgo global: alto.**

| Dimensión | Evaluación | Justificación |
|---|---|---|
| Confidencialidad | alta | robo de sesiones/tokens/cookies, exfiltración implementada, RAT |
| Integridad | alta | persistencia, modificación de arranque/registro, sabotaje de defensas |
| Disponibilidad | media/alta potencial | safeboot, reinicios, destrucción de defensas y recuperación |
| Impacto financiero | medio/alto | clipper cripto y robo de credenciales |
| Atribución | incierta | hipótesis de confianza media sin identidad real |

## 9. Contención y erradicación

Si se detecta en un entorno real:

1. **Aislar** el host de red sin apagarlo si la memoria puede ser útil.
2. **Preservar** memoria, `%TEMP%`, `%PROGRAMDATA%`, tareas, claves de arranque, Winlogon/UserInit, configuración safeboot, hosts/DNS y logs Sysmon/Defender.
3. **Revocar** sesiones de Discord/navegadores y rotar credenciales almacenadas.
4. **Revisar** portapapeles y transacciones cripto si el usuario copió direcciones.
5. **Erradicar** binarios, scripts, tareas y claves persistentes; no basta borrar ejecutables.
6. **Reconstruir** el host si hubo cambios de UserInit, safeboot, hosts/DNS o deshabilitación de defensas.
7. **Hunt retrospectivo** por artefactos de host antes de bloquear infra histórica.

## 10. Limitaciones principales

Las limitaciones completas están en `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`. Las más relevantes son:

- no hay evidencia de víctima real;
- exfiltración Telegram no observada;
- `start.zip` original ausente;
- efectos destructivos de SystemSP no ejecutados por seguridad;
- no se ejercitaron comandos intrusivos de Pulsar;
- atribución no concluyente;
- infraestructura pública mayormente caducada/histórica.

## 11. Veredicto

El corpus representa un ecosistema modular y redundante de robo de credenciales, persistencia, sabotaje defensivo y control remoto con monetización mediante clipper. Las preguntas técnicas críticas están resueltas o correctamente acotadas. La documentación y las detecciones son suficientes para publicación interna controlada y para preparar una versión pública sanitizada, sujeta a revisión humana cruzada y empaquetado final.
