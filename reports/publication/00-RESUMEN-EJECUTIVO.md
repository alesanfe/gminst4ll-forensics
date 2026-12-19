# Resumen ejecutivo — Operación/corpus GMinst4ll

**Fecha de cierre:** 2026-12-16  
**Estado:** versión editorial consolidada v2  
**Audiencia:** dirección técnica, DFIR, blue team y lectores no especializados en reversing

## Qué ocurrió

El corpus analizado representa un ecosistema modular de malware para Windows distribuido como un supuesto instalador/minero legítimo. El archivo principal `GMinst4ll 2.03.rar` contiene `TREZ_cor 4.52.3.exe`, un ejecutable Rust de tamaño inflado deliberadamente que actúa como primera etapa. TREZ resuelve configuración mediante dead-drops en servicios públicos, roba o prepara el robo de credenciales de navegadores y Discord, incorpora exfiltración por Telegram y puede descargar la segunda etapa `SystemSP.rar`.

SystemSP es un paquete de scripts orientado a persistencia, arranque en modo seguro, sabotaje de defensas y despliegue posterior. En paralelo, los ejecutables Python `kamzat`, `Windows_Compatibility_Agent` y `postevak` forman una vía redundante de descarga y reinstalación que conduce al loader `appy.exe` y a Pulsar RAT. Pulsar quedó validado en laboratorio contra un comando y control emulado, incluida la sustitución controlada de una dirección BTC en el portapapeles.

No es una cadena lineal simple. Es una arquitectura redundante: varios componentes pueden reinstalar otros, los nombres se reutilizan y la infraestructura de configuración depende de servicios públicos volátiles.

## Qué está confirmado

- La cadena de staging TREZ → dead-drops → Dropbox → SystemSP fue reproducida en laboratorio con infraestructura simulada. La corrida F27 la ejecutó con el `SystemSP.rar` original byte-idéntico (SHA-256 `a50e0785…`): safeboot real activado por el malware, extracción en Safe Mode, ejecución de `max.vbs`/`babuchen.bat`, reinicio final y persistencia WinDate32 anticipada quedaron observados en Sysmon; campañas previas usaron variantes neutralizadas.
- `kamzat` y `Windows_Compatibility_Agent` son esencialmente el mismo downloader; comparten `max.pyc` y presentan similitud casi total.
- `postevak` fue desempaquetado por completo sin ejecutar el payload: su capa final reinstala `kamzat` como `%TEMP%\RuntimeBroker.exe` y se autoborra.
- Pulsar RAT ejecuta en la VM de laboratorio y no quedó bloqueado por VirtualBox. Se validaron identificación, comandos benignos y clipper BTC mediante el protocolo protobuf-net.
- El overlay de gran tamaño de TREZ es padding aleatorio; no contiene un payload oculto carvable.
- Las reglas YARA, Sigma, Suricata y el bundle STIX incluidos compilan o validan estructuralmente con las versiones documentadas.

## Impacto potencial

Si se ejecuta en un host real, el conjunto puede comprometer confidencialidad e integridad:

- robo de tokens/cookies/sesiones de navegadores y Discord;
- exfiltración a través de servicios web;
- persistencia mediante Winlogon/UserInit, tareas y arranque seguro;
- sabotaje de antivirus, Windows Update, Windows Recovery y resolución DNS;
- control remoto, keylogging, acceso a archivos, webcam/audio y escritorio oculto mediante Pulsar;
- robo financiero mediante sustitución de direcciones cripto en portapapeles.

La disponibilidad del host también puede degradarse si SystemSP aplica cambios de arranque, bloqueos de defensas o reinicios. Esos efectos destructivos están confirmados en código y sus comandos llegaron a ejecutarse con la muestra original byte-idéntica (F27/F28), pero su impacto real no es evaluable en una VM limpia sin servicios de terceros ni datos de víctima que proteger.

## Qué no está probado o sigue limitado

- No existe endpoint víctima, memoria de víctima ni telemetría real de producción.
- La exfiltración Telegram está implementada, pero no se observó como evento dinámico.
- `start.zip` original no está disponible.
- El gate `E3s5iTTz` está acotado como dependencia pre-red, pero la causa exacta del fallo dentro de la lógica Rust sigue sin identificarse línea a línea.
- Los comandos intrusivos de Pulsar no se ejercitaron; son capacidades implementadas, no comportamiento observado.
- La atribución es una hipótesis de confianza media, no una identificación de persona real.
- Los timestamps PE/RAR/PDF son indicios manipulables.

## Principales conclusiones

1. **Riesgo alto** por combinación de robo de credenciales, persistencia, sabotaje de defensas, RAT y clipper.
2. **Los IoCs duraderos son hashes y artefactos de host**; los enlaces a servicios públicos son históricos y volátiles.
3. **La detección debe ser multicapa:** host/Sysmon, YARA sobre ficheros, DNS/TLS-SNI y correlación temporal.
4. **La contención exige más que borrar binarios:** revocar sesiones, revisar persistencia, recuperar configuración de arranque y reconstruir si hubo sabotaje de defensas.
5. **La investigación técnica v2 está cerrada**, salvo revisión humana cruzada y empaquetado final. Las incertidumbres restantes están explicitadas y no se presentan como hechos.
6. **La cadena completa fue validada end-to-end en laboratorio (F28, 2026-12-19):** desde el dropper hasta el canal C2 del RAT de segunda etapa, incluyendo descarga byte-exacta de payloads, materialización byte-idéntica de WinDate32 y tasking C2 interactivo verificado contra infraestructura simulada. El único eslabón no caracterizado es el contenido del payload original de `start.zip`.

## Acciones recomendadas ante una detección real

1. Aislar el host sin apagarlo si es posible y preservar memoria.
2. Recoger `%TEMP%`, `%PROGRAMDATA%`, tareas, claves de arranque, Winlogon/UserInit, configuración safeboot y eventos Sysmon/Defender.
3. Revocar sesiones de Discord y navegadores y forzar rotación de credenciales almacenadas.
4. Revisar portapapeles y operaciones cripto recientes si el usuario copió direcciones.
5. Buscar ejecución de scripts VBS/BAT, artefactos `TXT1/TXT2`, `archive.rar`, marcadores temporales y procesos con nombres de componentes Windows usados como camuflaje.
6. Reconstruir el host si hubo modificación de UserInit, safeboot, hosts/DNS o deshabilitación de defensas.

## Lectura recomendada

- Informe principal consolidado: `reports/publication/01-INFORME-PRINCIPAL.md`
- Metodología reproducible: `reports/publication/02-METODOLOGIA-FORENSE.md`
- Matriz de capacidades: `reports/publication/05-MATRIZ-CAPACIDADES.md`
- Limitaciones: `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`

Este resumen puede leerse sin anexos. Las afirmaciones técnicas detalladas se trazan en `reports/publication/11-REFERENCIAS-INTERNAS.md`.
