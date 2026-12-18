# Metodología forense y reproducibilidad — GMinst4ll v2

**Propósito:** permitir que otra persona entienda y reproduzca el procedimiento sin depender de memoria informal del analista.  
**Alcance:** adquisición, preservación, extracción, análisis estático, reversing, OSINT, laboratorio dinámico, validación de detecciones y control de calidad.

## 1. Principios de seguridad y custodia

1. Las muestras originales bajo `malware_samples/` se tratan como evidencia de solo lectura lógica.
2. Ningún ejecutable se corre en el host del analista. Las ejecuciones se realizan únicamente en VM aislada.
3. Todo análisis estático o transformación se hace sobre copias en `derived/` o artefactos temporales controlados.
4. No se contacta infraestructura viva del actor. Reddit/Pastebin/Dropbox/GitHub/Telegram se simulan en laboratorio.
5. Las variantes parcheadas/neutralizadas se etiquetan como lab-only y nunca sustituyen evidencia original.
6. Los valores secretos o personales se conservan solo en la versión restringida; la versión pública se genera con redacción y validación.

Referencias de custodia: `evidence/inventory/INVENTORY_MASTER.md`, `evidence/inventory/EVIDENCE-INDEX.md`, `evidence/inventory/EVIDENCE-ADDENDUM-20261215.md` y `reports/publication/09-ANEXO-CADENA-CUSTODIA.md` y `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`.

## 2. Adquisición y preservación

1. Inventariar muestras y artefactos preexistentes con `scripts/gen_inventory.py`.
2. Registrar nombre, ruta, tamaño, tipo, rol y SHA-256 en `evidence/inventory/inventory-master.json`.
3. Mantener identificadores estables `EV-*` para muestras, extraídos y artefactos dinámicos.
4. No modificar contenedores ni ejecutables originales. Si Defender u otro control amenaza la custodia, preservar en contenedor cifrado de <password-redacted> y documentar la transformación.
5. Verificar integridad antes de usar copias y después de transferir evidencia.

Resultado: 59 entradas iniciales en el inventario maestro, 10 muestras originales y 49 artefactos de análisis preexistentes; posteriores addendums cubren PCAPs, Sysmon, reversing y artefactos de laboratorio.

## 3. Extracción y triage

1. Extraer contenedores en entorno controlado sin ejecutar contenido.
2. Recalcular hashes de contenido extraído y comparar con inventario.
3. Clasificar artefactos por tipo: RAR/PE/scripts/documentos/configuración/dumps.
4. Generar hashes SHA-256, TLSH/ssdeep y metadatos PE cuando proceda.
5. Distinguir evidencia original, artefacto derivado, variante lab-only y resultado de análisis.

La discrepancia histórica 19/25 de inventario quedó resuelta en `reports/analysis/EXTRACCION-RAR.md`.

## 4. Análisis estático y reversing

### 4.1 Rust / TREZ_cor

- inspección de strings, imports, estructura PE, overlay y scripts embebidos;
- carving exhaustivo del overlay para comprobar si contenía payloads;
- reversing dirigido del gate Pastebin/Dropbox y del batch SystemSP;
- comparación de hipótesis dinámicas con evidencia estática.

Resultado clave: overlay enorme = padding aleatorio; no payload carvable. El gate `E3s5iTTz` queda acotado como dependencia pre-red, aunque la causa exacta línea a línea sigue limitada.

### 4.2 PyInstaller / kamzat / WCA / postevak

- extracción de paquetes PyInstaller sin ejecución;
- unmarshalling controlado de `max.pyc` y artefactos equivalentes;
- comparación por contenido exacto, ssdeep y TLSH;
- reproducción estática del esquema postevak XOR 72 + zlib/base64/marshal.

Resultado clave: kamzat y WCA son esencialmente el mismo downloader; postevak quedó completamente desempaquetado y su payload final identificado.

### 4.3 .NET / Pulsar

- desofuscación/decompilación dirigida;
- análisis de protobuf-net y subtypes;
- búsqueda de configuración AES-GCM, certificados, mutex y artefactos de instalación;
- validación cruzada entre decompilado, strings, memoria y comportamiento frente a C2 emulado.

Resultado clave: capacidades RAT confirmadas como implementadas; clipper BTC validado dinámicamente en laboratorio.

## 5. OSINT y preservación de fuentes

1. Registrar fuente, fecha de observación, estado, evidencia archivada y confianza.
2. No interactuar con infraestructura viva desde el entorno de análisis cuando no sea necesario.
3. Archivar capturas/snapshots inmediatamente porque los recursos de plataforma son volátiles.
4. Separar ciclo de vida del IoC: activo observado, archivado, caducado, eliminado/privado o no verificado.
5. Separar atribución técnica de identificación personal.

Resultado: OSINT normalizado en `reports/publication/06-OSINT-NORMALIZADO.md`; atribución solo como hipótesis de confianza media.

## 6. Laboratorio dinámico

### 6.1 Arquitectura

- VM Windows aislada `gminst4ll-analysis` sin salida real a Internet.
- DNS/HTTP/HTTPS/Telegram/GitHub/Dropbox simulados por infraestructura local.
- Sysmon, PCAP y monitorización de artefactos desde antes del lanzamiento.
- C2 Pulsar emulado con TLS/protobuf-net.
- Servicios y respuestas registrados en JSONL/logs para correlación temporal.

### 6.2 Procedimiento mínimo reproducible

1. Restaurar snapshot limpio/tooling de la VM.
2. Verificar runtimes necesarios (`VCRUNTIME140*.dll`) y estado de Sysmon.
3. Confirmar que el proceso correcto controla DNS/HTTP/HTTPS; evitar colisiones FakeNet/infra propia.
4. Eliminar marcadores anti-reinfección antes de repetir TREZ, si el experimento lo requiere.
5. Servir contenido controlado o neutralizado para SystemSP/start.zip.
6. Lanzar en el contexto documentado: sesión interactiva, tarea interactiva o guestcontrol, registrando limitaciones.
7. Capturar infra hits, PCAP, Sysmon, logs de monitorización y artefactos de filesystem.
8. Recuperar evidencia con hashes y registrar transformaciones/neutralizaciones.

### 6.3 Reglas de interpretación

- Un código 200/403 de la infra simulada es una decisión de laboratorio, no estado real de Internet.
- Una capacidad observada en scripts no implica efecto dañino aplicado si el payload estaba neutralizado.
- Una laguna de Sysmon o PCAP no puede usarse como prueba negativa absoluta.
- Un crash o bloqueo en una variante parcheada es lab-only salvo que se demuestre en el original.
- La ausencia de red no prueba ausencia de capacidad; puede ser gate, anti-reinfección, interferencia AV o bug de laboratorio.

## 7. Validación de detecciones

1. Validar formato/schema:
   - YARA con `yara-python 4.5.4`;
   - Sigma con PyYAML y `sigma-cli 4.1.2`;
   - STIX con `stix2-validator 3.3.2`;
   - Suricata con `suricata 7.0.7` en contenedor.
2. Validar positivos y negativos contra muestras/mini-corpus internos cuando sea seguro.
3. Validar Sigma offline contra Sysmon exportado con `scripts/detection/validate_sigma_sysmon.py`.
4. Reproducir PCAPs con `scripts/detection/replay_suricata_pcaps.py`.
5. Correlacionar red con proceso mediante Sysmon EID 3/22 y documentar lagunas temporales.
6. Documentar falsos positivos/negativos y corregir reglas antes de cerrar.

Resultado: 4/4 YARA compilan, 12/12 Sigma convierten, STIX válido, 8/8 reglas Suricata cargadas. Detalles en `reports/analysis/DETECTION-SCHEMA-VALIDATION.md` y `reports/publication/08-ANEXO-DETECCIONES.md`.

## 8. Control de calidad aplicado

- JSON válido para STIX e inventarios.
- Deduplicación de indicadores STIX.
- Hashes dinámicos críticos registrados en manifiestos.
- Validación independiente TLSH/ssdeep para kamzat/WCA.
- Conclusión negativa documentada para carving de overlay.
- Corrección de errores de laboratorio: escapes PowerShell, owner incorrecto de puertos, anti-reinfección, falsos positivos Sigma y contaminación por copias de evidencia.

## 9. Reproducibilidad práctica

No se promete automatización end-to-end de un clic. Algunos pasos requieren juicio analítico: restaurar snapshot, resolver certificados, controlar clicker/diálogo, neutralizar payloads, interpretar gates y correlacionar ventanas temporales. La reproducibilidad aquí significa que el procedimiento, precondiciones, scripts, artefactos y limitaciones quedan explícitos y verificables.

## 10. Artefactos de referencia

| Área | Fuente principal |
|---|---|
| Framework y lecciones | `reports/analysis/FRAMEWORK-F19-REPRODUCIBILIDAD.md` |
| Dinámica TREZ/SystemSP/Pulsar | `reports/analysis/DINAMICO-INFRA-DEADDROP.md` |
| Timeline dinámico | `reports/analysis/TIMELINE-F14-UNIFICADO.md` |
| Detecciones | `reports/analysis/DETECCIONES-Y-FRAMEWORK.md` |
| Validación Sigma/Sysmon | `reports/analysis/SIGMA-SYSMON-VALIDATION-ANALISIS.md` |
| Custodia | `evidence/inventory/` y `reports/publication/09-ANEXO-CADENA-CUSTODIA.md` |
