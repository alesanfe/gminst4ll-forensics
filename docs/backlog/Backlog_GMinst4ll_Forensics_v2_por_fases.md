> **Edición 2.0 — enfoque por fases.** Se conserva el backlog técnico previo (204 tareas priorizadas y sus controles de cierre) y se amplía con fases forenses que faltaban: triage común, análisis PE/formatos, artefactos de endpoint Windows, memoria, red, correlación y pivoteo de inteligencia. Las técnicas condicionadas no se ejecutan sin la fuente de evidencia correspondiente.

> **Volumen:** 567 tareas identificadas con ID único (204 heredadas + 363 nuevas de fase), además de listas de control globales y criterios de aceptación.

## 0.1 Qué sabemos y qué no sabemos del caso

**Hechos de partida respaldados por el análisis recibido:** cadena de infección reconstruida estáticamente; `TREZ_cor 4.52.3.exe` con indicios de Rust; scripts de SystemSP; cuatro payloads PE64 empaquetados con PyInstaller; `appy.exe` identificado como Pulsar RAT .NET; archivos RAR y un PDF señuelo; un `profile1.ini`; fuentes OSINT históricas; validaciones anteriores del framework. No se ejecutó ninguna muestra en el análisis descrito.

**Fuentes que no constan en el material de partida:** imagen forense de disco de un equipo víctima, adquisición física/lógica de un endpoint comprometido, volcado de RAM, `hiberfil.sys`/`pagefile.sys` de una víctima, PCAP original, telemetría EDR/Sysmon de la infección o logs de proxy/DNS de una red víctima. Por ello, las fases de endpoint, memoria y red se consideran **condicionales**. Son técnicas aplicables si aparece la evidencia, no resultados del caso.

**Regla de rigor:** diferenciar siempre (1) presente en el artefacto, (2) inferido por código o metadatos, (3) observado en ejecución controlada, (4) observado en un endpoint real y (5) no evaluado. La ausencia de una fuente no permite concluir que el comportamiento no ocurrió.

## 0.2 Priorización y tipos de trabajo

- **P0:** integridad, trazabilidad, secretos expuestos y contradicciones materiales.
- **P1:** análisis estático que puede cambiar la reconstrucción o la atribución de capacidades.
- **P2:** corroboración, cobertura de detección y análisis adicional con valor incremental.
- **P3:** reproducibilidad, publicación y mantenimiento.
- **CONDICIONAL:** requiere imagen de disco, memoria, PCAP, telemetría o laboratorio autorizado.

Cada tarea debe registrar: ID, estado, responsable, fecha, dependencia, entrada, procedimiento/herramienta/versión, resultado, evidencia derivada, hash y criterio de aceptación. Estados permitidos: `PENDIENTE DE VERIFICAR`, `PENDIENTE`, `EN CURSO`, `BLOQUEADO`, `CONDICIONAL`, `DESCARTADO CON JUSTIFICACIÓN`, `HECHO CON EVIDENCIA`.

## 0.3 Mapa maestro de fases y puertas de salida

| Fase | Nombre | Estado inicial | Dependencia principal | Salida verificable |
|---|---|---|---|---|
| 00 | Alcance, hipótesis y reglas de trabajo | Pendiente de verificar | Ninguna | Plan de examen, preguntas e hipótesis registradas |
| 01 | Preservación, adquisición e inventario | Pendiente de verificar | Fase 00 | Corpus congelado, hashes y cadena de custodia |
| 02 | Triage global y clasificación de artefactos | Pendiente | Fase 01 | Inventario técnico completo y grafo padre-hijo |
| 03 | Contenedores, RAR, PE y formatos auxiliares | Pendiente | Fase 02 | Extracciones verificadas y fichas de formato |
| 04 | Reversing de `TREZ_cor` (Rust) | Pendiente | Fase 03 | Grafo funcional y conclusiones por capacidad |
| 05 | Reconstrucción de SystemSP y scripts | Pendiente | Fase 03 | Secuencia de acciones, persistencia y sabotaje |
| 06 | Extracción/reversing PyInstaller | Pendiente | Fase 03 | Código recuperado o límite técnico documentado |
| 07 | Reversing de Pulsar RAT (.NET) | Pendiente | Fase 03 | Mapa de clases, configuración y capacidades |
| 08 | PDF, INI y artefactos no ejecutables | Pendiente | Fase 03 | Informe de documentos/metadatos y relaciones |
| 09 | OSINT e infraestructura | En curso parcial | Evidencia preservada | Fuentes archivadas, timeline OSINT y confianza |
| 10 | Forense de endpoint Windows | Condicional | Imagen/colección de host | Timeline y hallazgos del host, si hay fuente |
| 11 | Forense de memoria | Condicional | Dump RAM/hibernación válido | Procesos, módulos, conexiones y artefactos volátiles |
| 12 | Forense de red | Condicional | PCAP/logs/red disponibles | Reconstrucción de DNS/HTTP/TLS/transferencias |
| 13 | Análisis dinámico aislado | Condicional | Decisión de valor + laboratorio | Comportamiento observado sin contacto con C2 real |
| 14 | Correlación, timeline y grafo de infección | Pendiente | Fases 04–13 según disponibilidad | Hipótesis y secuencia respaldadas por evidencias |
| 15 | Detección YARA | Parcial histórico | Fases 02–08 | Reglas validadas y límites de cobertura |
| 16 | Detección Sigma/telemetría | Parcial histórico | Fases 05, 10, 13 | Reglas probadas contra eventos apropiados |
| 17 | Detección de red (Suricata/Zeek) | Parcial histórico | Fases 09, 12, 13 | Reglas/consultas y análisis de PCAP |
| 18 | IoCs, ATT&CK y STIX | Parcial histórico | Fases 09, 14–17 | Paquete de inteligencia trazable |
| 19 | Framework, pruebas y control de calidad | Parcial histórico | Resultados de todas las fases | Pipeline reproducible y regresiones |
| 20 | Informe técnico y anexos | Pendiente | Fases anteriores | Informe revisado y matriz de evidencia |
| 21 | Release, publicación y mantenimiento | Pendiente | Fase 20 | Entrega versionada, pública/restringida |

**Puertas de salida obligatorias:** no avanzar a conclusiones de campaña sin preservar evidencia; no marcar un archivo como limpio cuando no se ha podido inspeccionar; no atribuir comportamiento runtime a partir únicamente de strings; no etiquetar una fuente condicional como analizada si no existe; no publicar secretos, tokens ni datos personales.

---


# FASE 00 — Alcance, hipótesis y reglas del examen

- [ ] **F00-001 — Definir las preguntas forenses prioritarias.** ¿Qué descargó cada componente, qué ejecuta, qué persiste, qué roba, cómo se comunica y qué evidencia respalda cada eslabón? **Aceptación:** preguntas numeradas y vinculadas a las fases que pueden resolverlas.
- [ ] **F00-002 — Definir el objeto de estudio y los límites.** Separar análisis de muestras, infraestructura pública, posible endpoint víctima y validación del framework. **Aceptación:** alcance firmado/registrado y exclusiones explícitas.
- [ ] **F00-003 — Crear un registro de hipótesis.** Para cada hipótesis, incluir evidencias a favor, en contra, alternativas y prueba que podría refutarla. **Aceptación:** no hay conclusiones que dependan de una hipótesis no registrada.
- [ ] **F00-004 — Crear un glosario de certeza.** `confirmado en artefacto`, `inferido estáticamente`, `observado dinámicamente`, `corroborado en endpoint`, `probable`, `no observado`, `no evaluado`. **Aceptación:** mismos términos en backlog, informe y matriz de evidencia.
- [ ] **F00-005 — Establecer reglas de seguridad y autorización.** Prohibir ejecución en equipo personal/corporativo, contacto con C2 real, uso de credenciales expuestas o envío de información a servicios de terceros sin autorización. **Aceptación:** checklist de autorización y restricciones del laboratorio.
- [ ] **F00-006 — Definir manejo de secretos y datos personales.** Separar token/chat ID, rutas de usuario, nombres y material potencialmente identificable en una zona restringida. **Aceptación:** política de redacción y control de acceso documentada.
- [ ] **F00-007 — Definir esquema de IDs de evidencia.** Ejemplo: `EV-FILE-0001`, `EV-OSINT-0001`, `EV-DER-0001`, `EV-LOG-0001`. **Aceptación:** IDs únicos, estables y usados desde las notas.
- [ ] **F00-008 — Definir estructura de carpetas.** `01_originals`, `02_acquisitions`, `03_working`, `04_extracted`, `05_analysis`, `06_osint`, `07_detection`, `08_reports`, `99_temp`. **Aceptación:** los originales son de solo lectura y los temporales no se mezclan con evidencias.
- [ ] **F00-009 — Registrar entorno de examen.** SO, build, arquitectura, zona horaria, locale, herramientas, versiones, hashes de instaladores y dependencias. **Aceptación:** manifest del entorno y lockfile/listado de versiones.
- [ ] **F00-010 — Definir una política de actualización de herramientas.** Congelar versiones por análisis y probar upgrades en una rama/VM separada. **Aceptación:** los resultados son reproducibles con la versión congelada.
- [ ] **F00-011 — Establecer un diario de análisis contemporáneo.** Fecha UTC, operador, artefacto, acción, herramienta, comando/parámetros, resultado y salida generada. **Aceptación:** cada resultado importante tiene nota de ejecución.
- [ ] **F00-012 — Identificar huecos materiales antes de ampliar alcance.** Confirmar si existen muestras originales, host víctima, RAM, PCAP, proxy/DNS, EDR, capturas de navegador o correo. **Aceptación:** matriz `disponible/no disponible/desconocido` con responsable para localizar la evidencia.
- [ ] **F00-013 — Priorizar por valor probatorio, no por cantidad de herramientas.** Resolver primero contradicciones y preguntas que puedan cambiar la cadena de infección. **Aceptación:** orden de trabajo justificado y revisable.
- [ ] **F00-014 — Definir cuándo descartar una técnica.** Ej.: no ejecutar memoria si no hay dump, no reconstruir tráfico si no hay PCAP/logs, no adquirir endpoint si no está autorizado. **Aceptación:** cada fase condicional tiene criterio de apertura y cierre.

# FASE 01 — Preservación, adquisición, cadena de custodia e inventario

*Complementa las tareas P0-013 a P0-024 del backlog conservado.*

- [ ] **F01-001 — Congelar los originales y documentar su procedencia.** Copiar a repositorio de evidencia de solo lectura; registrar origen, custodio, fecha y medio de entrega. **Aceptación:** inventario firmado y originales no usados para análisis.
- [ ] **F01-002 — Calcular hashes SHA-256 de todos los originales.** Añadir SHA-512 como valor complementario cuando proceda; conservar cualquier hash histórico como dato auxiliar, no como sustituto. **Aceptación:** dos verificaciones independientes coinciden.
- [ ] **F01-003 — Crear manifiesto por archivo.** ID, nombre, tamaño, SHA-256, tipo detectado, ruta origen, timestamp filesystem disponible, contenedor padre y estado de adquisición. **Aceptación:** JSON/CSV validado por schema.
- [ ] **F01-004 — Registrar cualquier discrepancia de hash.** No sobrescribir ni “corregir” un valor discrepante. **Aceptación:** ticket de discrepancia con copias aisladas y causa conocida/desconocida.
- [ ] **F01-005 — Documentar método de adquisición.** Copia lógica, imagen física, exportación de repositorio, snapshot web, descarga o extracción desde contenedor. **Aceptación:** origen y límites de cada método quedan explícitos.
- [ ] **F01-006 — Si existe medio físico de víctima, evaluar write-blocker.** Documentar modelo, firmware, prueba y limitaciones antes de adquirirlo. **Aceptación:** adquisición no altera deliberadamente el original y se registran excepciones.
- [ ] **F01-007 — Si existe disco/volumen víctima, adquirir imagen forense.** Elegir formato y método compatibles con el caso; conservar logs de adquisición y errores de sectores. **Aceptación:** imagen verificada, completa en lo posible y con errores explicados.
- [ ] **F01-008 — Calcular hash de imagen y de la fuente/flujo cuando sea posible.** No asumir que una verificación ignora sectores no legibles. **Aceptación:** hashes, áreas omitidas y limitaciones documentadas.
- [ ] **F01-009 — Crear copia de trabajo de cada imagen.** El análisis se ejecuta sobre working copy. **Aceptación:** hash de copia coincide con imagen de origen.
- [ ] **F01-010 — Registrar transferencias y accesos.** Quién recibe/entrega, cuándo, propósito y ubicación. **Aceptación:** cadena de custodia cronológica sin huecos inexplicados.
- [ ] **F01-011 — Preservar evidencia web con contexto.** HTML/PDF/capturas, URL completa, fecha UTC, headers relevantes y hash del contenido guardado. **Aceptación:** una tercera persona puede identificar qué se consultó y cuándo.
- [ ] **F01-012 — Preservar repositorios Git.** Snapshot/clon, refs, commit IDs, tags, objetos recuperados y fecha de extracción. **Aceptación:** historial conserva hashes de commit y se evita usar solo capturas de interfaz.
- [ ] **F01-013 — Preservar archivos de herramientas y logs.** Logs de extracción, parser, antivirus, escáner y sandbox no se descartan como temporales. **Aceptación:** outputs con hash y referencia a la ejecución.
- [ ] **F01-014 — Registrar zona horaria del equipo de adquisición.** Guardar timestamp original y representación UTC. **Aceptación:** no se normaliza destruyendo el valor raw.
- [ ] **F01-015 — Documentar errores, sectores ilegibles y limitaciones.** **Aceptación:** no hay adquisición descrita como íntegra cuando hubo fallos sin resolver.
- [ ] **F01-016 — Sanitizar el entorno de examen entre casos.** Usar VM/imagen conocida o directorios segregados; evitar contaminación cruzada. **Aceptación:** evidencia del baseline limpio y separación de datos.

# FASE 02 — Triage global y clasificación de todos los artefactos

- [ ] **F02-001 — Recorrer recursivamente el corpus completo.** Incluir archivos ocultos, nombres duplicados, rutas profundas, streams alternativos y archivos sin extensión. **Aceptación:** cada entrada del corpus tiene registro en el inventario.
- [ ] **F02-002 — Identificar tipos por magic bytes, no solo extensión.** Contrastar extensión, MIME y estructura real. **Aceptación:** anomalías de extensión y ficheros polimórficos quedan señalados.
- [ ] **F02-003 — Detectar duplicados exactos mediante hash.** **Aceptación:** agrupación de duplicados sin eliminar originales ni perder rutas de procedencia.
- [ ] **F02-004 — Detectar similitud de muestras.** Usar fuzzy hashing/ssdeep/TLSH y similitud estructural como pista, nunca como prueba única de parentesco. **Aceptación:** resultados con threshold y validación manual.
- [ ] **F02-005 — Clasificar ejecutables PE, scripts, documentos, contenedores, configuraciones y evidencia OSINT.** **Aceptación:** categoría primaria y secundaria por artefacto.
- [ ] **F02-006 — Inspeccionar nombres, rutas y metadatos de todos los archivos.** Detectar caracteres engañosos, dobles extensiones, nombres homoglifos y rutas inusuales. **Aceptación:** lista de anomalías documentadas.
- [ ] **F02-007 — Revisar Alternate Data Streams NTFS si la fuente lo permite.** Incluir `Zone.Identifier` y flujos no predeterminados. **Aceptación:** ADS inventariados o limitación de fuente registrada.
- [ ] **F02-008 — Extraer y conservar marcas MOTW/Zone.Identifier.** Revisar URL/referrer/host si están presentes; no inferirlos si no están. **Aceptación:** cada flujo se conserva con hash y artefacto padre.
- [ ] **F02-009 — Examinar atributos DOS/Windows y marcas de oculto/sistema.** **Aceptación:** se documentan indicadores sin asumir malicia por el atributo aislado.
- [ ] **F02-010 — Buscar archivos con contenido añadido al final (overlay/trailing data).** **Aceptación:** offset, tamaño y hash de región residual.
- [ ] **F02-011 — Analizar entropía por secciones/regiones y no solo a nivel de archivo.** **Aceptación:** informe de regiones altas/bajas con interpretación no concluyente.
- [ ] **F02-012 — Aplicar extracción de strings multi-encoding.** ASCII, UTF-8, UTF-16LE/BE, UTF-32 cuando corresponda; conservar offsets. **Aceptación:** salidas por herramienta y encoding.
- [ ] **F02-013 — Ejecutar análisis de strings ofuscadas de forma estática.** Evaluar FLOSS especialmente para binarios Rust y cadenas construidas dinámicamente. **Aceptación:** salida JSON vinculada a hash y offsets.
- [ ] **F02-014 — Ejecutar identificación de packers/protectores.** Contrastar secciones, imports, firmas de packer y entropía; validar falsos positivos. **Aceptación:** herramienta, versión y confidence documentadas.
- [ ] **F02-015 — Ejecutar triage de capacidades estáticas con capa semántica.** Utilizar capa como capa auxiliar (p. ej., capa/capa rules) y comprobar manualmente los resultados. **Aceptación:** cada capability importante apunta a función/instrucción o evidencia concreta.
- [ ] **F02-016 — Clasificar archivos no inspeccionados.** Cifrado, contraseña desconocida, formato corrupto, timeout, parser no compatible, bloqueo o archivo mayor que límite. **Aceptación:** estados `not_inspected`/`partial`/`error`; nunca convertirlos en `clean`.
- [ ] **F02-017 — Detectar posibles bombas de descompresión.** Registrar límites de tamaño, ratio, profundidad y tiempo; extraer con cuotas controladas. **Aceptación:** el proceso tiene límites y deja log de cortes.
- [ ] **F02-018 — Detectar rutas peligrosas dentro de contenedores.** Rutas absolutas, `..`, enlaces y colisiones de nombres. **Aceptación:** extracción a staging aislado sin escritura fuera del destino.
- [ ] **F02-019 — Crear un grafo de procedencia padre-hijo.** RAR → fichero interno → script → descarga observada/indicada → payload. **Aceptación:** cada nodo tiene hash o ID y cada arista está etiquetada como observada/inferida.
- [ ] **F02-020 — Crear una ficha normalizada por artefacto.** Identidad, tipo, hash, origen, timestamps, estructura, herramientas, resultados, limitaciones y relaciones. **Aceptación:** todas las muestras principales tienen ficha.
- [ ] **F02-021 — Ejecutar parsers independientes sobre hallazgos críticos.** Corroborar extracción PE/archives/PDF con segunda herramienta cuando sea viable. **Aceptación:** discrepancias registradas y reconciliadas.
- [ ] **F02-022 — Separar material de muestra de material de referencia.** Librerías, DLLs, frameworks, runtimes, recursos y fixtures no deben contarse como payload independiente sin justificación. **Aceptación:** inventario distingue payload, dependencia y auxiliar.

# FASE 03 — Análisis de archivos ejecutables y contenedores (PE/RAR/formatos)

- [ ] **F03-001 — Completar ficha PE de cada ejecutable.** Arquitectura, subsystem, timestamp raw, entry point, image base, secciones, imports/exports, recursos, debug directory y overlay. **Aceptación:** salida estructurada y revisión manual por SHA-256.
- [ ] **F03-002 — Inspeccionar cabeceras PE/DOS y coherencia de offsets.** Verificar `e_lfanew`, tamaño de headers, secciones, alineación y regiones fuera de mapa. **Aceptación:** anomalías y posibles parsers inconsistentes identificados.
- [ ] **F03-003 — Revisar import table, delay imports y APIs resueltas dinámicamente.** **Aceptación:** mapa de APIs relevantes y limitación por resolución en runtime.
- [ ] **F03-004 — Inspeccionar TLS callbacks y entry path real.** **Aceptación:** callbacks, inicializadores y orden potencial antes del entry point documentados.
- [ ] **F03-005 — Analizar resources y manifest.** Version info, iconos, RCDATA, manifiesto UAC, recursos embebidos y posibles datos comprimidos. **Aceptación:** recursos extraídos y hasheados.
- [ ] **F03-006 — Inspeccionar load config y mitigaciones declaradas.** ASLR, DEP, CFG, SafeSEH/SEHOP cuando aplique. **Aceptación:** mitigaciones registradas sin tratarlas como prueba de legitimidad.
- [ ] **F03-007 — Analizar Rich Header y huellas de toolchain.** **Aceptación:** interpretación como indicio de toolchain, con advertencia de que puede manipularse/eliminarse.
- [ ] **F03-008 — Analizar PDB/debug paths y GUIDs.** **Aceptación:** rutas, identificadores y posibles coincidencias con otros artefactos registradas.
- [ ] **F03-009 — Validar firmas Authenticode.** Presencia, cadena, timestamp, revocación disponible y estado al momento de la consulta. **Aceptación:** diferenciar firma inexistente, inválida, no comprobable y válida.
- [ ] **F03-010 — Correlacionar timestamps PE, ZIP/RAR y filesystem.** **Aceptación:** raw value + conversión + fuente + confiabilidad por separado.
- [ ] **F03-011 — Revisar formato RAR por versión, flags y cifrado.** Cabecera cifrada, datos cifrados, solid archive, métodos y recovery record si existe. **Aceptación:** estado exacto por contenedor.
- [ ] **F03-012 — Verificar inventario del RAR con dos métodos.** Listado de contenido y extracción controlada; guardar log de contraseña introducida sin publicar el secreto. **Aceptación:** recuento, rutas y hashes coinciden o diferencias explicadas.
- [ ] **F03-013 — Analizar archivos anidados recursivamente.** RAR dentro de RAR, ZIP, 7z, CAB, ISO u otros contenedores que aparezcan. **Aceptación:** límite de profundidad y estado por nivel.
- [ ] **F03-014 — Revisar integridad/CRC de los contenedores.** **Aceptación:** resultados CRC por entrada; un CRC correcto no se presenta como prueba de benignidad.
- [ ] **F03-015 — Detectar archivos con extensión falsa o contenido concatenado.** **Aceptación:** tipo real y anomalía documentados.
- [ ] **F03-016 — Establecer un estado de análisis por archivo interno.** `extracted_and_scanned`, `encrypted`, `unsupported`, `corrupt`, `timeout`, `not_present`. **Aceptación:** no hay resultados ambiguos del tipo “RAR clean” sin inspección de contenido.

# FASE 04 — Reversing estático de `TREZ_cor 4.52.3.exe` (Rust)

*Ejecutar junto con P1-001 en adelante del backlog conservado.*

- [ ] **F04-001 — Reproducir e identificar el toolchain Rust.** Cruzar strings `.cargo`, runtime, dependencias, símbolos y huellas del compilador. **Aceptación:** lenguaje/toolchain con confianza razonada.
- [ ] **F04-002 — Analizar nombres de símbolos y demangling Rust.** Probar formatos de mangling compatibles, conservar símbolo original y símbolo demangled. **Aceptación:** índice de funciones con dirección y nombre.
- [ ] **F04-003 — Identificar runtime, panic handlers y patrones de librería.** Distinguir código propio de crates comunes. **Aceptación:** mapa de funciones probablemente estándar vs. propias.
- [ ] **F04-004 — Analizar en Ghidra/IDA/Binary Ninja con proyecto reproducible.** Guardar base de datos, versión de tool, arquitectura, opciones y símbolos aplicados. **Aceptación:** proyecto y export de funciones reproducibles.
- [ ] **F04-005 — Construir mapa de funciones y call graph.** Priorizar funciones cercanas a HTTP, criptografía, archivos, navegador, Telegram y ejecución de procesos. **Aceptación:** grafo de llamadas con xrefs relevantes.
- [ ] **F04-006 — Analizar el uso de `reqwest`/HTTP.** Identificar métodos, headers, parsing, timeouts, redirecciones, TLS y tratamiento de errores. **Aceptación:** endpoints y flujo de datos sustentados por referencias de código.
- [ ] **F04-007 — Reconstruir la consulta a Pastebin/Reddit.** Separar selección de fuente, parsing de configuración, fallback y manejo de errores. **Aceptación:** pseudocódigo de flujo, incluyendo ramas no confirmadas.
- [ ] **F04-008 — Reconstruir descarga de Dropbox y nombres de artefactos.** **Aceptación:** URL/ID, parámetros, nombre, validación e invocación se documentan si aparecen; si no, se marca no recuperado.
- [ ] **F04-009 — Analizar uso de AES/CTR y librerías criptográficas.** Identificar modo, IV/nonce, key material, derivación, padding y finalidad. **Aceptación:** no se etiqueta un algoritmo solo por importación del crate.
- [ ] **F04-010 — Analizar funciones de escritura y extracción de archivos.** Rutas, carpetas temporales, permisos, sobrescritura, limpieza y validación de archivos. **Aceptación:** rutas y comportamiento documentados por xrefs.
- [ ] **F04-011 — Analizar ejecución de batch/VBS embebidos.** Identificar dónde se construyen, decodifican, escriben o lanzan. **Aceptación:** script embebido vinculado a función/offset.
- [ ] **F04-012 — Reconstruir elevación UAC y ciclo de reintento.** Diferenciar solicitud, comprobación del resultado y bucle. **Aceptación:** diagrama de flujo sin asumir éxito.
- [ ] **F04-013 — Analizar modificación de `Winlogon\UserInit` y BCD.** Identificar si el binario realiza la modificación o solo contiene script que la hace. **Aceptación:** autoría de acción correctamente asignada.
- [ ] **F04-014 — Analizar la lógica `safeboot minimal` y reinicio diferido.** **Aceptación:** condición de activación, orden y dependencia con `babuchen.bat`.
- [ ] **F04-015 — Reconstruir selección de herramientas de extracción.** WinRAR/7-Zip/Bandizip/PeaZip y fallback. **Aceptación:** orden, comprobaciones y salida esperada documentados.
- [ ] **F04-016 — Analizar enumeración de navegadores y perfiles.** Rutas Chrome/Edge/Brave/Vivaldi/Opera/Firefox, perfiles, archivos SQLite/LevelDB y condiciones de acceso. **Aceptación:** tabla navegador → artefacto → técnica de acceso → dato que se pretende obtener.
- [ ] **F04-017 — Separar extracción de cookies, tokens, Local State y contraseñas.** **Aceptación:** cada dato tiene prueba específica; no inferir extracción de passwords si solo se accede a cookies/`encrypted_key`.
- [ ] **F04-018 — Analizar acceso a Discord normal/PTB/Canary.** Ubicación, patrones regex, validación de token y tratamiento del resultado. **Aceptación:** ruta y patrón reproducibles con offset.
- [ ] **F04-019 — Reconstruir exfiltración Telegram.** Endpoint estático, obtención dinámica de token/chat ID, empaquetado y llamadas API. **Aceptación:** el informe mantiene separadas URL, token y origen del token.
- [ ] **F04-020 — Revisar mecanismos de fallback/anti-analysis que sí estén en código.** No inferir anti-VM a partir de imports o MIME strings. **Aceptación:** cada mecanismo apunta a ramas ejecutables.
- [ ] **F04-021 — Generar pseudocódigo de funciones críticas.** **Aceptación:** pseudocódigo con dirección de inicio/fin, xrefs y grado de reconstrucción.
- [ ] **F04-022 — Crear matriz capacidad ↔ función ↔ evidencia.** **Aceptación:** ninguna capacidad atribuida a Rust queda solo por strings sueltos.

# FASE 05 — Reconstrucción de SystemSP y scripts Windows

- [ ] **F05-001 — Inventariar todos los scripts y versiones.** `max.vbs`, `babuchen.bat`, `rodendron.vbs`, `WinStatChecking.bat` y cualquier script extraído adicional. **Aceptación:** hash y origen por fichero.
- [ ] **F05-002 — Normalizar encoding, finales de línea y caracteres.** Conservar original y trabajar sobre copia decodificada. **Aceptación:** representación legible más hash del original.
- [ ] **F05-003 — Parsear línea a línea los BAT/VBS.** Variables, quoting, expansión, redirecciones, `call`, `start`, `wscript`, `cscript`, `cmd /c`, PowerShell y condiciones. **Aceptación:** flujo paso a paso con números de línea.
- [ ] **F05-004 — Reconstruir orden de ejecución y relaciones entre scripts.** **Aceptación:** grafo padre-hijo y dependencias de ficheros.
- [ ] **F05-005 — Analizar `max.vbs` y el mecanismo `runas`.** Parámetros, reintentos, condiciones de error, rutas relativas y privilegios esperados. **Aceptación:** separar intento de elevación de elevación confirmada.
- [ ] **F05-006 — Analizar concatenación en `Winlogon\UserInit`.** Valor previo, separador, comillas, múltiples entradas y posibles errores de sintaxis. **Aceptación:** pseudocódigo exacto y riesgos de rotura del logon.
- [ ] **F05-007 — Analizar exclusiones Defender.** Claves, rutas, procesos, validación de privilegios y posible impacto por exclusión excesiva. **Aceptación:** tabla de exclusión y fuente exacta.
- [ ] **F05-008 — Analizar terminación/detención de productos AV.** Diferenciar `taskkill`, stop-service, delete-service, borrado de carpetas y acciones que podrían fallar por permisos/tamper protection. **Aceptación:** intento vs. efecto claramente separado.
- [ ] **F05-009 — Analizar sabotaje de Windows Update.** Servicios, tareas, policies, permisos y recuperación posible. **Aceptación:** mapa de configuración modificada.
- [ ] **F05-010 — Analizar modificación de UAC (`EnableLUA`).** **Aceptación:** ubicación, valor anterior, valor asignado y necesidad de reinicio si aplica.
- [ ] **F05-011 — Analizar `reagentc`/WinRE.** Comandos, estado requerido y efecto que intenta provocar. **Aceptación:** explicación sin asegurar que WinRE quedó inutilizable si no hay observación del host.
- [ ] **F05-012 — Analizar persistencia `RunOnceEx`.** Clave, valor, orden y ejecución condicionada. **Aceptación:** ruta y cadena de invocación reproducibles.
- [ ] **F05-013 — Analizar tarea `Runtime Management Agent`.** Nombre, trigger, acción, privilegios y ruta de binario. **Aceptación:** XML/representación esperada y relación con `rodendron.vbs`.
- [ ] **F05-014 — Analizar `hosts` y DNS.** Dominio por dominio, redirección, copia de backup y limpieza DNS. **Aceptación:** lista de dominios y cambios pretendidos, no “bloqueo exitoso” no observado.
- [ ] **F05-015 — Analizar `bcdedit` y modo seguro.** Distinguir `{default}` y `{current}`, cambios de boot, orden temporal y eliminación de `safeboot`. **Aceptación:** posible diferencia de identificadores explicada.
- [ ] **F05-016 — Analizar reinicios forzados y temporizadores.** **Aceptación:** reconstrucción de ventanas de ejecución y potencial interrupción al usuario.
- [ ] **F05-017 — Comparar comportamiento de scripts con el código Rust embebido.** **Aceptación:** discrepancias y responsabilidad por componente resueltas.
- [ ] **F05-018 — Crear tabla de cambios de sistema.** Registro, servicios, tareas, ficheros, red, seguridad, arranque y recuperación. **Aceptación:** cada cambio vinculado a línea de script y confidence.

# FASE 06 — Extracción y reversing de los payloads PyInstaller

- [ ] **F06-001 — Confirmar versión/estructura PyInstaller por binario.** CArchive cookie, TOC, PYZ, bootloader y módulos. **Aceptación:** informe por cada uno de los cuatro ejecutables.
- [ ] **F06-002 — Inspeccionar los archivos sin ejecutarlos.** Usar parser/archive viewer compatible, registrando offsets y tamaños. **Aceptación:** inventario CArchive reproducible.
- [ ] **F06-003 — Extraer cada entrada a staging aislado.** Restringir path traversal, colisiones y tamaño total. **Aceptación:** extracción no escribe fuera del directorio y genera manifest.
- [ ] **F06-004 — Recuperar `PYZ` y módulos Python.** **Aceptación:** lista de módulos recuperados y no recuperados.
- [ ] **F06-005 — Identificar versión de Python por bytecode magic.** Contrastar metadatos y runtime embebido. **Aceptación:** versión inferida con evidencia concreta.
- [ ] **F06-006 — Descompilar `.pyc` con herramientas compatibles.** Conservar bytecode original y registrar fallos de versión/obfuscación. **Aceptación:** fuente aproximada y bytecode hasheados.
- [ ] **F06-007 — Cuando no sea posible descompilar, analizar bytecode/marshal.** Import table, nombres, constantes, strings y disassembly. **Aceptación:** funciones críticas reconstruidas a nivel de bytecode o limitación explicada.
- [ ] **F06-008 — Identificar módulos estándar y dependencias.** `requests`, `zipfile`, `pyzipper`, PyCryptodome, cookies/SQLite y otras. **Aceptación:** matriz módulos usados vs. solo empaquetados.
- [ ] **F06-009 — Revisar configuración y endpoints.** Buscar cadenas codificadas, URLs, rutas, claves, user-agent y nombres de archivo. **Aceptación:** IOC vinculado a rutina o marcado como string sin uso probado.
- [ ] **F06-010 — Reconstruir descargas, extracción y ejecución.** **Aceptación:** secuencia por binario y transferencia entre procesos documentada.
- [ ] **F06-011 — Reconstruir acceso a cookies y perfiles.** SQLite, LevelDB, Local State, DPAPI, archivos temporales y compresión. **Aceptación:** dato y técnica por fuente, sin atribuir contraseñas no demostradas.
- [ ] **F06-012 — Analizar criptografía y empaquetado.** Cifrado de archivos, ZIP cifrado, clave estática/dinámica, IV, KDF y formato de salida. **Aceptación:** diagrama de datos y evidencia de cada campo.
- [ ] **F06-013 — Comparar los cuatro payloads estructuralmente.** Hashes de módulos, bytecode, imports, recursos y funciones compartidas. **Aceptación:** matriz similitud/variantes que evita llamar “mismo binario” a builds distintos.
- [ ] **F06-014 — Explicar variantes por timestamp/build.** Comparar versiones de `kamzat`, `postevak`, WCA y WCA Host con los timestamps indicados en el análisis. **Aceptación:** timeline raw y caveats de manipulación.
- [ ] **F06-015 — Buscar payloads adicionales o módulos omitidos.** Revisión recursiva de archives, resources y módulos de arranque. **Aceptación:** contenido completo o límites técnicos registrados.
- [ ] **F06-016 — Construir mapa funcional por ejecutable.** Descarga, recopilación, cifrado, archivo, exfiltración, persistencia u otras funciones que estén probadas. **Aceptación:** capacidades atribuidas a una muestra concreta.
- [ ] **F06-017 — Escribir tests de extracción reproducible.** Probar los cuatro ejecutables y fixtures benignos de PyInstaller. **Aceptación:** hashes de salidas idénticos o diferencias explicadas.

# FASE 07 — Reversing de Pulsar RAT (.NET)

- [ ] **F07-001 — Inventariar ensamblados, módulos y referencias.** CLR, target framework, metadata tables, resources, manifest y referencias. **Aceptación:** árbol de ensamblados y dependencias.
- [ ] **F07-002 — Exportar IL y C# decompilado con ILSpy/dnSpy compatible.** Guardar proyecto/export y versión de herramienta. **Aceptación:** export reproducible y vinculado al hash de `appy.exe`.
- [ ] **F07-003 — Identificar versión y familia de ofuscador.** ConfuserEx u otro; contrastar firmas, atributos y transformaciones. **Aceptación:** no afirmar una familia por un único string.
- [ ] **F07-004 — Mapear namespaces, clases, métodos y recursos.** **Aceptación:** índice navegable de los componentes clave.
- [ ] **F07-005 — Desofuscar nombres/cadenas mediante métodos estáticos.** Registrar qué se renombra y conservar los tokens/metadatos originales. **Aceptación:** mapeo original → nombre analítico con trazabilidad.
- [ ] **F07-006 — Analizar control flow flattening y métodos proxy.** Reconstruir flujo de funciones de configuración/red/crypto. **Aceptación:** pseudocódigo de métodos de alto valor.
- [ ] **F07-007 — Buscar configuración embebida y blobs de 1808 bytes.** Registrar offsets, tamaños, entropía, estructura y límites. **Aceptación:** blobs identificados por hash/offset.
- [ ] **F07-008 — Reconstruir estructura del blob.** Nonce, ciphertext, tag, longitud, serialización y campos que el informe denomina `EncryptionKey`/`Signature`/`Tag`. **Aceptación:** confirmar semántica por el código que los consume, no por nombres supuestos.
- [ ] **F07-009 — Analizar rutina AES-GCM.** Identificar API, nonce, tag size, AAD, clave y orden de argumentos. **Aceptación:** pseudocódigo documentado y probado con datos ya disponibles; no hacer brute force indiscriminado.
- [ ] **F07-010 — Buscar clave y derivación en código.** Constantes, recursos, entorno, machine/user ID, configuración remota, DPAPI u otras fuentes. **Aceptación:** lista de fuentes comprobadas y resultados negativos reproducibles.
- [ ] **F07-011 — Analizar `Signature` separadamente del tag AEAD.** **Aceptación:** determinar si es firma, checksum, campo serializado o nombre engañoso.
- [ ] **F07-012 — Reconstruir transporte y protocolo C2.** DNS/IP/dominio, TCP/HTTP, TLS, framing, serialización y reconexión si están presentes. **Aceptación:** protocolo descrito hasta el límite estático.
- [ ] **F07-013 — Mapear capacidades RAT por módulo.** HVNC, keylogger, webcam, audio, clipboard, escritorio remoto, shell, proxy, archivos, registro, procesos, startup y helpers. **Aceptación:** método/namespace/IL para cada capacidad.
- [ ] **F07-014 — Analizar anti-debug/anti-VM.** Comprobaciones, señales consultadas y ramas asociadas. **Aceptación:** identificar si cambia la ejecución o solo recopila información.
- [ ] **F07-015 — Analizar posible clipper multi-moneda.** Localizar rutinas de monitorización del portapapeles, patrones de wallet y sustitución. **Aceptación:** confirmar o rebajar la hipótesis de nueve monedas con evidencia de muestra.
- [ ] **F07-016 — Analizar persistencia, privilegios y helpers de UAC/WinRE.** **Aceptación:** atribuir capacidades reales a clases concretas.
- [ ] **F07-017 — Revisar similitud de código con Pulsar público/familias conocidas.** **Aceptación:** coincidencias con hashes, clases y diferencias; familia no equivale a operador.
- [ ] **F07-018 — Documentar límites de reversing.** Métodos irreconstruibles, recursos cifrados, claves ausentes y herramientas que fallaron. **Aceptación:** preguntas abiertas priorizadas por valor.

# FASE 08 — PDF señuelo, `profile1.ini` y artefactos auxiliares

- [ ] **F08-001 — Analizar PDF con triage estructural.** PDFiD y parser complementario; buscar `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/URI`, `/EmbeddedFile`, `/ObjStm`, `/Encrypt` y objetos comprimidos. **Aceptación:** conteos más inspección de los objetos relevantes.
- [ ] **F08-002 — Enumerar objetos, streams y revisiones incrementales.** **Aceptación:** árbol de objetos, offsets, xref/trailer y posibles objetos obsoletos.
- [ ] **F08-003 — Extraer adjuntos de forma controlada.** Confirmar si `Fixer.bat` está realmente embebido, solo enlazado o únicamente mencionado. **Aceptación:** conclusión soportada por la estructura del PDF.
- [ ] **F08-004 — Inspeccionar acciones de lanzamiento/URI y JavaScript.** **Aceptación:** código/acción preservado como texto, sin abrir el PDF en lector con scripts activos.
- [ ] **F08-005 — Extraer metadatos XMP/Info y fuentes.** Autor, Creator, Producer, fechas, idioma, software y metadatos Canva. **Aceptación:** valores raw separados de inferencias.
- [ ] **F08-006 — Analizar imágenes y contenido visual del señuelo.** OCR solo como apoyo cuando la lectura manual no baste; registrar imágenes extraídas. **Aceptación:** instrucciones al usuario preservadas y contextualizadas.
- [ ] **F08-007 — Verificar firmas PDF y revisiones.** **Aceptación:** estado de firma y cobertura real del documento firmable, si existe.
- [ ] **F08-008 — Analizar `profile1.ini` por secciones, claves y encoding.** **Aceptación:** formato probable, software de origen y valores completos preservados.
- [ ] **F08-009 — Correlacionar `profile1.ini` con OBS/x264 u otro producto.** **Aceptación:** la atribución de formato se apoya en schema y no solo en el nombre del archivo.
- [ ] **F08-010 — Investigar rutas `milan`, escritorio y vídeos.** Tratar como entorno nominal dentro de artefacto, no como identidad atribuida. **Aceptación:** hipótesis y alternativas documentadas.
- [ ] **F08-011 — Revisar si documentos contienen adjuntos/metadata alternativos.** **Aceptación:** todos los objetos/attachments relevantes inventariados.
- [ ] **F08-012 — Integrar la procedencia de PDF/INI en el grafo.** **Aceptación:** relación con RAR/paquete/host demostrada o mantenida como no resuelta.

# FASE 09 — OSINT e investigación de infraestructura/campaña

- [ ] **F09-001 — Crear registro único de fuentes.** URL/ID, proveedor, tipo, fecha de consulta, fecha del hecho, snapshot, hash y fiabilidad. **Aceptación:** cada afirmación OSINT tiene una fuente identificable.
- [ ] **F09-002 — Separar publicación, primera observación y fecha de captura.** **Aceptación:** timeline usa campos distintos para cada fecha.
- [ ] **F09-003 — Revalidar Pastebin/Reddit sin interactuar con secretos.** Preservar contenido histórico, token redactado y contexto de configuración. **Aceptación:** no se reutilizan credenciales ni se prueba el bot.
- [ ] **F09-004 — Examinar snapshots Wayback y cambios de contenido.** **Aceptación:** snapshots archivados por fecha, URL original y hash del material descargado.
- [ ] **F09-005 — Reconstruir historial Git del repo `boycots563/wlt56`.** Commits, autores declarados, ramas, releases, archivos y cambios de payload. **Aceptación:** commit IDs y fechas verificadas contra datos preservados.
- [ ] **F09-006 — Comparar contenido de GitHub con los binarios extraídos.** **Aceptación:** coincidencias por hash/strings/código y falsos parecidos documentados.
- [ ] **F09-007 — Revisar DNS histórico/pasivo para dominios observados.** **Aceptación:** datos con proveedor, ventana temporal y límites de retención.
- [ ] **F09-008 — Revisar WHOIS/RDAP e historial registral cuando haya dominios propios.** **Aceptación:** no atribuir persona/país por privacidad proxy o registrante genérico.
- [ ] **F09-009 — Consultar Certificate Transparency para dominios/hosts propios de la campaña, si existen.** **Aceptación:** certificados, SAN, fechas y relación con IOC.
- [ ] **F09-010 — Revisar reputación/hash en fuentes de inteligencia.** VirusTotal, MalwareBazaar, URLhaus, OTX u otras solo como referencias; anotar fecha y política de compartición. **Aceptación:** no subir muestras privadas/secretas sin autorización; reputación no se usa como prueba concluyente.
- [ ] **F09-011 — Comprobar si URLs/repositorios fueron reutilizados por terceros.** **Aceptación:** diferenciar infraestructura compartida/legítima de infraestructura exclusiva.
- [ ] **F09-012 — Revisar datos de MediaFire con cautela.** Subida desde Eslovaquia puede referirse a ubicación estimada/proveedor y no a operador. **Aceptación:** afirmación original y límites reproducidos.
- [ ] **F09-013 — Investigar reciclaje del canal/vídeo y señuelos YouTube/Tumblr.** **Aceptación:** snapshots, cambios y relaciones temporales documentadas.
- [ ] **F09-014 — Revisar metadatos lingüísticos/locale.** `/Lang sk-SK`, `Nepomenovaný`, rutas y zona horaria potencial. **Aceptación:** indicio ambiental, nunca atribución individual por sí solo.
- [ ] **F09-015 — Crear hipótesis alternativas de operador/campaña.** **Aceptación:** evidencia contradictoria y nivel de confianza explícitos.
- [ ] **F09-016 — Crear matriz de infraestructura histórica vs. vigente.** **Aceptación:** indicador `historical`, `currently_resolving`, `unknown` o similar con fecha.
- [ ] **F09-017 — Evitar contacto activo con C2.** No llamar API de Telegram, no autenticarse, no descargar payloads desde la infraestructura activa salvo autorización y control específico. **Aceptación:** toda recolección se mantiene pasiva o en fuentes archivadas.

# FASE 10 — Forense de endpoint Windows (CONDICIONAL: solo si aparece imagen/colección de víctima)

> **No hay evidencia de host víctima en el material de partida.** Abrir esta fase solo si se adquiere una imagen de disco, una colección autorizada o telemetría del equipo presuntamente afectado.

- [ ] **F10-001 — Identificar sistema y contexto del endpoint.** Windows build, arquitectura, SID, usuarios, zona horaria, locale, hostname y dominio. **Aceptación:** perfil de host con valores raw y fuentes.
- [ ] **F10-002 — Montar imagen en solo lectura y verificar volumenes.** Particiones, BitLocker, NTFS/FAT, VSS y errores. **Aceptación:** inventario de volumen y limitaciones.
- [ ] **F10-003 — Extraer hives SYSTEM, SOFTWARE, SAM, SECURITY y NTUSER.DAT.** Incluir transaction logs cuando existan. **Aceptación:** copias hasheadas y parser registra replay aplicado.
- [ ] **F10-004 — Revisar Winlogon `Userinit` y Shell.** Comparar hives, control sets y valor antes/después si hay VSS. **Aceptación:** modificaciones con timestamps y valor previo/actual.
- [ ] **F10-005 — Revisar Run/RunOnce/RunOnceEx y Startup folders.** HKLM/HKCU y Wow6432Node si aplica. **Aceptación:** entradas relacionadas con rutas y hash de fichero.
- [ ] **F10-006 — Revisar servicios y drivers.** SYSTEM CurrentControlSet, ImagePath, Start, Type, firma y tiempos. **Aceptación:** servicio asociado a muestra y prueba de existencia/ejecución.
- [ ] **F10-007 — Revisar tareas programadas.** XML, TaskCache registry, Operational logs, triggers y acciones. **Aceptación:** tarea Runtime Management Agent u otras correlacionadas con el payload.
- [ ] **F10-008 — Revisar WMI permanent event subscriptions.** Consumers, filters y bindings. **Aceptación:** persistencia WMI presente/ausente con límites del artefacto.
- [ ] **F10-009 — Revisar BITS jobs y otros mecanismos de persistencia/transferencia.** **Aceptación:** jobs vinculados temporalmente y al usuario/proceso cuando los datos lo permitan.
- [ ] **F10-010 — Revisar Prefetch.** Ejecución de ejecutables y scripts host, run count y últimas horas disponibles. **Aceptación:** PECmd/alternativa, artefacto original y caveats por Windows build.
- [ ] **F10-011 — Revisar Amcache.** Entradas de ejecución/instalación, paths, hashes/metadata. **Aceptación:** interpretación correcta; no tratar Amcache por sí solo como prueba incontrovertible de ejecución.
- [ ] **F10-012 — Revisar Shimcache/AppCompatCache.** **Aceptación:** diferenciar presencia, compatibilidad y evidencia de ejecución según versión/contexto.
- [ ] **F10-013 — Revisar BAM/DAM y UserAssist.** Correlacionar usuario, ejecutable y ventanas de tiempo. **Aceptación:** conclusiones por artefacto y limitación.
- [ ] **F10-014 — Revisar SRUM.** Aplicaciones, conexiones/uso de red y datos de recursos disponibles. **Aceptación:** export parseado y correlacionado con procesos/usuarios.
- [ ] **F10-015 — Revisar `$MFT`, `$UsnJrnl:$J`, `$LogFile`, `$I30` y `$Recycle.Bin`.** **Aceptación:** crear timeline de creación, renombrado, movimiento y borrado con parser y versión.
- [ ] **F10-016 — Recuperar ficheros borrados cuando sea técnicamente viable.** Unallocated space, carving, VSS y restos de contenedor. **Aceptación:** validar file signatures y advertir fragmentación/recuperación parcial.
- [ ] **F10-017 — Revisar Volume Shadow Copies/restore points.** Buscar versiones previas de scripts, hives, hosts, tareas y binarios. **Aceptación:** snapshot fechado y origen VSS preservado.
- [ ] **F10-018 — Revisar EVTX del sistema.** System, Security, Application, TaskScheduler, WMI, BITS, Defender, PowerShell, TerminalServices y canales relevantes. **Aceptación:** EVTX originales hasheados y parsers documentados.
- [ ] **F10-019 — Revisar Security events.** Logon, process creation si auditado, privilege use, service install, scheduled task, audit policy y log clearing. **Aceptación:** no atribuir eventos que no estaban habilitados.
- [ ] **F10-020 — Revisar PowerShell Operational y Windows PowerShell.** Script Block Logging 4104, module logging, transcription y command history si disponible. **Aceptación:** identificar comandos y fragmentos reconstruidos; ausencia de 4104 no descarta ejecución.
- [ ] **F10-021 — Revisar Sysmon si estaba instalado.** Process Create, NetworkConnect, FileCreate, RegistryEvent, ImageLoad, ProcessAccess, DNSQuery, WMI y cambios de configuración. **Aceptación:** versión/configuración del Sysmon disponibles y cobertura real explicada.
- [ ] **F10-022 — Revisar Microsoft Defender Operational.** Detección/remediación, cambios de configuración (p. ej. 5007), servicios y exclusiones. **Aceptación:** valores old/new y eventos relacionados preservados.
- [ ] **F10-023 — Revisar estado de UAC y Defender en hives/configuraciones.** Comparar política, eventos y snapshots. **Aceptación:** no confundir configuración final con autor de cambio sin correlación.
- [ ] **F10-024 — Revisar BCD/arranque y WinRE.** Estado actual, logs y evidencia anterior disponible. **Aceptación:** distinguir persistencia temporal y estado residual.
- [ ] **F10-025 — Revisar `hosts`, DNS cache y configuración de red.** **Aceptación:** distinguir contenido local actual de histórico no disponible.
- [ ] **F10-026 — Revisar logs de DNS/Firewall/Windows Filtering Platform si existen.** **Aceptación:** conexiones y cambios temporales correlacionados con procesos cuando haya identificador.
- [ ] **F10-027 — Revisar navegador y Discord artifacts.** History, downloads, cookies, Local State, LevelDB, Local Storage, SQLite WAL/SHM y perfiles. **Aceptación:** conservar metadatos; no extraer ni divulgar secretos que no sean necesarios.
- [ ] **F10-028 — Revisar LNK, Jump Lists, RecentDocs, ShellBags y OpenSaveMRU.** **Aceptación:** actividad del usuario contextualizada y vinculada al fichero/carpeta.
- [ ] **F10-029 — Revisar RecentFileCache y compatibilidad de aplicaciones.** **Aceptación:** artefactos clasificados como evidencias de interacción/presencia según semántica.
- [ ] **F10-030 — Revisar archivos de configuración de usuarios y rutas temporales.** `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, Downloads y Startup. **Aceptación:** relación con muestras y hashes exactos.
- [ ] **F10-031 — Revisar `pagefile.sys`, `hiberfil.sys` y crash dumps cuando existan.** **Aceptación:** preservar y derivar únicamente los datos necesarios; revisar fase de memoria.
- [ ] **F10-032 — Revisar instalación/ejecución de WinRAR, 7-Zip y otros extractores.** Prefetch, Amcache, logs, MRUs y archivos recientes. **Aceptación:** identificar si el usuario o malware utilizó un extractor y no inferirlo solo por instalación.
- [ ] **F10-033 — Construir timeline del endpoint con varias fuentes.** Evtx, MFT/USN, Prefetch, Amcache, Registry, SRUM, browser y archivos. **Aceptación:** eventos conflictivos y skew horario documentados.
- [ ] **F10-034 — Evaluar cobertura/retención de cada fuente.** **Aceptación:** matriz de fuentes presentes, ausentes, borradas, rotadas o no habilitadas.
- [ ] **F10-035 — Contrastar hallazgos del endpoint con la hipótesis estática.** **Aceptación:** separar evidencia de la campaña de coincidencias genéricas de Windows.

# FASE 11 — Forense de memoria (CONDICIONAL: solo con RAM/hiberfil/pagefile)

- [ ] **F11-001 — Verificar origen y calidad del memory dump.** Adquisición, formato, arquitectura, Windows build, símbolos y completitud. **Aceptación:** informe de validación y limitaciones.
- [ ] **F11-002 — Ejecutar triage de memoria con Volatility 3 y versión fijada.** **Aceptación:** comandos/plugins usados y salida original almacenados.
- [ ] **F11-003 — Enumerar procesos por lista y escaneo.** Comparar `pslist`, `pstree` y `psscan`; revisar procesos finalizados/desvinculados. **Aceptación:** anomalías justificadas y falsos positivos considerados.
- [ ] **F11-004 — Recuperar command lines y environment blocks cuando sea posible.** **Aceptación:** árbol de procesos con argumentos y relaciones.
- [ ] **F11-005 — Revisar módulos/DLLs y listas de loader.** `dlllist`, `ldrmodules`, módulos mapeados e inconsistencias. **Aceptación:** módulos ausentes/no vinculados verificados contra memoria.
- [ ] **F11-006 — Buscar regiones ejecutables privadas y posibles inyecciones.** Revisar `malfind`/VAD y desensamblar hits manualmente; evitar tratar cada alerta como inyección. **Aceptación:** cada hallazgo confirmado con bytes, permisos y contexto.
- [ ] **F11-007 — Enumerar sockets y conexiones.** `netscan`/métodos complementarios, PID, puertos, timestamps disponibles. **Aceptación:** correlación con procesos y artefactos de red.
- [ ] **F11-008 — Revisar handles y objetos de interés.** Ficheros abiertos, pipes, secciones, mutexes, eventos y claves. **Aceptación:** objetos vinculados a procesos concretos.
- [ ] **F11-009 — Revisar registros/hives cargados en memoria.** Persistencia, valores modificados y estado en vivo. **Aceptación:** corroboración con disco/hives.
- [ ] **F11-010 — Extraer procesos sospechosos y módulos relevantes.** **Aceptación:** dumps derivados con hash, PID, dirección y motivo.
- [ ] **F11-011 — Buscar configuración/credenciales C2 descifradas en memoria.** Priorizar blobs Pulsar y variables de configuración; restringir secretos en informes. **Aceptación:** campos identificados con fuente y método, sin publicar tokens.
- [ ] **F11-012 — Analizar restos de scripts, comandos y buffers.** **Aceptación:** cadenas vinculadas a proceso/offset/estructura, no solo resultados de strings sueltos.
- [ ] **F11-013 — Revisar artefactos de red en memoria.** TLS state, buffers, HTTP headers y endpoints si permanecen. **Aceptación:** evidencia validada y límites de reconstrucción.
- [ ] **F11-014 — Revisar indicadores de hollowing/ghosting/unlinked modules.** **Aceptación:** hipótesis comprobada con estructuras, memoria y módulos.
- [ ] **F11-015 — Revisar credenciales solo con alcance autorizado y minimización.** **Aceptación:** no recopilar ni reproducir credenciales ajenas innecesarias.
- [ ] **F11-016 — Correlacionar memoria con disk image y logs.** **Aceptación:** matriz de concordancias/conflictos por PID, tiempo y path.
- [ ] **F11-017 — Documentar limitaciones del dump.** Páginas ausentes, compresión, hibernación parcial, perfil no identificado. **Aceptación:** no presentar búsquedas negativas como ausencia absoluta.

# FASE 12 — Forense de red y tráfico (CONDICIONAL: solo con PCAP/logs/capturas)

- [ ] **F12-001 — Inventariar las fuentes de red.** PCAP, PCAPNG, Zeek, Suricata, firewall, proxy, DNS, NetFlow, EDR y logs de proveedor. **Aceptación:** cobertura temporal y retención por fuente.
- [ ] **F12-002 — Verificar integridad y alcance de PCAP.** Hash, interfaces, timestamps, snaplen, paquetes truncados, pérdida y filtros previos. **Aceptación:** limitaciones de captura documentadas.
- [ ] **F12-003 — Normalizar timestamps de red.** Zona horaria, NTP, skew, timestamp de sensor y epoch. **Aceptación:** conservar raw y UTC.
- [ ] **F12-004 — Extraer inventario de conversaciones.** IP/puertos, DNS, HTTP, TLS, SNI, certificados y periodicidad. **Aceptación:** tablas derivadas con hash del PCAP origen.
- [ ] **F12-005 — Reconstruir resolución DNS.** Queries, respuestas, TTL, CNAME, NXDOMAIN, servidores y dominios. **Aceptación:** dominio ↔ IP con ventana de vigencia.
- [ ] **F12-006 — Analizar HTTP.** URI, método, host, user-agent, referer, status, headers, tamaño y descargas. **Aceptación:** reconstrucción de requests relevante sin inferir payload no capturado.
- [ ] **F12-007 — Analizar TLS.** SNI, versión, cipher, certificado, SAN, issuer, JA3/JA4 si el sensor lo soporta. **Aceptación:** límites por cifrado y ausencia de decryption documentados.
- [ ] **F12-008 — Buscar transferencias de archivos.** Zeek `files.log`, extracción de objetos HTTP y hashes, identificadores de conexión. **Aceptación:** cada archivo extraído conserva conexión origen y hash.
- [ ] **F12-009 — Inspeccionar protocolos y puertos no estándar.** No descartar C2 por usar puertos comunes o alternativos. **Aceptación:** sesiones y payloads clasificados por protocolo real.
- [ ] **F12-010 — Analizar patrones de beaconing.** Intervalos, jitter, repetición, errores, reconexión y periodicidad. **Aceptación:** estadística más ejemplos de conexiones.
- [ ] **F12-011 — Buscar exfiltración y subida de documentos.** Volúmenes, direcciones, APIs y transferencias salientes. **Aceptación:** evidencia de salida distinguida de capacidad estática prevista.
- [ ] **F12-012 — Analizar servicios de alojamiento legítimos usados como infraestructura.** Dropbox, GitHub, Pastebin, Reddit y Telegram; revisar rutas/API y contexto. **Aceptación:** distinguir uso de servicio común de IOC exclusivo.
- [ ] **F12-013 — Ejecutar Suricata offline sobre PCAP preservado.** Mantener versión/ruleset y modo de salida. **Aceptación:** alertas correlacionadas con paquete, flujo y regla.
- [ ] **F12-014 — Ejecutar Zeek sobre PCAP preservado.** `conn`, `dns`, `http`, `ssl`, `x509`, `files`, `notice` y logs aplicables. **Aceptación:** logs validados y FUID/UID utilizados para pivotar.
- [ ] **F12-015 — Revisar pérdida/visibilidad de red.** Paquetes faltantes, cifrado, proxy, NAT, VPN, DNS over HTTPS y sensores fuera de ruta. **Aceptación:** límites explícitos y no conclusiones absolutas.
- [ ] **F12-016 — Correlacionar tráfico con procesos/endpoints.** **Aceptación:** atribución proceso ↔ conexión respaldada por EDR/Sysmon/memoria; sin esa fuente queda como correlación temporal.
- [ ] **F12-017 — Crear timeline de red.** DNS → conexión → TLS → request → descarga/subida cuando la evidencia lo permita. **Aceptación:** cada paso tiene packet/log reference.
- [ ] **F12-018 — No contactar infraestructura activa como parte del análisis de PCAP.** **Aceptación:** análisis offline o simulación aislada, sin beaconing ni envío de datos reales.

# FASE 13 — Análisis dinámico controlado (CONDICIONAL)

*Complementa P2-015 a P2-026. La decisión debe documentar valor esperado; no es requisito para cerrar hallazgos estáticos.*

- [ ] **F13-001 — Aprobar la necesidad y el alcance de cada detonación.** Una muestra por vez, preguntas concretas y criterios de parada. **Aceptación:** autorización, plan y responsable.
- [ ] **F13-002 — Preparar VM desechable y snapshot limpio.** Sin datos personales, cuentas reales, carpetas compartidas, portapapeles ni credenciales. **Aceptación:** baseline validado.
- [ ] **F13-003 — Aislar red de forma verificable.** Host-only/sinkhole, bloquear egress, registrar reglas de firewall y probar que no hay ruta externa. **Aceptación:** test de aislamiento satisfactorio.
- [ ] **F13-004 — Simular servicios de red en laboratorio.** FakeNet-NG/INetSim u opción equivalente. **Aceptación:** DNS/HTTP/TLS de prueba capturados sin conexión a C2 real.
- [ ] **F13-005 — Preparar telemetría previa.** Sysmon, Procmon, ETW, Regshot, captura de red, logs y snapshots. **Aceptación:** fixtures benignos producen evidencia esperada.
- [ ] **F13-006 — Establecer baseline antes de cada muestra.** Procesos, servicios, tareas, registro, Defender, BCD, hosts, DNS, archivos y red. **Aceptación:** estado inicial hasheado/exportado.
- [ ] **F13-007 — Ejecutar muestras de manera individual y acotada.** No mezclar componentes salvo que el test requiera la cadena y esté controlado. **Aceptación:** run ID, duración y resultado identificables.
- [ ] **F13-008 — Capturar process tree y argumentos.** **Aceptación:** relación padre-hijo y comandos con timestamps.
- [ ] **F13-009 — Capturar cambios de filesystem y registro.** **Aceptación:** diff baseline/final con rutas y valores.
- [ ] **F13-010 — Capturar cambios de servicios, tareas, WMI, Defender y BCD.** **Aceptación:** evidencia antes/después y resultado de cada acción.
- [ ] **F13-011 — Capturar conexiones, DNS y ficheros extraídos.** **Aceptación:** PCAP y logs correlacionados con PID/proceso cuando sea posible.
- [ ] **F13-012 — Capturar memoria/procesos para configuración en runtime.** **Aceptación:** dump obtenido de forma segura, hash y proceso objetivo.
- [ ] **F13-013 — Comparar resultados de cada run con estático.** **Aceptación:** matriz `previsto/observado/no observado/contradicho`.
- [ ] **F13-014 — Repetir un run si hay resultados inestables.** Cambiar solo una variable por vez: snapshot, locale, red simulada o privilegio. **Aceptación:** experimento controlado y diferencia atribuida.
- [ ] **F13-015 — Analizar anti-analysis sin convertir el laboratorio en una vía de evasión.** Documentar checks y efectos; cualquier modificación de entorno solo para observar y dentro del laboratorio. **Aceptación:** controles y cambios temporales registrados.
- [ ] **F13-016 — Revertir/desechar VM después de cada muestra.** **Aceptación:** snapshot limpio restaurado y evidencia exportada.
- [ ] **F13-017 — Validar que la muestra no alcanzó Internet/C2 real.** **Aceptación:** logs de firewall/captura prueban bloqueo y ausencia de salida.
- [ ] **F13-018 — Etiquetar resultados como observados en sandbox.** **Aceptación:** informe no los presenta como comportamiento confirmado en víctima real.

# FASE 14 — Correlación, timeline y reconstrucción de la infección

- [ ] **F14-001 — Crear timeline maestro en UTC.** Muestras, RAR, filesystem, PE, Git, OSINT, EVTX, RAM, PCAP y sandbox, con zona temporal y fuente. **Aceptación:** cada fila incluye referencia a evidencia primaria.
- [ ] **F14-002 — Preservar valores raw junto a timestamps normalizados.** **Aceptación:** conversiones PE epoch, DOS time, RAR, PDF y logs revisables.
- [ ] **F14-003 — Calcular ventanas temporales y skew.** Distinguir compilación, empaquetado, subida, publicación, captura y ejecución. **Aceptación:** no se presenta cercanía temporal como causalidad.
- [ ] **F14-004 — Construir grafo de la cadena de infección.** YouTube/Tumblr → MediaFire → GMinst4ll → dead drop → Dropbox/SystemSP → GitHub payload → Pulsar, señalando aristas inferidas. **Aceptación:** cada arista tiene etiqueta y evidencia.
- [ ] **F14-005 — Construir matriz componente → acción → fuente.** **Aceptación:** Rust, SystemSP, Python payloads y Pulsar no se mezclan.
- [ ] **F14-006 — Construir matriz capacidad → evidencia primaria/secundaria.** **Aceptación:** cada claim con offset, línea, event ID, packet ref o fuente OSINT.
- [ ] **F14-007 — Ejecutar análisis de contradicciones de manera sistemática.** Tokens, wallets, anti-VM, password theft, timestamp 2084, 19/25 artefactos y estado bot. **Aceptación:** todas las contradicciones tienen resolución o estatus no resuelto.
- [ ] **F14-008 — Mantener matriz de incertidumbre.** Pregunta, hipótesis, evidencia faltante, técnica que la resolvería y coste. **Aceptación:** huecos prioritarios visibles.
- [ ] **F14-009 — Revisar explicaciones alternativas.** Actividad legítima, artefacto ajeno al malware, timestamp manipulado, librería compartida, falso positivo del parser. **Aceptación:** alternativas descartadas con evidencia o mantenidas como posibles.
- [ ] **F14-010 — Evaluar la cadena completa de exfiltración.** Datos recolectados → archivo/compresión/cifrado → endpoint/API → evidencia de envío. **Aceptación:** diferenciar capacidad, intención y exfiltración observada.
- [ ] **F14-011 — Evaluar impacto técnicamente demostrado.** Robo potencial de tokens/cookies, sabotaje defensivo, persistencia y control remoto. **Aceptación:** impacto probable no se presenta como daño verificado en víctima.
- [ ] **F14-012 — Revisar cronología de artefactos secundarios.** PDF, `profile1.ini`, recursos, metadatos y archivos internos. **Aceptación:** vínculos con campaña justificados o no atribuidos.
- [ ] **F14-013 — Generar timeline visual y grafo navegable.** **Aceptación:** enlaces a IDs de evidencia y filtros por componente/confianza.
- [ ] **F14-014 — Hacer revisión independiente del timeline.** **Aceptación:** revisor confirma cronología, fuentes y diferencias de tiempo.

# FASE 15 — Ingeniería de detección YARA

*Conservar y actualizar P1-098 a P1-104 y P2-027.*

- [ ] **F15-001 — Versionar corpus de muestras y reglas.** **Aceptación:** manifest por cada versión de corpus.
- [ ] **F15-002 — Separar reglas por familia/componente/artefacto.** GMinst4ll Rust, scripts SystemSP, PyInstaller payloads, Pulsar y documentos. **Aceptación:** namespaces no colisionan y propósito de regla es claro.
- [ ] **F15-003 — Preferir combinaciones de rasgos específicos sobre strings genéricos.** **Aceptación:** regla incluye explicación de discriminación y límites.
- [ ] **F15-004 — Revisar offsets, wide/ascii, nocase, regex y límites.** **Aceptación:** regla probada con variantes relevantes.
- [ ] **F15-005 — Evaluar firmas sobre extracted payloads, no solo contenedores.** **Aceptación:** el motor comunica si el contenido interno fue realmente inspeccionado.
- [ ] **F15-006 — Tratar archivo cifrado/entrada inaccesible como `not_scanned`.** **Aceptación:** no hay falsos estados `clean` para contenidos no inspeccionados.
- [ ] **F15-007 — Construir corpus benigno representativo.** Software legítimo Rust, PyInstaller, .NET, PDF y scripts administrativos. **Aceptación:** corpus versionado y con licencia/procedencia.
- [ ] **F15-008 — Mantener holdout que no se use para iterar reglas.** **Aceptación:** separación train/dev/holdout documentada.
- [ ] **F15-009 — Medir TP/FP/FN por regla y por componente.** **Aceptación:** matriz detallada, no solo TPR/FPR global.
- [ ] **F15-010 — Medir rendimiento y timeouts.** **Aceptación:** tiempo/consumo por tamaño y corpus.
- [ ] **F15-011 — Ejecutar regresión en cada cambio de regla/engine.** **Aceptación:** CI archiva resultados y bloquea degradaciones inesperadas.
- [ ] **F15-012 — Documentar cobertura que YARA no puede ofrecer.** Código cifrado, config remota, empaquetado y conducta dependiente de runtime. **Aceptación:** limitaciones en documentación de reglas.

# FASE 16 — Ingeniería de detección Sigma y telemetría endpoint

- [ ] **F16-001 — Inventariar fuentes de logs objetivo.** Windows Security, System, PowerShell, Defender, TaskScheduler, WMI, BITS, Sysmon y EDR. **Aceptación:** log source, Event IDs, disponibilidad y retención.
- [ ] **F16-002 — Crear mapping de campos y normalización.** Image, ParentImage, CommandLine, User, ProcessGuid, hashes, registry path y destination. **Aceptación:** mappings por backend documentados.
- [ ] **F16-003 — Mantener reglas Sigma por comportamiento.** Cambios Winlogon/RunOnce, tareas, servicios, Defender, BCD, hosts, descargas y cadena de procesos. **Aceptación:** regla corresponde a fuente concreta y conducta demostrable.
- [ ] **F16-004 — Validar las reglas contra fixtures EVTX.** **Aceptación:** positive/negative fixture por regla y output archivado.
- [ ] **F16-005 — Validar contra logs reales del caso si aparecen.** **Aceptación:** se distingue prueba sintética de telemetría de víctima.
- [ ] **F16-006 — Probar backends y converters.** sigma-cli, backend(s) objetivo, schema y compatibilidad de campos. **Aceptación:** query generada y validada.
- [ ] **F16-007 — Probar falsos positivos.** Scripts de administración, instaladores, software de actualización y herramientas remotas legítimas. **Aceptación:** tuning justificado.
- [ ] **F16-008 — Medir cobertura y pérdida por falta de logging.** **Aceptación:** detecciones no prometen visibilidad de eventos que no fueron recolectados.
- [ ] **F16-009 — Diseñar correlation rules para secuencia multi-evento.** **Aceptación:** ventana temporal, group-by y dependencias explícitas.
- [ ] **F16-010 — Revisar event log clearing y gaps de telemetría.** **Aceptación:** evidencia de borrado/rotación separada de mera ausencia.

# FASE 17 — Forense y detección de red (Suricata/Zeek)

- [ ] **F17-001 — Mantener reglas Suricata identificando patrones con vida útil.** **Aceptación:** reglas no dependen exclusivamente de IPs/dominios caducados.
- [ ] **F17-002 — Probar contra PCAPs sintéticos, benignos y de caso cuando haya.** **Aceptación:** cada corpus está etiquetado por procedencia.
- [ ] **F17-003 — Ejecutar modo offline y conservar `eve.json`.** **Aceptación:** salida enlazada a PCAP hash y rule version.
- [ ] **F17-004 — Revisar falsos positivos de servicios comunes.** Dropbox, GitHub, Reddit, Pastebin y Telegram pueden ser legítimos. **Aceptación:** context-aware detection, no bloqueo indiscriminado.
- [ ] **F17-005 — Crear consultas Zeek para DNS/HTTP/TLS/files.** **Aceptación:** queries versionadas y resultados reproducibles.
- [ ] **F17-006 — Correlacionar Zeek `conn.log`, `dns.log`, `http.log`, `ssl.log`, `x509.log` y `files.log`.** **Aceptación:** conexión ↔ request ↔ fichero por UID/FUID.
- [ ] **F17-007 — Comprobar pérdida de paquetes y extraction truncada.** **Aceptación:** `missing_bytes`, `overflow_bytes`, timeouts y `capture_loss` se incluyen en interpretación.
- [ ] **F17-008 — Documentar límites del TLS cifrado.** **Aceptación:** SNI/certificados/flows no se presentan como payload descifrado.
- [ ] **F17-009 — Evaluar detecciones de beaconing/exfiltración.** **Aceptación:** baseline y thresholds explicados.

# FASE 18 — IoCs, ATT&CK, MBC y STIX

- [ ] **F18-001 — Mantener catálogo de IoCs tipados.** Hash, URL, dominio, IP, path, mutex, registry, filename, certificate, Telegram identifier y otros. **Aceptación:** tipo y contexto por indicador.
- [ ] **F18-002 — Registrar first_seen/last_seen y fuente.** **Aceptación:** fechas desconocidas se dejan desconocidas; no se inventan.
- [ ] **F18-003 — Añadir confianza y caducidad.** **Aceptación:** cada IOC tiene rationale y revisión.
- [ ] **F18-004 — Separar indicador estático, dinámico y de endpoint.** **Aceptación:** cada indicador señala método de obtención.
- [ ] **F18-005 — Rotar/redactar secretos expuestos.** Token/chat ID y cualquier credencial quedan en anexo restringido. **Aceptación:** versión compartible no permite reutilización.
- [ ] **F18-006 — Mapear ATT&CK por componente y fuente.** Persistencia, ejecución, defense impairment, credential access, collection, C2 y exfiltration solo cuando estén respaldadas. **Aceptación:** técnica + evidencia + confidence por fila.
- [ ] **F18-007 — Mapear Malware Behavior Catalog cuando aporte granularidad.** **Aceptación:** no duplicar ATT&CK sin aportar interpretación.
- [ ] **F18-008 — Validar STIX bundle con validator/schema.** **Aceptación:** validación y versión de STIX documentadas.
- [ ] **F18-009 — Revisar SCO/SRO y relaciones.** Malware/tool/infrastructure/campaign/indicator/observed-data/relationships solo si el tipo es correcto. **Aceptación:** grafo con IDs únicos y relaciones respaldadas.
- [ ] **F18-010 — Añadir external references y source markings.** **Aceptación:** URLs, hashes y fuentes rastreables; markings/handling definidos.
- [ ] **F18-011 — Añadir confidence, revoked, valid_from/valid_until si procede.** **Aceptación:** ciclo de vida exacto.
- [ ] **F18-012 — Generar paquete STIX/TAXII o JSON de intercambio solo si se necesita.** **Aceptación:** test de import/export y privacidad antes de compartir.

# FASE 19 — Framework, calidad, pruebas y reproducibilidad

*Conservar P2-045 a P2-058; ampliar las validaciones siguientes.*

- [ ] **F19-001 — Reproducir el estado exacto del framework previo.** Commit, backup, dependencias y configuración. **Aceptación:** baseline identificado antes de cambiar nada.
- [ ] **F19-002 — Ejecutar suite de tests desde entorno limpio.** **Aceptación:** informe actual que confirme/refute los 235 PASS/1 SKIP históricos.
- [ ] **F19-003 — Reejecutar pipeline Docker offline.** **Aceptación:** confirmar/refutar el 9/9 PASS con imagen por digest.
- [ ] **F19-004 — Reejecutar mutation testing.** **Aceptación:** confirmar/refutar 206/206 y revisar cada mutante superviviente.
- [ ] **F19-005 — Revisar cobertura efectiva por módulo.** **Aceptación:** cobertura útil, ramas no testeadas y exclusiones.
- [ ] **F19-006 — Validar extracción de archivos anidados/cifrados.** RAR header encryption, nested archive, formatos desconocidos, corruptos, límites y timeouts. **Aceptación:** nunca reportar clean cuando el contenido no se inspeccionó.
- [ ] **F19-007 — Verificar barreras de extracción y `--extract`.** **Aceptación:** positive/negative tests demuestran el comportamiento exacto.
- [ ] **F19-008 — Añadir test de path traversal y colisiones.** **Aceptación:** extractor confina output dentro del staging.
- [ ] **F19-009 — Añadir test de bombas de descompresión.** **Aceptación:** cuota aborta de forma limpia y deja estado partial/error.
- [ ] **F19-010 — Validar paths Windows/UNC/long paths/Unicode.** **Aceptación:** rutas portables y salida predecible.
- [ ] **F19-011 — Validar archivos bloqueados por Defender/AV.** **Aceptación:** el error no se traduce a `clean` ni causa crash.
- [ ] **F19-012 — Aislar GPG/keyring y efectos colaterales.** **Aceptación:** tests no tocan keyring del usuario ni credenciales persistentes.
- [ ] **F19-013 — Testear parsers contra formatos dañados y límites.** **Aceptación:** errores controlados y logs útiles.
- [ ] **F19-014 — Revalidar schemas YARA/Sigma/STIX/Suricata.** **Aceptación:** versiones e incompatibilidades detectadas.
- [ ] **F19-015 — Construir fixture corpus pequeño de regresión.** **Aceptación:** todos los artefactos del caso se prueban sin publicar muestras.
- [ ] **F19-016 — Implementar salida machine-readable normalizada.** JSON/CSV con schema versionado. **Aceptación:** consumidores pueden procesar todos los resultados.
- [ ] **F19-017 — Añadir logs de ejecución y provenance automáticos.** **Aceptación:** cada job guarda tool versions, args, input/output hashes y status.
- [ ] **F19-018 — Ejecutar reproducibilidad en otra máquina/VM.** **Aceptación:** mismo resultado o diferencias conocidas.
- [ ] **F19-019 — Realizar revisión de seguridad del pipeline.** Secrets, permisos, temp paths, ejecución de scripts, contenedores y red. **Aceptación:** no hay egress no autorizado ni ejecución accidental.
- [ ] **F19-020 — Decidir qué módulos del framework se conservan.** **Aceptación:** justificación valor/mantenimiento/coste para cada módulo.

# FASE 20 — Informe final, anexos y revisión técnica

*Conservar P3-001 a P3-018; sumar tareas de revisión y trazabilidad.*

- [ ] **F20-001 — Elaborar resumen ejecutivo con grado de certeza.** **Aceptación:** separa confirmado, probable y desconocido.
- [ ] **F20-002 — Redactar metodología y alcance reproducibles.** **Aceptación:** adquisición, parsers, herramientas, versiones y limitaciones descritos.
- [ ] **F20-003 — Redactar capítulo de cada componente.** GMinst4ll/Rust, SystemSP/scripts, PyInstaller payloads, Pulsar/.NET, PDF/INI/RAR. **Aceptación:** cada capítulo contiene análisis, evidencia y límites.
- [ ] **F20-004 — Crear catálogo de artefactos y hashes.** **Aceptación:** todos los archivos tratados pueden localizarse por ID/hash.
- [ ] **F20-005 — Crear matriz de hallazgo ↔ evidencia ↔ herramienta ↔ confianza.** **Aceptación:** claim material rastreable sin depender de notas informales.
- [ ] **F20-006 — Crear matriz capacidad ↔ componente ↔ fase de observación.** **Aceptación:** no se mezclan capacidades de familia, estáticas, sandbox y endpoint.
- [ ] **F20-007 — Crear cronología de cadena de infección y cronología OSINT separadas.** **Aceptación:** fechas de evento/publicación/consulta diferenciadas.
- [ ] **F20-008 — Incluir timeline de endpoint solo si existe fuente de víctima.** **Aceptación:** sin host evidence no se inventa timeline de víctima.
- [ ] **F20-009 — Incluir timeline dinámico solo si hay ejecuciones de sandbox.** **Aceptación:** muestras, run IDs, snapshot y logs identificados.
- [ ] **F20-010 — Documentar hipótesis que no se pudieron resolver.** C2 de Pulsar, anti-VM GMinst4ll, clipper, atribución, ejecución real y exposición. **Aceptación:** cada límite explica evidencia necesaria.
- [ ] **F20-011 — Crear anexos técnicos de reglas y pruebas.** **Aceptación:** reglas, fixtures, resultados por regla y versiones.
- [ ] **F20-012 — Crear anexo de IoCs públicos y restringidos.** **Aceptación:** secretos redactados y manejo definido.
- [ ] **F20-013 — Revisar el texto para no confundir intento con resultado.** **Aceptación:** cada verbo (`ejecutó`, `intentó`, `podría`, `se observó`) es consistente con evidencia.
- [ ] **F20-014 — Revisar cifras, hashes, fechas y recuentos automáticamente.** **Aceptación:** script de QA detecta desajustes entre documentos.
- [ ] **F20-015 — Realizar peer review independiente.** **Aceptación:** revisión de un tercero con comentarios resueltos o aceptados explícitamente.
- [ ] **F20-016 — Ejecutar revisión adversarial de hipótesis.** Buscar explicaciones alternativas y evidencia exculpatoria. **Aceptación:** conclusiones sobreviven o se matizan.

# FASE 21 — Release, comunicación y mantenimiento

- [ ] **F21-001 — Congelar versión final del expediente.** **Aceptación:** etiqueta/version, commit, fecha UTC y manifest.
- [ ] **F21-002 — Generar manifest SHA-256 de todos los entregables.** **Aceptación:** verificación desde copia de entrega.
- [ ] **F21-003 — Crear versión pública y versión restringida.** **Aceptación:** secretos, tokens, datos personales y datos de terceros se gestionan por separado.
- [ ] **F21-004 — Revisar permisos/licencias de herramientas, fuentes y muestras.** **Aceptación:** no incluir redistribución no autorizada.
- [ ] **F21-005 — Documentar proceso de reproducción.** **Aceptación:** readme de una sola entrada con pasos, prerequisitos y limitaciones.
- [ ] **F21-006 — Publicar IoCs únicamente con contexto y caducidad.** **Aceptación:** no difundir secretos ni bloquear servicios compartidos por error.
- [ ] **F21-007 — Crear changelog de cambios de conclusiones.** **Aceptación:** toda modificación del informe indica qué evidencia nueva la motivó.
- [ ] **F21-008 — Definir revisión periódica de infraestructura histórica.** **Aceptación:** solo se revisa cuando aporta valor; registrar fecha y cambio.
- [ ] **F21-009 — Archivar evidencia y herramientas según política aplicable.** **Aceptación:** ubicación, integridad, acceso y retención documentados.
- [ ] **F21-010 — Cerrar formalmente las fases no aplicables.** Endpoint/RAM/PCAP pueden cerrarse como `NO DISPONIBLE / NO EVALUADO`, nunca como “limpio”. **Aceptación:** razón de no ejecución y datos que permitirían reabrir.

---

## 22. Técnicas complementarias: matriz de aplicabilidad

Esta matriz evita que el backlog se convierta en una colección de herramientas sin objeto probatorio. Una técnica solo se ejecuta cuando la fuente y la pregunta existen.

| Técnica | Fuente necesaria | Aplicabilidad actual según el material recibido | Resultado esperado |
|---|---|---|---|
| Triage PE, strings, FLOSS, capa | Ejecutables | Alta | Capacidades/indicadores estáticos |
| Ghidra/ILSpy y análisis de flujo | PE Rust/.NET | Alta | Reconstrucción de lógica |
| PyInstaller CArchive/PYZ/PYC | PE PyInstaller | Alta | Recuperación de módulos/código |
| Análisis de RAR cifrado/solid/anidado | RAR originales y contraseñas autorizadas | Alta | Inventario de contenidos verificado |
| PDFiD/pdf-parser/qpdf/ExifTool | PDF original | Alta | Estructura, acciones, adjuntos, metadatos |
| Git/Wayback/paste archives | Evidencia OSINT histórica | Alta/parcial | Cronología de infraestructura |
| `$MFT`, USN Journal, Prefetch, Amcache, Shimcache, SRUM | Imagen/colección de endpoint | Condicional | Evidencia de archivos/ejecución/actividad |
| EVTX, PowerShell 4104, Defender 5007, Sysmon | Logs de endpoint | Condicional | Actividad y cambios del host |
| Volatility 3 (pslist/psscan/netscan/malfind/etc.) | Dump RAM/hiberfil | Condicional | Procesos y estado volátil |
| Zeek/Suricata/Wireshark | PCAP o logs de red | Condicional | C2/transferencias/telemetría de red |
| CAPE/REMnux/FakeNet-NG | Autorización + laboratorio aislado | Condicional | Comportamiento observado en sandbox |
| YARA/Sigma/Suricata | Reglas + corpus/telemetría/PCAP | Parcial histórico | Cobertura y falsos positivos medidos |
| STIX/ATT&CK/MBC | Hallazgos suficientemente corroborados | Parcial histórico | Inteligencia estructurada |

## 23. Orden recomendado de ejecución y criterio de bloqueo

1. **Fase 00 y Fase 01:** fijar alcance y preservar originales. No avanzar si faltan hashes o procedencia de muestras principales.
2. **Fases 02 y 03:** inventariar todo el corpus y resolver extracción/cifrado. No aceptar `clean` cuando hay contenido inaccesible.
3. **Fases 04–08:** completar el reversing y el análisis de todos los artefactos aportados. Cada componente debe quedar en su propio capítulo.
4. **Fase 09:** cerrar OSINT histórico, sin activar credenciales ni contactar el C2.
5. **Fases 10–12:** abrir solo si se obtiene endpoint, memoria o tráfico de red de origen legítimo y preservado.
6. **Fase 13:** decidir si queda una pregunta material que el análisis estático no resuelve; si no, descartar dinámico con justificación.
7. **Fase 14:** consolidar cronología y grafo, resolviendo o explicitando contradicciones.
8. **Fases 15–19:** revalidar detecciones y framework con corpus apropiado y resultados actuales.
9. **Fases 20–21:** emitir expediente final, revisión independiente y release.

## 24. Definition of Done global — versión ampliada

- [ ] Los originales están preservados, identificados y hasheados; toda copia/derivado tiene procedencia.
- [ ] Los recuentos 19/25 y cualquier otro inventario discrepante están explicados.
- [ ] Todas las muestras y archivos internos tienen tipo real, estado de extracción y estado de análisis.
- [ ] Los contenedores cifrados, dañados o no compatibles nunca aparecen como `clean`.
- [ ] Rust, SystemSP, los cuatro binarios PyInstaller y Pulsar están analizados por separado.
- [ ] El PDF y `profile1.ini` están analizados estructuralmente y su relación con la campaña está demostrada o marcada como no resuelta.
- [ ] Tokens/chat IDs y otros secretos se han redactado en entregables compartibles.
- [ ] No se atribuyen wallets, anti-VM, password theft, clipper o exfiltración sin evidencia de la muestra concreta.
- [ ] OSINT tiene fuente, timestamp, snapshot y nivel de confianza.
- [ ] Las fases host/memoria/red se han ejecutado solo si existía la evidencia; de lo contrario se cierran como no evaluadas.
- [ ] Cualquier análisis dinámico está aislado, no toca infraestructura real y conserva logs/PCAP/memoria.
- [ ] Timeline y grafo distinguen hecho, inferencia, observación en sandbox y evidencia de víctima.
- [ ] YARA/Sigma/Suricata están probadas con conjuntos separados, positivos/negativos, falsos positivos y versiones.
- [ ] STIX/ATT&CK tienen procedencia, confianza y relaciones válidas.
- [ ] El framework ha sido probado de nuevo sobre commit y entorno exactos.
- [ ] El informe tiene matriz hallazgo↔evidencia y revisión independiente.
- [ ] La release tiene manifest de hashes, changelog y versiones pública/restringida.

## 25. Referencias técnicas investigadas

Fuentes normativas/técnicas y documentación oficial consultada para ampliar el backlog. Las referencias orientan técnicas; no implican que cada técnica sea aplicable al corpus actual.

### Metodología, adquisición y cadena de custodia
- [NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final): proceso de colección, examen, análisis y reporting; fuentes de archivos, OS, red y aplicaciones.
- [SWGDE — Best Practices for Computer Forensic Examinations](https://www.swgde.org/documents/published-complete-listing/18-f-001-2/): entorno de examen, documentación contemporánea, integridad y trazabilidad.
- [SWGDE — Best Practices for Computer Forensic Acquisitions](https://www.swgde.org/documents/published-complete-listing/17-f-002-best-practices-for-computer-forensic-acquisitions/): adquisición, verificación, hashes, errores y cadena de custodia.

### Reversing y triage de malware
- [REMnux documentation](https://docs.remnux.org/): toolkit para análisis estático/dinámico, memoria, red y documentos.
- [Mandiant FLOSS](https://github.com/mandiant/flare-floss): extracción estática y decodificación de strings, incluido soporte específico para Rust.
- [Mandiant capa](https://mandiant.github.io/capa/): clasificación de capacidades a partir de características de código; sus resultados requieren revisión y pueden ser incompletos ante packers/obfuscation.
- [PyInstaller advanced topics](https://pyinstaller.org/en/stable/advanced-topics.html): estructura CArchive/PYZ y uso de `pyi-archive_viewer`.
- [ILSpy](https://github.com/icsharpcode/ILSpy): navegador/decompilador .NET y exportación de assemblies.
- [CAPE Sandbox](https://capev2.readthedocs.io/en/latest/introduction/what.html): instrumentación de procesos, ficheros, PCAP, memoria y configuración durante análisis dinámico.
- [Didier Stevens PDF tools](https://blog.didierstevens.com/programs/pdf-tools/): PDFiD para triage de keywords/acciones y `pdf-parser` para inspección detallada.

### Endpoint, memoria y timeline
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): telemetría de procesos, red, archivos, registro, WMI y otros eventos.
- [Microsoft Sysmon event reference](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events): significado de eventos y limitaciones.
- [Microsoft PowerShell logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows): Script Block Logging y evento 4104.
- [Microsoft Defender Antivirus event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus): detección y cambios de configuración, incluido 5007.
- [Microsoft BCDEdit documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit): BCD y parámetros de arranque.
- [Volatility 3 documentation](https://volatility3.readthedocs.io/en/latest/): análisis de procesos y estructuras de memoria Windows.
- [Eric Zimmerman MFTECmd](https://github.com/EricZimmerman/MFTECmd): `$MFT`, `$UsnJrnl:$J`, `$LogFile`, `$Boot`, `$SDS` e `$I30`.
- [KAPE documentation](https://github.com/EricZimmerman/KapeDocs): adquisición de targets/artifacts y ejecución de módulos de análisis.
- [Plaso documentation](https://plaso.readthedocs.io/en/latest/): creación de super timelines y correlación de artefactos.
- [Velociraptor forensic event logs](https://docs.velociraptor.app/docs/forensic/event_logs/): análisis de EVTX y ETW; [file collection](https://docs.velociraptor.app/docs/file_collection/) describe adquisición/colección de archivos.

### Red y detección
- [Zeek — Monitoring](https://docs.zeek.org/en/current/about/monitoring.html): telemetría de red, transaction logs y análisis de ficheros.
- [Zeek — common logs](https://docs.zeek.org/en/current/reference/logs/index.html): `conn`, `dns`, `http`, `ssl`, `x509`, `files` y otros.
- [Suricata — PCAP file reading](https://docs.suricata.io/en/latest/capture-hardware/pcap-file.html): análisis offline de PCAP.
- [YARA — writing rules](https://yara.readthedocs.io/en/stable/writingrules.html): sintaxis y diseño de reglas.
- [Sigma documentation](https://sigmahq.io/docs/): formato portable de reglas y conversión a SIEM.
- [MITRE ATT&CK Windows Matrix](https://attack.mitre.org/matrices/enterprise/windows/): catálogo de técnicas para clasificar comportamientos observados.

**Nota de vigencia:** las versiones de herramientas cambian. Fijar y registrar la versión utilizada en cada ejecución; no asumir que la versión actual de una página corresponde a la utilizada en los análisis anteriores.

---


# ANEXO A — Backlog técnico heredado (204 tareas priorizadas que se mantienen)

# Backlog maestro por fases — GMinst4ll Forensics

**Versión:** 2.0  
**Fecha de elaboración:** 14/12/2026  
**Base:** análisis consolidado compartido en la conversación.  
**Alcance:** expediente integral de malware/DFIR: preservación, triage, reversing, análisis de documentos y contenedores, endpoint Windows cuando exista evidencia, memoria, red, OSINT, detección, validación y cierre.

> **Nota de alcance:** este backlog se ha elaborado a partir del documento de análisis recibido. No implica que se haya inspeccionado el repositorio actual ni que cada tarea siga pendiente en el último commit. Antes de ejecutar el plan, comprobar el estado real y cerrar únicamente con evidencia verificable.

### A. Backlog técnico heredado (conservar y verificar su estado)

# 1. Criterios de gestión

### Prioridades

| Prioridad | Criterio |
|---|---|
| P0 — Bloqueante | Contradicciones, integridad de evidencia, errores que invalidan conclusiones o impiden reproducir el análisis. |
| P1 — Alta | Análisis técnico pendiente que puede cambiar la reconstrucción de la campaña o las capacidades atribuidas. |
| P2 — Media | Refuerzo de hipótesis, cobertura de detección, validación cruzada y calidad metodológica. |
| P3 — Cierre | Pulido documental, publicación, automatización y mantenimiento. |

### Estados

- `PENDIENTE DE VERIFICAR`: el documento señala un gap, pero hay que comprobar si sigue abierto.
- `PENDIENTE`: trabajo descrito como no realizado o incompleto.
- `CONDICIONAL`: solo se ejecuta si hay autorización, laboratorio adecuado y valor forense suficiente.
- `BLOQUEADO`: depende de evidencia, herramientas o resultados anteriores.

### Regla de aceptación

Una tarea se cierra cuando existe un artefacto verificable (informe, diff, manifest, test, captura, PCAP, EVTX, regla, matriz o registro reproducible), se identifica su fuente y se explica cualquier limitación. No se cierra por intuición ni porque una herramienta haya devuelto un resultado sin validación.

---

# 2. P0 — Correcciones imprescindibles y saneamiento de evidencia

## 2.1 Corregir contradicciones del informe

- [ ] **P0-001 — Corregir la afirmación sobre el token de Telegram.** Sustituir cualquier frase que indique que el token completo está embebido en `TREZ_cor` por la conclusión respaldada: el binario contiene el endpoint `sendDocument`, mientras que el token y el chat ID se encontraron en el dead drop de Pastebin.  
  **Aceptación:** informe principal, resumen ejecutivo, análisis de strings y OSINT cuentan la misma historia y enlazan evidencias distintas para endpoint y credenciales.

- [ ] **P0-002 — Separar las capacidades por componente.** Atribuir a GMinst4ll el robo de tokens/cookies y la cadena de descarga; a SystemSP el sabotaje de defensas, persistencia y cambios del sistema; a Pulsar las capacidades RAT observadas.  
  **Aceptación:** existe una matriz componente → capacidad → evidencia → confianza y no se atribuye a un binario una función demostrada solo en otro.

- [ ] **P0-003 — Rebajar la afirmación del clipper de nueve criptomonedas.** Presentar las nueve monedas como hipótesis o capacidad de familia hasta que se localicen las rutinas concretas en la muestra.  
  **Aceptación:** ninguna sección presenta las nueve monedas como confirmadas sin evidencia estática o dinámica específica de esta muestra.

- [ ] **P0-004 — Corregir la atribución de wallets a GMinst4ll.** Eliminar la conclusión de robo de wallets en `TREZ_cor` mientras no aparezcan indicadores inequívocos.  
  **Aceptación:** se documenta que los strings `trust` identificados correspondían a autoridades certificadoras y no prueban una wallet.

- [ ] **P0-005 — Corregir la atribución de anti-VM a GMinst4ll.** Separar los indicios de librerías/MIME de Qt de una detección anti-VM funcional.  
  **Aceptación:** se retira la afirmación de anti-VM propio de GMinst4ll o se acompaña de referencias a código ejecutable que lo demuestren.

- [ ] **P0-006 — Distinguir robo de contraseñas de robo de cookies y tokens.** Evitar afirmar que se extraen todas las contraseñas guardadas del navegador si la evidencia disponible respalda principalmente cookies, tokens, LevelDB y acceso a `os_crypt/encrypted_key`.  
  **Aceptación:** cada tipo de dato robado tiene su propia evidencia y nivel de certeza.

- [ ] **P0-007 — Corregir el estado de completitud del análisis estático.** Retirar cualquier afirmación equivalente a «no quedan tareas estáticas» hasta completar o descartar formalmente los gaps de Rust, PyInstaller y .NET.  
  **Aceptación:** el apartado de pendientes enumera las fases no realizadas y sus criterios de cierre.

- [ ] **P0-008 — Resolver la discrepancia de 19 frente a 25 artefactos.** Determinar si 19 representa artefactos relevantes y 25 el total de entradas extraídas, o si existe un error de inventario.  
  **Aceptación:** el informe define ambos conceptos, muestra el desglose y los recuentos cuadran con el inventario fuente.

- [ ] **P0-009 — Revisar la secuencia de arranque seguro.** Explicar conjuntamente la instrucción embebida de `TREZ_cor` para activar `safeboot minimal` y la posterior eliminación del valor desde `babuchen.bat`.  
  **Aceptación:** el diagrama temporal diferencia acciones observadas en strings, acciones confirmadas en scripts y comportamiento que todavía no se ha ejecutado.

- [ ] **P0-010 — Tratar el timestamp de 2084 como anómalo, no como fecha real.**  
  **Aceptación:** se conserva el valor raw `0xd78f4e40`, la conversión utilizada y la advertencia de que puede estar manipulado o ser inválido.

- [ ] **P0-011 — Normalizar la terminología de certeza.** Definir y aplicar «confirmado», «indicio», «compatible con», «probable», «no observado» y «no evaluado».  
  **Aceptación:** cada hallazgo relevante utiliza un nivel de certeza consistente en todos los documentos.

- [ ] **P0-012 — Añadir una sección explícita de limitaciones.** Debe indicar que ninguna muestra se ejecutó en el análisis descrito, que el C2 de Pulsar no se recuperó y que algunas conclusiones se basan en strings o metadatos.  
  **Aceptación:** el lector puede distinguir sin ambigüedad análisis estático, OSINT, validación sintética y comportamiento dinámico no observado.

## 2.2 Preservación y cadena de custodia

- [ ] **P0-013 — Congelar el conjunto de muestras original.** Crear un inventario inmutable de originales con nombre, tamaño, SHA-256, tipo, ubicación lógica y fecha de adquisición disponible.  
  **Aceptación:** todos los originales tienen identificador único y hash recalculable; el análisis se realiza sobre copias de trabajo.

- [ ] **P0-014 — Verificar los hashes de todos los artefactos extraídos.** Recalcular y comparar los hashes con `extraction-inventory.json`, manifiestos y referencias de cadena de custodia.  
  **Aceptación:** informe de verificación sin discrepancias o con cada discrepancia explicada y aislada.

- [ ] **P0-015 — Reconciliar el inventario de 25 entradas.** Clasificar cada entrada como muestra original, archivo contenido, archivo derivado, metadato o evidencia auxiliar.  
  **Aceptación:** tabla de 25 entradas con categoría y relación de origen; recuento de los 19 elementos relevantes explicado si procede.

- [ ] **P0-016 — Incorporar la extracción nueva de RAR al expediente.** Registrar contenedores, cabeceras cifradas, método/herramienta de extracción, ficheros obtenidos y hashes, sin modificar los originales.  
  **Aceptación:** la extracción puede reproducirse con instrucciones y versiones de herramientas registradas.

- [ ] **P0-017 — Integrar el PDF señuelo en la cadena de custodia.** Registrar hash, tamaño, nombre de origen, origen del artefacto y relación con el paquete que lo contenía.  
  **Aceptación:** el PDF aparece en el inventario maestro y sus conclusiones enlazan al artefacto exacto.

- [ ] **P0-018 — Integrar `profile1.ini` en la cadena de custodia.** Registrar hash, ruta de origen, tamaño, metadatos y relación con el archivo contenedor.  
  **Aceptación:** el fichero puede localizarse desde el índice maestro y su hash se verifica.

- [ ] **P0-019 — Registrar herramientas y versiones utilizadas.** Incluir analizadores PE, extractores RAR/PyInstaller, herramientas .NET, parsers PDF y utilidades de hash.  
  **Aceptación:** el expediente incluye versiones, sistema operativo, parámetros relevantes y fecha de ejecución de cada fase.

- [ ] **P0-020 — Normalizar tiempos y zonas horarias.** Distinguir timestamp PE, mtime del archivo, metadatos del contenedor, fecha de captura OSINT y hora de análisis.  
  **Aceptación:** la línea temporal conserva valores raw y añade fecha normalizada en UTC, sin sustituir el original.

- [ ] **P0-021 — Crear un manifiesto de procedencia para evidencias derivadas.** Cada string dump, extracción, decompilación, captura o informe debe señalar el artefacto padre, herramienta y transformación aplicada.  
  **Aceptación:** ninguna evidencia derivada queda sin trazabilidad hasta el original.

- [ ] **P0-022 — Separar originales, derivados y material de trabajo.** Establecer carpetas y permisos que eviten sobrescribir muestras o mezclar evidencia con notas temporales.  
  **Aceptación:** el árbol del proyecto distingue claramente `originals`, `working`, `derived`, `evidence` y `reports` o una estructura equivalente.

- [ ] **P0-023 — Revisar exposición de secretos en documentación.** Redactar tokens, chat IDs y credenciales operativas que no sean imprescindibles para reproducir el hallazgo.  
  **Aceptación:** la versión compartible no publica credenciales activas; los valores sensibles se conservan solo en evidencia restringida y con justificación.

- [ ] **P0-024 — Crear un índice único de evidencias.** Asignar ID estable a cada archivo, captura, fragmento, evento y fuente OSINT.  
  **Aceptación:** el informe usa IDs de evidencia consistentes y no depende únicamente de rutas locales del equipo del analista.

---

# 3. P1 — Reversing estático de `TREZ_cor 4.52.3.exe` (Rust)

## 3.1 Identificación y estructura del binario

- [ ] **P1-001 — Confirmar toolchain y naturaleza Rust.** Contrastar rutas `.cargo`, crates, símbolos, secciones y patrones de compilación.  
  **Aceptación:** conclusión sobre Rust con evidencia reproducible y grado de confianza.

- [ ] **P1-002 — Completar el análisis PE.** Documentar DOS/PE headers, arquitectura, secciones, permisos, imports, exports, recursos, overlay, certificados y directorios de depuración.  
  **Aceptación:** ficha PE completa vinculada al hash del ejecutable.

- [ ] **P1-003 — Analizar distribución de entropía por sección y overlay.** Determinar qué partes parecen datos comprimidos, cifrados o código normal.  
  **Aceptación:** tabla de entropía por región con interpretación prudente; no concluir empaquetado únicamente por entropía alta.

- [ ] **P1-004 — Explicar el tamaño inusual de aproximadamente 835 MB.** Identificar recursos, datos embebidos, padding, overlays o contenido duplicado que expliquen el tamaño.  
  **Aceptación:** desglose de tamaño por secciones y regiones residuales; anomalías justificadas.

- [ ] **P1-005 — Revisar firma digital y certificados.** Comprobar presencia, validez, cadena, timestamp de firma y posibles certificados embebidos.  
  **Aceptación:** resultado explícito de firma y validación, sin confundir timestamp PE con timestamp de firma.

- [ ] **P1-006 — Verificar el timestamp PE.** Confirmar conversión del valor `1781153312` y compararlo con mtime del RAR y otros metadatos.  
  **Aceptación:** fechas raw y UTC registradas; inferencia de empaquetado próximo etiquetada como indicio, no como prueba de compilación.

- [ ] **P1-007 — Identificar crates y dependencias relevantes.** Clasificar `reqwest`, `aes`, `cipher`, `ctr`, `regex`, `serde` y cualquier otra dependencia útil para reconstruir funciones.  
  **Aceptación:** inventario de dependencias con evidencia y posible función, diferenciando librería presente de función efectivamente utilizada.

- [ ] **P1-008 — Construir mapa de funciones y módulos.** Agrupar funciones identificadas por descarga, configuración, extracción, persistencia, colección, cifrado y exfiltración.  
  **Aceptación:** mapa navegable con direcciones/offsets y referencias de evidencia.

## 3.2 Configuración, red y cadena de descarga

- [ ] **P1-009 — Reconstruir el flujo de configuración remota.** Localizar funciones y rutas relacionadas con Pastebin, Reddit y la obtención de la URL Dropbox.  
  **Aceptación:** diagrama de flujo que separa rutas confirmadas, fallback inferido y ramas no resueltas.

- [ ] **P1-010 — Determinar el orden y las condiciones del fallback.** Establecer qué ocurre cuando falla Pastebin, Reddit o la respuesta no contiene el dato esperado.  
  **Aceptación:** ramas de control documentadas con referencias a código; las ramas no demostrables quedan como desconocidas.

- [ ] **P1-011 — Identificar formato y parsing de la configuración.** Analizar serialización, regex, delimitadores, codificaciones y validación de URLs.  
  **Aceptación:** esquema de configuración reconstruido sin incluir secretos operativos en el informe público.

- [ ] **P1-012 — Caracterizar las comunicaciones HTTP(S).** Documentar host, ruta, método, headers observables, librería y tratamiento de errores.  
  **Aceptación:** matriz de endpoints y función asociada; no inferir tráfico real a partir de strings aisladas.

- [ ] **P1-013 — Analizar las rutinas criptográficas.** Identificar uso real de AES/CTR u otros algoritmos, origen de claves, IV/nonce y datos protegidos.  
  **Aceptación:** flujo criptográfico documentado y separado de las dependencias presentes pero no utilizadas.

- [ ] **P1-014 — Reconstruir la descarga de `SystemSP.rar`.** Determinar cómo se construye la URL, dónde se guarda, cómo se valida y qué ocurre ante errores.  
  **Aceptación:** secuencia respaldada por código y strings; ubicación final y condiciones documentadas cuando sean demostrables.

- [ ] **P1-015 — Reconstruir el manejo del archivo descargado.** Identificar creación/espera de `%PROGRAMDATA%\archive.rar`, comprobaciones de existencia y gestión de archivos previos.  
  **Aceptación:** lógica de archivo temporal y posibles condiciones de carrera documentadas.

- [ ] **P1-016 — Determinar si el binario verifica integridad del payload.** Buscar comprobaciones de tamaño, hash, firma o validación del contenido descargado.  
  **Aceptación:** resultado positivo o negativo basado en rutas de código revisadas.

## 3.3 Scripts embebidos, persistencia y ejecución

- [ ] **P1-017 — Extraer íntegramente los scripts embebidos.** Preservar el bloque batch/VBS identificado alrededor de las líneas 2060–2240 y localizar posibles bloques adicionales.  
  **Aceptación:** scripts guardados como derivados, con offsets de origen, hash y codificación.

- [ ] **P1-018 — Analizar el mecanismo de extracción del RAR.** Documentar detección de WinRAR, 7-Zip, Bandizip o PeaZip y las rutas alternativas.  
  **Aceptación:** tabla de condiciones y comandos embebidos, sin ejecutar la muestra.

- [ ] **P1-019 — Reconstruir el bucle de elevación UAC.** Determinar cómo solicita privilegios, qué condiciones lo detienen y qué sucede si el usuario rechaza la elevación.  
  **Aceptación:** flujo de estados documentado; cualquier comportamiento no deducible queda señalado.

- [ ] **P1-020 — Analizar la modificación de `Winlogon\UserInit`.** Identificar lectura previa, concatenación, formato, posibles duplicados y mecanismo de restauración.  
  **Aceptación:** valores exactos y condiciones documentadas; no ejecutar la modificación en un host real.

- [ ] **P1-021 — Explicar el ciclo de `safeboot minimal`.** Relacionar activación, reinicio programado y eliminación posterior del valor por `babuchen.bat`.  
  **Aceptación:** diagrama con responsables por componente y distinción entre código observado y comportamiento no ejecutado.

- [ ] **P1-022 — Identificar el punto exacto de lanzamiento de `max.vbs`.** Relacionar archivo, argumento, directorio de trabajo, proceso padre y secuencia de ejecución prevista.  
  **Aceptación:** grafo de procesos esperado con cada arista respaldada por evidencia estática.

## 3.4 Robo de información y exfiltración

- [ ] **P1-023 — Mapear el robo de tokens de Discord.** Identificar regex, ubicación de búsqueda, variantes normal/PTB/Canary y validación de resultados.  
  **Aceptación:** tabla de ruta, patrón y artefacto de evidencia; distinguir búsqueda de token de extracción y envío efectivo.

- [ ] **P1-024 — Mapear navegadores soportados.** Verificar Chrome, Edge, Brave, Vivaldi, Opera, Opera GX y Firefox contra rutas y funciones de código.  
  **Aceptación:** matriz por navegador con dato buscado y evidencia individual; no listar compatibilidad solo por strings.

- [ ] **P1-025 — Analizar el uso de LevelDB.** Identificar ficheros, patrones de búsqueda y tratamiento de registros.  
  **Aceptación:** flujo estático de lectura y selección de datos documentado.

- [ ] **P1-026 — Analizar extracción de cookies.** Determinar formatos, bases de datos, consultas y tratamiento de cookies cifradas.  
  **Aceptación:** evidencia concreta por navegador y limitaciones de descifrado identificadas.

- [ ] **P1-027 — Analizar `Local State` y `os_crypt/encrypted_key`.** Determinar si solo lee la clave, intenta descifrarla o la envía junto con otros datos.  
  **Aceptación:** conclusión precisa basada en las funciones consumidoras de ese valor.

- [ ] **P1-028 — Verificar si existe robo de contraseñas guardadas.** Revisar rutas de bases de datos, llamadas de descifrado y lógica de colección.  
  **Aceptación:** confirmar o descartar con referencias; no equiparar acceso a `encrypted_key` con robo probado de passwords.

- [ ] **P1-029 — Reconstruir el empaquetado de los datos robados.** Identificar archivos temporales, ZIP/archivo, serialización, cifrado y nombres de salida.  
  **Aceptación:** estructura del paquete de datos descrita con evidencia.

- [ ] **P1-030 — Reconstruir la exfiltración por Telegram.** Documentar endpoint `sendDocument`, formación de la petición y origen dinámico de token/chat ID.  
  **Aceptación:** secuencia de exfiltración documentada sin publicar token activo.

- [ ] **P1-031 — Diferenciar capacidades implementadas de capacidades ejecutadas.** Por ejemplo, encontrar una función de colección no prueba que se invoque en todos los caminos.  
  **Aceptación:** cada capacidad incluye evidencia de implementación y, cuando sea posible, evidencia de que está conectada al flujo principal.

- [ ] **P1-032 — Elaborar una ficha técnica final de GMinst4ll.** Consolidar arquitectura, funciones, red, persistencia, colección, exfiltración, limitaciones e IoCs propios.  
  **Aceptación:** una ficha única sustituye datos dispersos y enlaza cada conclusión a evidencia primaria.

---

# 4. P1 — Análisis de payloads PyInstaller

## 4.1 Extracción y validación de los cuatro ejecutables

- [ ] **P1-033 — Identificar la versión de Python de cada ejecutable.** Analizar metadatos del bootloader y estructura del archivo.  
  **Aceptación:** versión probable/confirmada por binario, con método utilizado.

- [ ] **P1-034 — Extraer `kamzat.exe`.** Recuperar el contenido PyInstaller en un área de trabajo y conservar logs y hashes de salida.  
  **Aceptación:** inventario completo de módulos y recursos extraídos, sin alterar el original.

- [ ] **P1-035 — Extraer `postevak.exe`.** Aplicar el mismo procedimiento y registrar cualquier diferencia de estructura o error.  
  **Aceptación:** extracción reproducible y manifiesto de ficheros.

- [ ] **P1-036 — Extraer `Windows_Compatibility_Agent.exe`.**  
  **Aceptación:** módulos, recursos y `.pyc` inventariados con hashes.

- [ ] **P1-037 — Extraer `Windows_Compatibility_Agent_Host.exe`.**  
  **Aceptación:** inventario completo y comparación con el payload WCA principal.

- [ ] **P1-038 — Validar que la extracción no está incompleta.** Contrastar tamaño, TOC del contenedor, número de módulos y errores del extractor.  
  **Aceptación:** informe por ejecutable que indique cobertura y cualquier elemento no recuperado.

- [ ] **P1-039 — Determinar qué módulos son librerías y cuáles código propio.** Separar dependencias estándar/terceros de lógica del actor.  
  **Aceptación:** inventario clasificado y versión de librerías cuando sea identificable.

- [ ] **P1-040 — Decompilar o reconstruir los `.pyc` recuperables.** Usar herramientas compatibles con la versión real de Python y conservar el bytecode original.  
  **Aceptación:** fuentes reconstruidas identificadas como decompiladas, con limitaciones y hash de entrada.

## 4.2 Funcionalidad y relación entre payloads

- [ ] **P1-041 — Comparar `kamzat.exe` y WCA a nivel de módulos y bytecode.** El parecido de strings no basta para afirmar que comparten implementación.  
  **Aceptación:** diff de módulos, funciones y constantes; conclusiones sobre código compartido respaldadas.

- [ ] **P1-042 — Analizar individualmente `postevak.exe`.** Identificar por qué difiere en timestamp y si su función también difiere.  
  **Aceptación:** ficha funcional separada; no asumir que es un clon por pertenecer al mismo repositorio.

- [ ] **P1-043 — Determinar el propósito de `Windows_Compatibility_Agent_Host.exe`.** Identificar punto de entrada, módulos propios y relación funcional con WCA.  
  **Aceptación:** rol documentado con evidencia estática.

- [ ] **P1-044 — Analizar el uso real de `requests`.** Localizar llamadas, hosts, rutas, métodos y respuesta esperada.  
  **Aceptación:** tabla de comunicaciones por payload; URLs encontradas en strings se validan contra referencias de código.

- [ ] **P1-045 — Analizar el uso de cookies y datos de navegador.** Determinar rutas, tipos de datos, formatos y posible relación con GMinst4ll.  
  **Aceptación:** se aclara si existe recolección duplicada, complementaria o ninguna relación demostrable.

- [ ] **P1-046 — Analizar ZIP, `pyzipper` y PyCryptodome.** Determinar qué archivos se comprimen/cifran, algoritmo, parámetros y propósito.  
  **Aceptación:** flujo de empaquetado/cifrado reconstruido; dependencias no utilizadas identificadas como tales.

- [ ] **P1-047 — Identificar configuración e IoCs embebidos.** Revisar dominios, URLs, rutas, nombres de archivo, claves, nombres de mutex y tareas.  
  **Aceptación:** inventario por ejecutable con referencia a módulo/offset y clasificación de confianza.

- [ ] **P1-048 — Reconstruir persistencia y ejecución de cada payload.** Buscar tareas programadas, Run keys, servicios, procesos hijo y mecanismos de relanzamiento.  
  **Aceptación:** tabla por binario con mecanismo confirmado, indicio o ausencia de evidencia.

- [ ] **P1-049 — Determinar si los payloads se descargan, sustituyen o actualizan entre sí.**  
  **Aceptación:** grafo de versiones/descargas y relación entre nombres de GitHub, artefactos locales y componentes ejecutados.

- [ ] **P1-050 — Elaborar matriz comparativa de los cuatro payloads.**  
  **Aceptación:** comparación de hashes, timestamps, arquitectura, bootloader, módulos, capacidades, IoCs y grado de similitud.

- [ ] **P1-051 — Actualizar el informe principal con los resultados PyInstaller.**  
  **Aceptación:** la conclusión deja de ser «payloads Python genéricos sin IoCs» si el código recuperado permite caracterizarlos mejor; todo cambio enlaza evidencias.

---

# 5. P1 — Reversing de Pulsar RAT (.NET)

## 5.1 Preparación y estructura

- [ ] **P1-052 — Preservar `appy.exe` original y trabajar sobre copia.**  
  **Aceptación:** hash del original documentado antes y después; todos los parches o procesos de deobfuscación se realizan sobre derivados.

- [ ] **P1-053 — Completar inventario de ensamblados y recursos .NET.** Revisar versión CLR, referencias, recursos, manifiesto, nombres y estructura.  
  **Aceptación:** ficha .NET asociada al SHA-256 conocido de la muestra.

- [ ] **P1-054 — Crear proyecto de análisis dnSpy/ILSpy.** Organizar namespaces, clases y métodos relevantes y exportar resultados reproducibles.  
  **Aceptación:** proyecto de reversing conservado, con versión de herramienta y notas de transformación.

- [ ] **P1-055 — Analizar la ofuscación ConfuserEx.** Identificar qué protecciones aparecen realmente y qué partes siguen siendo legibles.  
  **Aceptación:** mapa de protecciones y limitaciones; no presentar el uso de una herramienta de deobfuscación como prueba de recuperación completa.

- [ ] **P1-056 — Reconstruir entry point y flujo de inicialización.**  
  **Aceptación:** secuencia de arranque, inicialización de configuración y registro de módulos documentados.

## 5.2 Configuración C2 y criptografía

- [ ] **P1-057 — Mapear referencias a los dos blobs de 1808 bytes.** Identificar campos, offsets, consumidores y objetos que los contienen.  
  **Aceptación:** estructura de datos documentada y vinculada al hash del ensamblado.

- [ ] **P1-058 — Determinar el formato criptográfico exacto.** Validar nonce de 12 bytes, tag, longitud, orden de campos y algoritmo a partir del código consumidor.  
  **Aceptación:** algoritmo confirmado por implementación, no solo por compatibilidad de tamaños/entropía.

- [ ] **P1-059 — Localizar origen y derivación de claves.** Revisar recursos, constantes, almacenamiento, derivación y posibles dependencias externas.  
  **Aceptación:** resultado documentado como clave localizada, clave derivable con evidencia o clave no recuperada tras búsqueda trazable.

- [ ] **P1-060 — Identificar el uso de `EncryptionKey`, `Signature` y `Tag`.**  
  **Aceptación:** cada campo queda asociado a sus lecturas, escrituras y validaciones.

- [ ] **P1-061 — Reconstruir configuración de red y protocolo C2.** Identificar direcciones, puertos, framing, handshake, mensajes, cifrado y reconexión.  
  **Aceptación:** especificación parcial/total del protocolo con lo conocido y lo desconocido claramente separado.

- [ ] **P1-062 — Documentar por qué no se recuperó la configuración en intentos previos.** Consolidar resultados de dnfile, parche anti-VM/dump, de4dot y hooking no interactivo.  
  **Aceptación:** cada intento incluye hipótesis, método, versión, resultado y limitación; se evita repetir pasos fallidos sin nueva hipótesis.

## 5.3 Capacidades RAT y atribución

- [ ] **P1-063 — Construir mapa de capacidades desde clases y métodos reales.** HVNC, keylogger, webcam, audio, clipboard, escritorio remoto, shell, proxy, ficheros, registro, procesos y arranque.  
  **Aceptación:** cada capacidad tiene clases/métodos y evidencia concreta; se marca si está solo presente o conectada al dispatcher.

- [ ] **P1-064 — Analizar el dispatcher de comandos.** Identificar cómo llegan, se validan y se enrutan las órdenes del servidor.  
  **Aceptación:** tabla comando → handler → capacidad → evidencia, sin incluir instrucciones de operación del RAT.

- [ ] **P1-065 — Analizar anti-debug y anti-VM.** Separar comprobaciones presentes en código de las que realmente condicionan la ejecución.  
  **Aceptación:** matriz de comprobación, rama afectada y confianza.

- [ ] **P1-066 — Investigar el supuesto clipper multi-moneda.** Localizar patrones, expresiones, rutinas de monitorización del portapapeles y sustitución.  
  **Aceptación:** lista de monedas confirmadas por patrones/código de esta muestra; las restantes quedan como no demostradas.

- [ ] **P1-067 — Verificar específicamente las nueve monedas mencionadas en documentación.** Contrastar cada una contra regex, constantes, validadores y handlers recuperados.  
  **Aceptación:** tabla de nueve filas con evidencia sí/no/no concluyente y referencias.

- [ ] **P1-068 — Separar la capacidad de familia Pulsar de la muestra analizada.**  
  **Aceptación:** el informe distingue capacidades atribuidas al proyecto/familia de las observadas en `appy.exe`.

- [ ] **P1-069 — Actualizar la ficha técnica de Pulsar RAT.**  
  **Aceptación:** versión, hash, runtime, ofuscación, capacidades, C2, configuración, criptografía, anti-análisis y limitaciones consolidados.

---

# 6. P1 — Análisis completo de SystemSP y artefactos asociados

- [ ] **P1-070 — Reconstruir la secuencia de ejecución de `max.vbs`.** Autoelevación, persistencia, exclusiones de Defender y lanzamiento de `babuchen.bat`.  
  **Aceptación:** flujo con orden y condiciones, respaldado por líneas concretas del script.

- [ ] **P1-071 — Determinar el comportamiento exacto de `UserInit`.** Comprobar si conserva el valor original, cómo concatena la ruta y qué ocurre con instalaciones previas.  
  **Aceptación:** ejemplos de valor inicial/final derivados del código, sin aplicar cambios reales al sistema.

- [ ] **P1-072 — Auditar todas las exclusiones de Defender.** Identificar rutas, procesos y comandos, y separar exclusiones añadidas de intentos fallidos.  
  **Aceptación:** tabla completa con tipo de exclusión y evidencia.

- [ ] **P1-073 — Reconstruir `babuchen.bat` por bloques funcionales.** UAC, AV, Windows Update, WinRE, RunOnceEx, modo seguro y reinicio.  
  **Aceptación:** cada bloque tiene su objetivo, operación exacta, efecto esperado y limitación.

- [ ] **P1-074 — Verificar la lista de productos antivirus afectados.** Extraer nombres de procesos, servicios, rutas y claves de registro.  
  **Aceptación:** inventario normalizado, sin afirmar eliminación efectiva cuando solo existe un intento.

- [ ] **P1-075 — Analizar el sabotaje de Windows Update.** Distinguir servicios detenidos, servicios eliminados, políticas, tareas y mecanismos de recuperación.  
  **Aceptación:** matriz de objetivo y acción con precisión técnica.

- [ ] **P1-076 — Analizar el daño potencial a WinRE.** Revisar comandos `reagentc`, parámetros y secuencia.  
  **Aceptación:** efecto previsto descrito como tal, sin afirmar que el entorno quedó dañado en una máquina real.

- [ ] **P1-077 — Reconstruir la persistencia `RunOnceEx`.** Identificar claves, valores, orden y fichero lanzado.  
  **Aceptación:** ruta y secuencia documentadas con evidencia del script.

- [ ] **P1-078 — Analizar por completo `rodendron.vbs`.** Descarga, espera, ruta destino, lanzamiento, tarea programada y ejecución de `WinStatChecking.bat`.  
  **Aceptación:** secuencia y posibles condiciones de error documentadas.

- [ ] **P1-079 — Identificar la definición de la tarea `Runtime Management Agent`.** Nombre, disparador, acción, privilegios y condiciones, si están presentes en el script.  
  **Aceptación:** configuración reconstruida y marcada como definición estática, no como tarea observada en un host.

- [ ] **P1-080 — Analizar `WinStatChecking.bat` dominio por dominio.** Normalizar dominios redirigidos, duplicados, comentarios y entradas inválidas.  
  **Aceptación:** lista limpia y hash del fichero fuente; se conserva copia exacta original.

- [ ] **P1-081 — Analizar el cambio de DNS a `8.8.8.8`.** Determinar interfaces, comandos, condiciones y coexistencia con el bloqueo mediante `hosts`.  
  **Aceptación:** conclusión precisa; se distingue el cambio de DNS de una comunicación C2.

- [ ] **P1-082 — Elaborar grafo de dependencias SystemSP → GitHub payloads → Pulsar.**  
  **Aceptación:** cada nodo y arista tiene evidencia y nivel de confianza; se señalan relaciones inferidas.

- [ ] **P1-083 — Determinar relación entre `Fixer.bat` y la cadena principal.** Comprobar si el fichero está incluido, descargado, referenciado o solo aparece en instrucciones del PDF.  
  **Aceptación:** relación confirmada o declarada no demostrada con evidencias consultadas.

- [ ] **P1-084 — Actualizar capítulo SystemSP del informe.**  
  **Aceptación:** los cuatro scripts y su relación con el payload descargado se presentan en una única secuencia coherente.

---

# 7. P1/P2 — Integración y análisis de los artefactos nuevos

## 7.1 PDF señuelo

- [ ] **P1-085 — Completar análisis estructural del PDF.** Revisar objetos, streams, referencias, acciones, adjuntos, formularios y estructura.  
  **Aceptación:** informe estructural con hash y parser utilizado.

- [ ] **P1-086 — Buscar contenido activo o ejecutable.** Comprobar JavaScript, OpenAction, Launch, URI, embedded files y acciones asociadas.  
  **Aceptación:** resultado por tipo de objeto; ausencia de hallazgo también queda documentada.

- [ ] **P1-087 — Verificar si `Fixer.bat` está embebido o solo mencionado.**  
  **Aceptación:** evidencia del adjunto o conclusión negativa respaldada por inventario de objetos.

- [ ] **P1-088 — Analizar el señuelo visual y las instrucciones al usuario.** Documentar qué acción induce, qué privilegios solicita y cómo se relaciona con el resto de la campaña.  
  **Aceptación:** análisis de ingeniería social diferenciado de comportamiento técnico confirmado.

- [ ] **P1-089 — Registrar metadatos PDF sin atribución excesiva.** `/Lang (sk-SK)`, autor nominal `David Thompson`, Canva y otros campos.  
  **Aceptación:** metadatos recogidos como indicios; se advierte que autor y lengua no identifican por sí solos al operador.

## 7.2 `profile1.ini`

- [ ] **P1-090 — Identificar formalmente el formato de `profile1.ini`.** Contrastar secciones y claves con el software/formato compatible.  
  **Aceptación:** formato probable o confirmado con evidencia de estructura.

- [ ] **P1-091 — Analizar `Name=Nepomenovaný` y rutas locales.** Registrar `C:/Users/milan/Desktop/hajzel1` y `C:\Users\milan\Videos` como metadatos observados, no como identidad atribuida.  
  **Aceptación:** rutas, idioma y posibles implicaciones documentados con cautela.

- [ ] **P1-092 — Comprobar si el perfil está relacionado con el PDF, instalador o campaña.**  
  **Aceptación:** relación demostrada por contenedor, rutas, tiempos o contenido; en caso contrario, se mantiene como artefacto contextual no atribuido.

## 7.3 Archivos RAR y marcas temporales

- [ ] **P1-093 — Documentar cabeceras cifradas de los RAR.** Diferenciar cifrado de cabeceras, cifrado de contenido y protección por contraseña.  
  **Aceptación:** descripción técnica exacta para cada archivo RAR.

- [ ] **P1-094 — Completar inventario interno de los RAR.** Nombre, ruta interna, tamaño, fecha raw, método, atributos y hash extraído.  
  **Aceptación:** listado completo asociado al contenedor padre.

- [ ] **P1-095 — Analizar la cronología de timestamps.** Comparar PE, RAR, ficheros internos, GitHub y evidencias OSINT.  
  **Aceptación:** timeline con zonas horarias y advertencias sobre timestamps manipulables.

- [ ] **P2-096 — Investigar la posible relación centroeuropea/eslovaca.** Contrastar idioma, metadatos, rutas de usuario y procedencia MediaFire sin convertir coincidencias en atribución.  
  **Aceptación:** hipótesis y evidencias a favor/en contra, con confianza limitada.

- [ ] **P1-097 — Incorporar PDF, perfil y RAR al informe principal.**  
  **Aceptación:** los hallazgos nuevos aparecen en inventario, cadena de infección, timeline y matriz de evidencia cuando corresponda.

---

# 8. P2 — OSINT, cronología y atribución de campaña

- [ ] **P2-001 — Consolidar todas las fuentes OSINT.** Pastebin, Reddit, MediaFire, YouTube, Tumblr, Dropbox, GitHub y Wayback.  
  **Aceptación:** fuente, URL/identificador, fecha de consulta, fecha del contenido, captura preservada y hash cuando proceda.

- [ ] **P2-002 — Separar fecha del evento y fecha de publicación/consulta.** Especialmente para el repositorio GitHub y snapshots históricos.  
  **Aceptación:** la timeline no presenta la fecha de captura como fecha de actividad del actor.

- [ ] **P2-003 — Verificar el estado histórico del repositorio GitHub.** Documentar existencia, 251 commits reportados, archivos y snapshot disponible.  
  **Aceptación:** datos reproducibles desde la evidencia archivada, con fecha de observación.

- [ ] **P2-004 — Verificar el contenido de Pastebin archivado.** Diferenciar token/chat ID, configuración Dropbox y cualquier otro dato encontrado.  
  **Aceptación:** cada paste tiene hash/captura, fecha y relación con el componente que lo consume.

- [ ] **P2-005 — Revisar la evidencia de MediaFire.** Comprobar qué significa exactamente la indicación de subida desde Eslovaquia y sus límites.  
  **Aceptación:** se documenta el campo técnico y se evita usarlo como atribución geográfica del operador.

- [ ] **P2-006 — Revisar el reciclaje del canal/vídeo de YouTube.** Establecer qué contenido se observó, cuándo y qué cambió.  
  **Aceptación:** secuencia temporal con capturas o snapshots.

- [ ] **P2-007 — Construir timeline de campaña completa.** Señuelo, descarga, ejecución, dead drops, Dropbox, SystemSP, GitHub, Pulsar y exfiltración prevista.  
  **Aceptación:** cada evento muestra evidencia, fecha, fuente y confianza.

- [ ] **P2-008 — Construir matriz de infraestructura.** Dominios, URLs, repositorios, servicios, bots y plataformas de distribución.  
  **Aceptación:** cada indicador está clasificado por rol, periodo, fuente y vigencia conocida.

- [ ] **P2-009 — Analizar el ciclo de vida de los IoCs.** Identificar indicadores caducados, eliminados, reutilizados o compartidos con servicios legítimos.  
  **Aceptación:** estado `active`, `inactive`, `historical`, `unknown` o equivalente, con fecha de última verificación.

- [ ] **P2-010 — Revisar el bot de Telegram desde evidencia pasiva.** Conservar que se observó operativo en 2026-06-11, sin asumir que siga activo.  
  **Aceptación:** la documentación no afirma operatividad actual sin verificación fechada; no se interactúa con el bot ni se envían datos.

- [ ] **P2-011 — Crear matriz de atribución con hipótesis alternativas.** Entorno eslovaco/centroeuropeo, autor nominal del PDF, rutas de usuario y metadatos.  
  **Aceptación:** se separa ubicación de artefacto, idioma, entorno de desarrollo y atribución del actor.

- [ ] **P2-012 — Establecer niveles de confianza OSINT.**  
  **Aceptación:** cada conclusión tiene fuentes independientes, contradicciones, alternativas y justificación de confianza.

- [ ] **P2-013 — Preservar snapshots históricos relevantes.**  
  **Aceptación:** archivos o capturas locales con hash, URL fuente, fecha de captura y restricciones de acceso.

- [ ] **P2-014 — Revisar exposición de credenciales históricas.**  
  **Aceptación:** tokens y chat IDs se marcan como secretos expuestos; se evita probarlos o reactivarlos y se documenta la recomendación de revocación por el propietario legítimo cuando proceda.

---

# 9. P2 — Análisis dinámico controlado (condicional)

> Esta fase no es requisito para afirmar hallazgos estáticos ya demostrados. Solo debe realizarse si existe autorización, muestras preservadas y un laboratorio dedicado. Nunca ejecutar las muestras en el equipo de trabajo, una máquina personal o una red corporativa. No conectar con infraestructura real de la campaña ni enviar datos a servicios externos.

- [ ] **P2-015 — Decidir formalmente si el análisis dinámico aporta valor.** Comparar preguntas abiertas, coste y riesgo.  
  **Aceptación:** decisión documentada de realizarlo, posponerlo o descartarlo, con justificación.

- [ ] **P2-016 — Preparar laboratorio aislado y desechable.** Máquina virtual, snapshot limpio, sin carpetas compartidas ni credenciales, red aislada/simulada.  
  **Aceptación:** checklist de aislamiento aprobado antes de introducir una muestra.

- [ ] **P2-017 — Configurar captura y telemetría previa.** Procesos, archivos, registro, tareas, servicios, eventos Windows y tráfico simulado.  
  **Aceptación:** prueba con artefactos benignos demuestra que la telemetría se recoge y conserva.

- [ ] **P2-018 — Establecer entorno de red simulado.** Resolver servicios mediante emulación/sinkhole local y bloquear salida a Internet y C2 real.  
  **Aceptación:** prueba de conectividad demuestra que la VM no puede alcanzar infraestructura externa.

- [ ] **P2-019 — Definir plan de ejecución por componente.** Priorizar preguntas concretas de `TREZ_cor`, SystemSP, payloads PyInstaller y Pulsar.  
  **Aceptación:** cada ejecución tiene hipótesis, observables, duración, criterios de parada y artefactos esperados.

- [ ] **P2-020 — Observar la cadena de procesos y descargas simuladas.**  
  **Aceptación:** process tree, eventos y ficheros generados correlacionados con timestamps y hashes.

- [ ] **P2-021 — Validar persistencia en snapshot.** Observar cambios en `UserInit`, RunOnceEx, tareas y demás mecanismos identificados.  
  **Aceptación:** cambios observados comparados con baseline y revertidos al restaurar snapshot.

- [ ] **P2-022 — Validar modificaciones de seguridad en entorno aislado.** Defender, UAC, servicios, Windows Update, WinRE, hosts y DNS.  
  **Aceptación:** cada cambio se respalda con evento/estado antes-después; no se generaliza más allá del entorno probado.

- [ ] **P2-023 — Observar la exfiltración simulada.** Comprobar formato y contenido del envío sin usar Telegram real ni credenciales válidas.  
  **Aceptación:** PCAP/log local demuestra la estructura prevista y no contiene datos de terceros.

- [ ] **P2-024 — Comparar comportamiento observado con el análisis estático.**  
  **Aceptación:** tabla de coincidencias, divergencias y nuevas preguntas; las divergencias actualizan las conclusiones.

- [ ] **P2-025 — Preservar resultados dinámicos.** PCAP, EVTX, logs, capturas, snapshots relevantes y hashes.  
  **Aceptación:** artefactos indexados y reproducibles; el laboratorio queda revertido o destruido de forma verificable.

- [ ] **P2-026 — Actualizar nivel de confianza de hallazgos.**  
  **Aceptación:** solo se elevan a «observado dinámicamente» los comportamientos realmente capturados.

---

# 10. P1/P2 — Reglas de detección e inteligencia de amenazas

## 10.1 YARA

- [ ] **P1-098 — Revisar las reglas YARA existentes.** Confirmar qué reglas se corrigieron tras detectar reglas demasiado débiles/genéricas.  
  **Aceptación:** cada regla tiene justificación, artefactos objetivo, condiciones y limitaciones.

- [ ] **P1-099 — Separar reglas por componente.** GMinst4ll, SystemSP, payloads Python y Pulsar deben poder identificarse sin depender de una única regla amplia.  
  **Aceptación:** reglas con nombres y namespaces claros y evidencia distintiva por componente.

- [ ] **P1-100 — Añadir reglas para artefactos nuevos cuando aporten señal estable.** PDF, scripts extraídos, configuraciones y patrones de archivo.  
  **Aceptación:** cada regla evita cadenas genéricas y demuestra valor discriminante.

- [ ] **P1-101 — Validar reglas contra muestras reales y corpus benigno.** Repetir pruebas fuera del corpus sintético y del holdout existente.  
  **Aceptación:** matriz de TP/FP/FN por regla; corpus y hashes registrados.

- [ ] **P1-102 — Validar escaneo de archivos comprimidos y anidados.** Corregir el caso previo en que un RAR podía aparecer como limpio sin analizar contenido extraído.  
  **Aceptación:** los resultados distinguen contenedor no inspeccionado, extracción correcta, contenido analizado y error de extracción.

- [ ] **P1-103 — Verificar la barrera `--extract`.** Reproducir la corrección del bug que impedía aplicar correctamente la opción.  
  **Aceptación:** pruebas positivas y negativas verifican que la opción cambia el comportamiento de forma explícita.

- [ ] **P1-104 — Definir semántica de errores del escáner.** Archivo bloqueado, acceso denegado, cifrado, timeout, corrupción y extractor ausente.  
  **Aceptación:** ningún error de inspección se etiqueta como `clean`; se devuelve estado `unknown/error` con causa.

- [ ] **P2-027 — Añadir regression tests de las reglas.**  
  **Aceptación:** cualquier cambio de regla ejecuta automáticamente la matriz de muestras benignas y maliciosas.

## 10.2 Sigma

- [ ] **P2-028 — Revisar las tres reglas Sigma existentes.** Confirmar mappings, campos, filtros y validez de schema/backends.  
  **Aceptación:** reglas y fixtures versionados con resultados reproducibles.

- [ ] **P2-029 — Revisar la validación contra 182 eventos EVTX.** Documentar cobertura, eventos usados, limitaciones y falsos positivos.  
  **Aceptación:** dataset identificado y resultados por regla, no solo un PASS global.

- [ ] **P2-030 — Ampliar detecciones para comportamientos de SystemSP.** Persistencia, cambios de seguridad, servicios, tareas, UAC y manipulación de recuperación.  
  **Aceptación:** cada regla está ligada a telemetría que realmente contiene los campos requeridos.

- [ ] **P2-031 — Añadir reglas para la cadena de descarga y ejecución.**  
  **Aceptación:** las reglas detectan patrones de proceso/archivo/red con filtros para reducir ruido.

- [ ] **P2-032 — Validar compatibilidad en backends objetivo.**  
  **Aceptación:** backend y versión probados quedan documentados; incompatibilidades se registran.

- [ ] **P2-033 — Medir falsos positivos con un corpus benigno ampliado.**  
  **Aceptación:** se publican resultados por regla y contexto de prueba.

## 10.3 Suricata

- [ ] **P2-034 — Revisar las siete reglas Suricata actuales.**  
  **Aceptación:** cada regla incluye protocolo, dirección, contenido y justificación de IOC/TTP.

- [ ] **P2-035 — Documentar la limitación del corpus PCAP sintético.**  
  **Aceptación:** los resultados sintéticos no se describen como eficacia demostrada en red de producción.

- [ ] **P2-036 — Crear PCAPs de laboratorio o fixtures controlados adicionales.** No usar infraestructura C2 real.  
  **Aceptación:** casos de prueba documentados, reproducibles y seguros.

- [ ] **P2-037 — Revisar indicadores DNS/HTTP(S) y su vigencia.**  
  **Aceptación:** cada regla diferencia IOC histórico, dominio legítimo compartido y patrón conductual.

- [ ] **P2-038 — Medir falsos positivos y rendimiento.**  
  **Aceptación:** resultados con PCAP benignos y maliciosos de prueba, límites de rendimiento y versión Suricata.

## 10.4 STIX, ATT&CK e IoCs

- [ ] **P2-039 — Revisar el bundle STIX de 52 objetos.**  
  **Aceptación:** bundle válido, IDs únicos, tipos correctos, relaciones coherentes y referencias.

- [ ] **P2-040 — Revisar las relaciones entre objetos STIX.** Malware, tool, indicator, infrastructure, campaign, observed-data y relationships cuando correspondan.  
  **Aceptación:** grafo consistente; no se crean relaciones no justificadas por evidencia.

- [ ] **P2-041 — Añadir confianza, fuente y temporalidad a IoCs.**  
  **Aceptación:** cada IoC tiene procedencia, primera/última observación cuando se conozca y estado.

- [ ] **P2-042 — Crear matriz IOC → artefacto → detección.**  
  **Aceptación:** cada indicador relevante apunta a la muestra/fuente y a las reglas que lo detectan.

- [ ] **P2-043 — Mapear TTPs a MITRE ATT&CK.**  
  **Aceptación:** técnicas separadas por componente y ligadas a evidencia; no se mapea una técnica solo por parecido nominal.

- [ ] **P2-044 — Crear ciclo de vida de IoCs.** Alta, validación, publicación, caducidad, revocación y revisión.  
  **Aceptación:** procedimiento definido y aplicado a los IoCs del caso.

---

# 11. P2 — Recuperación selectiva y endurecimiento del framework

- [ ] **P2-045 — Rescatar la matriz hallazgo ↔ evidencia.**  
  **Aceptación:** cada hallazgo del informe tiene ID, evidencia primaria, evidencia secundaria, confianza y limitación.

- [ ] **P2-046 — Rescatar la matriz de incertidumbre.**  
  **Aceptación:** preguntas abiertas, hipótesis alternativas y experimento/evidencia necesaria para resolverlas.

- [ ] **P2-047 — Recuperar el defect log.** Incluir los defectos ya detectados: regla YARA débil, RAR no inspeccionado, barrera `--extract`, rutas Windows, archivos bloqueados y contaminación de keyring.  
  **Aceptación:** cada defecto tiene severidad, reproducción, causa raíz, corrección y test de regresión o explicación de por qué no aplica.

- [ ] **P2-048 — Reproducir los 235 tests PASS y 1 skip.**  
  **Aceptación:** ejecución sobre commit identificado, entorno limpio y resultados archivados; no reutilizar el resultado antiguo como prueba del estado actual.

- [ ] **P2-049 — Reproducir la pipeline Docker offline 9/9.**  
  **Aceptación:** logs completos, digest de imagen y versiones fijadas.

- [ ] **P2-050 — Revalidar la cobertura cercana al 99 %.**  
  **Aceptación:** informe de cobertura actualizado por módulo; líneas excluidas justificadas.

- [ ] **P2-051 — Revalidar mutation testing 206/206.**  
  **Aceptación:** mutantes, configuración, versión y resultados completos; mutantes supervivientes explicados si aparecen.

- [ ] **P2-052 — Revisar tests Windows para rutas y permisos.**  
  **Aceptación:** casos de separadores, espacios, rutas largas, acceso denegado y ficheros bloqueados cubiertos.

- [ ] **P2-053 — Revisar el tratamiento de archivos bloqueados por Defender.**  
  **Aceptación:** errores controlados y estados correctos; no se interpreta bloqueo como ausencia de amenaza.

- [ ] **P2-054 — Aislar el uso de GPG/keyring en las pruebas.**  
  **Aceptación:** tests no contaminan el keyring del usuario ni modifican configuración persistente del host.

- [ ] **P2-055 — Revalidar manifiestos y rutas portables.**  
  **Aceptación:** pruebas en Windows y contenedor/Linux producen referencias válidas y consistentes.

- [ ] **P2-056 — Reducir el framework a los módulos que aportan valor.** Evitar recuperar componentes excesivos que no contribuyen al informe.  
  **Aceptación:** decisión de mantener/eliminar cada módulo justificada por utilidad, mantenimiento y cobertura.

- [ ] **P2-057 — Documentar la arquitectura mínima que se conserva.**  
  **Aceptación:** README técnico explica instalación, uso, entradas, salidas, límites y ejecución offline.

- [ ] **P2-058 — Crear CI de regresión para análisis y reglas.**  
  **Aceptación:** PR/commit ejecuta tests, validadores YARA/Sigma/STIX y pipeline offline con artefactos de resultados.

---

# 12. P3 — Documentación, visualización y entregables finales

- [ ] **P3-001 — Reescribir el resumen ejecutivo.** Debe explicar qué ocurrió, qué está confirmado, impacto potencial, limitaciones y principales conclusiones.  
  **Aceptación:** puede entenderse sin leer anexos y no contiene capacidades sobreafirmadas.

- [ ] **P3-002 — Actualizar el informe principal.** Integrar Rust, PyInstaller, Pulsar, SystemSP, PDF, perfil, RAR, OSINT y detecciones.  
  **Aceptación:** no quedan referencias contradictorias ni conclusiones antiguas sin corregir.

- [ ] **P3-003 — Actualizar la documentación OSINT.**  
  **Aceptación:** fuentes, fechas, capturas, confianza y atribución están normalizadas.

- [ ] **P3-004 — Crear un capítulo de metodología forense.** Adquisición, preservación, extracción, análisis estático, OSINT, validación y límites.  
  **Aceptación:** otra persona puede reproducir el procedimiento sin depender de memoria informal del analista.

- [ ] **P3-005 — Crear diagrama de la cadena de infección.**  
  **Aceptación:** muestra fases, componentes, plataformas, transferencias y puntos donde la evidencia es inferida.

- [ ] **P3-006 — Crear diagrama de arquitectura por componente.**  
  **Aceptación:** GMinst4ll, SystemSP, payloads Python y Pulsar aparecen separados y relacionados por aristas justificadas.

- [ ] **P3-007 — Crear timeline visual.**  
  **Aceptación:** fechas UTC, fuentes y nivel de confianza visibles; timestamps sospechosos se diferencian.

- [ ] **P3-008 — Crear matriz consolidada de capacidades.**  
  **Aceptación:** filas por componente/capacidad, columnas por evidencia, estado y confianza.

- [ ] **P3-009 — Crear anexo de IoCs.**  
  **Aceptación:** indicadores normalizados, desduplicados, con contexto, estado, fuente y advertencias.

- [ ] **P3-010 — Crear anexo de detecciones.**  
  **Aceptación:** reglas YARA, Sigma y Suricata con versiones, tests y limitaciones.

- [ ] **P3-011 — Crear anexo de cadena de custodia.**  
  **Aceptación:** manifiestos, hashes, origen y transformaciones documentados.

- [ ] **P3-012 — Crear anexo de limitaciones y preguntas no resueltas.**  
  **Aceptación:** incluye C2 de Pulsar no recuperado, comportamiento dinámico no observado y atribución no concluyente.

- [ ] **P3-013 — Añadir referencias internas desde cada afirmación importante.**  
  **Aceptación:** las afirmaciones técnicas se pueden rastrear a muestra, offset, script, captura, log o fuente OSINT.

- [ ] **P3-014 — Normalizar nombres de archivos, rutas e identificadores.**  
  **Aceptación:** nombres consistentes en repo, informe, evidencias y diagramas.

- [ ] **P3-015 — Revisar ortografía, formato y legibilidad.**  
  **Aceptación:** tablas legibles, acrónimos definidos, capturas con pie y no hay rutas locales innecesarias.

- [ ] **P3-016 — Preparar versión pública y versión restringida.**  
  **Aceptación:** la versión pública elimina secretos y datos sensibles no necesarios; la restringida conserva evidencia con control de acceso.

- [ ] **P3-017 — Ejecutar revisión cruzada de consistencia.**  
  **Aceptación:** otra persona revisa cifras, hashes, versiones, fechas, atribuciones y claims principales.

- [ ] **P3-018 — Etiquetar release final del expediente.**  
  **Aceptación:** tag/versionado, changelog, manifest de hashes y copia de entrega reproducible.

---

# 13. Dependencias y orden recomendado

## Fase 1 — Asegurar la base (P0)

1. Congelar muestras y evidencias: `P0-013` a `P0-024`.
2. Corregir contradicciones: `P0-001` a `P0-012`.
3. Reconciliar el inventario de extracción antes de añadir más resultados.

**Salida de fase:** inventario confiable, cadena de custodia coherente y documentación sin contradicciones conocidas.

## Fase 2 — Completar análisis estático (P1)

1. `TREZ_cor` Rust: `P1-001` a `P1-032`.
2. PyInstaller: `P1-033` a `P1-051`.
3. Pulsar .NET: `P1-052` a `P1-069`.
4. SystemSP: `P1-070` a `P1-084`.
5. PDF, `profile1.ini` y RAR: `P1-085` a `P1-095` y `P1-097`.

**Salida de fase:** cadena de infección técnica explicada y capacidades atribuidas por muestra con evidencia.

## Fase 3 — OSINT y validación (P2)

1. Consolidar cronología, infraestructura y confianza: `P2-001` a `P2-014`.
2. Completar YARA, Sigma, Suricata y STIX: `P1-098` a `P2-044`.
3. Recuperar selectivamente framework: `P2-045` a `P2-058`.
4. Decidir si el análisis dinámico compensa el riesgo y el coste: `P2-015` a `P2-026`.

**Salida de fase:** conclusiones contrastadas, detecciones medidas y limitaciones explícitas.

## Fase 4 — Cierre (P3)

1. Consolidar informe, anexos y diagramas.
2. Revisar consistencia con matriz de evidencia.
3. Crear release reproducible y versión pública/restringida.

**Salida de fase:** expediente forense entregable y auditable.

---

# 14. Definition of Done global

El proyecto no debería considerarse terminado hasta cumplir todo lo siguiente:

- [ ] Todas las muestras y derivados tienen hash, procedencia e identificador estable.
- [ ] La discrepancia 19/25 está explicada y el inventario es reproducible.
- [ ] El informe no mezcla capacidades de GMinst4ll, SystemSP, payloads Python y Pulsar.
- [ ] Las afirmaciones de Telegram, wallets, anti-VM y robo de contraseñas están corregidas y respaldadas.
- [ ] Rust, PyInstaller y .NET están analizados hasta el límite razonable de evidencia disponible; lo irresuelto está explicado.
- [ ] PDF, `profile1.ini`, RARs y timestamps están integrados o descartados justificadamente.
- [ ] La línea temporal separa hechos, timestamps de metadatos e inferencias OSINT.
- [ ] Los IoCs tienen contexto, vigencia y fuente.
- [ ] YARA, Sigma y Suricata se validan con corpus y resultados por regla; los errores no se presentan como archivos limpios.
- [ ] STIX tiene relaciones y referencias coherentes.
- [ ] Las pruebas del framework se han vuelto a ejecutar sobre el estado final, no se han heredado resultados antiguos.
- [ ] Cualquier análisis dinámico, si se realiza, se limita a laboratorio aislado y queda documentado como tal.
- [ ] El informe contiene metodología, evidencias, confianza, limitaciones y preguntas abiertas.
- [ ] Una revisión independiente no encuentra contradicciones materiales.
- [ ] Existe una release final con manifiesto de hashes y changelog.

---

# 15. Riesgos que deben evitarse

1. **Confundir ausencia de evidencia con evidencia de ausencia.** Si no aparece un IOC en strings, no se concluye automáticamente que no exista en configuración cifrada o descargada.
2. **Confundir librería importada con capacidad funcional.** La presencia de `requests`, AES, Qt o PyCryptodome no demuestra por sí sola el comportamiento atribuido.
3. **Confundir capacidades de familia con capacidades de muestra.** Especialmente relevante para Pulsar y el clipper.
4. **Confundir intento con efecto.** Un comando que intenta borrar un servicio o modificar Defender no prueba que haya tenido éxito.
5. **Confundir metadatos con atribución.** Idioma, autor nominal, rutas locales y país de subida son indicios, no identidad del operador.
6. **Confundir corpus sintético con eficacia real.** Los porcentajes de validación deben describir exactamente el conjunto probado.
7. **Tratar errores de extracción como limpieza.** Un archivo cifrado, bloqueado o no soportado debe quedar como no analizado.
8. **Ejecutar muestras fuera de laboratorio.** El análisis estático y la preservación son suficientes para cerrar muchas tareas; la fase dinámica es condicional y debe estar aislada.

