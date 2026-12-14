# Backlog maestro — GMinst4ll Forensics

**Versión:** 1.0  
**Fecha de elaboración:** 14/12/2026  
**Base:** análisis consolidado compartido en la conversación.  
**Alcance:** investigación estática, evidencia, OSINT, validación de detecciones, análisis dinámico controlado opcional y cierre documental.

> **Nota de alcance:** este backlog se ha elaborado a partir del documento de análisis recibido. No implica que se haya inspeccionado el repositorio actual ni que cada tarea siga pendiente en el último commit. Antes de ejecutar el plan, comprobar el estado real y cerrar únicamente con evidencia verificable.

## 1. Criterios de gestión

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

