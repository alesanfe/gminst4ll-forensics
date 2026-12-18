# Política de redacción y separación público/restringido — P3-016

**Fecha:** 2026-12-16  
**Estado:** política operativa para la release v2  
**Decisión de criterio:** máxima seguridad para la versión pública

## 1. Principio rector

La versión pública debe poder difundirse sin exponer credenciales, datos personales, muestras ejecutables, ni material que facilite la descarga o reutilización operativa de la infraestructura histórica. La versión restringida conserva la evidencia primaria íntegra y no se copia a la carpeta pública.

La publicación se realiza como **snapshot exportado**, nunca publicando `.git` ni el historial: el historial puede conservar secretos o binarios aunque el árbol actual esté redactado.

## 2. Clases de información

| Clase | Ejemplos | Versión pública | Versión restringida |
|---|---|---|---|
| Credenciales y secretos | tokens completos, claves privadas, contraseñas de laboratorio | Prohibidos; redacción obligatoria | Conservados solo si tienen valor forense y acceso controlado |
| Identificadores de canal exfiltración | chat IDs, bot IDs, handles de operador | Redactados o sustituidos por marcadores | Conservados como IoC forense cuando proceda |
| Datos personales/locales | rutas `C:\Users\<usuario>`, correos, nombres de usuario del analista | Normalizados/redactados | Conservados con justificación y minimización |
| Infraestructura histórica | Pastebin/Reddit/Dropbox/GitHub/Telegram/MediaFire | URLs defangadas y parámetros de acceso redactados | URLs exactas y contexto completo |
| Muestras y contenedores | `.exe`, `.rar`, `.enc`, payloads, dumps binarios | Excluidos | Solo evidencia controlada |
| Herramientas binarias de terceros | de4dot, DLLs, ejecutables auxiliares | Excluidos; documentar fuente upstream | Conservados si son necesarios para reproducir |
| Evidencia dinámica pesada | PCAP, EVTX, dumps, artefactos de laboratorio | Excluidos salvo informes redactados | Conservados en almacenamiento controlado |
| IoCs no secretos | hashes, rutas de host, mutex, nombres de artefactos | Permitidos | Conservados |

## 3. Transformaciones públicas obligatorias

1. **Token Telegram:** sustituir por marcador no operativo; no conservar prefijos suficientes para reconstruir o correlacionar el secreto.
2. **Chat IDs y bot IDs:** sustituir por ceros o marcadores de igual longitud cuando convenga mantener legibilidad tabular.
3. **Handles/correos:** redactar salvo decisión documentada de interés defensivo; en máxima seguridad no se publican.
4. **Rutas de usuario Windows:** normalizar como `C:\Users\<usuario>`.
5. **Contraseñas:** redactar contraseñas de contenedores, barreras y laboratorio en narrativa y scripts públicos.
6. **URLs:** transformar `https://` a `hxxps://`; redactar parámetros de acceso como `rlkey`, `st`, `token` y firmas.
7. **Claves privadas/certificados sensibles:** exclusión o redacción completa.
8. **Binarios:** no copiar binarios al release público salvo revisión explícita; en esta release no hay excepción.

Consecuencia deliberada: los IoCs de red exactos quedan degradados. En público, los hashes y artefactos de host son los indicadores primarios; las URLs defangadas sirven como contexto histórico, no como mecanismo de bloqueo/listado listo para producción.

## 4. Contenido permitido en la copia pública

- Informe final y análisis redactados.
- Reglas y consultas de detección transformadas, con advertencia de degradación de red.
- Inventarios y cadena de custodia redactados.
- Scripts defensivos/de validación que no contengan credenciales ni dependan de muestras reales.
- Manifest de hashes de los propios entregables públicos.

## 5. Contenido excluido de la copia pública

- `malware_samples/`, `derived/`, `tools/` con binarios, `evidence/dynamic/`, PCAP/EVTX/dumps.
- `.git/` y cualquier exportación que preserve historial.
- Scripts dinámicos o de parcheo que contengan credenciales de laboratorio, manipulen muestras o automaticen ejecución.
- Documentación legacy contradicha o pendiente de consolidación editorial hasta cerrar `P3-001..015`.

## 6. Versión restringida

La versión restringida es el expediente controlado completo: árbol del repositorio, historial, evidencia derivada y artefactos dinámicos. Su acceso exige:

1. repositorio o almacenamiento privado con control de acceso nominal;
2. prohibición de copiar muestras a canales no autorizados;
3. transmisión solo mediante contenedor cifrado o mecanismo aprobado, con clave por canal separado;
4. registro de entrega/acceso cuando se comparta;
5. revisión antes de cualquier nueva exportación.

La contraseña de <password-redacted> tipo `<password-redacted>` no constituye control de acceso: solo reduce ejecución accidental y borrado automático. No debe tratarse como protección de confidencialidad.

## 7. Puerta de validación antes de publicar

Una copia pública solo puede considerarse lista si se cumplen todas estas condiciones:

1. `scripts/release/build_public_release.py` genera el snapshot sin errores.
2. `scripts/release/audit_sensitive_data.py --all-files` sobre el snapshot reporta **0 hallazgos `critical` y 0 `high` no aprobados**.
3. No existen en el snapshot rutas `malware_samples/`, `tools/`, `derived/`, `.git/` ni binarios de muestra.
4. Todo hallazgo `medium` restante tiene justificación documentada o corrección aplicada.
5. El manifest SHA-256 del snapshot existe y corresponde a los archivos entregados.
6. La revisión cruzada `P3-017` acepta explícitamente la salida.

## 8. Excepciones

No hay excepciones aprobadas en esta iteración. Cualquier excepción futura debe registrarse con categoría, justificación defensiva, archivo, huella y aprobador.
