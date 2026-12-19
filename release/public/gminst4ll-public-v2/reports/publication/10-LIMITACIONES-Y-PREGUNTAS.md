# Anexo de limitaciones y preguntas no resueltas — GMinst4ll v2

**Propósito:** evitar sobreafirmaciones y dejar explícito qué está probado, qué no y por qué.

## 1. Limitaciones de evidencia

| Limitación | Impacto | Interpretación correcta |
|---|---|---|
| No hay endpoint víctima | no hay telemetría real de compromiso | todo comportamiento procede de lab/código/OSINT |
| No hay memoria de víctima | no se puede validar ejecución real ni inyección en proceso legítimo | las capacidades se clasifican como implementadas/observadas en lab |
| No hay red/proxy de víctima | no hay confirmación de exfiltración real | Telegram queda implementado, no observado |
| OSINT depende de snapshots | algunas fuentes ya no existen | las capturas archivadas son la evidencia primaria |
| Historial Git y evidence contienen datos sensibles | publicación directa no es segura | usar snapshot público sanitizado |

## 2. Limitaciones técnicas principales

### 2.1 TREZ/GMinst4ll

- La instrumentación F22 posterior al cierre editorial confirmó que la ejecución normal alcanza E3 y que el error interno exacto de primer nivel es `tls connection init failed`, posterior a DNS/TCP y anterior a HTTP. La subcausa más probable es validación rustls/webpki del certificado autofirmado de laboratorio; queda pendiente una corrida HTTP de discrimen para cerrarla por completo.
- La cadena TREZ→SystemSP fue validada con infraestructura simulada y variantes/payloads controlados; no se afirma que el binario original completara todos los efectos dañinos en arranque normal.
- Experimentos con variantes forzadas muestran sensibilidad a contexto de ejecución, interferencia de Defender, precondiciones y posibles bloqueos async. Esto no invalida la lógica de staging observada, pero limita su generalización.
- No hay evidencia suficiente de descifrado efectivo de contraseñas guardadas; sí de acceso a tokens/cookies/material de sesión.

### 2.2 SystemSP

- La corrida F27 ejecutó el paquete original byte-idéntico en la VM aislada: safeboot real, extracción completa en Safe Mode, ejecución de `max.vbs`/`babuchen.bat`, creación de `TXT2`, reinicio final y retorno a modo normal quedaron observados en Sysmon (recs 425055-582719; informe F27).
- Los comandos de sabotaje (parada de servicios AV, borrado de Windows Update/WinRE, reagentc) se ejecutaron realmente, pero su eficacia destructiva no es evaluable: la VM limpia no tiene antivirus de terceros, datos de víctima ni servicios que proteger.
- El ciclo F28 (2026-12-19) superó el fallo TLS de F27: la descarga de `Windows Compatibility Agent.exe` se materializó byte-exacta, la cadena completó hasta WinDate32 (script.ps1 byte-idéntico a la predicción estática) y el canal C2 quedó observado con tasking interactivo verificado. Ver `reports/analysis/F28-ENDGAME-WCA-WINDATE32-20261219.md`.
- Lo que sigue sin observarse: impacto destructivo efectivo contra productos instalados, y el contenido del `Process Guard Runtime Observer.exe` original de `start.zip` — la validación dinámica usó un sustituto sintético; el resto de la cadena es íntegramente la muestra real.

### 2.3 kamzat/WCA/postevak

- `start.zip` original no está disponible; no se puede afirmar su contenido exacto.
- kamzat/WCA están confirmados como equivalentes funcionales, pero la cobertura dinámica de todas sus ramas es incompleta.
- postevak está completamente desempaquetado, pero eso no implica que cada ejecución real complete reinstalación.

### 2.4 Pulsar RAT

- La configuración original del C2 de producción de Pulsar no fue recuperada; la validación usó configuración/emulación de laboratorio y material de dead-drop disponible.
- Comandos intrusivos como HVNC, shell, webcam o manipulación de archivos no se ejercitaron; esas capacidades quedan implementadas pero no observadas.
- Clipper BTC validado; otras monedas dependen de configuración/activación y no se observaron dinámicamente.
- No hay comportamiento dinámico en víctima real; toda observación procede de laboratorio aislado.
- Configuración C2 y certificados están analizados en lab, pero no hay C2 real de actor.

### 2.5 Detecciones

- Validación de schema/backend completada; eficacia en producción no demostrada.
- Algunas reglas no tienen verdaderos positivos porque la telemetría no cubre todos los componentes.
- Las reglas HTTP sobre plataformas públicas requieren inspección TLS o visibilidad equivalente.
- Dominios genéricos no son indicadores maliciosos aislados.

## 3. Limitaciones de atribución

- La hipótesis de operador centroeuropeo/eslovaco alias `max` es de confianza media.
- Ningún indicio es excluyente: idioma, timestamps, rutas, alias, plantillas o plataforma de subida.
- No hay identidad real confirmada.
- La atribución no debe publicarse como acusación ni usarse para investigación personal fuera de contexto defensivo.

## 4. Preguntas no resueltas

| Pregunta | Estado | Siguiente paso si se retoma |
|---|---|---|
| Causa exacta línea a línea del gate `E3s5iTTz` | TLS confirmado experimentalmente como <password-redacted> ambiental; con HTTP el paste se descarga y procesa | análisis línea a línea opcional, sin cambiar la conclusión operativa |
| Contenido original de `start.zip` | no disponible | solo nueva evidencia externa lo resolvería |
| Efectos destructivos completos de SystemSP en host real | ciclo operativo completo validado en VM aislada (F24) y eficacia anti-AV medida contra Avast real (F25): `net stop`/`sc stop` contra servicios Avast fracasan por autoprotección; el bypass real del operador es el safeboot, no los net stop; stall de ejecución libre reproducido con 2 AV distintos (consistente con scan-lock sobre la imagen de 836 MB) | confirmar detección comportamental post-scan y claves SafeBoot de Avast en una iteración con canal de control más estable |
| Activación de clipper para monedas distintas de BTC | no observada | emulación/config C2 adicional |
| Cobertura dinámica completa de WCA-Host/postevak | parcial | campaña dedicada con telemetría suficiente |
| Identidad real del operador | no establecida | fuera de alcance defensivo actual |

## 5. Frases que no deben aparecer en comunicación externa

- “El malware exfiltró por Telegram” — incorrecto: implementado, no observado.
- “SystemSP destruyó antivirus en ejecución” — incorrecto: en laboratorio sí se observaron intentos/comandos y debilitamiento Defender/Windows Update, pero no eficacia contra AV de terceros ni ejecución en víctima real.
- “Pulsar fue usado para espiar webcam/HVNC” — incorrecto: capacidad implementada, comandos no ejercitados.
- “El autor es una persona eslovaca concreta” — incorrecto: atribución hipotética de confianza media.
- “Los enlaces siguen activos/deben bloquearse” — incorrecto sin verificación reciente: infraestructura histórica/volátil.

## 6. Resumen de aceptación de riesgo analítico

Las incertidumbres restantes no impiden el cierre técnico v2 porque:

1. la cadena y componentes principales están reconstruidos con evidencia suficiente;
2. las capacidades están separadas por componente y nivel de prueba;
3. las detecciones tienen validación de schema y cobertura documentada;
4. las lagunas están delimitadas y no se ocultan;
5. la publicación externa puede hacerse sin secretos ni muestras.

## 7. Referencias

- `reports/INFORME-FINAL-GMINST4LL.md`
- `reports/analysis/TIMELINE-F14-UNIFICADO.md`
- `reports/analysis/DINAMICO-INFRA-DEADDROP.md`
- `reports/analysis/UNIFIED-CAMPAIGN-20261216.md`
- `reports/analysis/F22-E3DBG-20261217.md` — instrumentación dirigida posterior al cierre v2
- `reports/analysis/F23-SYSTEMSP-SACRIFICIAL-20261217.md` — corrida sacrificial controlada con SystemSP original, memoria y persistencia post-reboot
- `reports/analysis/F24-TREZ-CICLO-COMPLETO-ORIGINAL-20261217.md` — ciclo operativo completo con batch embebido original intacto: safeboot real, extracción en modo seguro, doble persistencia
- `reports/analysis/F25-EFICACIA-DEFENSAS-AVAST-20261217.md` — eficacia medida contra Avast real: autoprotección neutraliza net stop; stall reproducido
- `reports/analysis/F23-MEMORIA-POSTREBOOT-VOLATILITY-20261217.md` — memoria post-reboot analizada con Volatility 3
- `docs/07_ERRATA_Y_CORRECCIONES.md` — documento histórico de errata; este anexo es la referencia editorial vigente
