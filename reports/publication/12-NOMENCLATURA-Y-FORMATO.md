# Nomenclatura, formato y guía editorial — GMinst4ll v2

**Propósito:** normalizar nombres de archivos, rutas, identificadores y estilo en informes, evidencias y diagramas.

## 1. Nombres de componentes

| Nombre normalizado | Uso correcto | Evitar |
|---|---|---|
| `GMinst4ll 2.03.rar` | contenedor/señuelo inicial | “GMiner”, “GMinst4ll.exe” salvo cita literal |
| `TREZ_cor 4.52.3.exe` | stage-1 Rust contenido en el RAR | “GMinst4ll” como nombre de proceso si se habla del binario interno |
| `TREZ` | forma corta de `TREZ_cor` | “Trezor”/confusión con hardware wallet |
| `SystemSP` | paquete/stage-2 de scripts | “System SP” o atribuirlo a Windows |
| `kamzat.exe` | downloader Python | considerarlo distinto de WCA sin explicar equivalencia |
| `Windows_Compatibility_Agent.exe` / `WCA` | downloader Python equivalente a kamzat | “Windows Compatibility Agent” como componente legítimo |
| `Windows_Compatibility_Agent_Host.exe` / `WCA-Host` | mantenimiento/reinstalación | confundirlo con WCA downloader |
| `postevak.exe` | crypter/reinstalador Python | asumir payload interno no recuperado: ya está recuperado |
| `appy.exe` | loader nativo que conduce a Pulsar | confundir loader Rust con ensamblado .NET parcheado |
| `appy_patched.exe` | Pulsar .NET preservado/parcheado para análisis | tratarlo como evidencia original sin nota de custodia |
| `Pulsar RAT` | RAT .NET final | “Pulsar” a secas si hay ambigüedad |
| `max.vbs` | script SystemSP de persistencia | asumir que todo `max` es el mismo artefacto: también es alias/nombre reutilizado |

## 2. Rutas y artefactos normalizados

Usar variables de entorno en mayúsculas y rutas Windows con barras invertidas:

- `%TEMP%\seksys7netsy`
- `%TEMP%\patchupdate411.flag`
- `%TEMP%\RuntimeBroker.exe`
- `%PROGRAMDATA%\archive.rar`
- `%PROGRAMDATA%\TXT1`
- `%PROGRAMDATA%\TXT2`
- `%PROGRAMDATA%\SystemSP\SystemSP\max.vbs`

Reglas:

1. No mezclar `C:\ProgramData` y `%PROGRAMDATA%` en la misma tabla salvo necesidad.
2. No usar rutas personales del analista en documentación publicable; normalizar como `C:\Users\<usuario>` si es imprescindible.
3. Mantener nombres exactos de archivos entre backticks.
4. No convertir rutas a minúsculas si la evidencia las documenta con otra capitalización.

## 3. Identificadores y niveles de certeza

Usar exactamente estos niveles:

- **confirmado**
- **observado en lab**
- **implementado**
- **intento confirmado**
- **indicio**
- **probable**
- **no observado**
- **no evaluado**
- **histórico**

Evitar:

- “probado en producción” salvo evidencia real;
- “activo” sin fecha de observación;
- “c100% seguro” o “indetectable”;
- “autor es” para hipótesis de atribución.

## 4. Formato de fechas y horas

- Fechas de cierre editorial: `YYYY-MM-DD`.
- Horas de laboratorio: UTC explícito, preferiblemente `HH:MM:SS` o rango `HH:MM–HH:MM UTC`.
- Timestamps PE/RAR/PDF: siempre con etiqueta `indicio` y advertencia de manipulabilidad.
- No usar fechas locales sin zona horaria.

## 5. URLs, infraestructura y datos sensibles

- En documentación editorial publicable, describir URLs sensibles por categoría: “paste de configuración”, “URL Dropbox SystemSP”, “repositorio GitHub de payloads”.
- Las URLs exactas y parámetros quedan en versión restringida o CSV operativos.
- En copia pública, URLs sensibles se redactan; URLs no sensibles se defangan.
- No repetir tokens, chat IDs, handles exactos, correos ni contraseñas en documentación nueva.
- Los hashes SHA-256 sí pueden publicarse: son indicadores defensivos no reversibles.

## 6. Acrónimos y términos mínimos

Definir al primer uso en documentos autónomos:

- **C2:** comando y control.
- **HVNC:** Hidden Virtual Network Computing / escritorio remoto oculto.
- **RAT:** Remote Access Trojan.
- **IoC:** indicador de compromiso.
- **EDR:** Endpoint Detection and Response.
- **DFIR:** Digital Forensics and Incident Response.
- **PCAP:** captura de paquetes.
- **EVTX:** formato de eventos Windows exportado.
- **STIX:** Structured Threat Information Expression.
- **MBC:** Malware Behavior Catalog.

## 7. Tablas y legibilidad

1. Las tablas deben tener encabezado y separador Markdown.
2. Evitar celdas con párrafos largos; usar frases concisas.
3. No usar capturas sin pie/alt text que explique fuente y fecha.
4. No usar emojis como sustituto de estado salvo documentos históricos; preferir texto.
5. En diagramas Mermaid, mantener etiquetas cortas y añadir notas de evidencia fuera del diagrama.

## 8. Referencias internas

Formato preferido:

```text
`reports/analysis/ARCHIVO.md` — descripción breve
```

Para afirmaciones importantes, citar al menos una de estas categorías:

- muestra/hash/inventario;
- script reproducible;
- log Sysmon/infra/PCAP;
- artefacto de reversing;
- snapshot/fuente OSINT archivada.

## 9. Regla de superseded

Los documentos `docs/01..08` contienen material histórico de fases iniciales. Cuando difieran de `reports/publication/` o `reports/INFORME-FINAL-GMINST4LL.md`, prevalece la versión editorial vigente. Los documentos históricos no se reescriben línea a línea como bitácora, pero deben llevar aviso de superseded en los puntos de entrada.

## 10. Checklist editorial rápido

- [ ] ¿El resumen no sobreafirma Telegram/SystemSP/Pulsar?
- [ ] ¿Las fechas UTC y fuentes están etiquetadas?
- [ ] ¿Los timestamps aparecen como indicios?
- [ ] ¿Las URLs sensibles están redactadas o referenciadas a versión restringida?
- [ ] ¿Las capacidades implementadas no se describen como observadas?
- [ ] ¿La atribución usa “hipótesis/confianza media”?
- [ ] ¿Las rutas y nombres de componentes son consistentes?
- [ ] ¿Las afirmaciones clave tienen referencia interna?
