# Paquete de revisión independiente P3-017 — GMinst4ll v2

**Objetivo:** permitir que una persona distinta del analista revise consistencia técnica, editorial y de publicación antes del release formal.  
**Estado:** preparado para revisión humana; no constituye revisión completada.

## 0. Addendum post-F27/WinDate32 (2026-12-18)

El snapshot público fue regenerado tras incorporar la recuperación estática de la segunda etapa WinDate32. La revisión humana debe incluir además:

- `reports/analysis/APPY-WINDATE32-STATIC-20261217.md`;
- `reports/analysis/F27-SYSTEMSP-SAFEMODE-20261217.md` §6.4;
- nuevas reglas Sigma `windate32_*.yml`;
- IoCs nuevos `194.59.30.238:4782`, dead-drops WinDate32 y rutas `C:\ProgramData\WinDate32\*`.

Controles automáticos repetidos tras regeneración:

- `check_publication_consistency.py`: 13 documentos, 0 errores, 0 advertencias;
- validación exacta del snapshot: 109 archivos, 0 fugas exactas, 0 artefactos prohibidos;
- auditoría sensible del snapshot: 0 hallazgos, 0 critical/high;
- `windate32_runtime_management_task.yml`: true positive offline contra Sysmon F27 record 582719.

Nota de interpretación: la recuperación WinDate32 es evidencia estática del `appy.exe` Rust preservado, no ejecución observada en F27. El endpoint `194.59.30.238:4782` procede de dead-drops activos consultados pasivamente; no se contactó el C2.

## 1. Alcance de la revisión

Revisar como mínimo:

1. `reports/publication/00-RESUMEN-EJECUTIVO.md`
2. `reports/publication/01-INFORME-PRINCIPAL.md`
3. `reports/publication/05-MATRIZ-CAPACIDADES.md`
4. `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`
5. `reports/publication/11-REFERENCIAS-INTERNAS.md`
6. `release/RELEASE-NOTES-v2.md`
7. `release/security/PUBLIC-REDACTION-POLICY.md`
8. `release/security/PUBLIC-RELEASE-VALIDATION.md`
9. `release/security/PUBLIC-EXACT-VALIDATION.md`

Opcional pero recomendado: `DINAMICO-INFRA-DEADDROP.md`, `PYINSTALLER-PAYLOADS.md`, `PULSAR-NET.md` y `TIMELINE-F14-UNIFICADO.md` para comprobaciones profundas.

## 2. Preguntas críticas de consistencia

### 2.1 Claims de comportamiento

- [ ] Telegram se describe como implementado pero no observado, nunca como exfiltración confirmada.
- [ ] TREZ→SystemSP se describe como validado en laboratorio con infraestructura simulada y payloads controlados, no como ejecución destructiva completa observada.
- [ ] SystemSP se describe como intento/código confirmado; safeboot y sabotaje completo no se afirman como observados.
- [ ] Pulsar HVNC/keylogger/webcam/audio/shell se describen como capacidades implementadas no ejercitadas.
- [ ] Clipper BTC sí se afirma observado en laboratorio; otras monedas no.
- [ ] El gate `E3s5iTTz` no se presenta como resuelto línea a línea; queda acotado como fallo pre-red.

### 2.2 Evidencia y atribución

- [ ] La atribución centroeuropea/eslovaca alias `max` aparece como hipótesis de confianza media, no como identidad confirmada.
- [ ] Timestamps PE/RAR/PDF se tratan como indicios manipulables, no como prueba temporal fuerte.
- [ ] URLs/dominios de plataformas públicas se tratan como históricos/volátiles y no como bloqueo activo automático.
- [ ] No hay afirmaciones sobre víctima real porque no existe endpoint/memoria/red víctima.
- [ ] El estado dinámico distingue laboratorio, implementación, intento y observación.

### 2.3 Cifras, hashes y fechas

Verificar manualmente una muestra de al menos:

- [ ] 5 hashes SHA-256 contra `evidence/inventory/INVENTORY_MASTER.md` o manifiestos.
- [ ] 5 fechas/horas UTC contra los informes de origen.
- [ ] conteo de reglas YARA/Sigma/Suricata contra `detection/`.
- [ ] conteo de documentos del paquete editorial: 13 archivos `00..12`.
- [ ] conteo del tracker: 202 DONE / 2 PARCIAL / 204 total en el momento de preparación.

### 2.4 Publicación y redacción

- [ ] La copia pública no incluye `.git`, muestras, binarios, contenedores ni evidencia dinámica pesada.
- [ ] No aparecen tokens, chat IDs, contraseñas, correos ni handles exactos en narrativa publicable.
- [ ] Las URLs sensibles están redactadas o descritas por categoría; las no sensibles están defangadas.
- [ ] `PUBLIC-RELEASE-MANIFEST.json` cubre los archivos del snapshot y no promete incluirse a sí mismo.
- [ ] La política de redacción es consistente con lo que realmente hace `build_public_release.py`.

## 3. Comprobaciones mecánicas que puede repetir el revisor

Desde la raíz del expediente:

```powershell
python scripts/release/check_publication_consistency.py
python scripts/release/audit_sensitive_data.py --all-files --root release/public/gminst4ll-public-v2 --out-json ../../security/review-pattern-audit.json --out-md ../../security/REVIEW-PATTERN-AUDIT.md
python scripts/release/validate_public_release.py
```

Resultado esperado en la preparación actual:

- consistencia editorial: 13 documentos, 0 errores, 0 advertencias;
- patrones sensibles en copia pública: 0 hallazgos;
- fugas exactas: 0;
- artefactos prohibidos: 0.

## 4. Revisión adversarial mínima

El revisor debe intentar proponer explicaciones alternativas para estas afirmaciones:

1. `seksys7netsy` como anti-reinfección/marker y no artefacto casual.
2. kamzat/WCA como mismo downloader pese a hashes/binarios distintos.
3. TREZ→SystemSP como staging real pese a ejecución forzada/infra simulada.
4. ausencia de tráfico Telegram como ausencia de observación y no imposibilidad técnica.
5. atribución alias `max` como reutilización de nombre/artefacto y no identidad.

Si una afirmación no sobrevive, debe matizarse o moverse a hipótesis.

## 5. Formato de resultado de revisión

Registrar al final de este archivo o en un documento separado:

```text
Revisor:
Fecha UTC:
Alcance revisado:
Comentarios bloqueantes:
Comentarios no bloqueantes:
Comprobaciones repetidas:
Decisión: APROBADO / APROBADO CON CAMBIOS / RECHAZADO
```

## 6. Criterio para cerrar P3-017

`P3-017` solo puede marcarse DONE si:

- la revisión la realiza una persona distinta del analista/autor principal;
- los comentarios bloqueantes están resueltos o explícitamente aceptados con justificación;
- cifras, hashes, fechas, atribución y claims principales han sido revisados;
- queda evidencia del resultado en `release/review/` o equivalente.

La QA automatizada ya ejecutada es preparación, no revisión humana independiente.
