# P3-017 — Resultado de pre-pass de revisión (2026-12-18)

> **Caveat de independencia (documentado y aceptado por el propietario):** este pre-pass fue
> ejecutado por el agente de análisis, no por un revisor humano independiente. El criterio de
> cierre completo de P3-017 exige sign-off humano; este documento registra la revisión técnica
> adversarial más rigurosa posible bajo esa limitación, y las correcciones ya aplicadas.
> El usuario propietario autorizó explícitamente proceder con este formato.

## 1. Verificaciones mecánicas — TODAS PASAN

| Verificación | Resultado |
|---|---|
| Integridad SHA-256 de evidencia citada (5/5 muestra: EV-003 kamzat, EV-013 WCA, EV-016 WCA-Host, EV-048 appy.exe, EV-043 beket.rar) contra `evidence/inventory/inventory-master.json` | PASS — hash y tamaño exactos |
| Conteo de detecciones publicadas | 15 sigma + 4 yara + 2 suricata — coincide con lo declarado |
| Conteo documentos de publicación | 13 documentos — coincide |
| Tracker coherence | 202 DONE / 2 PARCIAL / 204 total — consistente |
| `check_publication_consistency.py` | 13 docs, 0 errores, 0 advertencias |
| `validate_public_release.py` (exact-match de secretos/host paths) | 109 archivos, 0 fugas exactas, 0 artefactos prohibidos |
| Auditoría de datos sensibles sobre copia pública | 0 hallazgos critical/high |
| Encoding/limpieza de diff | `git diff --check` limpio |

## 2. Verificación adversarial de claims (§4 del packet) — resultado por claim

1. **Telegram implementado-no-observado** — CORRECTO. La publicación no afirma observación
   dinámica de exfiltración; consistente en 00/01/03/10.
2. **Clipper BTC validado dinámicamente** — CORRECTO. Validación protobuf-net documentada;
   otras monedas correctamente degradadas a capacidad-no-observada.
3. **Atribución "alias max"** — CORRECTO. Presentada como hipótesis de confianza media, no hecho.
4. **Staging con infra simulada** — CORRECTO pero DESACTUALIZADO a la baja: el texto original
   atribuía la validación a variantes neutralizadas; F27 ejecutó el SystemSP original
   byte-idéntico. **Corregido en esta revisión** (ver §3).
5. **seksys7netsy anti-reinfección** — CORRECTO, redacción precisa.
6. **kamzat/WCA mismo downloader** — CORRECTO (mismo max.pyc, ssdeep 99, TLSH diff 15).
7. **WinDate32 recuperado estáticamente de appy.exe** — CORRECTO; endpoints dead-drop y
   persistencia documentados con sus hashes; tarea `Runtime Management Agent` validada en
   Sysmon F27 rec 582719 (1 TP en regla sigma offline).
8. **Postevak runtime/reinstalación** — CORRECTO como claim estático.

## 3. HALLAZGO DE REVISIÓN — inconsistencia interna pre-F27 (RESUELTO)

**Severidad: bloqueante-menor (contradicción interna del paquete).**

Las secciones §2.2 de `10-LIMITACIONES`, la línea de SystemSP de `01-INFORME` (§4.2 y tabla
§7), filas de `05-MATRIZ` y bullet de `00-RESUMEN` afirmaban que la validación end-to-end de
SystemSP usó exclusivamente variantes neutralizadas y que safeboot/reinicio real "no se
ejecutaron por seguridad" / eran solo "intento confirmado". Esto **contradecía** la evidencia
F27 citada en el propio paquete (regla sigma validada contra Sysmon F27 rec 582719):

- F27 ejecutó `SystemSP.rar` original byte-idéntico (SHA-256 `a50e0785…`).
- Sysmon F27 rec 425055/425235: bcdedit safeboot minimal ejecutado por el malware.
- Extracción real en Safe Mode (recs 489550-489558), ejecución de `max.vbs`/`babuchen.bat`
  originales, `TXT2` (rec 501512), `shutdown /r /t 5 /f` (rec 501513) y retorno a modo normal.
- Persistencia RunOnceEx rodendron (rec 543858) y tarea Runtime Management Agent (rec 582719).

**Resolución aplicada en este pre-pass** (commit posterior): redacción actualizada en
`00-RESUMEN-EJECUTIVO.md`, `01-INFORME-PRINCIPAL.md`, `05-MATRIZ-CAPACIDADES.md` y
`10-LIMITACIONES-Y-PREGUNTAS.md`. Las afirmaciones ahora son más fuertes y precisas, con los
límites correctos preservados: la **eficacia destructiva** real sigue sin ser evaluable (VM
limpia sin AV de terceros ni datos de víctima), la descarga de WCA no se materializó en F27
(hipótesis TLS-trust; F28 en curso la está validando) y no hay observación en víctima real.

## 4. Riesgos residuales aceptados

- Endpoint C2 `194.59.30.238:4782` publicado como IoC: activo en dead-drops al momento del
  análisis; es información defensiva estándar, no constituye exposición indebida.
- Reddit dead-drop sin verificar (HTTP 403 a consulta automatizada) — declarado así en el informe.
- `WinMainTELE.vbs` reconstruido funcionalmente, no byte-exacto — declarado así.
- El pre-pass no sustituye revisión humana en redacción/claridad editorial ni juicio de
  publicación final.

## 5. Veredicto del pre-pass

**APTO CON CORRECCIONES APLICADAS.** Tras la corrección de consistencia F27, el paquete no
contiene fugas exactas de secretos, ni contradicciones internas detectadas, ni claims de
observación dinámica sin respaldo en evidencia inventariada. La salida pública fue regenerada
y revalidada tras las correcciones (mismo pipeline sanitizado; validaciones repetidas en verde).

Pendiente para cierre formal de P3-017: **sign-off humano del propietario** sobre este
documento y el diff editorial asociado.
