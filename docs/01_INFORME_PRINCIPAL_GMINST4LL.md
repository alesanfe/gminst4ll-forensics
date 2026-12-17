# Informe principal inicial — documento histórico superseded

**Estado:** superseded el 2026-12-16  
**Documento vigente:** `reports/publication/01-INFORME-PRINCIPAL.md`

Este archivo conserva el nombre histórico del informe principal inicial, pero su contenido anterior pertenecía a una fase temprana de la investigación y contenía estados ya superados: análisis dinámico pendiente, capacidades no validadas y conclusiones posteriores corregidas por el reversing y la validación v2.

## Lectura correcta

Para la versión actual del informe principal usar:

1. `reports/publication/00-RESUMEN-EJECUTIVO.md` — resumen ejecutivo autónomo.
2. `reports/publication/01-INFORME-PRINCIPAL.md` — informe principal consolidado.
3. `reports/INFORME-FINAL-GMINST4LL.md` — informe técnico final compacto.
4. `reports/publication/11-REFERENCIAS-INTERNAS.md` — trazabilidad de afirmaciones.

## Regla de interpretación

Si una copia antigua de este documento o referencias externas a él contradicen el paquete editorial actual, prevalece `reports/publication/`. La bitácora cronológica de cómo evolucionó la investigación permanece en `docs/02_BITACORA_FASES_GMINST4LL.md`.

## Estado actual resumido

- Análisis dinámico: ejecutado y documentado en laboratorio.
- Tráfico/infraestructura: reconstruida en laboratorio aislado; no hay red víctima real.
- Persistencia/SystemSP: confirmada en código; efectos destructivos no observados por neutralización.
- postevak: completamente desempaquetado.
- kamzat/WCA: esencialmente el mismo downloader.
- Pulsar: validado contra C2 de laboratorio, incluido clipper BTC.
- Publicación: snapshot sanitizado generado y validado; revisión humana cruzada aún pendiente.

No añadir contenido nuevo aquí. Las actualizaciones deben hacerse en `reports/publication/` para evitar divergencias.
