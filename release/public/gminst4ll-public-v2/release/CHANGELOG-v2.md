# Changelog v2 — GMinst4ll Forensics

**Estado:** preparado para release candidate; completar fecha/commit/tag tras `P3-017`.

## 2026-12-16 — release candidate editorial

### Documentación final y editorial

- Creado paquete consolidado `reports/publication/` con 13 documentos: resumen ejecutivo, informe principal, metodología, diagramas, timeline, matriz de capacidades, OSINT, IoCs, detecciones, custodia, limitaciones, referencias y nomenclatura.
- Reescrito `README.md` como entrada vigente y actualizado `docs/00_INDICE_GENERAL.md`.
- Convertido `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` en referencia histórica superseded para evitar divergencia con el informe vigente.
- Marcados `docs/02..08` como históricos/superseded cuando corresponde.
- Añadido `scripts/release/check_publication_consistency.py`; resultado actual: 13 documentos, 0 errores, 0 advertencias.

### Publicación y seguridad

- Ampliado `scripts/release/build_public_release.py` para incluir `reports/publication/`.
- Corregido el aprendizaje de contraseñas para no tratar palabras descriptivas como “barrera” como secretos.
- Corregida la sustitución regex de alias/operador que contenía controles literales y una referencia de grupo inválida.
- Regenerado snapshot público `release/public/gminst4ll-public-v2/`: 95 entradas de manifiesto.
- Validación pública actual: 0 hallazgos por patrones, 0 fugas exactas, 0 artefactos prohibidos.
- Actualizado `release/RELEASE-NOTES-v2.md` con paquete editorial, QA y condiciones de publicación.

### Preparación de revisión y entrega

- Creado `release/review/P3-017-REVIEW-PACKET.md` para revisión humana independiente.
- Creado `release/delivery/DELIVERY-README.md` con procedimiento de regeneración, verificación, copia de entrega y criterios de tag.
- Tracker reconciliado: `P3-001..P3-016` DONE; `P3-017` y `P3-018` permanecen PARCIAL.

## Entradas técnicas previas ya incorporadas

- Cierre técnico v2 documentado en `reports/INFORME-FINAL-GMINST4LL.md`.
- Validación dinámica/dead-drop en `reports/analysis/DINAMICO-INFRA-DEADDROP.md`.
- Refutación overlay TREZ en `reports/analysis/TREZ-OVERLAY-CARVING.md`.
- Unpacking completo postevak y equivalencia kamzat/WCA en `reports/analysis/PYINSTALLER-PAYLOADS.md`.
- Validación Pulsar y clipper BTC en laboratorio.
- Validación YARA/Sigma/STIX/Suricata y corpus Sysmon documentada.

## Pendiente de completar antes del release formal

```text
Revisión humana P3-017:
Fecha UTC de aprobación:
Commit final:
Tag:
Hash del contenedor de entrega:
Responsable de archivado restringido:
```
