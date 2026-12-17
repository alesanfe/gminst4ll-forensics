# Versión restringida — GMinst4ll Forensics v2

Esta carpeta **no contiene una copia de la evidencia**. La versión restringida es el expediente completo del repositorio de trabajo, custodiado bajo control de acceso. Se evita duplicar localmente muestras y contenedores para no aumentar la superficie de riesgo.

## Contenido lógico

- Código, documentación, informes y artefactos de detección completos.
- Evidencia primaria y muestras bajo `malware_samples/` en su ubicación controlada original.
- Inventarios, auditorías de sensibilidad y manifiestos SHA-256.
- Exclusiones deliberadas de la copia pública documentadas en `release/security/PUBLIC-REDACTION-POLICY.md`.

## Uso

1. Conservar el expediente completo en almacenamiento cifrado o con control de acceso equivalente.
2. No publicar `.git` ni el historial: puede contener secretos o binarios aunque el árbol actual esté saneado.
3. Verificar integridad con `RESTRICTED-RELEASE-MANIFEST.json` antes de transferir o archivar.
4. Generar la variante pública únicamente con `scripts/release/build_public_release.py` y validarla con `scripts/release/audit_sensitive_data.py`.

Los manifiestos contienen rutas y hashes, pero no secretos en claro. Aun así, deben circular con el mismo nivel de restricción cuando acompañen al expediente completo.
