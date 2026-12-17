# Limitaciones y validación de la versión pública — P3-016

**Fecha:** 2026-12-16  
**Criterio aplicado:** máxima seguridad  
**Artefacto validado:** `release/public/gminst4ll-public-v2/`

## Validación automatizada

La copia pública fue generada con `scripts/release/build_public_release.py` y reescaneada con `scripts/release/audit_sensitive_data.py` usando `--all-files` sobre el propio directorio exportado.

Resultado de la validación final:

- Hallazgos `critical`: **0**
- Hallazgos `high`: **0**
- Hallazgos `medium`: **0**
- Muestras, contenedores o binarios prohibidos detectados en la copia pública: **0**
- Copia pública: **80 archivos documentados en el manifiesto**, más el propio manifiesto JSON
- Validación exacta de valores aprendidos del expediente restringido: **0 coincidencias** y **0 artefactos prohibidos**

La validación completa se conserva en la zona restringida como:

- `release/security/public-release-validation.json`
- `release/security/PUBLIC-RELEASE-VALIDATION.md`

## Qué no contiene la versión pública

- Muestras de malware, contenedores, payloads, volcados binarios ni herramientas ejecutables de terceros.
- Historial Git ni directorio `.git`.
- Tokens, chat IDs, credenciales de laboratorio, contraseñas, correos ni handles exactos conocidos.
- URLs exactas de descarga, dead drops, infraestructura de exfiltración o enlaces históricos reutilizables.
- Evidencia dinámica pesada ni dumps de strings que pertenecen a custodia restringida.

## Transformaciones aplicadas

- Las URLs sensibles se sustituyen por marcadores redactados; las URLs no sensibles quedan defangadas.
- Los identificadores numéricos asociados al canal de exfiltración se sustituyen por ceros de igual longitud.
- Las rutas de usuario Windows se normalizan como `C:\Users\<usuario>`.
- Las contraseñas y credenciales detectadas se sustituyen por marcadores de redacción.
- Los artefactos YARA/Sigma/Suricata/STIX incluidos son referencias defensivas sanitizadas y deben validarse en cada entorno antes de uso operativo.

## Limitaciones residuales

1. **No es evidencia primaria.** La versión pública es una copia derivada y redactada; no debe usarse como prueba forense ni como sustituto de la cadena de custodia.
2. **La redacción degrada contexto OSINT.** Se conserva la explicación técnica, pero se eliminan enlaces exactos, handles y parámetros que permitirían revisitar infraestructura histórica.
3. **Pueden permanecer nombres genéricos de servicios** como categorías analíticas o literales en reglas/scripts. No se conservan URLs exactas ni credenciales asociadas.
4. **Nombres cortos de artefactos** pueden conservarse cuando son nombres de fichero o indicadores de host necesarios para comprender la detección; los usos como alias/operador se redactan contextualmente.
5. **Los hashes no se redactan.** Se consideran indicadores defensivos no reversibles y seguros para publicación.
6. **La ausencia de hallazgos automatizados no sustituye revisión humana independiente.** La revisión cruzada corresponde a `P3-017` y sigue siendo necesaria antes de difusión externa amplia.

## Reproducción

Desde la raíz del expediente restringido:

```powershell
python scripts/release/build_public_release.py
python scripts/release/audit_sensitive_data.py --all-files --root release/public/gminst4ll-public-v2 --out-json ../../security/public-release-validation.json --out-md ../../security/PUBLIC-RELEASE-VALIDATION.md
python scripts/release/validate_public_release.py
```

El manifiesto público generado es `release/public/gminst4ll-public-v2/PUBLIC-RELEASE-MANIFEST.json`. El manifiesto restringido se genera con `scripts/release/build_restricted_manifest.py` y se conserva en `release/restricted/`.
