# Procedimiento de entrega P3-018 — GMinst4ll Forensics v2

**Estado:** preparado; no ejecutar el tag formal hasta cerrar `P3-017`.

## 1. Precondiciones

- [ ] `P3-017` cerrado con revisión humana independiente documentada.
- [ ] Comentarios bloqueantes resueltos o aceptados explícitamente.
- [ ] Working tree revisado; no hay cambios accidentales ni secretos nuevos.
- [ ] Decisión final tomada sobre el destino de publicación y licencia/condiciones de uso.

## 2. Regenerar entregables desde fuente

```powershell
python scripts/release/build_public_release.py
python scripts/release/audit_sensitive_data.py --all-files --root release/public/gminst4ll-public-v2 --out-json ../../security/public-release-validation.json --out-md ../../security/PUBLIC-RELEASE-VALIDATION.md
python scripts/release/validate_public_release.py
python scripts/release/check_publication_consistency.py
python scripts/release/build_restricted_manifest.py
```

Resultado mínimo esperado antes de release:

- consistencia editorial: 0 errores;
- patrones sensibles en copia pública: 0 hallazgos;
- fugas exactas: 0;
- artefactos prohibidos: 0;
- manifiesto público y restringido regenerados.

Si cualquier control falla, no continuar.

## 3. Crear copia de entrega reproducible

La copia pública ya existe en:

```text
release/public/gminst4ll-public-v2/
```

Verificación rápida:

```powershell
python - <<'PY'
import json
from pathlib import Path
root = Path('release/public/gminst4ll-public-v2')
manifest = json.load(open(root/'PUBLIC-RELEASE-MANIFEST.json', encoding='utf-8'))
missing=[]
for item in manifest['files']:
    if not (root/item['path']).exists(): missing.append(item['path'])
print('manifest_entries', len(manifest['files']), 'missing', len(missing))
PY
```

Para transferencia, empaquetar el directorio público sin incluir el expediente restringido. El formato concreto —ZIP/7z/tar— depende del destinatario. Documentar el hash del contenedor final en el acta de entrega.

## 4. Changelog y versión

Antes del tag:

1. Actualizar `release/RELEASE-NOTES-v2.md` si la revisión cambia conclusiones o conteos.
2. Registrar fecha UTC de aprobación y commit exacto.
3. Decidir identificador de versión, recomendado: `v2.0.0` para release final o `v2.0.0-rc1` si se etiqueta candidato.
4. Añadir entrada de changelog indicando qué motivó cualquier cambio posterior a la revisión.

## 5. Commit y tag — solo tras aprobación humana

Comandos orientativos, no ejecutados automáticamente en esta preparación:

```powershell
git status
git diff --stat
git add README.md docs reports release scripts
git commit -m "Prepare v2 publication package"
git tag -a v2.0.0 -m "GMinst4ll forensics v2 final release"
```

No hacer `git push` salvo decisión explícita del responsable. Si el destino es público, no publicar el repositorio completo ni `.git`; publicar únicamente el snapshot sanitizado o un repositorio nuevo construido desde ese snapshot.

## 6. Archivado restringido

- Verificar `release/restricted/RESTRICTED-RELEASE-MANIFEST.json` antes de transferir o archivar.
- Conservar el expediente completo en almacenamiento cifrado/controlado.
- Registrar ubicación, responsable, fecha UTC, hash de manifiesto y política de retención.
- No copiar `malware_samples/` a ubicaciones adicionales salvo necesidad documentada.

## 7. Criterio para cerrar P3-018

`P3-018` puede marcarse DONE solo cuando existan:

- tag o identificador de versión formal;
- changelog/release notes finales;
- manifiesto de hashes verificado;
- copia de entrega reproducible;
- evidencia de que `P3-017` quedó cerrado antes del release.
