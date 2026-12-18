# Anexo de cadena de custodia — GMinst4ll v2

**Propósito:** consolidar manifiestos, hashes, orígenes y transformaciones de evidencia.  
**Regla central:** los originales no se modifican; los análisis se hacen sobre copias o dentro de VM aislada.

## 1. Fuentes de custodia

| Artefacto | Contenido | Uso |
|---|---|---|
| `evidence/inventory/INVENTORY_MASTER.md` | inventario legible de muestras/artefactos originales | referencia humana |
| `evidence/inventory/inventory-master.json` | inventario máquina con hashes completos | verificación automatizada |
| `evidence/inventory/EVIDENCE-INDEX.md` | IDs estables EV-###/EV-S### | trazabilidad de extraídos y originales |
| `evidence/inventory/EVIDENCE-ADDENDUM-20261215.md` | addendum dinámico/reversing/custodia especial | artefactos posteriores |
| `release/restricted/RESTRICTED-RELEASE-MANIFEST.json` | manifiesto SHA-256 del árbol restringido no ignorado | verificación de entrega/custodia |
| `release/public/gminst4ll-public-v2/PUBLIC-RELEASE-MANIFEST.json` | manifiesto de la copia pública sanitizada | verificación de entrega pública |

## 2. Reglas aplicadas

1. `malware_samples/` permanece en custodia restringida y no se copia a la versión pública.
2. Los análisis estáticos usan copias en `derived/`; los originales no se alteran.
3. Las ejecuciones ocurren solo en VM aislada sin salida real a Internet.
4. Las plataformas externas se simulan; no se interactúa con infraestructura viva del actor.
5. Variantes `force*`, `*_safe`, payloads neutralizados y parches son instrumentación lab-only.
6. Los hashes de variantes lab-only nunca sustituyen hashes de evidencia original.
7. Token/chat IDs, handles y parámetros sensibles quedan restringidos; no se publican en la copia externa.
8. Toda transformación relevante queda documentada con causa y verificación.

## 3. Inventario base

El inventario maestro inicial contiene:

- 59 entradas totales;
- 10 muestras originales;
- 49 artefactos de análisis preexistentes.

Incluye `GMinst4ll 2.03.rar`, `SystemSP.rar`, `beket.rar`, loader `appy.exe`, ejecutables Python y artefactos de texto/hashes generados en fases iniciales.

## 4. Artefactos dinámicos/reversing añadidos

| ID | Artefacto | Descripción | Custodia |
|---|---|---|---|
| EV-DYN-PCAP-20261215-01 | PCAP FakeNet inicial | ventana TREZ/Pulsar | hash registrado en addendum |
| EV-DYN-PCAP-20261215-02 | PCAP FakeNet Dropbox/GitHub | ventana Dropbox/GitHub | hash registrado en addendum |
| EV-DYN-PCAP-SUMMARY-20261215 | `pcap-summary.json/md` | parseo reproducible DNS/SNI/HTTP | derivado documentado |
| EV-DYN-SYSMON-SEEDEXP-20261215 | Sysmon seeding | EVTX completo | evidencia grande en `derived/` |
| EV-DYN-SYSMON-SYSTEMSP-V2-20261215 | Sysmon SystemSP v2 | EVTX con laguna documentada | evidencia grande en `derived/` |
| EV-DYN-ENDGAME-20261215 | artefactos forceendgame3 | `archive.rar`, scripts neutralizados, TXT1/TXT2, logs | manifiesto SHA-256 interno |
| EV-REV-POSTEVAK-UNPACK-20261215 | capas postevak | reversing estático completo | manifiesto interno |
| EV-REV-TREZ-GATE-20261215 | desensamblados gate TREZ | material de reversing | no versionado por tamaño |
| EV-DET-FINAL-20261215 | `detection/` | reglas/IoC/STIX/ATT&CK | versionado en git |

## 5. Transformación especial de custodia Pulsar

`malware_samples/pulsar_rat/appy_patched.exe` era eliminado repetidamente por Microsoft Defender en el host. Para preservar la evidencia sin exponer un ejecutable activo:

1. el binario se sustituyó por `appy_patched.exe.enc`;
2. el contenedor usa AES-256-CBC/PBKDF2 con contraseña de <password-redacted> documentada en la versión restringida;
3. esa contraseña es <password-redacted> anti-ejecución accidental, no secreto de seguridad, y no se republica en este anexo;
4. `scripts/utils/verify_appy_patched_enc.py` verifica por streaming que el contenido descifrado conserva SHA-256 `eabe4c16caa0ad6e2228e10664a5add26202d5c68ce9a8ebd30481b7daded699` sin escribir texto plano;
5. la entrada de inventario se mantiene como evidencia original preservada en forma cifrada.

## 6. Custodia de versiones de entrega

### Versión restringida

La versión restringida es el expediente completo controlado, no una copia duplicada. `scripts/release/build_restricted_manifest.py` genera:

- lista de archivos no ignorados del árbol;
- tamaño y SHA-256 por archivo;
- exclusión explícita de `.git`, artefactos derivados ignorados, copia pública y manifiestos regenerables.

Uso: verificar integridad antes de transferir o archivar. El manifiesto contiene rutas y hashes, pero no secretos en claro; aun así debe circular con el expediente restringido.

### Versión pública

La versión pública es un snapshot sanitizado generado por `scripts/release/build_public_release.py`:

- excluye muestras, contenedores, `.git`, evidencia dinámica y herramientas binarias;
- redacta credenciales, handles, correos, rutas de usuario y contraseñas;
- redacta URLs sensibles y defanga URLs restantes;
- genera `PUBLIC-RELEASE-MANIFEST.json` con hashes SHA-256 de los archivos entregados.

Validación actual: 0 hallazgos de patrones, 0 coincidencias exactas de valores sensibles aprendidos y 0 artefactos prohibidos.

## 7. Divergencias y advertencias

- Los EVTX, PCAPs y desensamblados grandes no se versionan por tamaño; su custodia está en `derived/` y se traza por informes/manifiestos.
- Las copias de evidencia del analista pueden contaminar detecciones; se documentó y corrigió un falso positivo Sigma por esta causa.
- Las respuestas HTTP de laboratorio no representan estado real de plataformas públicas.
- El historial Git puede contener material sensible aunque el árbol actual esté saneado; nunca publicar `.git`.
- Los hashes permiten verificar integridad, no autenticidad legal por sí solos.

## 8. Procedimiento de verificación antes de entrega

1. Regenerar copia pública con `scripts/release/build_public_release.py`.
2. Ejecutar auditoría de patrones con `scripts/release/audit_sensitive_data.py --all-files`.
3. Ejecutar validación exacta con `scripts/release/validate_public_release.py`.
4. Regenerar `RESTRICTED-RELEASE-MANIFEST.json` si cambió cualquier archivo restringido.
5. Comparar conteos y hashes contra el manifiesto previo si se trata de una reentrega.
6. Documentar cualquier diferencia en release notes/changelog.

## 9. Referencias

- `evidence/inventory/INVENTORY_MASTER.md`
- `evidence/inventory/EVIDENCE-INDEX.md`
- `evidence/inventory/EVIDENCE-ADDENDUM-20261215.md`
- `release/security/PUBLIC-REDACTION-POLICY.md`
- `release/security/PUBLIC-RELEASE-LIMITATIONS.md`
