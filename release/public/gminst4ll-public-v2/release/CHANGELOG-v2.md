# Changelog v2 — GMinst4ll Forensics

**Estado:** preparado para release candidate; completar fecha/commit/tag tras `P3-017`.

## 2026-12-17 — extracción avanzada F22

### Nueva evidencia dinámica

- Creado mini-depurador Windows x64 específico `scripts/dynamic/e3dbg/` para instrumentar TREZ en VM aislada.
- Corregidos dos artefactos metodológicos del experimento: alineación x64 de `CONTEXT` y depuración accidental de procesos hijos.
- Corrida válida `run9`: la ejecución normal alcanza scan, archive, Dropbox, endgame y `fetch_e3_entry`.
- Sysmon confirma `cmd /C tasklist /FO CSV /NH`, su terminación y continuación de la máquina de estados.
- Objeto de error interno capturado: `tls connection init failed` antes de HTTP.
- Actualizado `reports/analysis/F22-E3DBG-20261217.md` y `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`.
- Generado snapshot público aditivo `release/public/gminst4ll-public-v2-f22/` con 96 entradas; validación exacta 0 fugas, artefactos prohibidos 0 y auditoría por patrones 0 hallazgos.
- La corrida `run10` de discrimen HTTP queda preparada pero no completada por inestabilidad del canal VirtualBox `guestcontrol`.

## 2026-12-16 — release candidate editorial

### Documentación final y editorial

- Creado paquete consolidado `reports/publication/` con 13 documentos: resumen ejecutivo, informe principal, metodología, diagramas, timeline, matriz de capacidades, OSINT, IoCs, detecciones, custodia, limitaciones, referencias y nomenclatura.
- Reescrito `README.md` como entrada vigente y actualizado `docs/00_INDICE_GENERAL.md`.
- Convertido `docs/01_INFORME_PRINCIPAL_GMINST4LL.md` en referencia histórica superseded para evitar divergencia con el informe vigente.
- Marcados `docs/02..08` como históricos/superseded cuando corresponde.
- Añadido `scripts/release/check_publication_consistency.py`; resultado actual: 13 documentos, 0 errores, 0 advertencias.

### Publicación y seguridad

- Ampliado `scripts/release/build_public_release.py` para incluir `reports/publication/`.
- Corregido el aprendizaje de contraseñas para no tratar palabras descriptivas como “<password-redacted>” como secretos.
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


## Addendum experimental post-cierre — 2026-12-17

- F22 ampliado con `run10`–`run12`: TLS quedó confirmado como <password-redacted> del gate Pastebin; con URLs HTTP de laboratorio la cadena avanzó E3 -> Dropbox -> `SystemSP.rar` -> extracción/ejecución con payload neutralizado.
- F23 ejecutó en VM aislada el `SystemSP.rar` original servido por infraestructura controlada. Se observaron exclusiones Defender, `UILockdown`, persistencia `UserInit`/`RunOnceEx`, sabotaje Windows Update/WinRE, reboot ordenado y ejecución post-reboot de `rodendron.vbs` con intento de descarga de segunda etapa.
- Capturados tres cores de memoria VirtualBox; el más relevante es `f23run1-postreboot-rodendron.core` con persistencia/segunda etapa activa.
- La VM fue restaurada al snapshot limpio tras copiar evidencia. Estos resultados son laboratorio, no ejecución en víctima real.

## Addendum F24 — ciclo operativo completo (2026-12-17)

- Validado end-to-end el diseño del operador con batch embebido íntegro: persistencia UserInit, `bcdedit safeboot minimal`, reboot, extracción SystemSP en modo seguro (27 segundos), limpieza de safeboot, boot normal con doble persistencia encadenada.
- Evidencia nueva: `UserInit` con ambas persistencias concatenadas, hosts envenenado contra vendors AV (WinStatChecking ejecutado), exclusiones Defender incluyendo `C:\` completo.
- Hallazgo nuevo pendiente: ejecución libre (sin depurador) del binario queda en stall con CPU=0 — posible anti-análisis o scan-lock; documentado en F24 sección 6.
- Lección de telemetría: el log Sysmon (64 MB circular) rotó y perdió las fases críticas; futuras corridas requieren 512 MB+ o filtrado de ID12/13.

## Addendum F25 — eficacia de defensas contra AV de terceros (2026-12-17)

- Avast Free Antivirus instalado y activo en la VM aislada: `net stop`/`sc.exe stop` contra sus servicios **fracasan** (`Access is denied`/2191) incluso como admin — la técnica anti-AV de SystemSP es ineficaz contra AV modernos con autoprotección.
- Confirmado que el mecanismo real de bypass del operador es el reboot a modo seguro (donde los servicios AV no arrancan), no los comandos net stop.
- Stall de ejecución libre de TREZ reproducido bajo Avast (2º AV distinto): refuerza hipótesis scan-lock sobre la imagen de 836 MB; pendiente confirmación fina.
- TREZ no fue cuarentenizado por Avast al escribirse ni en los primeros minutos de ejecución (firmas embebidas del instalador, sin cloud).

## Pendiente de completar antes del release formal

```text
Revisión humana P3-017:
Fecha UTC de aprobación:
Commit final:
Tag:
Hash del contenedor de entrega:
Responsable de archivado restringido:
```
