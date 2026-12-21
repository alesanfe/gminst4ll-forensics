# Changelog v2 — GMinst4ll Forensics

**Estado:** preparado para release candidate; completar fecha/commit/tag tras `P3-017`.

## 2026-12-21 — evolución completa de la operación y capstone endgame

**Tag:** `v2.3.0` — aprobado 2026-12-21 23:55 UTC por instrucción explícita del propietario; P3-017 cerrado 2026-12-19.

### Nueva evidencia y análisis

- Recuperado e identificado el historial git completo del actor (`GIT-HISTORY-RECOVERY-MISSING-LINK-20261221.md`):
  casi dos años de evolución del arsenal (2024-12-30 → 2026-11-05): bathman, PAROHY, usb_file_downloader,
  maximusz.bat, zachar/zachar2, Fixer, akuzativ, max.lua (test executor Roblox), postevak, appy v1,
  PROMOTIO.BAT, WCA y WCA v2026.
- Caracterizado `akuzativ` (Service Runtime Observer.exe): bootstrapper Python de extracción recursiva
  de zips anidados desde Dropbox, predecesor directo de la cadena max.py/start.zip de WCA.
- Identificada la evolución de la cadena moderna `WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md`:
  pivote a minería XMR + clipper multi-chain con exfiltración Telegram.
- Documentado el endgame `F28-ENDGAME-WCA-WINDATE32-20261219.md`: RAT WinDate32 (Rust) con dead-drops
  en pastebin/Steam/GitHub, protocolo C2 y despliegue de Pulsar.
- **Experimento capstone ejecutado en laboratorio aislado** (`CAPSTONE-PULSAR-TASKING-DEPLOY-20261221.md`):
  Pulsar desplegado a través del canal de tasking del propio RAT WinDate32 y connect-back verificado
  al emulador C2 con 14 frames capturados (system info, procesos, drives, keylogger path).
- Evolución del loader Rust completada: v1 (2025-12-27, RAT embebido en plaintext) → v2 (base64) → v2026
  (`APPY-V1-RUST-EARLIEST-20261221.md`, `APPY-V2026-WINDATE32-DIFF-20261220.md`).
- zachar2 cerrado (`ZACHAR2-INNO-SCRIPT-ANALYSIS-20261221.md`): instalador Inno de HudSight 2 con
  [Code] Pascal benigno (close-apps); lure legítimo sin troyanización en la muestra.
- Blobs "cifrados" de Fixer/usb_file_downloader: cerrado con resultado negativo (falsos positivos —
  tablas de crates hyper/h2).

### OSINT e inteligencia

- Perfil Steam como dead-drop y atribución temprana (`OSINT-ATTRIBUTION-EARLIEST-20261221.md`).
- Infraestructura viva verificada (`OSINT-REFRESH-20261220.md`): repo wlt56 público y mantenido,
  dead-drops sirviendo C2, TTP de README-cover-story, nuevos droppers PROMOTIO.BAT/maximusz.bat.
- Cuantificación del clipper v2026 (`OSINT-REFRESH2-CHAINS-20261221.md`): **cero ingresos en todas
  las chains** — XRP nunca activada, ADA/ZEC/BCH sin actividad; la iteración clipper no monetizó.
- Reddit ShotPapaya2748 confirmado: alt creado el mismo día que el dead-drop dizos4523 (2026-05-12).
- Vigilancia pasiva: repo dormido desde 2026-11-05 (46+ días), dead-drop sin rotación.

### Nuevas detecciones

- Sigma endgame/v2026: `windate32_*` (3), `wcav2026_*` (7), `pulsar_*` (2), `trez_*` (2), `postevak_*`.
- Sigma históricos: `akuzativ_dropbox_zip_bootstrap`, `akuzativ_hidden_random_dir`,
  `prysmax_cookie_theft_artifacts`.
- YARA: `clipper_multichain_wallets` (wallets + regex + token Telegram), `akuzativ_bootstrapper`,
  `polyglot_bat_junkvars`, `pulsar_aes_gcm_config`, `pulsar_deobfuscated_strings`, `trez_systemsp_artifacts`.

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


## Addendum experimental post-cierre — 2026-12-17

- F22 ampliado con `run10`–`run12`: TLS quedó confirmado como barrera del gate Pastebin; con URLs HTTP de laboratorio la cadena avanzó E3 -> Dropbox -> `SystemSP.rar` -> extracción/ejecución con payload neutralizado.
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
