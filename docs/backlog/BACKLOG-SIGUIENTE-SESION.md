# Backlog para la siguiente sesión (post-F27, 2026-12-17/18)

> Leer primero `derived/lab/dyn/f27-systemsp/F27-ESTADO.md` y el informe
> `reports/analysis/F27-SYSTEMSP-SAFEMODE-20261217.md`. Entre ambos está el estado completo.

## 1. F27 — COMPLETADO

F27 ya no está bloqueado ni pendiente del ciclo principal. Resultados cerrados:

- Causa raíz del bloqueo de e3dbg: faltaban `vcruntime140.dll`/`vcruntime140_1.dll` en `C:\tools`.
- Ciclo TREZ ejecutado completo bajo e3dbg.
- Sysmon confirma extracción real de SystemSP en Safe Mode y ejecución de `max.vbs`/`babuchen.bat`.
- `rodendron.vbs` continuó en el boot normal posterior vía RunOnceEx.
- Core válido de Safe Mode capturado en recaptura instrumental: `f27-safemode-recapture.core/.rawmem`.
- Informe completo escrito: `reports/analysis/F27-SYSTEMSP-SAFEMODE-20261217.md`.

Caveats importantes:
- `f27-safemode.core` inicial fue mistimed y **no** es evidencia válida de Safe Mode.
- La recaptura de memoria es instrumental (TXT1/TXT2 borrados, shutdown final de `babuchen` congelado).
- El intento de descarga GitHub de `Windows Compatibility Agent.exe` no está confirmado como éxito; la infra fake no emula suficiente GitHub/HTTPS.

## 2. Siguiente análisis técnico de mayor valor

1. **COMPLETADO (2026-12-18):** análisis profundo de `f27-safemode-recapture.rawmem` y comparación con F26 documentados en `reports/analysis/F27-MEMORIA-DEEP-20261218.md`.
   - Confirmadas dos cadenas vivas `cmd.exe`/`timeout.exe` de `babuchen` con `SAFEBOOT_OPTION=MINIMAL` y `scriptDir` heredado.
   - F26 queda confirmado como wait-loop `dlldll.bat`/`timeout /t 2`; F27 como progresión posterior a `babuchen`/`TXT2`.
   - No hay ejecución viva demostrada de WinDate32/WCA en memoria; hits físicos son residuales/no atribuidos.
   - Hallazgo metodológico: los dumps crudos `windows.memmap` contenían cientos de MB fuera de userland; usar `extract_memmap_userland.py` antes de atribuir strings por proceso.
2. Segunda etapa WinDate32 ya recuperada estáticamente de `appy.exe` Rust; ver `reports/analysis/APPY-WINDATE32-STATIC-20261217.md`. Una corrida F28 dinámica es opcional y debe centrarse en validar WCA→appy/WinDate32. **Preparación infra COMPLETADA (2026-12-18):**
   - exe reconstruido desde fuente actual con `TLS-HANDSHAKE-FAIL` verificado comportamentalmente (smoke test host: `SSLError: HTTP_REQUEST` logueado).
   - endpoints WCA/WCA-Host verificados funcionalmente (200, tamaños exactos 12368273/8455126).
   - `scripts/dynamic/install_fake_ca_guest.py` creado para instalar `fakenet_static_ca` en Trusted Root del guest (sin probar en vivo: VM pausada).
   - trampa de staging corregida: `infra-server-deploy/data/SystemSP.rar` era un stub neutralizado de 2398 bytes; ahora es el original pristine (sha256 `a50e0785...`, 4014 bytes, idéntico al archive.rar que el malware realmente descarga). Stub preservado como `SystemSP_stub_neutralized.rar` y variante congelada como `SystemSP_frozen.rar` (sha256 `d650635b...`).
   - Pendiente para F28: instalar CA en guest, elegir original-vs-frozen explícitamente en prep, y ejecutar ciclo.
3. Decidir si se borra `f27-safemode.core` mistimed (~8,7 GB). No borrar sin confirmación explícita.

## 2bis. Hallazgo WinDate32 ya incorporado (2026-12-17)

- PowerShell completo extraído del blob Base64 de `appy.exe` Rust en offset `0x73c10` (16.404 chars → 12.302 bytes UTF-16LE).
- Dead-drops activos en Pastebin/Steam/GitHub resolvían a `194.59.30.238:4782` el 2026-12-17; no se contactó el C2.
- `WinMainTELE.vbs` reconstruido funcionalmente, no byte-exacto.
- IoCs CSV, matriz editorial y tres reglas Sigma WinDate32 actualizados. `windate32_runtime_management_task.yml` tiene true positive contra F27 record 582719.

## 3. Commit consolidado F22–F27 — COMPLETADO LOCALMENTE

Consolidación ya commiteada en local, sin push:

- `b51ab66` — herramientas y evidencia analítica dinámica F22-F27
- `3fa5a07` — paquete editorial y release candidate v2
- `f6fbdf9` — backlog operativo post-F27

`derived/` sigue ignorado; cores/EVTX/imágenes grandes no entran al repo. No hacer push
hasta decisión explícita del usuario y cierre de P3-017/P3-018 si aplica.

## 4. Mejoras de tooling derivadas de F26/F27 (alto valor)

- ~~Promover `gc.py` genérico a `scripts/dynamic/`~~ **COMPLETADO (2026-12-18):** `scripts/dynamic/vbox_guest.py` ya existía como helper genérico y ahora incorpora `probe`/`run` además de `ps`/`copyto`/`copyfrom`, sin MSYS mangling y con `EncodedCommand`.
- ~~Promover/generalizar `f27_capture_only.py`~~ **COMPLETADO (2026-12-18):** creado `scripts/dynamic/vbox_safemode_capture.py` con detección de Safe Mode por píxeles, revalidación pre-pausa, `controlvm pause` antes de `dumpvmcore`, parámetros CLI y validación contra screenshots F27. Pendiente solo integración opcional de freeze post-extract en un harness de ciclo completo.
- ~~Generalizar `extract_disk_evidence.py`~~ **COMPLETADO (2026-12-18):** `--config` JSON + `--exact-file`/`--recursive-dir`/`--inventory-dir` repetibles + `--no-defaults`; listas resueltas quedan registradas en `extraction-summary.json`.
- ~~Harness freeze de `babuchen`~~ **COMPLETADO (2026-12-18) vía repaquete RAR:** `scripts/dynamic/freeze_systemsp_rar.py` extrae con UnRAR, sustituye `shutdown /r /t 5 /f` por `timeout /t N /nobreak` (original comentado), reconstruye RAR5 con cabeceras cifradas y misma contraseña `zoroz`, y verifica re-extrayendo. Probado end-to-end con el artefacto real. La integración es trivial porque `SystemSP.rar` servido es byte-idéntico al `archive.rar` que `dlldll.bat` extrae: basta staging de la variante congelada, sin parcheo guest ni reactivación manual. Pendiente solo el orquestador de ciclo completo (opcional).

## 5. P3-017 — revisión humana independiente (PARCIAL)

La parte automatizada ya está actualizada tras WinDate32: snapshot público regenerado, validación exacta 109 archivos/0 fugas/0 prohibidos, auditoría sensible 0 hallazgos y addendum insertado en `release/review/P3-017-REVIEW-PACKET.md`. Sigue bloqueado el cierre porque exige revisión humana independiente; el agente no puede marcarla como completada.

## 6. P3-018 — release formal v2 (PARCIAL, depende de P3-017)

Tag + push + notas cuando la revisión humana cierre. No hacer push/tag solo con validación automática.

## 6bis. Disposición VM — recomendación preparada

Estado verificado: `gminst4ll-analysis` sigue `paused`, 8 GB RAM, sin NICs, en estado instrumental post-F27. Recomendación: no tratarla como limpia ni revertirla destructivamente sin confirmación. Como el core válido y la evidencia de disco/sysmon ya están extraídos, puede conservarse pausada solo si se necesita inspección interactiva adicional; si no, la siguiente acción segura sería apagarla y archivar/revertir mediante snapshot limpio, pero eso destruye el estado volátil actual y requiere confirmación explícita del usuario. Espacio libre C: ~72 GB; los tres artefactos grandes F27 ocupan ~24,7 GB.

## 7. Lecciones a consolidar en documentación permanente

- e3dbg necesita vcruntimes side-by-side; si faltan, el proceso parece vivo pero nunca crea jsonl.
- `dumpvmcore` solo con Safe Mode estable confirmado por screenshot y revalidación inmediata.
- `dumpvmcore` funciona con la VM pausada; pausar evita perder ventanas de segundos.
- guestcontrol muere en Safe Mode (VBoxService no carga) — observación crítica solo host-side.
- Sesiones guestcontrol `starting`/huérfanas pueden bloquear el canal; reiniciar `VBoxService` lo recupera.
- No hacer sondas guestcontrol concurrentes.
- PowerShell interpreta `{default}` como scriptblock; citarlo en `bcdedit`.
- `dlldll.bat` re-extrae `archive.rar` y sobrescribe patches en `SystemSP`; aplicar freeze post-extract.
- Los timestamps Sysmon de F27 retroceden en Safe Mode; usar record IDs como orden causal.
- No atribuir strings escaneando `pid.dmp` crudos de `windows.memmap`: filtrar primero rangos userland y correlacionar con handles/procesos/Sysmon.
- Respetar espaciado exacto de comandos (`timeout  /t` puede llevar doble espacio en la línea de comando real).
- MSYS bash convierte `/c` en `C:\` — nunca invocar VBoxManage guestcontrol desde bash.
- infra.zip debe incluir `support/UnRAR.exe` + SystemSP original; prep con aserción GO/NO-GO.
- Apagado ACPI post-captura preserva disco íntegro para extracción offline pytsk3.
- PyInstaller comprime el bytecode: los strings del source NO aparecen en el exe; verificar comportamentalmente (smoke test), nunca por búsqueda de strings.
- Rebuild infra exe: `python -m PyInstaller --onefile --noconfirm --clean --name gminst-infra-server scripts/dynamic/gminst_infra_server.py` y copiar a `infra-server-deploy/`.
- En host Windows, SO_REUSEADDR permite binds solapados y un servicio en 127.0.0.1:80 intercepta el smoke test; usar overrides `GMINST_INFRA_*_PORT` y curl.exe (Invoke-WebRequest puede usar proxy del sistema).

## Estado del laboratorio ahora

- VM `gminst4ll-analysis` quedó **pausada** en Safe Mode instrumental tras la captura; `babuchen` está congelado por `timeout /t 3600` en la ventana capturada. La VM sigue sin NICs.
- Evidencia F27 en `derived/lab/dyn/f27-systemsp/` incluye dos cores grandes; vigilar espacio.
- Evidencia F26 completa en `derived/lab/dyn/f26-systemsp/recovery/` (~78 GB).

## 3. F28 — primer intento ejecutado (2026-12-18), bloqueo diagnosticado, relanzable

Leer `derived/lab/dyn/f28-systemsp/F28-INCIDENCIAS.md` — contiene el diagnostico completo.
Resumen: ciclo lanzado tras resolver DOS causas raiz (Defender mataba el exe nuevo de infra;
e3dbg necesita timeout_ms explicito), pero TREZ se cuelga al inicio de main_orchestrator cuando
la infra esta viva. Teoria principal: handshake TLS deadlocked en el exe PyInstaller reconstruido
(verificable en host con openssl s_client). F27 demostro que la cadena completa cabe en <90 s.
La VM queda RUNNING con todo el staging preparado (CA, hosts, exclusiones, infra viva) — no revertir.
Pasos ordenados en F28-INCIDENCIAS.md seccion "Fixes pendientes".

## 4. P3-017 — pre-pass completado, pendiente sign-off humano

`release/review/P3-017-PREPASS-RESULT.md`: veredicto APTO con correcciones aplicadas.
Inconsistencia editorial pre-F27 detectada y corregida en 4 documentos (la validacion end-to-end
uso el SystemSP original byte-identico). Snapshot publico regenerado y revalidado (116 archivos, 0 fugas).
Pendiente unico: sign-off humano del propietario → luego P3-018 (tag+push) puede ejecutarse.


---

## Estado F28 endgame (2026-12-19, sesion continuada)

COMPLETADO: cadena entera TREZ->SystemSP->rodendron->WCA->appy->WinDate32->C2
observada end-to-end. Ver reports/analysis/F28-ENDGAME-WCA-WINDATE32-20261219.md.

- VM gminst4ll-analysis: RUNNING con RAT WinDate32 polleando el C2 fake cada ~15-22s
  y tasking interactivo verificado (canary ejecutandose). Estado de evidencia vivo
  y estable. Decision pendiente: apagar/revertir (destruye el estado) o conservar.
- ANTES de P3-018: los documentos de publicacion necesitan actualizacion con la
  historia endgame F28 (WCA PyInstaller, max.py, certifi, tasking C2) y regenerar
  el snapshot publico. La narrativa de capacidades cambia sustancialmente.
- Mejora infra pendiente: cobertura DNS steamcommunity.com + ip-api.com.
- Unico eslabon no caracterizado: Process Guard Runtime Observer.exe real.
- P3-017/P3-018: sin cambios, esperan sign-off humano.


---

## CIERRE DE HITOS (2026-12-19, sesion final)

- **P3-017 CERRADO**: sign-off del propietario documentado en
  release/review/P3-017-SIGNOFF-CLOSURE.md (con caveat transparente de que no
  hubo segunda revision humana independiente).
- **P3-018 COMPLETADO**: main push (28 commits) + tag v2.0.0 publicados en
  github.com/alesanfe/gminst4ll-forensics (repo publico).
- **VM gminst4ll-analysis: estado "saved"** — savestate completo con el RAT
  WinDate32 vivo polleando el C2 fake. Resumible en cualquier momento para
  experimentos post-compromiso (p. ej. servir despliegue Pulsar como script
  tasked). Cero coste de recursos mientras esta saved.

## Pendientes abiertos residuales

1. Unico eslabon no caracterizado: Process Guard Runtime Observer.exe real
   (contenido original de start.zip; no se contacta infraestructura viva).
2. ~~Mejora infra fake: cobertura DNS steamcommunity.com + ip-api.com~~ REENCUADRADO
   con evidencia Sysmon EID22 (2026-12-20): el DNS fake ya es wildcard (responde
   A/127.0.0.1 a cualquier query A/ANY), pero los eventos DNS del endgame muestran
   que `steamcommunity.com` (17:06:23.944) e `ip-api.com` (17:08:18, 17:14:09)
   devolvieron QueryResults VACIO mientras pastebin/reddit/raw.githubusercontent
   resolvian a ::ffff:127.0.0.1 segundos antes y despues en el MISMO proceso
   powershell.exe. No es cobertura ni orden de rotacion: es un fallo selectivo de
   resolucion. Candidatos: (a) respuestas vacias a qtype AAAA que el resolver de
   Windows interpreta como negativo del nombre completo en ciertos estados de
   cache/timing; (b) race en el loop UDP secuencial del fake DNS con las queries
   A+AAAA paralelas de Windows; (c) malformed response para ciertos nombres.
   Test propuesto: sonda WebClient en guest por dead-drop + captura de las queries
   exactas (qtype) con logging ampliado en dns_server.
3. Opcional: implementar ciclo de tasking Pulsar via C2 WinDate32 (la simulacion
   bidireccional ya esta verificada y disponible). La VM savestate permite
   reanudarlo directamente.
4. ~~Opcional: analisis Sysmon profundo del endgame~~ COMPLETADO (2026-12-20):
   reports/analysis/F28-ENDGAME-SYSMON-LINEAGE-20261220.md — lineage de procesos
   exacto, validacion de las dos reglas Sigma nuevas (true positives), evidencia
   DNS del fallo selectivo, y leccion operativa: Get-WinEvent nativo exporta 530 MB
   de evtx en ~2 min vs >10 min sin terminar de python-evtx.

## Sesion 2026-12-20 (post-release): detecciones endgame + fix sanitizer

- Dos reglas Sigma nuevas committeadas y publicadas: wca_maxpy_hidden_staging.yml
  y wca_maxpy_payload_launch.yml, ambas validadas con true positives contra el
  Sysmon real del endgame. Total reglas sigma: 17.
- BUG SANITIZER corregido: "barrera" (palabra comun) se aprendia como password —
  ironicamente desde el propio doc de QA que describia el bug — y aparecia como
  <password-redacted> en todo el release v2.0.0 publicado. Fix: stopwords en
  build_public_release.py + correccion del doc QA. El snapshot regenerado restaura
  la legibilidad de ~10 documentos afectados. Leccion: el aprendizaje dinamico de
  secretos es fragil a autoreferencias en documentos QA/auditoria.
- Commit 47c7d90 pusheado a main PUBLICO. NOTA: main ahora diverge del tag v2.0.0
  (mejoras de deteccion + fix sanitizer). Decision pendiente del propietario:
  etiquetar v2.0.1 con estas correcciones o acumular para una v2.1 mayor.
