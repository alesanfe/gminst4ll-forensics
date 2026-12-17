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

1. Analizar en profundidad `f27-safemode-recapture.rawmem`:
   - memoria de `cmd.exe`/`timeout.exe` de `babuchen`;
   - handles, environment blocks, comandos restantes;
   - restos de `wscript`, `powershell`, UnRAR;
   - comparación con el core F26 (wait_loop sin extracción).
2. Ampliar infra fake para GitHub/raw.githubusercontent si se quiere capturar el segundo stage.
3. Decidir si se borra `f27-safemode.core` mistimed (~8,7 GB). No borrar sin confirmación explícita.

## 3. Commit consolidado F22–F27 (pendiente deliberado)

Nada commiteado del trabajo dinámico: informes F22-F27, e3dbg/, vboxcore2raw.py,
extract_disk_evidence.py, analyze_sysmon_timeline.py, inspect_windows_hives.py,
harness F27, publicación v2, release/. Hacer como paso propio cuidadoso:
revisar `git status`, separar artefactos grandes (`derived/` ignorable), mensajes por fase.
Incluir en docs permanentes las lecciones operativas nuevas.

## 4. Mejoras de tooling derivadas de F26/F27 (alto valor)

- Promover `gc.py` genérico a `scripts/dynamic/` (guestcontrol sin MSYS mangling;
  rutas absolutas, EncodedCommand, importlib).
- Promover/generalizar `f27_capture_only.py`:
  - detección de Safe Mode por píxeles;
  - revalidación pre-pausa;
  - `controlvm pause` antes de `dumpvmcore`;
  - integración opcional de freeze post-extract.
- Generalizar `extract_disk_evidence.py` con manifiesto de hashes incorporado.
- Harness limpio que inserte el freeze de `babuchen` después de extracción (o repaquete RAR)
  antes del primer reboot, evitando reactivación manual sobre estado contaminado.

## 5. P3-017 — revisión humana independiente (PARCIAL)

Revisión independiente del snapshot público `release/public/gminst4ll-public-v2/`
antes del release formal. Checker automático ya pasó (0 hallazgos).

## 6. P3-018 — release formal v2 (PARCIAL, depende de P3-017)

Tag + push + notas cuando la revisión humana cierre.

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
- MSYS bash convierte `/c` en `C:\` — nunca invocar VBoxManage guestcontrol desde bash.
- infra.zip debe incluir `support/UnRAR.exe` + SystemSP original; prep con aserción GO/NO-GO.
- Apagado ACPI post-captura preserva disco íntegro para extracción offline pytsk3.

## Estado del laboratorio ahora

- VM `gminst4ll-analysis` quedó **pausada** en Safe Mode instrumental tras la captura; `babuchen` está congelado por `timeout /t 3600` en la ventana capturada. La VM sigue sin NICs.
- Evidencia F27 en `derived/lab/dyn/f27-systemsp/` incluye dos cores grandes; vigilar espacio.
- Evidencia F26 completa en `derived/lab/dyn/f26-systemsp/recovery/` (~78 GB).
