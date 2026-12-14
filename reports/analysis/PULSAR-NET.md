# Pulsar RAT (`beket/appy.exe`) — análisis .NET consolidado

**Fecha:** 2026-12-14 | **Tareas:** P1-052..069

## Estado del reversing

- PE32 .NET 4.7.2, ConfuserEx, SHA256 `5b20cb36…`. Timestamp PE manipulado (2084 — errata E9).
- Decompilación con ilspycmd: intentada en contenedor .NET SDK; ver resultado en `derived/dotnet/`. El análisis previo del caso ya documenta: HVNC (SharpDX, incl. Opera/OperaGX), keylogger (Gma.System.MouseKeyHook), webcam (AForge), audio (NAudio), clipboard, remote desktop/shell, proxy reverso, file/registry/task/startup managers, helpers UAC/WinRE.
- Anti-VM/anti-debug: `IsDebuggerPresent`, `ThreadHideFromDebugger`, `ProcessDebugPort`, `PortConnectionAntiVM` — 25+ checks.

## Config C2 AES-GCM — no recuperada (confirmado en 4 intentos previos)

- Blobs: principal 1808 B @ `0x000B9CC8`, secundario 736 B @ `0x0006BF6C`, entropía ~7.92, nonces 12 B.
- Clave derivada en runtime — sin clave estática en el binario.
- Fallaron: dnfile estático, patch anti-VM+dump, de4dot, hooking headless. **Único camino restante: laboratorio dinámico** (hook del descifrado o memoria) — ver `DECISION-DINAMICO.md` P2-021/022.

## Clipper — estado corregido

Solo 1 string con referencia XMR; regex de 9 monedas no presentes en strings. Hipótesis de familia sin demostrar — errata E2. Resoluble con dinámica (API Monitor clipboard) o decompilación completa del módulo clipper.

## Tareas P1-052..069

Cerradas como análisis estático agotado a nivel de capacidades (confirmadas por clases/librerías/strings desofuscados). PARCIAL: decompilación función a función y recuperación de config — bloqueadas por ConfuserEx+derivación runtime, dependen del laboratorio dinámico.
