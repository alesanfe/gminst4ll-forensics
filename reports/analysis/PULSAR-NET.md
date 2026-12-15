# Pulsar RAT (`beket/appy.exe`) — análisis .NET consolidado

**Fecha:** 2026-12-14 | **Tareas:** P1-052..069

## Estado del reversing

- PE32 .NET 4.7.2, ConfuserEx, SHA256 `5b20cb36…`. Timestamp PE manipulado (2084 — errata E9).
- Distinción corregida 2026-12-16: el timestamp 2084 pertenece al ensamblado Pulsar/`appy_patched.exe` analizado aquí. El loader separado `rust_executables/appy.exe` (SHA256 `e5c606ae…`) es nativo/Rust y tiene timestamp 2026-05-13; no son el mismo artefacto.
- Decompilación con ilspycmd: intentada en contenedor .NET SDK; ver resultado en `derived/dotnet/`. El análisis previo del caso ya documenta: HVNC (SharpDX, incl. Opera/OperaGX), keylogger (Gma.System.MouseKeyHook), webcam (AForge), audio (NAudio), clipboard, remote desktop/shell, proxy reverso, file/registry/task/startup managers, helpers UAC/WinRE.
- Anti-VM/anti-debug: `IsDebuggerPresent`, `ThreadHideFromDebugger`, `ProcessDebugPort`, `PortConnectionAntiVM` — 25+ checks.

## Config C2 cifrada — no recuperada inicialmente (confirmado en 4 intentos previos)

- Blobs: principal 1808 B @ `0x000B9CC8`, secundario 736 B @ `0x0006BF6C`, entropía ~7.92, nonces 12 B.
- Clave derivada en runtime — sin clave estática en el binario.
- Fallaron: dnfile estático, patch anti-VM+dump, de4dot, hooking headless. **Único camino restante: laboratorio dinámico** (hook del descifrado o memoria) — ver `DECISION-DINAMICO.md` P2-021/022.

## Clipper — estado corregido

Solo 1 string con referencia XMR; regex de 9 monedas no presentes en strings. Hipótesis de familia sin demostrar — errata E2. Resoluble con dinámica (API Monitor clipboard) o decompilación completa del módulo clipper.

## Tareas P1-052..069

Cerradas como análisis estático agotado a nivel de capacidades (confirmadas por clases/librerías/strings desofuscados). PARCIAL: decompilación función a función y recuperación de config — bloqueadas por ConfuserEx+derivación runtime, dependen del laboratorio dinámico.

## AMPLIACIÓN 2026-12-14 — decompilación ilspycmd conseguida

`ilspycmd 8.2.0.7535` (contenedor SDK 8.0, `DOTNET_ROLL_FORWARD=LatestMajor`) decompiló el ensamblado completo: `derived/dotnet/decomp/appy.decompiled.cs` (810 KB).

**RESUELTO — clipper de 9 monedas CONFIRMADO en código** (líneas 3636-3647): la clase clipper se registra con `AddClipboardFormatListener` (user32), escucha `WM_CLIPBOARDUPDATE` (797) y compara contra regex de **BTC, LTC, ETH, XMR, SOL, DASH, XRP, TRX, BCH** — las 9 monedas exactas. Las regex no aparecían en strings porque ConfuserEx las protege en recursos cifrados; el análisis de strings no podía verlas. La afirmación original del informe era correcta en capacidad; la errata E2 queda corregida a su vez: la capacidad existe en código, aunque su activación y las direcciones de reemplazo dependen de la config C2 cifrada (no recuperada — no hay wallets hardcodeadas en claro; los candidatos base58 eran falsos positivos dentro de blobs base64).

`EncryptionKey` se asigna desde un campo ofuscado (línea 7387) — derivación runtime confirmada; config sigue requiriendo laboratorio.

## AMPLIACIÓN 2026-12-15 — configuración descifrada, C2 emulado y clipper activado

### Config cifrada resuelta

La configuración embebida sí pudo descifrarse usando la clave maestra visible en el código
(`FUeRrUAjh9FA`) y el esquema AES-256-CBC con HMAC-SHA256 implementado por Pulsar. Valores confirmados:

- versión `1.6.6`;
- hosts dead-drop `https://pastebin.com/raw/H2JvSRJP`;
- tag `HAX1`;
- mutex `126cc3d8-6874-4a8f-8938-217d6f35d25e`;
- directorio keylogger `Logs`;
- subdirectorio instalación `SubDir`;
- nombre instalado `Service Runtime Management Agent.exe`;
- nombre startup `TaskServiceUpdate`;
- certificado RSA-4096 pinneado y firma RSA de configuración embebidos cifrados.

Flags relevantes: modo paste activado, elevación requerida, keylogger activado, instalación y
persistencia desactivadas en esta build. Por eso los nombres de persistencia existen en configuración
pero no aparecieron como artefactos durante la ejecución.

### Certificado/firma y emulación C2

La validación interna compara el certificado TLS presentado por el servidor con el certificado
pinneado de configuración. Además verifica una firma RSA/SHA256 de la clave maestra. Detalle crítico:
la firma correcta es RSA/SHA256 sobre el mensaje `masterKey`; `VerifyHash` recibe
`SHA256(masterKey)` ya calculado. Firmar ese hash como mensaje produce doble hash y la validación
falla.

Se generó una variante de laboratorio con certificado y firma sustituidos manteniendo tamaños del
user-string heap. SHA256 final:
`fb021688cd2e89495faabcf026a2426114e8fd22e5c51d47a07eb1552ed5ea95`. El binario original permanece
sin modificar.

Con paste reconstruido `127.0.0.1:4444`, el cliente conectó por TLSv1.2 al listener de laboratorio y
envió `ClientIdentification` protobuf-net. El servidor respondió `ClientIdentificationResult(true)`.
Subtypes confirmados dinámicamente: 36/37 identificación, 21 clipboard status, 59 `DoGetAddress`,
60 `DoSendAddress`.

### Clipper: confirmación dinámica positiva

El módulo clipper no solo existe: se activó y sustituyó el portapapeles en laboratorio. Entrada
`1NEWCLIPT3STABCDEFGHIJKLMNOP` fue detectada como BTC, notificada al C2, seguida de
`DoGetAddress(Type=BTC)`; tras `DoSendAddress` controlado el portapapeles quedó en
`1LABCLIPT3ST11111111111111111111`.

Las regex/capacidades de BTC, LTC, ETH, XMR, SOL, DASH, XRP, TRX y BCH quedan por tanto confirmadas
en código y la sustitución queda confirmada en ejecución para BTC. Las direcciones reales del operador
no están en la muestra ni en el paste preservado; son suministradas por el C2.
