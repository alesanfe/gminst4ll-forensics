# Handoff — próxima sesión gminst4ll-forensics (2026-12-22)

## Cómo retomar

Dile al agente: **"continúa el proyecto gminst4ll-forensics según docs/NEXT-SESSION-HANDOFF.md"**.
El estado detallado por incremento está en `docs/BACKLOG-LABCONSOLE.md` (secciones
"Estado — 2026-12-22"). El estado previo estaba commiteado/pusheado; comprobar
`git status` porque los incrementos de esta sesión pueden existir como commits locales
aún no pusheados. Consola:
`python scripts/dynamic/lab_console.py --port 8777` (puede quedar una instancia activa).

## Contexto mínimo imprescindible

- Laboratorio de análisis forense pasivo del ecosistema wlt56/boycots563; 52 artefactos
  registrados, cuarentena XOR en `derived/recovered/*.xbin` (regenerable con
  `python scripts/dynamic/old_workspace.py --recover`; Defender bloquea binarios en claro
  — NO añadir exclusiones, el modelo cuarentena-en-memoria es la solución).
- Suites: `python -m pytest tests/test_lab_isolation.py tests/test_lab_console_gate.py
  tests/test_lab_workspace.py tests/test_pulsar_catalog.py tests/test_windate_analysis.py
  tests/test_static_analysis.py tests/test_old_workspace.py tests/test_campaign_graph.py
  tests/test_evidence_chain.py tests/test_detections.py -q` (~81 tests, último estado todo verde).
- VM `gminst4ll-analysis` aislada (sin NICs, guestcontrol único canal); acciones dinámicas
  pasan por gate+CSRF+confirmación+auditoría hash-chain.

## Frentes pendientes en orden de prioridad

1. **Dinámico día-0 de mims (MIMS-001..008)** — requiere sesión con VM: snapshot previo,
   ejecución controlada en guest, captura de red/procesos/registro, comparación pre/post,
   restauración. Es la única vía para capturar wallets del atacante (confirmado que no
   van hardcodeadas — se obtienen en runtime). El contenedor ya está inventariado:
   `mims.rar` contiene `mims.bin` (2.201.600 bytes, datos cifrados, cabeceras visibles).
2. **Caracterización pasiva de Windows_Compatibility_Agent_Host.exe** — su type-'s'
   `max` quedó como `binary/unknown` (12.400 bytes) en el batch-scan; no es el marshal
   Python 3.14 ya resuelto de Windows Compatibility Agent. Requiere identificar formato/
   capa adicional sin ejecutar. También queda pendiente decompilación más completa de
   bytecode 3.14 si aparece una herramienta segura.
3. **EVD restante**: 10 tipos de informe pendientes (familia/campaña, IOC, timeline,
   ejecutivo…), export PDF, sellado del ledger. **IOC restante**: export STIX 2.1.
4. **Fases restantes del roadmap**: DYN-001..020 (sesiones dinámicas con telemetría),
   INF/LOG, CMP (comparador — ya hay base en la comparativa Rust), UX.

Resueltos en esta sesión: **reversing completo de x3imvjlb** (ver
`reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md`), **parseo RAR5 pasivo de
mims.rar** (`static_analysis.analyze_rar`, visible en `/old` y fichas de contenedores),
**detecciones Prysmax/CDP** (`prysmax_python_stealer.yar`, `prysmax_rust_stealer.yar`,
`prysmax_cdp_browser_relaunch.yml`), **batch-scan pasivo PyInstaller type-'s'** de las
9 entradas accesibles (`/old/pyi-batch`, informe `PYINSTALLER-BATCH-SCAN-20261222.md`) y
**perfilado marshal WCA/kamzat** con reconstrucción `xdis` de Python 3.14 más reglas YARA
(`WCA-MARSHAL-PROFILE-20261222.md`, `wca_python_loader.yar`).

## Hallazgos clave de esta sesión (para no re-descubrir)

- UBSER (zzzz.exe): persistencia schtasks, descarga Photos_2024.exe de wlt56, exfiltra a
  webhook Discord, propagación USB.
- x3imvjlb: Prysmax Python stealer completo recuperado pasivamente (4 transforms; XOR 94;
  chat_id Telegram 6820575341; cadena CDP también presente); PyCryptodome completo en PYZ.
- os6a5v5a.exe: otra variante Prysmax Python fuente (hash final `8efd2672...`), mismo bot/chat
  que x3imvjlb. maxi.exe: variante Prysmax marshal compilada (`a9be2a33...`), robo gaming,
  bot_id `7675556882` y mismo chat_id; tokens siempre redactados.
- kamzat.exe y Windows_Compatibility_Agent.exe comparten exactamente el mismo payload
  type-'s' `max` de 6.216 bytes (`b6be41fc...`): flag `patchupdate411.flag`, Dropbox
  `start.zip`/`zoro`, ejecución de Process Guard Observer y descarga de `appy.exe`.
- Windows Compatibility Agent.exe Python 3.14: variante WCA mucho más capaz ya reconstruida
  pasivamente con `xdis` — elevación UAC, exclusiones Defender wildrig/VLC/SystemHostSvc,
  powercfg anti-sleep, `lulilo.rar`/`roro`, selección GPU, appy.exe y persistencia
  `WinCompUpdateTask`; YARA `wca_python_loader.yar` validada.
- zachar.exe y maximusz.exe: **mismo stealer Rust, dos builds** (92,7% strings compartidos);
  roban tokens Discord, sesiones Instagram/Reddit/TikTok, credenciales Chromium (Local
  State, Brave/Opera/Yandex/Edge), clipboard; cadena CDP taskkill+remote-debugging-port;
  geolocalización ipify/ipwhois; persistencia delegada en la cadena, no en el stealer.
- Grafo: 31 aristas, 0 evidencias rotas. Wallet 0x880Ef418… compartido WCA↔appy.exe.
- Integridad del corpus 52/52 verificada; custodia hash-chain operativa.

## Convenciones del repo

- Todo pasivo: nada se ejecuta fuera de la VM aislada; análisis en memoria para cuarentena.
- Sin emojis en código ni docs. Español en documentación. Commits con formato Devin.
- No modificar Defender ni exclusiones; no commitear `derived/` (git-ignored).
