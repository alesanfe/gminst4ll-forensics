Ver docs/backlog/BACKLOG-PROXIMA-SESION-20261223.md para el backlog completo mapeado contra el backlog maestro.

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
  tests/test_evidence_chain.py tests/test_detections.py -q` (122 tests, último estado todo verde).
- VM `gminst4ll-analysis` aislada (sin NICs, guestcontrol único canal); acciones dinámicas
  pasan por gate+CSRF+confirmación+auditoría hash-chain.

## Frentes pendientes en orden de prioridad

1. **Dinámico día-0 de mims (MIMS-001..008)** — requiere sesión con VM: snapshot previo,
   ejecución controlada en guest, captura de red/procesos/registro, comparación pre/post,
   restauración. Es la única vía para capturar wallets del atacante (confirmado que no
   van hardcodeadas — se obtienen en runtime). El contenedor ya está inventariado:
   `mims.rar` contiene `mims.bin` (2.201.600 bytes, datos cifrados, cabeceras visibles).
2. **EVD restante**: solo sellado temporal EXTERNO (TSA) y firma del ledger — el sellado local verificable ya está hecho. Los
   **12/12 tipos de informe** están cubiertos en MD/JSON/**PDF** (`?fmt=pdf`,
   renderer propio con reportlab, sha256 del fuente en el pie).
3. **Fases restantes del roadmap**: DYN-001..020 (sesiones dinámicas con telemetría),
   INF/LOG, CMP (comparador — ya hay base en la comparativa Rust), UX.
4. **Decompilación más completa de bytecode Python 3.14** si aparece una herramienta
   segura; `xdis` ya resuelve marshal/control flow, pero no es decompilador fuente.

Resueltos en esta sesión: **reversing completo de x3imvjlb** (ver
`reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md`), **parseo RAR5 pasivo de
mims.rar** (`static_analysis.analyze_rar`, visible en `/old` y fichas de contenedores),
**detecciones Prysmax/CDP** (`prysmax_python_stealer.yar`, `prysmax_rust_stealer.yar`,
`prysmax_cdp_browser_relaunch.yml`), **batch-scan pasivo PyInstaller type-'s'** de las
9 entradas accesibles (`/old/pyi-batch`, informe `PYINSTALLER-BATCH-SCAN-20261222.md`) y
**perfilado marshal WCA/kamzat** con reconstrucción `xdis` de Python 3.14 más reglas YARA
(`WCA-MARSHAL-PROFILE-20261222.md`, `wca_python_loader.yar`) y **perfilado marshal de
Windows_Compatibility_Agent_Host.exe** como loader anti-forense/downloader Python 3.14
(`WCA-HOST-MARSHAL-PROFILE-20261222.md`) y **export STIX 2.1 + informes EVD** del
inventario IOC (`/ioc/export?fmt=stix`, `/informe/campana|ioc|timeline` en MD/JSON) y
**informes EVD ejecutivo/protocolo/comparativo/sesiones** data-driven (9/12 tipos cubiertos).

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
- Windows_Compatibility_Agent_Host.exe: marshal crudo Python 3.14 v5 (magic 3627), no
  binary/unknown. Es preparador/downloader anti-forense: relanza UAC oculto, mata procesos
  de etapas previas, vacía TEMP/TMP/Windows Temp/Prefetch, borra tareas MicrosoftEdge*,
  fija DNS 8.8.8.8 y descarga/ejecuta `Windows Compatibility Agent.exe` desde wlt56.
  YARA `WCA_Host_AntiForensics_Downloader` validada.
- Robustez: nunca consultar `co_code` ni usar `dis` nativo sobre code objects Python 3.14
  cargados por marshal host 3.13; puede producir violación de acceso. Usar xdis/objetos
  portables y tratar los objetos nativos como hostiles.
- Inventario IOC: 51 indicadores accionables tras filtrar ruido (URLs truncadas
  editorialmente, loopback/localhost de infra simulada, dominios sin TLD). Export STIX 2.1
  con ids deterministas uuid5, confianza numérica (hecho=85/indicio=50), provenance custom
  x_lab_* y wallets como observable custom x-crypto-wallet.
- Informes EVD data-driven: campaña (corpus+grafo+infra), IOC (por tipo/confianza) y
  timeline (adquisición+compilación PE no fiable+custodia), todos MD/JSON y auditados.
- Informes ejecutivo/protocolo/comparativo/sesiones: cifras verificadas con evidencia,
  matriz Pulsar 126 mensajes, familias por hash idéntico (kamzat/WCA) e inventario
  honesto de 23 directorios de evidencia dinámica (sysmon/pcap/frames/procesos).
- Grafo: 32 aristas, 0 evidencias rotas. Wallet 0x880Ef418… compartido WCA↔appy.exe.
- Integridad del corpus 52/52 verificada; custodia hash-chain operativa.

## Convenciones del repo

- Todo pasivo: nada se ejecuta fuera de la VM aislada; análisis en memoria para cuarentena.
- Sin emojis en código ni docs. Español en documentación. Commits con formato Devin.
- No modificar Defender ni exclusiones; no commitear `derived/` (git-ignored).


## Conexión VM (incremento DYN 2026-12-23)

- VM `gminst4ll-analysis` restaurada a `clean-tooled` el 2026-12-23 (sesiones guestcontrol
  agotadas por f23; pre-reset auditado). Canal verificado en vivo.
- `vm_sessions.py` gestiona el ciclo de vida: `python scripts/dynamic/vm_sessions.py list|status|create|stage|collect|finalize`.
- Panel `/dyn/sesiones` en la consola. Staging verifica hash in-guest; gate fresco obligatorio.
- PENDIENTE: ejecución de malware sigue reservada a sesión explícita (mims día-0);
  restauración post-sesión automatizada (ahora manual vía VBoxManage); replay/comparación.
