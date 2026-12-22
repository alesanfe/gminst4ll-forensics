# Handoff — próxima sesión gminst4ll-forensics (2026-12-22)

## Cómo retomar

Dile al agente: **"continúa el proyecto gminst4ll-forensics según docs/NEXT-SESSION-HANDOFF.md"**.
El estado detallado por incremento está en `docs/BACKLOG-LABCONSOLE.md` (secciones
"Estado — 2026-12-22"). El estado previo estaba commiteado/pusheado; comprobar
`git status` porque la resolución de x3imvjlb puede existir como commit local aún no
pusheado. Consola:
`python scripts/dynamic/lab_console.py --port 8777` (puede quedar una instancia activa).

## Contexto mínimo imprescindible

- Laboratorio de análisis forense pasivo del ecosistema wlt56/boycots563; 52 artefactos
  registrados, cuarentena XOR en `derived/recovered/*.xbin` (regenerable con
  `python scripts/dynamic/old_workspace.py --recover`; Defender bloquea binarios en claro
  — NO añadir exclusiones, el modelo cuarentena-en-memoria es la solución).
- Suites: `python -m pytest tests/test_lab_isolation.py tests/test_lab_console_gate.py
  tests/test_lab_workspace.py tests/test_pulsar_catalog.py tests/test_windate_analysis.py
  tests/test_static_analysis.py tests/test_old_workspace.py tests/test_campaign_graph.py
  tests/test_evidence_chain.py -q` (~66 tests, último estado todo verde).
- VM `gminst4ll-analysis` aislada (sin NICs, guestcontrol único canal); acciones dinámicas
  pasan por gate+CSRF+confirmación+auditoría hash-chain.

## Frentes pendientes en orden de prioridad

1. **Parseo RAR de mims.rar** — verificar si `rarfile` está instalado (`pip show rarfile`);
   si no, parseo manual de headers RAR5 para listado (solo lectura). mims.exe (2,2 MB,
   PE x86, profundamente empaquetado, 0 strings) es el artefacto prioritario sin cubrir.
2. **Dinámico día-0 de mims (MIMS-001..008)** — requiere sesión con VM: snapshot previo,
   ejecución controlada en guest, captura de red/procesos/registro, comparación pre/post,
   restauración. Es la única vía para capturar wallets del atacante (confirmado que no
   van hardcodeadas — se obtienen en runtime).
3. **YARA/Sigma desde hallazgos nuevos** (alto valor/esfuerzo): regla para la cadena CDP
   (`taskkill` + `--remote-debugging-port=` + `localhost/json` + `Network.getAllCookies`),
   Sigma para navegadores relanzados con debugging por proceso no padre, YARA para el
   stealer Rust (`src/modules/credentials/` + strings español "Wallets Found: "/Local State)
   y regla específica para el Prysmax Python recuperado de x3imvjlb.
4. **Aplicar `unwrap_python_loader` a los type-'s' restantes** y batch-scan de módulos
   no-stdlib del PYZ de x3imvjlb (605 módulos — revisar si alguno es propio además del stub).
5. **EVD restante**: 10 tipos de informe pendientes (familia/campaña, IOC, timeline,
   ejecutivo…), export PDF, sellado del ledger. **IOC restante**: export STIX 2.1.
6. **Fases restantes del roadmap**: DYN-001..020 (sesiones dinámicas con telemetría),
   INF/LOG, CMP (comparador — ya hay base en la comparativa Rust), UX.

Resuelto en esta sesión: **reversing completo de x3imvjlb**. La cadena ya no es
"3 capas pendientes" sino cuatro transformaciones invertidas pasivamente; ver
`reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md`.

## Hallazgos clave de esta sesión (para no re-descubrir)

- UBSER (zzzz.exe): persistencia schtasks, descarga Photos_2024.exe de wlt56, exfiltra a
  webhook Discord, propagación USB.
- x3imvjlb: Prysmax Python stealer completo recuperado pasivamente (4 transforms; XOR 94;
  chat_id Telegram 6820575341; cadena CDP también presente); PyCryptodome completo en PYZ.
- zachar.exe y maximusz.exe: **mismo stealer Rust, dos builds** (92,7% strings compartidos);
  roban tokens Discord, sesiones Instagram/Reddit/TikTok, credenciales Chromium (Local
  State, Brave/Opera/Yandex/Edge), clipboard; cadena CDP taskkill+remote-debugging-port;
  geolocalización ipify/ipwhois; persistencia delegada en la cadena, no en el stealer.
- Grafo: 22 aristas, 0 evidencias rotas. Wallet 0x880Ef418… compartido WCA↔appy.exe.
- Integridad del corpus 52/52 verificada; custodia hash-chain operativa.

## Convenciones del repo

- Todo pasivo: nada se ejecuta fuera de la VM aislada; análisis en memoria para cuarentena.
- Sin emojis en código ni docs. Español en documentación. Commits con formato Devin.
- No modificar Defender ni exclusiones; no commitear `derived/` (git-ignored).
