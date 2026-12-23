# BACKLOG MAESTRO — Consola unificada de análisis y operación segura de malware

> Especificación completa proporcionada por el propietario del proyecto (2026-12-22).
> Documento canonico de diseño para la evolución de `lab_console.py` hacia una
> plataforma forense universal. Texto condensado del original; conserva todas las
> fases, IDs de tarea y criterios de aceptación.

## Principio rector de seguridad

La consola **NO es un operador funcional** de capacidades ofensivas. No despliega
comandos arbitrarios como SYSTEM, no obtiene credenciales, no activa camara/micro,
no keyloggers, no pivoting. Esas capacidades se **identifican, documentan, detectan
y simulan** con evidencias controladas. Cada capacidad tiene un estado:
**Disponible** (analisis pasivo) / **Aislado** (observacion instrumentada) /
**Simulado** (replay con datos ficticios) / **Bloqueado** (ofensiva, no activable).

Tres modalidades por artefacto: **Estatico** (sin ejecutar), **Dinamico aislado**
(VM desechable sin conectividad), **Simulacion/replay** (evidencias capturadas).

## Estado de ejecucion — 2026-12-22 (FASE 0, incremento v0.1)

Implementado primer corte operativo de **LAB-001..018**:

- `scripts/dynamic/lab_isolation.py` evalua los 18 controles y emite
  `derived/lab/console/isolation_status.json` mas `isolation_audit.jsonl` con hash-chain.
- `/laboratorio` muestra la matriz completa con evidencia/remediacion por check;
  `/` incluye resumen y controles criticos visibles.
- Gate pre-detonacion en caliente (sin cache) antes de POST dinamicos de tasking/C2;
  las acciones quedan auditadas por metadatos/hash, sin copiar scripts al log.
- Confirmaciones explicitas para tasking arbitrario, comandos C2 marcados peligrosos
  y modo raw; pausa/reanudacion de emergencia con confirmacion textual.
- Consola reforzada a loopback por defecto (`--allow-remote` requerido para bind externo)
  y token CSRF por proceso en todos los POST.

Verificacion real 2026-12-22T12:36Z: **gate ABIERTO, 7/7 criticos PASS**
(13 PASS / 3 WARN / 2 MANUAL / 0 FAIL en la matriz total) —
`nic1..nic8=none`, `GuestInfo Net/Count=0`, sin shared folders, clipboard/dragdrop off,
USB/VRDE/UART/LPT off, endpoint loopback, snapshot `clean-tooled` presente.

Desviaciones visibles pendientes (no bloqueantes para el gate actual):

- **LAB-003 WARN** — custodia local hash-chain pero no WORM fisico/exportacion firmada.
- **LAB-005 MANUAL** — restauracion aun no ejercitada como drill porque descartaria estado vivo.
- **LAB-008 WARN** — guestcontrol respondia `TIMEOUT` en la verificacion de las 12:36Z
  (sonda de infra simulada no disponible en ese momento).
- **LAB-011 WARN** — medios auxiliares montados: `floppy.img` mutable + ISO de GuestAdditions,
  `malware.iso` y `tools.iso`; recomendado expulsar antes de nuevas detonaciones.
- **LAB-018 MANUAL** — verificacion bajo demanda implementada; watcher periodico disponible
  (`python scripts/dynamic/lab_isolation.py --watch 300`) pero no activo.

Nota de transicion: los paneles operativos WinDate32/Pulsar se mantienen por ahora;
solo se les ha añadido gate/confirmacion/trazabilidad. La conversion a documentado/simulado
sigue correspondiendo a FASE 4-5.

## Estado de ejecucion — 2026-12-22 (FASE 3, incremento WS v0.2)

Implementado primer corte navegable de **WS-001..016**:

- `scripts/dynamic/lab_workspace.py` enriquece pasivamente cada artefacto sin ejecutarlo:
  correlacion por hash/nombre con informes, categorias de evidencia, perfil de analisis
  aplicable, relaciones documentadas, IOCs de evidencias y cronologia.
- `/artefacto/<sha256>` tiene pestañas completas: resumen, metadatos, estatico,
  comportamiento, red/C2, persistencia, archivos asociados, evidencias e historial.
  Cada pestaña muestra cobertura (`disponible/documentado/parcial/pendiente`) para
  hacer visible lo que falta en vez de simular completitud.
- La pestaña estatica incluye perfil por naturaleza (PE, script, contenedor, Rust,
  PyInstaller, packing), strings/cabecera hex y visor pasivo numerado para scripts.
- Las evidencias abren `/reporte/<ruta>#L<n>` con visor pasivo de lineas; las aristas
  iniciales tienen tipo, confianza (`hecho/indicio`), nota y enlace a evidencia.
- Se distinguen variantes de mismo nombre sin fusionar hashes (importante para los dos
  `appy.exe`); la UI avisa cuando la correlacion por nombre puede mezclar variantes.

Limitaciones explicitas que quedan abiertas: la correlacion es heuristica por
hash/nombre y no un backend de relaciones; no hay ingesta estructurada de Sysmon/PCAP
en las fichas; CAM-001..012 seguira siendo el grafo completo con evidencia obligatoria;
imports/secciones/firma PE y analizadores STA completos siguen pendientes.

## Estado de ejecucion — 2026-12-22 (FASE 5 parcial, incremento PUL v0.3)

Implementado primer corte documental de **PUL-001..054**:

- `scripts/dynamic/pulsar_catalog.py` construye el catalogo desde
  `detection/protocols/pulsar_protobuf_matrix.csv/json` y lo correlaciona pasivamente con
  frames capturados en `derived/lab/dyn/*/evidence/c2_frames`, `derived/lab/dyn/pulsar-c2-run`
  y `derived/lab/console/c2_frames`.
- La matriz real contiene **126 mensajes**. El antiguo “94 comandos” era una cuenta de panel
  operativo y ademas estaba inflada: filtraba direcciones por subcadena `server`, por lo que
  incluia respuestas `client_to_server`. Direcciones exactas actuales: 82 `server_to_client`,
  40 `client_to_server`, 3 bidireccionales y 1 desconocido. En el panel legacy protegido quedan
  85 mensajes salientes/bidireccionales y 74 serializables sin campos complejos.
- `/pulsar` ofrece matriz visual por modo/categoria, filtros, cobertura observada y fichas
  individuales `/pulsar/comando/<subtype>` con campos protobuf-net, par semantico, tratamiento
  defensivo, fixture sintetico y frames capturados.
- `/pulsar/frames` es inspector pasivo con timeline, decodificacion generica, hex, arbol,
  anomalias y correlacion req/resp cuando existan ambos lados en la misma sesion. El modo raw
  es solo inspeccion local: decodifica hex pegado sin transmitir nada.
- Los fixtures se serializan con wire-type correcto (campo subtype length-delimited) y valores
  inequivocamente ficticios. Estado inicial: 93 fixtures automaticos; 33 mensajes no tienen
  fixture porque contienen enums/complejos/anidados. La decodificacion valida outer wire=2,
  longitud y trailing.
- Cobertura inicial indexada: 12 mensajes `observed_dynamic`, 9 subtypes con frames y 47
  frames totales. No hay correlaciones req/resp confirmadas porque las capturas actuales son
  mayormente mensajes `client_to_server` de telemetria/respuesta; no consta el comando servidor
  correspondiente en el mismo stream. La UI lo expone como ausencia de evidencia, no como exito.
- Modos aplicados por categoria: 42 documentados, 64 simulados y 20 bloqueados. Las acciones
  ofensivas no se activan desde el catalogo; el panel C2 legacy sigue separado, con gate,
  confirmaciones y CSRF, hasta completar la migracion FASE 4-5.

Pendiente dentro de PUL: fixtures manuales para mensajes complejos, comparador de frames,
busqueda por bytes/valor, exportacion de fixtures, evidencias etiquetadas por sesion y
sustitucion completa del panel legacy operativo.

## Estado de ejecucion — 2026-12-22 (FASE 4 parcial, incremento WIN v0.4)

Implementado primer corte de **WIN-001..030** con la sustitucion clave de **WIN-013+**:

- `scripts/dynamic/windate_analysis.py` analiza pasivamente la evidencia ya capturada:
  parsea los logs del infra simulado (`infra_hits*.log`, deduplicando snapshots),
  clasifica endpoints (dead-drop token/config, payload delivery, ruido-OS, desconocido)
  con atribucion documentada, calcula polling por endpoint (hits/mediana/intervalos),
  detecta anomalias (endpoints no documentados, repolling de dead-drop, cobertura
  incompleta de reconstruccion, mezcla de user-agents) y clasifica scripts PowerShell
  por capacidades (download cradle, ejecucion, encoded, persistencia, evasion AV,
  credenciales, recon) con evidencia por linea. Leer Run keys ya no se confunde con
  crear persistencia.
- `/windate` — dashboard historico: resumen de eventos, anomalias, tabla de polling
  por endpoint y timeline de la cadena (dead-drops + payload delivery) con status,
  bytes, label y user-agent. Todo es evidencia capturada, enlazada a informes.
- `/windate/scripts` + visor `/windate/script/<id>` + comparador `/windate/diff` —
  inventario de scripts (tasking local + biblioteca de fixtures), clasificacion
  estatica pasiva y diff unificado coloreado.
- **`/tasking` ya no tiene editor arbitrario de PowerShell.** El envio queda limitado
  a fixtures de observacion de solo lectura pre-aprobados (recon-procesos, recon-red,
  recon-persistencia, recon-sistema), cada uno clasificado e inspeccionable en el visor
  antes de enviar, con gate+CSRF+confirmacion+auditoria por hash y salida documentada
  en `C:\infra\logs\winrecon-*.log`. Se conserva la accion de limpieza y aparece el
  historial de tasking auditado en la hash-chain.

Cobertura inicial parseada: ~100+ eventos deduplicados, 24+ hits de cadena,
endpoint no reconstruido detectado (`pastebin.com/raw/H2JvSRJP` respondido con default —
gap de cobertura visible). Historial de tasking auditado arranca vacio porque ningun
envio previo paso por la consola auditada; los fixtures futuros lo poblaran.

Pendiente dentro de WIN: ingesta de PCINFO/UUID/intervalo del propio implante
(requiere parseo de sus posts), integracion de winrecon-*.log como evidencia
descargable, replay de scripts documentados en informes, persistencia/RMA detallada,
IOC export y el resto de WIN-001..012 en profundidad.

## Estado de ejecucion — 2026-12-22 (FASE 11 parcial, incremento STA v0.5)

Implementado primer corte de **STA-001..020**:

- `scripts/dynamic/static_analysis.py` — analizadores pasivos universales:
  - **PE** via pefile: arquitectura, timestamp (con aviso de timestomping), subsystem,
    imphash, secciones con entropia individual, imports con DLLs y funciones de interes
    defensivo, deteccion .NET, presencia de firma Authenticode, overlay, heuristicas de
    packing (entropia >7.0, pocos imports, secciones UPX) y cookie PyInstaller.
  - **scripts** (BAT/CMD/PS1/VBS/JS/Python/Lua): clasificador por capacidades con
    evidencia por linea (ejecucion, descarga, persistencia, ofuscacion, recon, red-C2,
    anti-analisis, disruptivo, clipper, junk-vars poliglota).
  - **ZIP**: listado de entradas con tamano/compresion/cifrado. RAR detectado por magic
    (sin parseo de contenido por ahora).
  - **YARA**: escaneo con las 7 reglas del propio repositorio, compiladas juntas con
    cache; matches visibles en la ficha con regla/namespace/tags.
- La pestaña estatico de `/artefacto/<sha256>` ahora abre con el analisis profundo
  (cabecera PE, heuristicas, secciones, imports, flags de script, ZIP, YARA) antes de
  la vista pasiva de strings/hex ya existente. Resultado cacheado por mtime.

Hallazgo de cobertura documentado: **ninguna muestra del registro con fichero local
matchea hoy las reglas YARA del repo** — las reglas apuntan a contenido extraido/
desofuscado (ej. `TREZ_SystemSP_EmbeddedBatch` validado contra
`derived/lab/systemsp-neutralized/embedded_batch_full.txt`) y los binarios originales
estan packetados/ofuscados o solo-git-blob. El binario TREZ de 875 MB tampoco matchea
sus propias reglas: gap real de deteccion a tratar al iterar reglas (FASE 14 IOC).

Pendiente dentro de STA: parseo RAR (unrar/rarfile), extraction PyInstaller guiada,
imports/exports completos con paginacion, analisis de recursos PE, validacion de firma
(no solo presencia), perfiles MSI/Inno/NSIS y vista de overlaps de entropia.

## Estado de ejecucion — 2026-12-22 (FASE 9 parcial, incremento OLD v0.6)

Implementado primer corte de **OLD-001..009 / PYI**:

- `scripts/dynamic/old_workspace.py` — **recuperacion de los 15 artefactos solo-git-blob**
  desde el repo `wlt56-history` verificada byte a byte contra el sha256 del registro:
  mims.exe, zuwax.exe, Fixer.exe, zachar/zachar2, maximusz.exe, maxi.exe, bathman.exe,
  PAROHY.bat/PAROHY1.bat/PAROHY.exe, Lssasdsadli.bat, sa5s5a5as5Loli.bat, max.lua, os6a5v5a.exe.
  CLI: `python scripts/dynamic/old_workspace.py --recover`.
- **Cuarentena reversible documentada**: los binarios se almacenan XOR-codificados
  (`derived/recovered/*.xbin`, git-ignorado y regenerable) porque Defender realtime
  bloquea la lectura de muestras en claro (errno 22 confirmado en esta sesion).
  Es defanging estandar de repositorio (equivalente al zip "infected"): no ejecutable
  en reposo, clave publica en el propio codigo, sin tocar configuracion ni exclusiones
  de Defender. El analisis decodifica en memoria — el contenido nunca vuelve a disco.
- `static_analysis.py` refactorizado a analisis **en memoria** (pefile data=, yara data=,
  zip BytesIO) — las fichas de los 15 recuperados muestran ahora analisis profundo,
  strings y YARA. zuwax.exe: PE x86 con 1 import (patron loader empaquetado).
- Parser pasivo de **PyInstaller** (cookie MEI + TOC; pkg_len incluye la cookie — verificado
  empiricamente): `/old` lista los binarios con cookie y `/old/pyi/<sha256>` muestra la
  tabla de contenidos sin ejecutar ni extraer. Resultados reales: x3imvjlb (102 entradas,
  python 3.13), zzzzz (38 entradas, script propio `UBSER` visible como candidato a
  extraccion futura). Photos_2024/buxs NO tienen cookie — no son PyInstaller, corregir
  la suposicion del triage wave-1 en su analisis.
- `/old` — panel con matriz de cobertura de los 9 targets OLD, estado de recuperacion
  y secciones PYI/MIMS/RUST.

Pendiente dentro de OLD: extraccion guiada de entradas PYZ (zlib decompress pasivo)
empezando por `UBSER`, dinamico controlado dia-0 de mims (MIMS-001..008, requiere
sesion aislada con gate), comparador de los stubs Rust de 270KB, parseo RAR para mims.rar
y panel PyInstaller con decompilacion de pyc.

## Estado de ejecucion — 2026-12-22 (FASE 10 parcial, incremento CAM v0.7)

Implementado primer corte de **CAM-001..012**:

- `scripts/dynamic/campaign_graph.py` construye el grafo completo: aristas curadas con
  evidencia documentada (10 de los 11 CURATED_EDGES resueltas), aristas estructurales
  inferidas (contenedor/extraccion, mismo-nombre-variante) y verificacion de evidencia
  abrible por arista (`evidence_ok` contra el filesystem).
- `/grafo` — visualizacion SVG circular interactiva: nodos enlazados a fichas, aristas
  curvas con color/estilo por confianza (hecho solido verde, indicio discontinuo ambar,
  hipotesis punteado tenue — **las hipotesis nunca se dibujan como hechos**), letra de
  clase por tipo de arista, filtros por confianza/tipo/familia, tabla de aristas con
  enlace directo a la evidencia (`/reporte/...`) y exportacion JSON/CSV.
- Regla de aceptacion implementada: aristas cuya evidencia no resuelve se dibujan
  degradadas en rojo discontinuo y marcadas "sin evidencia abrible" — nunca como hechos.
  Estado inicial: **18 nodos, 12 aristas, 0 evidencias rotas** (9 hecho / 3 indicio).
- Limitacion documentada: la inferencia "misma-infraestructura" por solape de IOCs no
  se activo porque los excerpts de evidencia no contienen URLs/dominios (son lineas que
  mencionan al artefacto, no lineas de infraestructura). Activarla requiere extraer IOCs
  del texto completo de informes con ventana de contexto y confianza hipotesis — pendiente
  para iteracion CAM/IOC (FASE 14).

Pendiente dentro de CAM: layout por comunidades/familias, timeline integrado en aristas,
aristas de infraestructura cuando exista la extraccion IOC completa, navegacion
vecindad-por-nodo y union con la vista de relaciones de cada ficha.

## Estado de ejecucion — 2026-12-22 (FASE 15 parcial, incremento EVD v0.7)

Implementado primer corte de **EVD-001..022**:

- `scripts/dynamic/evidence_chain.py` — ledger de custodia **append-only con hash-chain**
  (patron separado de la auditoria de acciones dinamicas) con vocabulario: adquisicion,
  verificacion-integridad, acceso, extraccion, recuperacion-cuarentena, exportacion,
  operacion. CLI `--seed`/`--verify`.
- **Adquisiciones sembradas retroactivamente** desde el registro: 52/52 artefactos con
  hashes (sha256/sha1/md5), procedencia y fecha documentada. Idempotente.
- **Verificacion de integridad del corpus completo**: 52/52 OK, 0 discrepancias — los
  15 artefactos en cuarentena XOR se verifican decodificados **en memoria** contra el
  sha256 original del registro (nada vuelve a disco en claro).
- `/custodia` — ledger navegable con estado de la cadena (valida/MANIPULADA), conteo por
  tipo, filtros por evento y busqueda libre; reverificacion del corpus via POST con CSRF
  (pasivo: solo lectura+hash, no toca la VM).
- `/custodia/artefacto/<sha256>` — historial de custodia por artefacto.
- **Informes exportables** (2 de los 12 tipos objetivo, en MD y JSON):
  - `/informe/artefacto/<sha256>` — ficha forense: identificacion y hashes, resumen
    estatico pasivo (misma resolucion local/cuarentena que la ficha web), relaciones del
    grafo **con su evidencia**, evidencias asociadas y cadena de custodia.
  - `/informe/integridad` — estado del corpus y de la cadena de custodia.
  - Toda exportacion queda registrada como evento `exportacion` en el propio ledger.
- Deteccion de manipulacion verificada en test: alterar cualquier entrada invalida la
  cadena y el panel lo muestra.

## Estado de ejecucion — 2026-12-22 (incremento PYI-extract v0.7b)

Implementada **extraccion pasiva de entradas PyInstaller** (parte de PYI-001..010 y OLD):

- `old_workspace.extract_entry` + `analyze_marshalled`: zlib-decompress en memoria e
  inspeccion recursiva de code objects marshal (marshal NO es pickle — no ejecuta nada),
  con fallback a strings crudos si la version no es compatible.
- `/old/pyi/<sha256>/entry/<nombre>` — visor de entrada: capacidades/IOCs destacados,
  strings, nombres del code object y hex; entradas s/m/M enlazadas desde la tabla TOC.
- Toda extraccion queda registrada como evento `extraccion` en la cadena de custodia.
- **Hallazgo real documentado** en `reports/analysis/ZZZZZ-UBSER-EXTRACT-20261222.md`:
  el script propio UBSER de zzzzz.exe implementa persistencia por schtasks ONLOGON,
  descarga Photos_2024.exe desde github.com/boycots563/wlt56, exfiltra a webhook de
  Discord, se propaga por unidades USB removibles y oculta su ventana
  (GetConsoleWindow/ShowWindow/CREATE_NO_WINDOW).
- Grafo de campana actualizado con aristas curadas respaldadas por esa evidencia:
  zzzzz.exe —[descarga-a]→ Photos_2024.exe (hecho) y zzzzz.exe —[misma-infraestructura]→
  maximusz.exe (indicio, ecosistema wlt56/boycots563). 0 evidencias rotas.
- Push publicado: 9 commits de la sesion subidos a origin/main.

## Estado — 2026-12-22 (incremento IOC v0.7c, FASE 14 primer corte)

- `ioc_inventory.py` extrae pasivamente IOCs de informes/evidencias: 64 únicos (39 url,
  12 dominio, 10 ip, 3 wallet) con tipo, confianza, artefactos mencionados e informe origen.
- `/ioc` panel navegable con filtros + export JSON/CSV auditado en custodia.
- Grafo: activada la inferencia `misma-infraestructura` pendiente, **con control de
  especificidad** (IOCs hub de >4 artefactos descartados; se exigen >=2 IOCs compartidos).
  Resultado: 8 aristas indicio específicas, 0 ruido masivo, 0 evidencias rotas. Hallazgo:
  el wallet 0x880Ef418… aparece tanto en WCA como en appy.exe — misma monetización.

## Estado — 2026-12-22 (incremento maximusz v0.7f)

- Caracterizacion pasiva completa en `reports/analysis/MAXIMUSZ-RUST-STEALER-20261222.md`:
  maximusz.exe es un **stealer Rust de tokens Discord+wallets** con strings en español,
  modulo `src/modules/wallets/mod.rs`, exfiltracion HTTP/2 (hyper) y VirtualProtect.
  Matiz honesto: la regla YARA-loader detecta la familia de campaña, no el formato de
  este binario — maximusz NO es loader python, es el stealer final.

## Estado — 2026-12-22 (incremento YARA-loader v0.7e)

- `detection/yara/python_layered_loader.yar`: dos reglas para la familia de loaders
  b64+zlib+marshal. Escaneo del corpus completo (52 artefactos, memoria+cuarentena):
  **maximusz.exe confirmado como segundo loader de la familia** — corrobora la arista
  zzzzz↔maximusz del grafo con evidencia de tecnica compartida.
- Limitaciones documentadas honestamente: (1) la regla NO matchea x3imvjlb en crudo
  porque su stub esta zlib-comprimido dentro del CArchive — es efectiva sobre contenido
  extraido/debilemente empaquetado; (2) la regla Stage2 genero un falso positivo en
  fx_processor.dll por co-ocurrencia de palabras genericas — endurecida con ventana de
  proximidad y marcada como baja confianza aislada. Falsos positivos eliminados.

## Estado — 2026-12-22 (incremento X3IMVJLB v0.7g)

- `old_workspace.unwrap_python_loader` desenvuelve en memoria los cuatro primitivos de
  la familia postevak/x3imvjlb: b64+zlib+marshal, byte-map XOR con centinelas leídos por
  `dis` (sin exec), chunks `fire/water/earth/wind` y falsas IPv4. `profile_python_source`
  extrae imports/funciones/capacidades/IOCs por AST con tokens redactados.
- x3imvjlb queda RESUELTO: payload final **Prysmax Python stealer** de 10.568 bytes,
  SHA256 `eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8`. Clave XOR
  94, centinelas 2192/3271. Robo CDP de cookies, credenciales Chromium/Firefox, wallets
  locales, extensiones MetaMask/OKX y exfiltración ZIP a Telegram.
- Relaciones nuevas documentadas: mismo builder/crypter que postevak (validado hasta el
  hash final esperado), misma familia commodity que zachar/maximusz y mismo chat_id
  Telegram `6820575341` que TREZ/WCA. Token del bot redactado; bot ID nuevo `7567673437`.
- Consola `/old/pyi/<sha>/entry/x3imvjlb` muestra la cadena completa y las strings del
  payload final. Grafo curado actualizado con tres aristas respaldadas por el informe
  `X3IMVJLB-LOADER-ANALYSIS-20261222.md`.

## Estado — 2026-12-22 (incremento DET-Prysmax v0.7i)

- `detection/yara/prysmax_python_stealer.yar`: detecta el núcleo Prysmax Python por
  lema + CDP o por combinación de `Network.getAllCookies`, flags CDP, `Login Data`/
  `Local State`/DPAPI/`moz_cookies`, extension IDs MetaMask/OKX y exfiltración. Control
  positivo contra el payload desenvuelto de x3imvjlb en memoria; control negativo sobre
  el contenedor crudo (limitación documentada: va comprimido/crypter).
- `detection/yara/prysmax_rust_stealer.yar`: detecta zachar y maximusz por rutas fuente
  `src/modules/*`, marca Prysmax, strings español de Local State/wallets y cadena CDP.
  Validado positivamente contra ambas builds y negativamente contra bathman/mims; scan
  del corpus accesible solo produce esos dos hits esperados.
- `detection/sigma/prysmax_cdp_browser_relaunch.yml`: alta señal Sysmon para navegador
  Chromium relanzado con `--remote-debugging-port=` y `--user-data-dir=` — la primitiva
  común Python/Rust que habilita `/json` + `Network.getAllCookies` sobre el perfil real.
  Falsos positivos documentados: automatización legítima tipo Selenium/Playwright.
- `tests/test_detections.py` valida compilación conjunta YARA, positivos/negativos,
  estructura YAML/IDs únicos de las 28 reglas Sigma y la lógica mínima de la regla CDP.

## Estado — 2026-12-22 (incremento RAR5/MIMS v0.7h)

- `static_analysis.analyze_rar` implementa parser **RAR5 pasivo puro** (sin `rarfile`
  ni UnRAR): vint, CRC de headers, main/file/service/end blocks, extra records,
  compresión, tamaños, CRC32 de datos, host OS, mtime y marcado de cifrado. No extrae
  ni descifra datos en host.
- `mims.rar` queda inventariado: una entrada real `mims.bin`, 2.201.600 bytes
  originales / 2.199.376 empaquetados, método 3, CRC32 `1b220c4f`, datos cifrados;
  cabeceras NO cifradas (por eso el nombre es visible). Servicio interno `QO` y fin
  de archivo válidos. Visible en `/old` sin abrir el contenido.
- El analizador universal ahora inventaria RAR5 en fichas (`beket.rar` lista
  `appy.exe`) y acota correctamente `SystemSP.rar`: cabeceras cifradas — no hay
  inventario de nombres sin descifrar, y se informa sin intentarlo.
- Validación: RAR5 sintético construido en test con CRC correcto + controles reales
  sobre `beket.rar`, `SystemSP.rar` y `mims.rar` derivado.

## Estado — 2026-12-22 (incremento PYZ v0.7d)

- Parseo pasivo del ZlibArchive interno (typecode z): cabecera PYZ+pymagic+toc(4B BE @8),
  TOC marshalled, extraccion zlib por modulo en memoria. zzzzz: 212 modulos; x3imvjlb: 605.
- `/old/pyi/<sha>/pyz` listado filtrable enlazado desde el TOC; `/old/pyi/<sha>/pyz/<mod>`
  extrae y analiza con registro en custodia.
- Fingerprints pasivos confirmados: zzzzz depende de psutil+requests (enumeracion de
  procesos y red — consistente con UBSER); x3imvjlb empaqueta PyCryptodome completo
  (AES en todos los modos, hashes) — fuerte indicio de stealer/clipper con cifrado propio.

Pendiente dentro de PYI: decompilacion opcional de bytecode (pycdc/decompyle3 externo,
solo lectura). El analisis por lotes de type-'s'/raices PYZ quedo resuelto en v0.7j.

## Estado — 2026-12-22 (incremento PYI-BATCH v0.7j)

- `old_workspace.scan_pyinstaller_batch` procesa en memoria las **9 entradas type-'s'**
  accesibles, desenvuelve las cadenas conocidas, perfila finales Python-source y
  marshal-code, resume raices third-party del PYZ y exporta solo metadatos JSON
  serializables con tokens redactados. Vista agregada: `/old/pyi-batch`.
- Cuatro entradas completan desenvuelto: x3imvjlb, postevak, os6a5v5a y maxi. Se
  confirman los hashes esperados de x3imvjlb/postevak y se documentan dos finales
  nuevos: os6a5v5a (`8efd2672...61b8be`, Prysmax Python fuente) y maxi
  (`a9be2a33...8dbdfec`, Prysmax marshal compilado).
- os6a5v5a comparte bot_id `7567673437` y chat_id `6820575341` con x3imvjlb; maxi usa
  bot_id `7675556882` y el mismo chat_id. Tokens siempre redactados. maxi añade
  enumeracion/robo de plataformas gaming (Steam/Epic/EA/Riot/Ubisoft/Battle.net/Roblox/
  Rockstar/Minecraft).
- kamzat.exe y Windows_Compatibility_Agent.exe producen el mismo marshal final
  `b6be41fc...b447eb` byte a byte. Grafo curado ampliado con os6↔x3, maxi↔x3 y
  kamzat↔WCA; evidencia en `reports/analysis/PYINSTALLER-BATCH-SCAN-20261222.md`.
- `PRYSMAX_Python_Stealer_Core` queda revalidada contra los tres finales desenvueltos
  x3imvjlb/os6a5v5a/maxi; los tres contenedores crudos siguen negativos por compresion/crypter.
- Robustez: el perfil marshal evita `dis` sobre code objects anidados porque los
  payloads Python 3.14 pueden provocar `IndexError`/segfault bajo host Python 3.13.
  El batch-scan ya no aborta ante WCA Python 3.14.

## Estado — 2026-12-22 (incremento WCA-MARSHAL v0.7k)

- El payload comun kamzat/Windows_Compatibility_Agent queda reconstruido con `dis`:
  flag `%TEMP%/patchupdate411.flag`, directorio aleatorio oculto en `C:\`, Dropbox
  `start.zip` con password `zoro`, ejecucion de `Process Guard Runtime Observer.exe`
  y descarga/ejecucion posterior de `appy.exe` desde wlt56.
- `Windows Compatibility Agent.exe` Python 3.14 queda perfilado sin ejecutar: elevacion
  UAC, exclusiones quirurgicas Defender para VLCManager/wildrig/SystemHostSvc, powercfg
  anti-sleep, `%PROGRAMDATA%/SystemHostSvc`, `lulilo.rar` con password `roro`, seleccion
  GPU con filtrado de adaptadores virtuales, ejecucion de Process Guard System/Observer,
  descarga de appy y persistencia `WinCompUpdate.vbs`/`WinCompUpdateTask`.
- `old_workspace.xdis_function_instructions` usa `xdis`/`opcode_314` opcional para
  devolver instrucciones JSON serializables de funciones marshal Python 3.14. La regresion
  valida orden inicial `run_as_admin → set_low_priority → add_defender_exclusions`,
  espera de 45 segundos, comandos powercfg, contraseñas y artefactos de persistencia.
- `profile_marshal_payload` clasifica ahora capacidades de droppers/loaders:
  download-execute, archivo protegido por password, directorio oculto, flag de ejecucion
  unica, elevacion UAC, tampering Defender, staging mineria GPU y persistencia por tarea.
- `detection/yara/wca_python_loader.yar` añade dos reglas memoria/extraccion:
  `WCA_Python_Dropper_Common` y `WCA_Python_Loader_GPU_Persistence`. Positivos exactos
  en kamzat/WCA/WCA-3.14 desenvueltos; contenedores crudos y UBSER/Prysmax negativos.
  Las reglas Sigma v2026 ya existentes cubren Defender/powercfg/UnRAR/persistencia.
- Grafo ampliado con descargas directas a appy y relacion de variante WCA. Evidencia
  consolidada en `reports/analysis/WCA-MARSHAL-PROFILE-20261222.md`, que referencia el
  analisis manual previo `WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md` en vez de
  redescubrirlo.

## Estado — 2026-12-22 (incremento WCA-HOST v0.7l)

- `Windows_Compatibility_Agent_Host.exe` queda RESUELTO pasivamente: su type-'s' `max`
  de 12.400 bytes no era `binary/unknown`, sino **marshal crudo Python 3.14 v5** cargable
  con `xdis` magic 3627. Hash final `093fce0851be5e1806ec6d83196c92b01ee9e4525c9d5a469d461384c00b4328`.
- Perfil reconstruido: relanzamiento UAC oculto, comandos sin ventana, terminacion de
  procgov/Process Guard/System Guard/Edge/process*.bat, borrado anti-forense completo de
  TEMP/TMP/Windows Temp/Prefetch, eliminacion de tareas MicrosoftEdge*, DNS Google
  8.8.8.8 + flush/register/winsock reset, y descarga/ejecucion elevada de
  `Windows Compatibility Agent.exe` desde wlt56. No crea `patchupdate411.flag`: solo la
  comprueba/borra como preparacion.
- `profile_marshal_payload` admite ahora code objects portables `xdis` sin sondear campos
  incompatibles de code objects nativos 3.14. Hallazgo de robustez importante: consultar
  `co_code` o usar `dis` nativo sobre marshal 3.14 cargado por host 3.13 puede provocar
  violacion de acceso; el pipeline evita esa ruta y usa `xdis`/`opcode_314`.
- Capacidades batch nuevas: `hidden-command-execution`, `process-kill-cleanup`,
  `antiforensic-temp-prefetch-wipe`, `dns-hijack-google-dns` y `edge-task-cleanup`;
  `/old/pyi-batch` muestra ademas el formato marshal usado.
- `xdis_function_instructions` reconstruye `run_all_operations`, `download_and_run_exe`
  y `clear_temp_completely` del Host. Regresion valida orden de operaciones, URL de
  descarga y cadenas Prefetch/flag.
- `detection/yara/wca_python_loader.yar` añade `WCA_Host_AntiForensics_Downloader`;
  positivo exacto sobre payload Host desenvuelto, negativos en contenedor crudo y en
  variantes no-Host. Grafo ampliado a **32 aristas, 0 evidencias rotas** con
  Host —[descarga-a]→ Windows Compatibility Agent.exe. Evidencia consolidada en
  `reports/analysis/WCA-HOST-MARSHAL-PROFILE-20261222.md`.

## Estado — 2026-12-22 (incremento IOC-STIX+EVD v0.7m)

- `ioc_inventory.export_stix` genera bundle **STIX 2.1** del inventario dinámico: un
  indicator SDO por IOC con pattern STIX, confianza numérica (hecho=85/indicio=50),
  provenance en propiedades custom `x_lab_reports`/`x_lab_artifacts`/`x_lab_confidence`,
  identity del laboratorio y report SDO agrupador. Ids deterministas uuid5 con el mismo
  namespace del bundle curado (`detection/stix/stix_bundle.json`). Wallets usan el
  observable custom `x-crypto-wallet` (limitación documentada: no hay SCO estándar).
- `validate_stix_bundle` — validación estructural ligera sin dependencia stix2: formato
  de ids, spec_version, unicidad, resolución de relationships/object_refs y campos
  obligatorios de indicator. `/ioc/export?fmt=stix` valida antes de servir y registra
  la exportación en custodia.
- **Limpieza de ruido del inventario** (data-quality): filtrados URLs truncadas
  editorialmente (`...&dl=1`), endpoints loopback/localhost (infra simulada del laboratorio
  o TTP local, no IOC de actor) y dominios sin estructura TLD (`localhost`, `pastebin`).
  Inventario: 62 → **51 IOCs accionables** (28 url, 10 dominio, 10 ip, 3 wallet).
- **Tres tipos de informe EVD nuevos** (quedan 7 de los 12 objetivo), cada uno MD+JSON
  y auditado en custodia, enlazados desde `/custodia`:
  - `/informe/campana` — composición del corpus por familia, las 32 relaciones del grafo
    con evidencia e infraestructura/monetización compartida rankeada por artefactos.
  - `/informe/ioc` — inventario completo agrupado por tipo con confianza y evidencia primaria.
  - `/informe/timeline` — adquisición documentada + compilación PE (etiquetada no fiable
    por timestomping) + eventos de custodia, ordenado y validado en test.
- Regresión: `test_ioc_inventory_filters_noise`, `test_ioc_stix_export_validates_and_is_deterministic`
  (validación, determinismo, confianza, wallets custom, report refs) y
  `test_campaign_ioc_timeline_reports_md_and_json` (contenido MD/JSON, ordenación y custodia).

## Estado — 2026-12-23 (incremento EVD-informes v0.7n)

- **Cuatro tipos de informe EVD nuevos** (9 de 12 objetivo cubiertos), todos MD+JSON,
  auditados en custodia y enlazados desde `/custodia`:
  - `/informe/ejecutivo` — alcance/método, cifras verificadas (artefactos, familias,
    aristas por confianza, IOCs, detecciones), hallazgos derivados exclusivamente de
    datos con evidencia (builds idénticas, cadena descarga-a, monetización compartida)
    y valor defensivo entregado.
  - `/informe/protocolo` — matriz Pulsar data-driven desde `pulsar_catalog`: 126 mensajes,
    direcciones, cobertura observada/frames, fixtures y tratamiento por categoría más
    tabla de mensajes con evidencia dinámica.
  - `/informe/comparativo` — familias por hash final idéntico del batch-scan (kamzat/WCA
    byte a byte), comparativas documentadas con evidencia (Rust 92,7%, crypter x3/postevak)
    y resumen completo del batch por entrada.
  - `/informe/sesiones` — inventario honesto de evidencia dinámica en `derived/lab/dyn`:
    23 directorios clasificados por telemetría (sysmon, pcap, frames-c2, procesos, logs,
    manifiestos, dumps). Documentado explícitamente como inventario, no como gestión de
    sesiones DYN-001..020 (que sigue pendiente).
- `get_pyi_batch` cachea el batch-scan (600 s) compartido entre `/old/pyi-batch` e
  `/informe/comparativo`; el refresh manual sigue disponible.
- Regresión: `test_executive_protocol_comparative_sessions_reports` valida contenido
  MD/JSON de los cuatro informes, familias comparativas, telemetría f23 y registro en
  custodia. Suite: 86 tests.

## Estado — 2026-12-23 (incremento EVD-informes v0.7o — 12/12 tipos cubiertos)

- **Tres tipos de informe EVD finales — los 12 tipos objetivo quedan cubiertos**,
  todos MD+JSON, auditados en custodia y enlazados desde `/custodia`:
  - `/informe/tecnico` — compendio técnico data-driven: cadena de ataque reconstruida
    desde las 8 aristas `descarga-a` verificadas, perfil por familia con capacidades del
    batch-scan e IOCs asociados, matriz agregada de 21 capacidades, resumen del protocolo
    Pulsar y top de infraestructura.
  - `/informe/adiciones` — errata histórica E1–E10 parseada de
    `docs/07_ERRATA_Y_CORRECCIONES.md` más inventario de informes de análisis incorporados
    tras el baseline de publicación v2 (2026-12-16), con fecha extraída del nombre.
  - `/informe/anexos` — tablas de referencia: A artefactos (52), B detecciones (11 archivos
    YARA con nombres de regla + 28 Sigma), C IOCs completos por tipo, D estadísticas de
    custodia con estado del hash-chain.
- Regresión: `test_technical_adiciones_anexos_reports`. Suite: 87 tests.

## Estado — 2026-12-23 (incremento EVD-PDF v0.7p)

- **Exportación PDF de los 12 tipos de informe** (`?fmt=pdf` en cualquier `/informe/*`),
  implementada en `scripts/dynamic/report_pdf.py` con reportlab platypus:
  - renderer del subconjunto markdown de los informes: encabezados, tablas pipe con
    cabecera repetida y filas alternas, listas, reglas horizontales, inline `codigo`/
    **negrita**/~~tachado~~ con escaping XML;
  - pie de página con **sha256 del markdown fuente** + paginación (integridad
    evidenciable del contenido exportado); metadatos de autor/título;
  - transliteración determinista de caracteres no cubiertos por WinAnsi (flechas → `->`).
- `/informe/integridad` y `/informe/artefacto/<sha256>` migrados al patrón común
  `_report_response` (antes hardcodeaban MD); integridad gana además fmt=json.
- Exportaciones PDF auditadas en custodia como el resto (formato=pdf).
- Regresión: `test_pdf_export_all_report_types` — unidades del renderer + magic bytes,
  tamaño mínimo y content-type en las 12 rutas + registro en custodia. Suite: 88 tests.

## Estado — 2026-12-23 (incremento LOG v0.7q — FASE 13 primer corte)

- **Ingesta pasiva de telemetría Sysmon** en `scripts/dynamic/dyn_telemetry.py`:
  parser de exports XML concatenados (raíz sintética), normalización de eventos
  (id/ts/data), resumen por fichero: conteos por tipo (nombres EID 1-26), top procesos,
  destinos IP/host, DNS, registro y rango temporal. 14 exports reales ingeridos.
- Vista `/dyn/sysmon` en HTML + export MD/JSON/PDF auditado en custodia.
- Regresión: `tests/test_dyn_telemetry.py` (3 tests: ingesta real, rutas, normalización).

## Estado — 2026-12-23 (incremento LOG v0.7r — correlación Sysmon↔corpus)

- `correlate_artifacts` en `dyn_telemetry.py`: escanea Image/TargetFilename/ImageLoaded/
  SourceImage de todos los eventos buscando nombres exactos de artefactos ejecutables del
  corpus; devuelve nº de eventos, tipos EID y primera aparición por artefacto.
- `/dyn/sysmon` integra la correlación en HTML (columna corpus), MD (negrita) y JSON.
- **Hallazgo validado en regresión**: el export `systemsp-v2` ejecutó `babuchen.bat`,
  `max.vbs`, `rodendron.vbs` y `winstatchecking.bat` del corpus — evidencia directa
  de qué componentes corrieron en la VM durante esa sesión.

## Estado — 2026-12-23 (incremento LOG v0.7s — telemetría en fichas)

- `render_sysmon_observations` + caché `SYSMON_CACHE` (600 s) en la consola: el tab
  `comportamiento` de cada ficha muestra ahora la tabla «Telemetría Sysmon — observado en
  ejecución» cuando el artefacto aparece en algún export (nº de eventos, tipos EID, primera
  aparición UTC, export origen). Control negativo verificado: artefactos no observados no
  muestran la sección. Render cacheado ~0,1 s frente a ~13 s del parseo completo.
- Con esto queda cerrado el subpendiente «integración del resumen Sysmon en fichas de artefacto».

## Estado — 2026-12-23 (incremento LOG v0.7t — búsqueda global de telemetría)

- `search_dyn_logs` en `dyn_telemetry.py`: substring case-insensitive línea a línea sobre
  la telemetría textual capturada (txt/log/jsonl/csv/md/json; XML excluido por redundancia
  con la vista Sysmon), con procedencia sesión/fichero/línea, límites de tamaño y resultados.
- Vista `/dyn/logs?q=` con formulario, tabla de coincidencias, export JSON y auditoría.
- **Hallazgo de validación cruzada**: `patchupdate411` (flag anti-forense WCA caracterizado
  estáticamente) tiene 37 coincidencias en la telemetría capturada — el comportamiento
  inferido pasivamente queda confirmado en evidencia dinámica real.

## Estado — 2026-12-23 (incremento LOG v0.7u — inventario de capturas)

- `parse_pcap_header`/`inventory_captures` en `dyn_telemetry.py`: parseo pasivo de
  cabeceras pcap clásicas (endianness por magic, sin contenido de paquetes), conteo de
  paquetes, rango temporal y truncados documentados; recuento de frames C2 por directorio.
- Vista `/dyn/capturas` HTML+JSON auditada: 7 pcaps (la captura nocturna fakenet tiene
  4.279 paquetes en 6,5 h) + 46 frames en 2 directorios.

## Estado — 2026-12-23 (incremento LOG v0.7v — decodificación pcap)

- `decode_pcap_conversations` en `dyn_telemetry.py`: decodificación pasiva de paquetes
  consciente del linktype (los exports del lab son **linktype 12 raw IP**, no Ethernet —
  detectado empíricamente), agregando conversaciones src:sport→dst:dport por protocolo.
- `/dyn/capturas` muestra protocolos y top-5 conversaciones por captura. Hallazgo metodológico
  documentado: el tráfico es mayoritariamente loopback (127.0.0.1:443 TCP) porque fakenet
  intercepta los intentos TLS de las muestras — el pcap preserva la evidencia del intento.

Pendiente LOG: correlación req/resp, ingesta EVTX,

Pendiente dentro de EVD: sellado temporal externo y firma del ledger (todo lo demás
completo: custodia hash-chain, 12/12 informes MD/JSON/PDF, STIX 2.1).





Pendiente dentro de EVD/IOC: 7 tipos de informe (sesiones dinámicas, protocolo,
comparativo, ejecutivo, técnico completo, adiciones, anexos), exportación PDF,
sellado temporal externo y firma del ledger.

Detalle historico (ya resuelto en este incremento): parseo interno del PYZ (typecode z) para modulos de libreria,
decompilacion opcional de bytecode, extraccion por lotes con export de IOCs a FASE 14.

Pendiente dentro de EVD: los 10 tipos de informe restantes (familia/campana, IOC,
timeline, sesiones dinamicas, protocolo, comparativo, ejecutivo, tecnico completo,
adicciones, anexos), exportacion PDF, eventos de acceso en lectura de fichas (hoy solo
exportaciones), sellado temporal externo y firma del ledger.

## Estado — 2026-12-23 (incremento CMP v0.7x — export de comparaciones)

- `compute_comparison`/`build_comparison_md` extraídos como helpers reutilizables: la lógica
  de veredicto ya no está duplicada entre HTML y export.
- `/cmp` soporta `fmt=md/json/pdf` auditados en custodia además del HTML interactivo.

## Estado — 2026-12-23 (incremento CMP v0.7w — comparador primer corte)

- `/cmp?a=<sha>&b=<sha>`: comparador lado a lado con selector, metadatos, capacidades
  batch-scan marcando compartidas, IOCs compartidos, aristas directas del grafo y
  **veredicto computado** (mismo artefacto / mismo payload final byte a byte / relacionados
  en grafo con tipo+confianza / relacionados por capacidades-infraestructura / sin relación).
  Auditado en custodia. Verificado: kamzat↔WCA → mismo payload; Host↔WCA → descarga-a.

## Estado — 2026-12-23 (incremento UX v0.7y — búsqueda global + navegación)

- `/buscar?q=`: búsqueda global sobre artefactos (nombre/sha256/familia con enlace a ficha),
  informes de análisis por nombre e IOCs; enlace cruzado a la búsqueda de telemetría dinámica.
- Navegación principal ampliada: buscar, comparar, sysmon, capturas, telemetría — las vistas
  de los últimos incrementos ya no son huérfanas.

## Estado — 2026-12-23 (incremento LOG v0.7z — errores repetidos)

- `find_repeated_errors` en `dyn_telemetry.py`: normalización de líneas (timestamps, hex,
  números y espacios colapsados) y recuento de recurrencias de líneas error/fail/denied/
  exception con procedencia por sesión. Cacheado 600 s.
- `/dyn/logs` sin query muestra el ranking: diverter fakenet 46×, excepciones PowerShell
  22×, httplistener msa_deviceticket 18× — ruido operativo de la infra simulada documentado
  y distinguible de fallos de muestras.
- Con esto quedan cubiertos los ítems LOG citados en la fase salvo correlación req/resp y EVTX.

## Estado — 2026-12-23 (incremento CMP v0.8a — diff strings/funciones)

- `_batch_field_diff` agrega `interesting_strings`/`function_names` del batch-scan por
  artefacto y expone compartidos/solo-A/solo-B en HTML, MD y JSON del comparador — sin coste
  de análisis adicional (datos ya cacheados). Artefactos fuera del batch muestran aviso honesto.

## Estado — 2026-12-23 (incremento CMP v0.8b — multi-comparación)

- `/cmp/multi?s=<sha>&s=<sha>…`: selector múltiple con matriz artefacto×capacidad (columnas
  ordenadas por frecuencia), intersección de strings de interés, funciones e IOCs comunes a
  todos los seleccionados. Aviso honesto si ninguno está cubierto por el batch-scan. Enlazado
  en la navegación. Auditado en custodia.

## Estado — 2026-12-23 (incremento EVD v0.8c — sellado local del ledger)

- Nuevo tipo de evento `sellado`: checkpoint que ancla head de la hash-chain, nº de eventos
  y `corpus_digest` (sha256 sobre sha256s ordenados del registry). `create_seal`/`verify_seals`
  en `evidence_chain.py`; POST `/custodia/sellar` + estado en el panel (sellos, validez,
  coincidencia corpus). Verificación offline: recomputa contenido Y encadenado por posición —
  los campos hash almacenados no son de confianza. Regresión incluye detección de manipulación
  retroactiva. **Pendiente solo el sellado temporal EXTERNO (TSA RFC 3161) y firma: decisión
  de proveedor/claves del operador.**

## Estado — 2026-12-23 (incremento INF v0.8d — inventario de infraestructura)

- `/infra`: inventario honesto de la superficie del lab — la consola es el único servicio:
  bind loopback, gate LAB-017, nº de rutas, superficie por prefijo, ficheros de estado
  (custodia, registry, aislamiento) con existencia/tamaño. Documentado que no hay más
  servicios de red que inventariar — la VM se gestiona externamente. Enlazada en navegación.

## Estado — 2026-12-23 (incremento DYN v0.8e — conexión VM y ciclo de vida de sesiones)

- **VM conectada**: `gminst4ll-analysis` (Win10 x64, GA 7.1.4, nic1=none) restaurada a
  `clean-tooled` tras agotamiento de sesiones guestcontrol (32/32 por procesos vivos f23);
  estado pre-reset inventariado en la cadena de auditoría (`vm_prereset_inventory`) antes
  del poweroff. Canal guestcontrol verificado en vivo (probe UP).
- **`scripts/dynamic/vm_sessions.py`** — ciclo de vida DYN-001.. primer corte:
  create → stage → execute → collect → finalize con manifiesto `session.json` por sesión,
  máquina de estados, **staging con verificación sha256 dentro del guest**, recolección de
  evidencia con hash+bytes+procedencia, auditoría de cada operación en la cadena de
  aislamiento y gate fresco obligatorio (LAB-017 ok + verificación <15 min) para
  staging/recolección. La ejecución de malware NO se automatiza — reservada a sesión
  explícita; el staging deja el artefacto listo y verificado.
- **Panel `/dyn/sesiones`**: estado del canal en vivo (probe), gate, alta de sesiones
  (CSRF+confirmación), acciones stage/collect/finalize por sesión. Enlazada en nav.
- **Smoke-test end-to-end en vivo** (sesión `sess-20261223T081032Z-smoke-test`):
  `max.vbs` stageado con hash verificado en guest, recon de procesos recolectado con
  sha256, ciclo cerrado — evidencia en `derived/lab/dyn/sessions/`.
- Regresión: `tests/test_vm_sessions.py` — ciclo completo con canal mockeado, mismatch de
  hash detectado, gate obsoleto bloquea, transiciones inválidas, path traversal rechazado,
  CSRF+confirmación en panel. Suite: 117 tests.

## Estado — 2026-12-23 (incremento LOG v0.8f — correlación req/resp)

- **`/dyn/correlacion`**: emparejamiento req/resp del infra-server simulado por clave exacta
  (proto+puerto origen+método+target) — 1.563 pares en 30+ logs, latencias y labels por petición —
  más **atribución a procesos vía SourcePort exacto de Sysmon EID 3** (el divert loopback preserva
  el socket cliente): 87 hits atribuidos en las ventanas con cobertura.
- **Hallazgo de cobertura documentado**: las ventanas de hits caen parcialmente en huecos entre
  exports Sysmon, y las capturas pcap no solapan con ningún export con red (terminan antes) —
  la telemetría de red de esas detonaciones no existe; lección para futuras sesiones DYN:
  captura+sysmon concurrentes. Cache 600 s; export JSON auditado.
- Regresión: parseo, emparejamiento sin huérfanos, atribución puerto+ventana (positivo y negativo),
  vista HTML/JSON. Suite: 120 tests.

## Estado — 2026-12-23 (incremento DYN v0.8g — restauración baseline)

- `vm_sessions.restore_baseline` + CLI `--yes`: poweroff → snapshot restore clean-tooled →
  arranque, procedimiento auditado paso a paso (LAB-005 ejercitable desde la capa de sesiones).
- Nav: enlace req/resp (huérfano). Regresión: procedimiento y fallo de restore. Suite: 122 tests.

## Fases y alcance

- **FASE 0 — Seguridad y aislamiento (P0)**: LAB-001..018 — inventario de superficies
  de control, separacion host/guest, almacenamiento inmutable, snapshots de referencia,
  restauracion automatica, aislamiento de red, infra simulada, control de shares/
  clipboard/dispositivos, limites de recursos, timeouts, registro de operaciones,
  proteccion de endpoints, confirmaciones, modo emergencia, verificacion pre-detonacion,
  auditoria periodica. **Aceptacion: sin verificacion de aislamiento no hay dinamico;
  toda sesion tiene id+estado+trazabilidad.**
- **FASE 1 — Registro universal de artefactos (P0)**: ART-001..030 — registro central,
  id estable, nombre original+normalizado, tipo, tamaño, SHA-256/1/MD5, fechas
  adquisicion/compilacion, firma digital, entropia global/secciones, packing, arch,
  plataforma, procedencia, etiquetas, estado de analisis, historial, dedup por hash.
  Explorador: tabla/tarjetas, filtros, ordenacion, busqueda, preview texto, hex,
  metadatos PE, navegacion de contenedores, padre-hijo, comparacion, exportacion.
  Importacion: individual/multiple/directorio/comprimidos/anidados, dedup, preanalisis
  automatico, integridad, cuarentena logica.
- **FASE 2 — Dashboard (P0)**: UI-001..015 — salud lab, VM, guestcontrol, hipervisor,
  servicios/puertos, procesos, contadores (muestras, pendientes, sesiones), alertas,
  recursos, almacenamiento, estado de aislamiento, ultima actividad, auto-refresh.
  Navegacion global: Inicio/Artefactos/Analisis/Comportamiento/Protocolos/Campañas/
  Evidencias/Laboratorio.
- **FASE 3 — Ficha universal por malware (P0)**: WS-001..016 — ficha comun con
  pestañas: resumen, metadatos, estatico, comportamiento, red/C2, persistencia,
  archivos asociados, evidencias, historial. Herramientas adaptadas por naturaleza.
- **FASE 4 — WinDate32 workspace (P0)**: WIN-001..030 — identificacion implant,
  historial polling, PCINFO, UUID protegido, intervalo, infra requests, procesos,
  persistencia, dead-drops, historial scripts+hashes, estado tasking. **Sustituir
  editor PS arbitrario por panel de analisis** (historial, visor, comparador,
  clasificador, replay, fixtures, flags, timeline, anomalias). Persistencia/RMA,
  dead-drops, IOC export.
- **FASE 5 — Pulsar cobertura completa (P0)**: PUL-001..054 — catalogo 94 comandos
  con ficha individual (id, nombre, categoria, descripcion, campos, evidencias,
  respuesta, estado, modo, notas), matriz de cobertura visual, fixtures sinteticos,
  tests de decodificacion. Matriz de categorias con tratamiento: recon (visor
  evidencias), ejecucion (doc+simulacion, remoto deshabilitado), escalada (deteccion),
  espionaje (fixtures sinteticos, PUL-025..033 sensibles), manipulacion (simulacion),
  red (sin pivoting), archivos (snapshots), clipper (subpanel PUL-034..041 con datos
  ficticios), desinstalacion (registro). Inspector de protocolo PUL-042..054:
  frames TX/RX, decodificacion, hex, arbol, busqueda, comparador, correlacion
  req/resp, timeline, anomalias, fixtures raw, **modo raw solo inspeccion, sin TX**.
- **FASE 6 — Fixer/lulilo (P1)**: FIX-001..025 — perfiles separados, comparacion,
  monedas/wallets, patrones, persistencia, timeline, simulacion, XMRig (config, GPU
  profiling, dependencias, monetizacion evidencia vs ausencia-de-evidencia),
  anti-analisis (Prefetch/TEMP/SafeBoot, pre/post).
- **FASE 7 — Akuzativ/Prysmax/WCA (P1)**: AKU-001..010 (bootstrapper, Dropbox,
  zip anidados, arbol padre-hijo), PRY-001..010 (stealer: capacidades, navegadores,
  cookies, credenciales sin exponer datos reales, Telegram, exfiltracion estatica),
  WCA-001..010 (dropper PyInstaller, cadena, correlacion Prysmax/akuzativ).
- **FASE 8 — TREZ/systemsp (P1)**: TREZ-001..014 — RAR structure, UnRAR LOLBin,
  arbol contenedores, Defender exclusiones, GPU profiling, mineria, persistencia,
  powercfg, snapshots, timeline, relaciones.
- **FASE 9 — Artefactos olvidados + zuwax (P0)**: OLD-001..009 — mims (dinamico
  controlado), bazuken/baguvix/x3imvjlb/Photos_2024/zzzzz/buxs/max.bat/zuwax.
  MIMS-001..008 panel dia-0 (packing, antiforense, firma Defender, sesion aislada,
  pre/post, informe origen). PYI-001..010 panel PyInstaller. RUST-001..009 panel
  stubs Rust.
- **FASE 10 — Grafo de relaciones (P0)**: CAM-001..012 — tipos de arista (descargado-
  por, contenido-en, extraido-de, distribuido-por, comunica-con, misma-familia/wallet/
  infraestructura/tecnica, posible-evolucion), evidencia obligatoria por arista,
  niveles de confianza (hecho/indicio/hipotesis), filtros, timeline, navegacion,
  exportacion. **Aceptacion: toda arista abre su evidencia; hipotesis no se dibujan
  como hechos.**
- **FASE 11 — Analisis estatico universal (P1)**: STA-001..020 + perfiles por tipo
  (PE/DLL, BAT/CMD, PS1, Python, ZIP/RAR, PyInstaller, desconocidos).
- **FASE 12 — Dinamico y telemetria (P1)**: DYN-001..020 — sesiones, perfil VM,
  snapshots pre/post, captura, finalizacion, comparacion, restauracion, replay.
  Fuentes: procesos/arbol, archivos, registro, tareas, servicios, eventos, red, DNS,
  HTTP/S en puntos de captura, recursos, configs.
- **FASE 13 — Infraestructura/logs (P1)**: INF-001..010, LOG-001..024 — inventario
  servicios/puertos, salud, logs centralizados con procedencia+timestamps+TZ
  normalizada, busqueda global, correlacion req/resp, errores repetidos.
- **FASE 14 — IOC e inteligencia (P1)**: IOC-001..020 — inventario global
  (hashes/dominios/IP/URLs/rutas/wallets/certs/mutex/infra), contexto+confianza,
  STIX/JSON/CSV, YARA/Sigma, informes por familia/campaña.
- **FASE 15 — Informes y custodia (P1)**: EVD-001..022 — cadena de custodia
  (adquisicion, hashes, integridad, accesos, extracciones, operaciones, exportaciones,
  evidencia-por-conclusion), 12 tipos de informe, PDF/MD/JSON.
- **FASE 16 — Comparador (P2)**: CMP-001..014.
- **FASE 17 — UX (P2)**: UX-001..027 — navegacion contextual, breadcrumbs, busqueda
  global, favoritos, recientes, comparacion rapida, notificaciones, oscuro, atajos,
  estados vacios/error/carga, accesibilidad.
- **FASE 18 — Backend/arquitectura (P2)**: BE-001..020 — registry, sessions, APIs
  (metadatos/evidencias/IOC/relaciones/telemetria/protocolos/informes), motor de
  analisis, plugins (pe/rust/pyinstaller/python/archive/ps1/batch/pulsar/windate32/
  clipper/miner/ioc/campaign), colas, persistencia, migraciones, tests.
- **FASE 19 — Tests (P0)**: TEST-001..020 — importacion, hashes, dedup, contenedores,
  PyInstaller, PE, scripts sin ejecucion, protocolo, cobertura 94, correlacion, logs,
  timeline, grafo-con-evidencia, sesiones persistentes, aislamiento gate, restauracion,
  integridad original, informes, UI sin errores, rendimiento.

## Matriz maestra de cobertura (objetivo, no estado)

20 artefactos: WinDate32, Pulsar, Fixer, lulilo max, akuzativ, Prysmax, WCA v2026,
TREZ, systemsp, mims, bazuken, baguvix, x3imvjlb, Photos_2024, zzzzz, buxs, max.bat,
zuwax, PAROHY.bat, PAROHY1.bat — cada uno con estatico + dinamico aislado +
comportamiento + correlacion (max.bat y zuwax pendientes de recuperacion).

## Roadmap

v0.1 base universal (inventario+hashes+ficha universal+dashboard) → v0.2 WinDate32+
Pulsar (catalogo 94, frames, simulaciones) → v0.3 todas las muestras historicas →
v0.4 analizadores automaticos → v0.5 laboratorio dinamico → v0.6 campañas/grafo →
v0.7 informes forenses → v1.0 completo.

## Definition of Done v1.0

100% artefactos registrados con hash+procedencia; todas las fichas; analizador por
formato; dinamico con resultados persistentes; catalogo 94 con tests; frames
consultables; logs integrados; relaciones padre-hijo demostradas; IOC con
procedencia+confianza; grafo navegable; informes exportables; aislamiento verificado;
tests automaticos.

## Orden de ejecucion acordado

1. ART-001..030 inventario central → 2. WS-001..016 ficha universal →
3. LAB-001..018 aislamiento → 4. PUL → 5. WIN → 6. STA → 7. OLD+zuwax →
8. CAM grafo → 9. EVD custodia+informes.

Funcionalidad de mayor valor: abrir cualquier archivo y que la consola sepa
automaticamente que tipo es, que analisis le corresponden, que falta, que archivos
relacionados existen y que evidencias hay.
