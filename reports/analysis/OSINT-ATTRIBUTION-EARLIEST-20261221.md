# OSINT de atribución + payloads tempranos de la operación (2026-12-21)

## 1. Infraestructura OSINT pasiva — verificación de mecanismos dead-drop

| Activo | Estado | Detalle |
|---|---|---|
| Steam `76561198706468067` | **VIVO** | **el nombre del perfil ES literalmente `194.59.30.238:4782`** — el dead-drop es el persona name, el RAT parsea la página pública. Nivel 0, país declarado "Ain Defla, Algeria" (falso/irrelevante) — cuenta burner monopropósito |
| Pastebin `E36WULax` | **VIVO** | sigue sirviendo `194.59.30.238:4782` en crudo (2026-12-21) — sin rotación desde junio |
| GitHub `boycots563` | activo | 1 solo repo público (wlt56) — cuenta monopropósito de hosting |
| GitHub `duk452dukekin` | **404** | eliminada o renombrada — el dead-drop txt vía esta cuenta está caído |
| GitHub `dingomakido-web` | activo | 1 repo `lulioooo` (clipper) — throwaway de un commit |
| Reddit `ShotPapaya2748` | sin verificar | la API pública bloquea la consulta anónima; coherente con su retirada de los dead-drops en v2026 |

Lectura: el C2 `194.59.30.238:4782` lleva **más de un año estable** publicado en dead-drops —
infraestructura de larga duración sin rotación, indicio de operador pequeño sin presión
defensiva efectiva sobre su infraestructura.

## 2. bathman.exe — el primer payload de la operación (2025-01-02)

Rust, 269 KB, compilado el mismo día del primer commit. Es el ancestro directo de
usb_file_downloader/Fixer: descarga `zuwax.exe` como **`%TEMP%\RuntimeBroker.exe`** —
**el IoC RuntimeBroker estaba en la operación desde el día uno** — genera batch auxiliares
y lanza la cadena. La arquitectura Rust-downloader + github-drop + bat-stages es fundacional,
no una evolución posterior.

## 3. Los "bat" de 8 MB — droppers políglota ofuscados

`Lssasdsadli.bat` y `sa5s5a5as5Loli.bat` (8,3 MB cada uno) son batch políglota:
cabecera batch legítima + **ofuscación por variables basura aleatorias** (`%XlJgzzZKzsogpiopPG%`
intercaladas para romper firmas/visores) + **binario MZ embebido** en el cuerpo. Técnica de
empaquetado primitiva pero efectiva contra detección estática de la época temprana.

## 4. PAROHY1.bat — el dropper UAC original (enero 2025)

Plantilla de la que derivan maximusz/PROMOTIO: bucle UAC infinito, `Add-MpPreference
-ExclusionPath 'C:\'` (la exclusión total original), descarga de zuwax.exe como
RuntimeBroker.exe + os6a5v5a.exe con nombre aleatorio + Lssasdsadli.bat, esperas activas
de descarga y auto-borrado. La familia de droppers completa comparte este esqueleto.

## 5. Corrección de timeline: la versión minera de WCA data de 2025-11

`Windows Compatibility Agent.exe` subido al repo el 2025-11-04 es **byte-idéntico**
(sha256 `adf6975c…`) al WCA v2026 descargado en diciembre 2026. Implicaciones:

1. El pivote a cryptomining/clipper se produjo **a más tardar en noviembre 2025** — mucho
   antes de lo estimado (septiembre 2026). La cadena minera lleva más de un año sin rotación.
2. El clipper (`lulilo.rar`, repo de 2026-09) es la novedad real de 2026; el orquestador
   miner ya existía.
3. La campaña analizada en laboratorio (junio 2026, TREZ/SystemSP/WinDate32) convivió en el
   tiempo con la cadena minera ya desplegada — el actor mantiene líneas paralelas, no
   sustituciones.

## 6. maximusz.exe — triado como versión compilada del bat

5,6 MB, sin indicadores nuevos en triage rápido (misma lógica que maximusz.bat compilada
a exe, posiblemente BatToExe/PS2EXE — consistente con la observación de Cipher Tech sobre
"BatToExeConverter compiled" en el ecosistema Prysmax). Sin valor incremental de análisis.
