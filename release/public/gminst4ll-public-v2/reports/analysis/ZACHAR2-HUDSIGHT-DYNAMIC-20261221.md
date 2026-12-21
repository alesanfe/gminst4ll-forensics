# zachar2.exe — análisis dinámico en VM: instalador HudSight 2 (lure legítimo) (2026-12-21)

> Experimento dinámico en `gminst4ll-analysis` (reanudada desde savestate, ejecución
> controlada, re-preservada tras el análisis). Muestra: zachar2.exe recuperada del
> historial git del actor (alta <password-redacted>).

## 1. Identificación: instalador Inno Setup de **HudSight 2**

zachar2.exe NO es malware empaquetado ni variante del stealer zachar — es un instalador
**Inno Setup 6.2.2** que despliega **HudSight 2**, software legítimo de crosshair overlay
para videojuegos (hudsight.com, app Qt5 con sistema de licencias). La estructura Delphi
(.itext/.didata/.edata) y el overlay zlb de 12,7 MB son el formato estándar de Inno —
los archivos comprimidos de la instalación, no un payload cifrado custom.

## 2. Ejecución dinámica observada

Instalación `/VERYSILENT` completada en ~2 segundos, exit code 0. Log Inno extraído
(`zlog.txt`): secuencia completamente estándar — archivos HudSight en
`C:\Program Files\HudSight 2\` (app, editor, hooks de inyección overlay 32/64, locales),
capas Vulkan (`HKLM\SOFTWARE\Khronos\Vulkan\ImplicitLayers` — mecanismo legítimo de
inyección de overlay en juegos), clave de desinstalación. Sin ejecución post-instalación,
sin persistencia adicional, sin red observada en la ventana.

## 3. Verificación de binarios instalados (extraídos al host)

| Archivo | Tamaño | Veredicto |
|---|---|---|
| HudSightApp64.exe | 10,6 MB | **Legítimo** — Qt5, URLs hudsight.com/licencias, OCSP digicert, sin IoCs de campaña |
| hooks/hudsight64.dll | 455 KB | **Limpio** — sin red, sin IoCs |
| hooks/hudsightvk64.dll | 284 KB | **Limpio** — Vulkan layer legítimo |

Timestamps de compilación coherentes (2025-01-31) y consistentes con los archivos internos
— el conjunto es una copia del build genuino de HudSight 2.

## 4. Rol en la operación: el lure hecho artefacto

zachar2 es el **componente señuelo** del ecosistema de distribución: el producto legítimo
que la víctima cree estar instalando (herramienta de crosshair para juegos — coherente
con el vector Roblox/mods/cheats documentado en max.lua/Fixer). Encaja en el modelo:
el actor mezcla en el mismo repo contenido legítimo atractivo para la demografía diana
(jugadores) con las etapas maliciosas — la descarga parece una utilidad de juegos y la
cadena maliciosa viaja con ella o es arrastrada por las demás etapas (downloaders Rust,
droppers bat). Posibilidades residuales documentadas: script Pascal del instalador con
lógica condicional no activada en el entorno del lab (sin juegos/Steam), o troyanización
de versiones distribuidas en otros momentos — no observada en esta muestra.

## 5. Lecciones operativas del experimento

- La VM en savestate es reutilizable para detonación controlada: reanudación + guestcontrol
  operativos (credenciales `<usuario>` documentadas en gc.py F27).
- Get-WinEvent sobre el Sysmon de 530 MB **crashea PowerShell** (0xC0000374 heap) — para
  futuras consultas usar exportación filtrada nativa a archivo, no pipeline en memoria.
- Inno Setup instaladores: `/VERYSILENT /LOG=` da el rastro completo de la instalación —
  técnica de triage rápido para instaladores Inno antes de reversing profundo.

## 6. Cierre del inventario del historial git

Con esta caracterización, el arsenal del actor queda completamente triado: downloaders
Rust custom, droppers bat, Prysmax stealer (MaaS), lure legítimo HudSight, cadena propia
WCA/WinDate32 y la evolución miner/clipper v2026. Sin eslabones oscuros restantes en el
inventario recuperado.
