# Comparativa pasiva de binarios Rust del corpus (2026-12-22)

Metodo: strings en memoria (cuarentena XOR decodificada), conteo de marcadores por
categoria. Nada ejecutado. Datos crudos reproducibles desde la consola.

## Tabla de capacidades (strings en claro)

| artefacto | rust-refs | discord | wallet | creds | telegram | vprotect | modulos propios |
|---|---|---|---|---|---|---|---|
| zachar.exe | 438 | 19 | 2 | 79 | 3 | 2 | cookies, credentials/{browser,crypto,utils}, discord, games |
| maximusz.exe | 465 | 45 | 4 | 200 | 3 | 2 | apps, cookies, credentials/{browser,crypto,gecko,utils}, ... |
| Fixer.exe | 473 | 0 | 1 | 10 | 0 | 0 | — |
| bathman.exe | 44 | 0 | 1 | 0 | 0 | 0 | — (stub) |
| PAROHY.exe | 45 | 0 | 1 | 0 | 0 | 0 | — (stub) |
| zachar2.exe | 0 | 0 | 0 | 40 | 0 | 1 | — (empaquetado Inno) |
| mims.exe / zuwax.exe | 0 | 0 | 0 | 0 | 0 | 0 | — (empaquetados) |

## Conclusiones

1. **zachar.exe y maximusz.exe son builds del mismo codigo fuente**: comparten el arbol
   `src/modules/credentials/{browser,crypto,utils}.rs`, `cookies.rs`, `discord/mod.rs` —
   no es similitud generica de crates publicos, es estructura de modulos propia identica.
   maximusz es build mas completa (mas modulos: apps, gecko; mas volumen de strings).
   zachar incluye `games/mod.rs` (robo de credenciales de juegos).
2. **bathman.exe/PAROHY.exe (~270KB) son stubs reducidos Rust** — perfil distinto,
   consistente con loaders/documentado en triage previo.
3. **Fixer.exe** comparte toolchain y algo de superficie de credenciales pero sin modulo
   discord — relacionado pero distinto (posible version temprana, ya documentado v1).
4. mims/zuwax/zachar2 no exponen strings — empaquetado/cifrado, coherente con lo previo.

## Aristas de grafo respaldadas

- zachar.exe —[misma-familia]→ maximusz.exe: **hecho** (este documento) — mismo arbol fuente.
- zachar2.exe —[version-empaquetada-de]→ zachar.exe: indicio reforzado (creds:40 compartidos).

## Cuantificacion zachar vs maximusz (ampliacion)

- **3.202 strings exactos compartidos** de 3.454 totales en zachar (**92,7%**) y 4.109
  en maximusz — solapamiento abrumador, muy por encima de lo explicable por crates comunes.
- Cadenas compartidas significativas: rutas de clientes Discord ("Discord Canary",
  "PTB", "Development"), "Discord Tokens: ", "Token descartado (falso positivo): ",
  `src/modules/wallets/mod.rs` — incluida la logica de filtrado de falsos positivos,
  identica en ambas builds.
- Layout PE casi identico (mismas 10 secciones Rust tipicas; maximusz anade .rsrc);
  imphash distinto (306 vs 314 imports) — consistente con **dos builds del mismo
  fuente en momentos distintos**, no con copia byte a byte.

## Endpoints y objetivos de exfiltracion (ampliacion 2)

Extraidos pasivamente de strings. IOCs operativos:

- **maximusz.exe roba sesiones sociales** ademas de tokens Discord: endpoints marcados
  `[SOCIAL]` en el binario para `discord.com/api/v9/users/@me`, **Instagram**
  (`i.instagram.com/api/v1/accounts/current_user`, `/users//info`), **Reddit OAuth**
  (`accounts.reddit.com/api/access_token`, `oauth.reddit.com/api/v1/me`) y **TikTok**
  (`api.tiktok.com/aweme/v1/...`) — modulo de robo de sesiones multi-plataforma.
- **zachar.exe y maximusz.exe** geolocalizan victimas via `api.ipify.org` + `ipwhois`.
- `http://localhost:/json` en ambos — patron de acceso al endpoint de depuracion de
  Chromium (CDP) para extraccion de cookies/sesiones del navegador en ejecucion.
- **Fixer.exe** referencia `raw.githubusercontent.com/Mod...` — descarga de segunda
  etapa desde GitHub, consistente con su rol de loader temprano ya documentado.

Accion defensiva directa: bloqueo/alerta de los endpoints sociales listados y de
`localhost/json` (CDP) en EDR; busqueda de `access_token` OAuth de Reddit en logs.

## Robo de credenciales de navegador (ampliacion 3)

- Ambos stealers localizan el fichero **`Local State` de Chromium** (contiene la clave
  maestra AES para descifrar contraseñas/cookies almacenadas) con manejo de errores en
  español: "Archivo Local State no encontrado", "Buscando Local State final en: ",
  "Error parseando JSON de Local State: ".
- Navegadores objetivo visibles: **Chrome/Chromium, Brave, Opera GX, Yandex, Edge** —
  combinado con el abuso del endpoint CDP (`localhost/json`) cubre tanto extraccion de
  perfiles en disco como sesiones vivas.
- "Wallets Found: " confirma enumeracion de monederos; modulo `wallets/mod.rs` en ambas
  builds.
- maximusz incorpora **logica anti-timeout** en el robo de Discord ("[DISCORD TIMEOUT]
  - Excedido tiempo total") — control de ejecucion para entornos lentos/analisis.

## Clipboard y wallets (ampliacion 4)

- **Resultado negativo documentado**: ningun artefacto contiene wallets del atacante
  hardcodeadas (escaneo BTC/ETH/TRX/XMR sobre contenido completo) — las direcciones de
  destino se obtienen en runtime desde C2/config, lo que eleva el valor de la captura
  de trafico en el dinamico.
- **zachar.exe/maximusz.exe roban el contenido del portapapeles** ("Clipboard: ",
  GetClipboardData); maximusz lo persiste en disco ("Error al crear directorio para
  guardar clipboard: ") — robo de datos copiados (semillas, direcciones, contraseñas),
  no solo sustitucion clipper.
- **zuwax.exe registra AddClipboardFormatListener** — monitorizacion activa del
  portapapeles coherente con comportamiento clipper en el loader empaquetado.

## Cadena de ataque CDP y anti-analisis (ampliacion 5)

- **Cadena CDP completa documentada**: zachar/maximusz enumeran procesos con `tasklist`,
  terminan navegadores con `taskkill` y los relanzan con `--remote-debugging-port=` (y
  `--headless` en ocasiones) para volcarse las sesiones/cookies via `localhost/json` —
  por eso el endpoint CDP aparecia en las cadenas. Deteccion directa implementada en
  `detection/sigma/prysmax_cdp_browser_relaunch.yml` (navegador + `--remote-debugging-port=`
  + `--user-data-dir=`) y cobertura estática en `detection/yara/prysmax_rust_stealer.yar`.
- **Fixer.exe** implementa `IsDebuggerPresent` — anti-depuracion clasica.
- Matiz honesto: los strings Debugger*Attribute de zuwax.exe son metadatos estandar de
  .NET (zuwax seria binario .NET, no Rust) — NO evidencia de anti-analisis; se descartan.
- **Resultado negativo**: sin persistencia visible en los propios stealers Rust — la
  persistencia la aporta la cadena (UBSER schtasks, SystemSP startup) no el stealer
  final, coherente con la division de fases documentada.
