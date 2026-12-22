# x3imvjlb.exe — Prysmax Python stealer recuperado por reversing pasivo (2026-12-22)

**Estado:** RESUELTO estáticamente. Método: extracción PyInstaller en memoria,
`marshal`/`dis` sobre code objects y parseo AST de wrappers. **Nada fue ejecutado,
compilado para ejecución ni escrito en claro a disco.**

## Hallazgo principal

`x3imvjlb.exe` no es solamente un loader grande de la primera ola: empaqueta un
**stealer Python completo de la familia Prysmax**. El payload final recuperado empieza
con el lema `:: prysmax is the best st3al3r ev3r ::` e implementa robo de cookies,
credenciales Chromium/Firefox, carteras locales y extensiones MetaMask/OKX, con
exfiltración ZIP a Telegram.

Es la evidencia más temprana conocida en esta operación del **Prysmax Python original**
(commit del artefacto: 2025-01-09), anterior a las builds Rust de zachar/maximusz
(documentadas como Prysmax v1.0.3). La lectura correcta sigue siendo la ya documentada:
Prysmax es commodity/MaaS; el operador local lo integra en su cadena, no necesariamente
lo desarrolla.

## Identificación

| Campo | Valor |
|---|---|
| Artefacto | `x3imvjlb.exe` |
| SHA256 binario | `4ac67806928ac508d8cf028c17397046629f6d16cc2d9b232f9dac74550a1ecf` |
| Tamaño | 13.905.649 bytes |
| Contenedor | PyInstaller, Python 3.13, 102 entradas CArchive, 605 módulos PYZ |
| Entrada propia | `x3imvjlb` type-`s`, 17.044 bytes descomprimidos |
| SHA256 entrada type-`s` | `f99b12ea61a8b58e741d58e62e08e7b7b9db2128f075131dfb03505affcca613` |

## Cadena completa de ofuscación recuperada

La versión anterior de este informe había llegado hasta la capa 2. El reversing pasivo
de `dis` resuelve ahora toda la cadena. Los hashes siguientes permiten verificar cada
transición sin preservar los payloads intermedios en disco.

| Paso | Transformación | Entrada → salida | SHA256 salida |
|---|---|---:|---|
| 1 | `marshal` + base64 + zlib | 17.044 → 37.531 bytes | `5fd9afdc55cae38601d103981fcf6d90416ce0cbaf3a4399d178cd0355d8712d` |
| 2 | byte-map XOR con centinelas | 37.531 → 9.681 bytes | `d0797b124a89f11e0e4e987b2f7e45e141f106305fe079397c3541d0337059d4` |
| 3 | base64 partido en cuatro strings | 9.681 → 18.716 bytes | `4839096aa9d0722fee5391023c6e20c1f2e8905d333f2d70ffef58bb6ffd2d7f` |
| 4 | falsas IPv4 → base64 + zlib | 18.716 → 10.568 bytes | `eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8` |

### Paso 1 — stub marshal inicial

La entrada `x3imvjlb` es el stub clásico:

```text
exec(marshal.loads(zlib.decompress(base64.b64decode(...))))
```

El literal base64 mide 16.660 caracteres; el stream comprimido mide 12.495 bytes y el
code object marshalled resultante mide 37.531 bytes.

### Paso 2 — byte-map con verificación de clave

El desensamblado pasivo del code object de la capa 2 muestra esta lógica reconstruida:

```text
for i in range(1, 100):
    if encrypted[2192] ^ i == encrypted[3271]:
        exec(zlib.decompress(bytes(map(lambda x: x ^ i,
             encrypted[:2192] + encrypted[2193:3271] + encrypted[3272:]))))
```

Datos exactos invertidos sin ejecutar el bucle:

- `encrypted` es una tupla/lista de 7.378 enteros de rango byte.
- Centinelas: posiciones **2192** y **3271**.
- Valores centinela: `encrypted[2192]=79`, `encrypted[3271]=17`.
- Clave derivada directamente: `79 XOR 17 = 94` (`0x5e`), dentro del rango 1..99.
- Se eliminan ambos centinelas y quedan 7.376 bytes; al aplicar XOR 94 aparece un
  stream zlib válido (`78 9c`) que descomprime a 9.681 bytes de fuente Python.
- El objeto lambda contiene exactamente `x ^ i` según `dis` (`LOAD_FAST x`,
  `LOAD_GLOBAL i`, `BINARY_OP ^`).

### Paso 3 — base64 fragmentado con padding señuelo

La fuente de 9.681 bytes no es el payload final. Define cuatro strings ruidosos y
recorta el padding antes de concatenarlos:

| Variable | Slice | Longitud útil |
|---|---:|---:|
| `fire` | `[65:2276]` | 2.211 |
| `water` | `[91:2302]` | 2.211 |
| `earth` | `[47:2258]` | 2.211 |
| `wind` | `[68:2279]` | 2.211 |

Concatenados forman 8.844 caracteres base64 (múltiplo de 4). Decodifican a 6.633 bytes
zlib, que descomprimen a 18.716 bytes de otro wrapper Python.

### Paso 4 — falsas IPv4 como transporte de bytes

El wrapper de 18.716 bytes define `ip_table` con **1.104 falsas direcciones IPv4**. No
son IOCs de red: cada octeto es simplemente un byte decimal. Concatenando los cuatro
octetos de cada entrada se obtienen 4.416 bytes ASCII de base64; tras base64 quedan
3.312 bytes zlib y tras descompresión los 10.568 bytes del payload final.

Esta distinción importa para inteligencia: **ninguna de las 1.104 IP-like strings debe
exportarse como IOC**; son contenedores de datos.

## Payload final Prysmax (10.568 bytes, 201 líneas)

SHA256 del fuente final recuperado:
`eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8`.

Imports principales: `sqlite3`, `win32crypt`, `Crypto.Cipher.AES`, `zipfile`,
`requests`, `websocket`, `subprocess`. Funciones internas: `kSt`, `rDx`, `gWsUrl`,
`rCv`, `dP`, `gDpw`, `gFfc`, `xCwFvQ`, `hUvPzQ`, `sTt`, `main`.

### Capacidades confirmadas por lectura AST/fuente

1. **Cadena CDP de robo de cookies** (L28-L47): termina el proceso del navegador con
   `taskkill /F /IM`, lo relanza con `--restore-last-session`,
   `--remote-debugging-port=9222`, `--remote-allow-origins=*`, `--headless` y
   `--user-data-dir=<perfil real>`, consulta `http://localhost:9222/json` y usa el
   WebSocket CDP para invocar `Network.getAllCookies`. Convierte el resultado a formato
   Netscape.
2. **Credenciales Chromium** (L70-L96): lee `Login Data` y `Local State`, extrae
   `os_crypt.encrypted_key`, lo desprotege con DPAPI (`CryptUnprotectData`) y descifra
   contraseñas AES-GCM. Objetivos: Chrome, Edge, Brave y Opera.
3. **Cookies Firefox** (L98-L111): recorre perfiles y consulta `moz_cookies` en
   `cookies.sqlite`.
4. **Carteras locales** (L118-L130): copia ficheros/directorios de Armory, Atomic,
   Bitcoin, Bytecoin, Coinomi, Dash, Electrum, Ethereum, Exodus, Guarda, Litecoin,
   Monero, MyMonero y Zephyr hacia una carpeta temporal aleatoria.
5. **Extensiones wallet de navegador** (L132-L148): copia datos de extensiones en
   Brave/Chrome/Chromium/Edge/Opera. IDs observados:
   - `nkbihfbeogaeaoehlefnkodbefgpgknn` — MetaMask
   - `ejbalbakoplchlghecdalmeeeajnimhm` — variante MetaMask
   - `mcohilncbfahbmgdjkbpemcciiolgcge` — OKX
6. **Exfiltración Telegram** (L150-L159): consulta `https://api.ipify.org` para etiquetar
   la víctima por IP pública, empaqueta todo en ZIP temporal aleatorio y lo envía con
   `sendDocument` a un bot/chat de Telegram.
7. **Limpieza parcial de navegador** (L189-L190): cada navegador relanzado se vuelve a
   terminar en el `finally`; no hay persistencia ni mecanismo C2 interactivo en este
   payload. Es un stealer one-shot orientado a colección y exfiltración.

### IOCs y huellas

| Tipo | Valor | Nota |
|---|---|---|
| URL/dominio | `https://api.telegram.org/bot<token-redactado>/sendDocument` | exfiltración Telegram; host `api.telegram.org` |
| dominio | `api.ipify.org` | descubrimiento de IP pública |
| Telegram bot ID | `7567673437` | bot distinto de los documentados antes |
| Telegram chat_id | `6820575341` | **mismo chat_id de TREZ/WCA/GMinst4ll** |
| token Telegram | redactado | SHA256 del token completo: `1e331a4aceeae49e1aa6959066b94efbd81fc8d6ea7c1499ca15f61fbe231c59` |
| CDP local | puerto `9222`, `/json` | indicador de comportamiento, no IOC de red externo |
| extensiones | IDs MetaMask/OKX listados arriba | robo de extension wallet |

El secreto del token no se reproduce aquí deliberadamente. La huella SHA256 permite
comparar variantes sin exponer la credencial en informes.

## Relaciones nuevas de campaña

1. **x3imvjlb ↔ postevak: mismo crypter/plantilla.** La cadena usa los mismos cuatro
   primitivos que `postevak` (byte-map XOR con centinelas, base64+zlib+marshal,
   fragmentación `fire/water/earth/wind`, falsas IPv4). La implementación genérica
   validada contra postevak reproduce exactamente el hash final documentado
   `1aa4a1760dcc0ece91061475a3f1f86c14cea181b6194f3bd6386e78efbc6c93`.
   Las posiciones/llaves difieren (postevak: 24.027/27.165, XOR 72; x3imvjlb:
   2.192/3.271, XOR 94), lo cual indica builder común con parámetros aleatorios, no
   copia byte a byte.
2. **x3imvjlb ↔ zachar/maximusz: familia Prysmax.** x3imvjlb contiene el stealer Python;
   zachar/maximusz son builds Rust de Prysmax v1.0.3. No son el mismo código ni la misma
   implementación, pero sí la misma familia commodity integrada por el mismo operador.
3. **x3imvjlb ↔ WCA/TREZ: infraestructura de exfiltración compartida.** El chat_id
   `6820575341` ya estaba documentado en la cadena TREZ/GMinst4ll y en WCA v2026. Su
   aparición hardcodeada en este Prysmax de enero 2025 conecta la primera ola con la
   monetización/exfiltración posterior del mismo operador.

## Valor defensivo

- Confirma en una segunda implementación (Python, además de Rust) la cadena CDP:
  `taskkill` → navegador relanzado con `--remote-debugging-port` → consulta local
  `/json` → WebSocket `Network.getAllCookies`. Es una señal de detección de altísimo
  valor y baja legitimidad en estaciones de usuario.
- Las rutas `Login Data`, `Local State`, `cookies.sqlite`, extension IDs MetaMask/OKX y
  escritura masiva en `%TEMP%` seguida de `sendDocument` componen analytics específicos.
  Detecciones implementadas: `detection/yara/prysmax_python_stealer.yar` (payload
  desenvuelto/memoria) y `detection/sigma/prysmax_cdp_browser_relaunch.yml` (Sysmon).
- La técnica de falsas IPv4 explica por qué un escaneo IOC ingenuo inflaría la telemetría:
  hay que decodificar contenedores antes de exportar indicadores.

## Reproducibilidad

- Entrada de consola: `/old/pyi/<sha256-x3imvjlb>/entry/x3imvjlb`.
- Implementación pasiva: `scripts/dynamic/old_workspace.py::unwrap_python_loader` y
  `profile_python_source`.
- Tests: `test_loader_unwrap_x3imvjlb_full_chain` y
  `test_loader_unwrap_postevak_generic_family` verifican hashes, posiciones centinela,
  claves, transforms y perfil final.

## Limitaciones

- El payload final fue leído estáticamente; no se ejecutó ni se validó contra una sesión
  dinámica. Las capacidades son hechos de código, no observación de comportamiento.
- No consta persistencia en este payload; si la cadena la instala, debe buscarse en los
  loaders/droppers asociados.
- El token Telegram queda redactado en documentación. Su verificación activa contra API
  no forma parte de este análisis y no es necesaria para la detección.
