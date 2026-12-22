# Batch-scan pasivo PyInstaller type-`s` (2026-12-22)

**Estado:** RESUELTO como inventario estático. Método: `old_workspace.scan_pyinstaller_batch`,
extracción CArchive/PYZ en memoria, desenvuelto genérico por capas y perfil AST/marshal.
**Nada fue ejecutado ni escrito en claro a disco.** Los tokens Telegram quedan redactados;
solo se conservan bot IDs, chat IDs y fingerprints hash cuando aplica.

## Cobertura

Se inventariaron **9 entradas type-`s`** en 9 binarios PyInstaller accesibles. Cuatro
entradas completan una cadena de ofuscación invertible pasivamente. El visor reproducible
está en `/old/pyi-batch`.

| Artefacto | Entrada | Capas invertidas | Final | Tipo final | Lectura |
|---|---|---:|---:|---|---|
| `maxi.exe` | `ozklkli2` | 4 | 38.949 bytes, `a9be2a330f2b5704ad6c6a3bab8ad5ffe6c7bc1ba019c2acc8303e3978dbdfec` | marshal-code | **Prysmax Python compilado** |
| `os6a5v5a.exe` | `ase2hq2a` | 4 | 10.654 bytes, `8efd26727ae6d6bd3e46d10eaf1559232940cbc3f7b03cc1553b23096761b8be` | python-source | **Prysmax Python fuente** |
| `kamzat.exe` | `max` | 0 | 6.216 bytes, `b6be41fcf6f97d3f0c0aaceb4164dee22eda7a2c7bfbef2833d10bdcb4b447eb` | marshal-code | mismo payload que WCA |
| `postevak.exe` | `osy9i65b` | 4 | 1.534 bytes, `1aa4a1760dcc0ece91061475a3f1f86c14cea181b6194f3bd6386e78efbc6c93` | python-source | downloader ya documentado |
| `x3imvjlb.exe` | `x3imvjlb` | 4 | 10.568 bytes, `eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8` | python-source | Prysmax Python fuente |
| `zzzzz.exe` | `UBSER` | 0 | 5.894 bytes, `722db5082469e9857c9e5e430c3943fc5dd89666d67cfcedc58db05ba999b4cd` | marshal-code | UBSER ya documentado |
| `Windows Compatibility Agent.exe` | `max` | 0 | 22.678 bytes, `d833ae70ba10cc76f60ba78e6a1c01cadf3aed39bde33f18a33c135e4d921e15` | marshal-code | payload WCA Python 3.14 |
| `Windows_Compatibility_Agent.exe` | `max` | 0 | 6.216 bytes, `b6be41fcf6f97d3f0c0aaceb4164dee22eda7a2c7bfbef2833d10bdcb4b447eb` | marshal-code | mismo payload que kamzat |
| `Windows_Compatibility_Agent_Host.exe` | `max` | 0 | 12.400 bytes, `093fce0851be5e1806ec6d83196c92b01ee9e4525c9d5a469d461384c00b4328` | binary/unknown | marshal Python 3.14 no compatible con host 3.13 |

## Hallazgos nuevos

### 1. `os6a5v5a.exe` es otra variante Prysmax Python completa

Cadena invertida:

1. `marshal-chunked-b64-zlib`;
2. byte-map XOR fuente (`xor_key=10`, centinelas 976/5680);
3. `python-b64-zlib`;
4. falsas IPv4 → base64 → zlib.

El final es fuente Python de 10.654 bytes con el lema Prysmax y las mismas capacidades
que x3imvjlb: cadena CDP, credenciales Chromium, cookies Firefox, carteras locales,
extensiones wallet, IP pública y exfiltración Telegram. Comparte con x3imvjlb:

- bot ID Telegram `7567673437` (token redactado);
- chat_id `6820575341`;
- funciones `oBw/kSt/rDx/gWsUrl/...` y estructura casi idéntica.

La diferencia de tamaño respecto a x3imvjlb (10.654 vs 10.568 bytes) indica variante o
build próximo, no artefacto idéntico byte a byte. La regla existente
`PRYSMAX_Python_Stealer_Core` detecta este payload desenvuelto, pero no el contenedor crudo.

### 2. `maxi.exe` contiene una variante Prysmax compilada a marshal con robo gaming

Cadena invertida: byte-map XOR (`xor_key=30`, centinelas 22.721/88.908), chunks
`fire/water/earth/wind`, falsas IPv4 y una capa final base64+zlib que termina en un
code object marshal de 38.949 bytes. No es fuente legible, pero las constantes del
code object bastan para perfilarlo pasivamente:

- lema Prysmax y funciones propias (`random_filename`, `kill_browser_processes`,
  `check_gaming_platforms`, `check_wallets`, ...);
- cadena CDP, Chromium/Firefox, wallets y extensiones;
- **robo/enumeración de plataformas gaming**: Steam, Epic Games, EA, Riot, Ubisoft,
  Battle.net, Roblox, Rockstar y Minecraft;
- exfiltración Telegram con bot ID `7675556882` (token redactado) y el mismo chat_id
  `6820575341` de la operación.

Este es el primer perfil pasivo que conecta `maxi.exe` directamente con Prysmax y con
la infraestructura de exfiltración compartida. `PRYSMAX_Python_Stealer_Core` también detecta
este final marshal desenvuelto; el contenedor crudo sigue siendo negativo.

### 3. `kamzat.exe` y `Windows_Compatibility_Agent.exe` llevan el mismo payload `max`

Ambos type-`s` producen exactamente el mismo marshal final de 6.216 bytes
(`b6be41fc...b447eb`). No son solo misma familia de empaquetado: el payload principal
es idéntico byte a byte tras la extracción pasiva.

### 4. El inventario PYZ queda normalizado por raíces third-party

El batch-scan también resume módulos PYZ sin extraerlos todos. Señales útiles:

- `maxi.exe`: 692 módulos, 23 raíces third-party; destacan `pyautogui`, `PIL`,
  `Crypto`, `websocket`, `requests`.
- `os6a5v5a.exe`/`x3imvjlb.exe`: ~605 módulos, 16-17 raíces; dominan `Crypto`,
  `requests`, `websocket` y dependencias TLS.
- `zzzzz.exe`: 212 módulos, 8 raíces; `psutil` + `requests`, coherente con UBSER.
- `postevak.exe`: 126 módulos, sin raíces third-party fuera de stdlib en su PYZ.

## Robustez del analizador

Durante el primer batch-scan apareció un fallo de disponibilidad del propio analizador:
los code objects marshal de artefactos Python 3.14 pueden cargarse parcialmente en el
host Python 3.13, pero `dis` sobre funciones anidadas puede terminar en `IndexError` o
incluso segfault. El perfil marshal quedó endurecido: solo usa `dis` en el code object
raíz para asignaciones simples y nunca desciende con `dis` a funciones anidadas; el
resto del perfil se deriva de constantes. Esto no ejecuta la muestra y evita que un
artefacto malformado/incompatible aborte el lote.

## Relaciones respaldadas

- `os6a5v5a.exe` ↔ `x3imvjlb.exe`: misma familia Prysmax Python, mismo bot/chat Telegram.
- `maxi.exe` ↔ `x3imvjlb.exe`: misma familia Prysmax en variantes fuente/compilada.
- `kamzat.exe` ↔ `Windows_Compatibility_Agent.exe`: mismo payload final byte a byte.

## Reproducibilidad

- Código: `scripts/dynamic/old_workspace.py::scan_pyinstaller_batch`.
- Consola: `/old/pyi-batch`.
- Regresión: `test_pyinstaller_batch_scan_finds_prysmax_variants_safely` verifica hashes,
  transforms, capacidades, chat IDs, redacción de tokens y ausencia de secretos en la vista.

## Limitaciones

- Los finales `marshal-code` no se decompilan; el perfil usa constantes/nombres, suficiente
  para capacidades de alto nivel pero no para reconstrucción línea a línea.
- `Windows Compatibility Agent.exe` y Host están empaquetados con Python 3.14; el host
  3.13 no debe desensamblarlos en profundidad. Su análisis requiere parser bytecode 3.14
  específico o dinámico aislado.
- El batch-scan no extrae ni ejecuta módulos PYZ individualmente; el inventario de raíces
  es una señal de dependencias, no una clasificación maliciosa por sí misma.
