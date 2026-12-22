# maximusz.exe — stealer Rust de tokens Discord y wallets (2026-12-22)

Metodo: strings pasivos sobre cuarentena XOR decodificada en memoria. Nada ejecutado.

## Caracterizacion

Binario **Rust** (5.6 MB, crates hyper/h2/http/httparse compilados desde
`/root/.cargo/registry` — construido en Linux/toolchain GNU para target Windows).

Capacidades evidenciadas por strings en claro (en español — consistente con el actor wlt56):

- **Robo de tokens Discord**: "Tokens Discord:", "Archivo de tokens de Discord no
  encontrado: %", "Encontrados % tokens en Discord", "Error al conectar/parsear API
  de Discord", reconocimiento de "Discord Extension" e "IndexedDB" — lectura de
  leveldb de clientes Discord y validacion contra la API.
- **Robo de wallets**: ruta de modulo propio `src/modules/wallets/mod.rs` — modulo
  dedicado en el arbol fuente.
- **Red/exfiltracion**: cliente HTTP/2 completo (hyper 0.14) con user-agent Chrome 115.
- **Manipulacion de memoria**: "VirtualProtect failed with code 0x%x" — inyeccion o
  desproteccion de regiones.

## Nota sobre la deteccion YARA previa

La regla PYLOADER_MarshalB64Zlib matcheo maximusz.exe por coexistencia de strings de
la cadena python que distribuye (consistente con zzzzz/maximusz en el grafo), pero el
binario en si NO es un loader python: es el stealer Rust final. La regla detecta la
familia de campaña, no el formato de este artefacto — matiz documentado para FASE 14.

## Relaciones

- maximusz.bat (script homonimo) es probable instalador/launcher — arista existente.
- Ecosistema wlt56/boycots563; mismo actor hispanohablante que UBSER.
