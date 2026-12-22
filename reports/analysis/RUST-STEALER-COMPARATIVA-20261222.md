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
