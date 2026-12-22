# x3imvjlb.exe — loader de 3 capas (analisis pasivo, 2026-12-22)

Metodo: extraccion pasiva PyInstaller + desenvuelto en memoria. Nada ejecutado.

## Cadena de ofuscacion documentada

1. **Capa 0** — CArchive PyInstaller (python 3.13, 605 modulos PYZ incluido PyCryptodome completo).
2. **Capa 1** — script propio `x3imvjlb` (17.044 bytes): stub clasico
   `exec(marshal.loads(zlib.decompress(base64.b64decode(...))))` — names observados:
   `__import__, b64decode, decompress, exec, loads, marshal`.
3. **Capa 2** — desenvuelta pasivamente (12.495→37.531 bytes, marshal valido):
   segundo stub `exec(bytes(map(lambda x: ... i ..., encrypted)))` con variable
   `encrypted` — transformacion byte a byte dependiente de posicion (lambda con `i`,
   ints 1-15 en constantes). La inversion exacta requiere reversing manual adicional
   o ejecucion controlada en VM aislada (pendiente MIMS/dinamico).

## Valor defensivo ya obtenido sin la capa final

- Fingerprint de ofuscacion de 3 capas b64+zlib+marshal+bytemap — regla YARA candidata
  para detectar la misma familia de loaders en otros artefactos del corpus.
- Dependencias PYZ: PyCryptodome (AES todos los modos), requests-equivalentes — el payload
  final muy probablemente cifra/roba y exfiltra; consistente con familia clipper/stealer.
- El stub de capa 1 es texto reproducible: patron exacto para deteccion estatica.

## Relaciones

- x3imvjlb.exe opera en el ecosistema wlt56 (ver TRIAGE wave-1 y grafo de campana).
- Tecnica identica a otros loaders python documentados — candidato a arista
  "misma-tecnica" cuando se implemente CMP (FASE 16).

Reproducible: `/old/pyi/<sha256-x3imvjlb>/entry/x3imvjlb` en la consola del laboratorio.
