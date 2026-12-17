# Anexos señuelo: `IF IT DOESNT WORK.pdf` y `profile1.ini`

**Fecha:** 2026-12-14 | **Tareas:** P1-085..097 | **Artefactos:** `derived/extraction/gminst4ll-inner/` (hashes verificados)

## 1. PDF señuelo (P1-085..093)

| Campo | Valor |
|---|---|
| SHA256 | `0c53162d9fffaaffa5d72e56f4fd4b5fa3d3f49e54c04bfc3a560fe2b3a3c9d2` |
| Tamaño | 1,309,334 bytes |
| `/Lang` | **`sk-SK`** (eslovaco) — indicio de idioma/plantilla |
| `/Author` | «David Thompson» — nombre seudónimo anglosajón, probablemente falso/plantilla Canva |
| `/Creator` `/Producer` | **Canva** (plantilla online) |
| CreationDate/ModDate | 2026-03-13 22:16 UTC |
| JavaScript/EmbeddedFile/Launch/OpenAction/URI | **ausentes** — sin código activo |
| `/AA` | 9 ocurrencias — acciones adicionales de anotaciones/páginas (típicas de exportaciones Canva; no maliciosas per se, revisión manual no reveló ejecución) |

Contenido textual extraído (title/body): *«IF IT DOESN'T WORK — 1. Locate Fixer.bat in the installation directory. 2. Right-click on Fixer.bat and select "Run as administrator". 3. Wait for the proces[s]…»*

**Conclusión funcional (P1-088/089):** el PDF no es solo señuelo visual: es **ingeniería social activa** que instruye ejecutar un `Fixer.bat` como administrador. Sin embargo **ningún `Fixer.bat` existe** en ningún contenedor del caso (verificado en los 25 artefactos extraídos). Interpretaciones: (a) la instrucción espera que la víctima ejecute/renombre el propio `TREZ_cor 4.52.3.exe` creyendo arreglar la instalación; (b) artefacto residual de una versión anterior de la campaña que sí incluía Fixer.bat; (c) distractor. Confianza: indicio. (P1-090)

**Valor de atribución (P1-091/092):** `/Lang sk-SK` converge con comentarios eslovacos de WCA-Host, `Nepomenovaný` y subida desde Eslovaquia — mismo perfil centroeuropeo, siempre como indicio (metadato de plantilla, no prueba). «David Thompson» se descarta como seudónimo de plantilla.

## 2. profile1.ini (P1-093..097)

Contenido íntegro (1,782 bytes) — configuración de perfil estilo **OBS Studio/x264**:

```ini
[General]
Name=Nepomenovaný
[Output]
Mode=Simple
FilenameFormatting=%CCYY-%MM-%DD %hh-%mm-%ss
...
```

- `Nepomenovaný` = «sin nombre» **en eslovaco** (en checo sería «Nepojmenovaný» — la forma con -menov- es eslovaca). Indicio de idioma adicional, convergente.
- Rutas referenciadas en análisis previo: `C:/Users/<usuario>/Desktop/hajzel1` y `C:\Users\<usuario>\Videos` — usuario **«<usuario>»** (nombre centroeuropeo común), `hajzel` = vulgarismo checo/eslovaco («baño», coloquial).
- **Función en el paquete (P1-096):** es un fichero señuelo para simular una aplicación legítima de grabación/streaming (coherente con la temática GMiner/herramienta). No contiene configuración operativa del malware. Indicio de que el operador graba o simula grabar vídeos de tutoriales — **consistente con el canal YouTube de distribución** (`асьминог`) y Tumblr de tutoriales. (P1-097)

## 3. Síntesis de indicios de idioma/origen (todos indicio, ninguno prueba)

| Indicio | Fuente | Valor |
|---|---|---|
| `/Lang sk-SK` | PDF | medio |
| `Nepomenovaný` (forma eslovaca) | profile1.ini | medio |
| comentarios `sa/súbor/žiadne/zmazaný` | WCA-Host | medio-alto |
| `C:\Users\<usuario>` + `hajzel1` | profile1.ini/rutas | medio |
| MediaFire subido desde Eslovaquia | OSINT | medio |
| «David Thompson» | PDF | nulo (plantilla) |
