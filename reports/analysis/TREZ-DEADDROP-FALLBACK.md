# TREZ — resolución dead-drop Reddit → Pastebin y relación con E3

Fecha: 2026-12-16  
Estado: análisis estático confirmado; correspondencia dinámica parcial  
Alcance: `TREZ_cor 4.52.3.exe` / cadena SystemSP

## Resumen ejecutivo

La resolución inicial de infraestructura de TREZ ya no es una laguna abierta. El flujo estático queda reconstruido así:

```text
comprobaciones TXT1/TXT2
        ↓
0x14001ad80 — dead-drop inicial
        ├─ primero Reddit:
        │  https://www.reddit.com/user/Over_Media6257/comments/1s5bjdo/miks/.json
        │  parseo JSON data.children[].selftext
        │
        └─ fallback solo si Reddit devuelve error/sentinel:
           https://pastebin.com/raw/FgUMQ9vE
           parseo de al menos dos elementos/líneas
        ↓
dos cadenas de configuración consumidas por el emisor Telegram
        ↓
0x14001c570 — recolección/escaneo local de tokens/datos
        ↓
0x14001bbe0 — envío Telegram sendDocument si hay material recolectado
        ↓
etapa separada E3s5iTTz → Dropbox/SystemSP.rar → batch SystemSP
```

Conclusión principal: **`FgUMQ9vE` no es equivalente a `E3s5iTTz`**. `FgUMQ9vE` es el fallback del dead-drop inicial que acompaña a Reddit y porta la configuración usada por el emisor Telegram. `E3s5iTTz` pertenece a una etapa posterior: resolución del URL Dropbox de `SystemSP.rar`/endgame.

## Evidencia estática

### 1. Selector Reddit/fallback — confirmado

`0x14001ad80` es una envoltura pequeña y decisiva:

- Llama primero a `0x14001ca50` (fetch/parse Reddit).
- Examina el primer qword del resultado contra el sentinel opaco `0x8000000000000000`.
- Si Reddit no produce error, copia `0x30` bytes al objeto de salida y retorna.
- Si Reddit produce error, llama a `0x14001d510` (fetch/parse Pastebin) usando el mismo objeto de salida.

`0x30` bytes corresponden exactamente a dos objetos Rust de tipo string-like de 24 bytes. Por tanto, el contrato interno del dead-drop es un **par de cadenas**, no un blob opaco ni un ejecutable.

### 2. Reddit primario — confirmado

`0x14001ca50` referencia directamente:

```text
https://www.reddit.com/user/Over_Media6257/comments/1s5bjdo/miks/.json
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
```

Las cadenas de parseo observadas en la misma función son:

```text
data
children
selftext
```

El flujo es consistente con lectura del JSON de Reddit, descenso por `data.children[]` y extracción de `selftext`. Si la respuesta HTTP, el JSON o la extracción/split posterior no producen la estructura esperada, la función materializa el mismo sentinel de error que luego activa el fallback.

### 3. Pastebin fallback — confirmado

`0x14001d510` referencia directamente:

```text
https://pastebin.com/raw/FgUMQ9vE
```

La función transforma la respuesta en una secuencia y comprueba explícitamente que el número de elementos sea `>= 2`. Después copia el elemento `0` y el elemento `1` en los dos strings de salida. Si hay menos de dos elementos retorna el sentinel de error.

En la telemetría de laboratorio, las peticiones reales a esta URL aparecen frecuentemente con `User-Agent` vacío tras una respuesta Reddit 403, mientras que la petición Reddit sí usa el UA tipo Chrome. Esto respalda la diferencia de implementación entre ambos fetchers.

### 4. Consumo posterior por Telegram — confirmado con una precisión semántica acotada

En `0x140007e10` (orquestador principal):

1. Si las comprobaciones iniciales lo permiten, se llama a `0x14001ad80`.
2. El par retornado se conserva en el stack.
3. Se llama a `0x14001c570`, que encadena la recolección/escaneo local de material.
4. Solo si esa recolección devuelve un objeto no vacío se llaman conversiones de los dos strings del dead-drop.
5. Ambos strings y el objeto de recolección se pasan a `0x14001bbe0`.

`0x14001bbe0` construye una operación contra:

```text
https://api.telegram.org/bot/sendDocument
chat_id
document
```

Por tanto, está confirmado que el dead-drop inicial alimenta el canal Telegram y que la exfiltración Telegram es condicional a que exista material recolectado.

La correspondencia exacta `primera línea = bot token`, `segunda línea = chat id` está fuertemente inferida por el orden de extracción/llamada y por el formato sintético usado en la infraestructura controlada (`token\nchat_id`). Debe mantenerse esa precisión: **la función del par está confirmada; la asignación exacta de cada posición es inferencia fuerte, no una observación independiente contra un token real del operador**.

## Correspondencia dinámica

Los logs de infraestructura controlada muestran repetidamente la secuencia esperada cuando Reddit se comporta como el dead-drop real documentado (403/bloqueado):

```text
GET www.reddit.com/user/Over_Media6257/comments/1s5bjdo/miks/.json
HTTP-RESP ... status=403 label=reddit-blocked-fallback
GET pastebin.com/raw/FgUMQ9vE
HTTP-RESP ... status=200 label=token-paste
```

Ejemplos representativos en `derived/lab/dyn/seedexp-20261215/infra_hits.partial2.log`:

- 2026-12-15T12:32:00 — Reddit 403 seguido de Pastebin `FgUMQ9vE` 200.
- 2026-12-15T12:40:42 — misma secuencia.
- 2026-12-15T15:56:48 — misma secuencia.

También hay ejecuciones de laboratorio donde Reddit fue servido como 200 sintético y aun así aparece Pastebin poco después. Eso no contradice el selector: el fallback no depende solo del status HTTP; cualquier fallo de parseo/validación dentro del fetch Reddit también produce el sentinel. Además, parte de los hits tempranos con UA PowerShell corresponden a herramientas/sondas del laboratorio, no necesariamente al binario.

## Relación con `E3s5iTTz`

`E3s5iTTz` no interviene en este selector inicial. La secuencia correcta de conceptos es:

| Dead-drop | Etapa | Contenido funcional |
|---|---|---|
| Reddit `Over_Media6257/.../miks/.json` | inicial, primario | par de cadenas para canal Telegram |
| Pastebin `FgUMQ9vE` | inicial, fallback | mismo contrato lógico que Reddit |
| Pastebin `E3s5iTTz` | posterior/endgame | URL Dropbox de `SystemSP.rar` |

Esto explica por qué los hits dinámicos pueden mostrar `FgUMQ9vE` y `E3s5iTTz` cercanos en tiempo sin que sean alternativas entre sí: son resoluciones de dos etapas distintas.

## Estado de certeza

| Afirmación | Estado |
|---|---|
| Reddit se intenta antes que Pastebin | Confirmado estáticamente |
| Pastebin `FgUMQ9vE` es fallback condicional | Confirmado estáticamente |
| El contrato de salida son dos strings | Confirmado estáticamente |
| Reddit parsea `data.children[].selftext` | Confirmado estáticamente |
| Pastebin exige al menos dos elementos | Confirmado estáticamente |
| El par alimenta `sendDocument` Telegram | Confirmado estáticamente |
| Primera línea = bot token y segunda = chat id | Inferido fuertemente |
| Todo hit Pastebin tras Reddit 200 sintético se debe a fallo de parseo | Inferido; no auditable hit a hit sin contenido de respuesta completo |
| `E3s5iTTz` es una etapa posterior distinta | Confirmado por separación funcional y dinámica |

## Artefactos de apoyo

- `derived/lab/systemsp-neutralized/reddit_pastebin_flow.asm`
- `derived/lab/systemsp-neutralized/deaddrop_parser_flow.asm`
- `derived/lab/systemsp-neutralized/main_orchestrator.asm`
- `scripts/static/trez_reversing_utils.py`
- `scripts/dynamic/gminst_infra_server.py`
- `derived/lab/dyn/seedexp-20261215/infra_hits*.log`
