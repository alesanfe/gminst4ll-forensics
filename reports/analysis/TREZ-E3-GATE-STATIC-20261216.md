# TREZ — reanálisis estático del gate `E3s5iTTz` y de la hipótesis Tokio

**Fecha:** 2026-12-16. **Alcance:** análisis estático defensivo; no se ejecutó la muestra en el host. Artefactos derivados: `derived/lab/systemsp-neutralized/e3_reqwest_detail.asm`, `e3_execute_detail.asm`, `tokio_reactor_panic.asm`, `reactor_ref.asm`, `direct_calls.pkl`.

## 1. Resultado corto

El gate queda **mejor acotado**, pero la causa exacta sigue sin poder afirmarse:

- **Confirmado:** el fallo se produce dentro de la obtención/validación del paste `E3s5iTTz`, antes de cualquier intento Dropbox.
- **Confirmado:** existe una capa real de `catch_unwind` que transforma un panic Rust en un sentinel opaco; por tanto, el valor final `0x8000000000000000` visto por el orquestador no distingue por sí solo entre **panic capturado** y **error ordinario reqwest/red/parseo**.
- **Confirmado:** el binario contiene maquinaria de panic Tokio `there is no reactor running...`, pero el grafo de llamadas directas no demuestra que esa ruta sea alcanzable desde el executor de la petición E3. La presencia de dispatch indirecto/vtables impide usar esa no-alcanzabilidad directa como prueba negativa.
- **Conclusión corregida:** la hipótesis Tokio sigue siendo plausible, pero debe mantenerse como **inferida/no probada**. La evidencia dinámica sí apoya un fallo **pre-red** — no se observa hit a `E3s5iTTz` ni siquiera con infra controlada — no prueba que sea específicamente `no reactor running`.

## 2. Cadena de control estática confirmada

```text
0x140006b90  endgame/Dropbox orchestrator
  └─ call 0x14001abd0
       └─ call 0x1400085a0
            └─ call 0x140016560        wrapper catch_unwind/resultado
                 └─ 0x14000d840
                      └─ 0x14002e210
                           └─ 0x140004100   fetch/validación E3s5iTTz
```

En `0x140006b90`:

- si `[ret] == 0x8000000000000000`, salta a la salida temprana y retorna false;
- **no** construye la petición Dropbox ni emite red Dropbox;
- por tanto el gate E3 es anterior y necesario, no una preferencia opcional.

## 3. `0x140004100` sí es la petición Pastebin E3

La función `0x140004100` referencia directamente:

- `https://pastebin.com/raw/E3s5iTTz`;
- `User-Agent`;
- UA Chrome-like;
- `Accept: */*`;
- timeout de 30 segundos;
- construcción/ejecución de una petición tipo reqwest.

Esto corrige cualquier lectura ambigua anterior: no es solo “inicialización async”; es la función concreta de fetch/validación del paste. Si no aparece hit `E3s5iTTz`, las posibilidades principales son:

1. error antes de abrir socket/TLS — construcción cliente, executor, runtime, resolver o configuración TLS;
2. panic antes de la emisión de red, capturado y oculto;
3. error de validación/transformación posterior solo si el hit existiera — pero no existe en las corridas relevantes, así que esta opción no explica las corridas sin hit.

## 4. Sentinel y `catch_unwind`

`0x1400166b0` tiene la estructura clásica de wrapper de `catch_unwind`:

- invoca el closure recibido;
- retorna `0` en flujo normal;
- el landing pad retorna `1` si hay panic/unwind.

`0x140016560` traduce panic a sentinel `0x8000000000000001`. Después `0x14001abd0`, mediante `0x1400259c0`, normaliza ese resultado a `0x8000000000000000`, el mismo sentinel que también puede producir `0x140004100` por error ordinario.

Consecuencia forense importante: **el sentinel final no discrimina panic de error no-panic**. La afirmación “fue Tokio” no puede derivarse solo del sentinel ni de la salida temprana.

## 5. Qué se puede afirmar sobre Tokio

Existe una función `0x14055d950` que construye/entrega dos mensajes de panic/contexto:

- `The Tokio context thread-local variable has been destroyed.`
- `there is no reactor running, must be called from the context of a Tokio 1.x runtime`

Esa función es referenciada por `0x140573440`, que a su vez tiene llamadores en varias funciones de runtime/async (`0x1403b8a10`, etc.). Se construyó un grafo de llamadas directas (`259.399` edges) y no apareció camino directo desde `0x14003da10` — executor de la petición — hasta `0x140573440`.

Esto debe interpretarse con cuidado:

- **No prueba** que Tokio sea la causa: no hay evidencia dinámica del mensaje ni del panic concreto.
- **Tampoco lo descarta:** el executor usa closures/vtables/llamadas indirectas; un grafo solo de llamadas directas es incompleto.
- La presencia del string por sí sola puede deberse a código Tokio enlazado en el binario, aunque esté referenciado por maquinaria real y no sea mero ruido.

## 6. Evaluación dinámica acumulada

Los experimentos previos mostraron:

- Reddit/Pastebin inicial sí se repiten;
- no hay hit `E3s5iTTz`;
- no hay Dropbox ni marcadores posteriores;
- la variante lab-only que fuerza el endgame valida el resto de la cadena.

Esto hace fuerte la conclusión de un fallo **pre-red dentro de E3**. Pero no separa estas causas:

- panic `no reactor running`;
- error creando runtime/cliente;
- error TLS/proxy/local antes de emitir;
- error de configuración reqwest/hyper;
- otra excepción capturada.

## 7. Qué prueba sí cerraría la causa

Para convertir la inferencia en hecho habría que instrumentar una ejecución controlada con una de estas técnicas:

1. breakpoint/depurador en `0x140004100`, `0x14003da10` y en los retornos de `0x14001abd0`;
2. volcado de los 24 bytes de resultado antes de la normalización de `0x14001abd0`;
3. breakpoint en `0x140573440`/`0x14055d950` para ver si el panic Tokio se materializa;
4. logging/patch lab-only que preserve el discriminante interno `0x8000000000000001` frente al error ordinario `0x8000000000000000`.

No se hizo en esta sesión porque requiere depuración dinámica intrusiva nueva en VM; además el endgame downstream ya está validado con patch controlado.

## 8. Estado final de certeza

| Afirmación | Estado |
|---|---|
| E3 es gate obligatorio antes de Dropbox | confirmado |
| `0x140004100` construye la petición a `pastebin.com/raw/E3s5iTTz` | confirmado |
| La salida temprana evita cualquier red Dropbox | confirmado |
| `catch_unwind` oculta/normaliza panics | confirmado estructuralmente |
| El fallo ocurre antes de emisión de red E3 en las corridas analizadas | fuerte inferencia dinámica |
| El fallo es específicamente `there is no reactor running` | no probado |
| El fallo es específicamente un panic Tokio | no probado |
