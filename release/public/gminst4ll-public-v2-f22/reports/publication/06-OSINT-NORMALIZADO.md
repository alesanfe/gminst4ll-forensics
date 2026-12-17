# OSINT normalizado y atribución — GMinst4ll v2

**Propósito:** normalizar fuentes, fechas, estado, confianza y límites de atribución.  
**Nota de seguridad:** las URLs exactas, handles, identificadores de bot/chat y parámetros de descarga permanecen en la versión restringida. Esta versión editorial los describe por categoría para evitar republicar infraestructura histórica.

## 1. Fuentes OSINT normalizadas

| Fuente | Fecha de observación | Estado al archivar | Uso en la campaña | Confianza | Ciclo de vida actual |
|---|---|---|---|---|---|
| Pastebin token/configuración | 2026-06-11 | activo/archivado | configuración dinámica de exfiltración | alta | histórico; no verificado en vivo |
| Pastebin URL SystemSP | 2026-06-11 | activo/archivado | gate/descarga de stage-2 | alta | histórico; no verificado en vivo |
| Reddit dead-drop | 2026-06-11/12 | archivado | fallback/distribución de configuración | alta | histórico |
| Dropbox SystemSP | 2026-06-11/12 | enlace documentado | hosting de `SystemSP.rar` | alta | volátil; no tratar como bloqueo vigente |
| Dropbox `start.zip` | reversing/OSINT posterior | enlace documentado | hosting de componente stage-3 | media/alta | contenido original ausente |
| GitHub repositorio de payloads | 2026-06-11 | activo; luego eliminado/privado | hosting de ejecutables | alta | eliminado/privado; snapshot archivado |
| Telegram bot/canal de exfiltración | 2026-06-11 | operativo en observación inicial | exfiltración/C2 ligero | alta como evidencia histórica | no re-verificado |
| YouTube | 2026-06-11/12 | activo; luego reciclado | distribución/engaño | alta | reciclado posteriormente |
| Tumblr | 2026-06-11/12 | activo | tutoriales/distribución | media/alta | histórico |
| MediaFire | 2026-06-10/12 | activo | distribución de variantes | alta | histórico/volátil |
| Discord/sub4unlock | observación inicial | inaccesible o scam | ingeniería social auxiliar | media | histórico |

## 2. Ciclo de vida de indicadores

Los indicadores de plataformas públicas son **volátiles y probablemente caducados**. Tienen valor para reconstrucción histórica, pivot OSINT y contexto, pero no deben tratarse como IoCs de bloqueo vigente sin verificación externa reciente.

| Tipo de indicador | Durabilidad | Uso recomendado |
|---|---|---|
| hashes de muestras | alta | bloqueo/hunting principal |
| rutas/nombres de artefactos host | alta/media | hunting EDR/Sysmon |
| mutex/tareas/marcadores | alta/media | hunting y detección |
| paths específicos de URLs públicas | media/baja | reconstrucción histórica; hunting solo con contexto |
| dominios de plataformas genéricas | baja como indicador aislado | correlación de comportamiento, nunca bloqueo simple |
| handles/alias | baja/media | OSINT y atribución débil, no bloqueo |
| token/chat IDs | alto valor forense restringido | no publicar; usar solo en expediente controlado |

## 3. Infraestructura y patrones de campaña

1. **Abuso de servicios legítimos:** el actor evita infraestructura propia y usa plataformas públicas como dead-drops, hosting y exfiltración.
2. **Rotación/reciclaje:** el repositorio GitHub desapareció o pasó a privado; el señuelo de YouTube fue reciclado posteriormente.
3. **Separación de funciones:** distribución, configuración, payloads y exfiltración usan servicios distintos, aumentando redundancia.
4. **Configuración externa:** componentes clave no llevan toda la configuración embebida; dependen de pastes/dead-drops.
5. **Nombres reutilizados:** `max`, `Windows Compatibility Agent` y nombres tipo sistema aparecen en varias ramas, coherente con un mismo operador o ecosistema compartido.

## 4. Atribución consolidada

**Hipótesis:** operador individual centroeuropeo, probablemente eslovaco, que usa el alias `max` en parte del ecosistema.

**Confianza:** media.

### Indicios favorables

- comentarios/cadenas con rasgos eslovacos o centroeuropeos;
- metadatos y rutas de usuario compatibles;
- uso de plantillas Canva y grabación de tutoriales;
- distribución regional indicada por plataformas de descarga;
- repetición del alias/nombre `max` en artefactos;
- combinación Rust/Python y reutilización de nombres de componentes Windows.

### Contraindicaciones y límites

- Los metadatos son manipulables.
- Los nombres/alias son comunes y no excluyentes.
- Las rutas de usuario pueden pertenecer a autores de plantillas, builders o terceros.
- No existe identidad real confirmada.
- «David Thompson» queda descartado como plantilla, no como identidad.
- La atribución no debe usarse para acusación personal ni enlace público a personas reales.

## 5. Confianza por afirmación

| Afirmación | Confianza | Justificación |
|---|---|---|
| La campaña usó servicios públicos múltiples | alta | fuentes archivadas y reversing convergentes |
| GitHub fue retirado/privatizado posteriormente | alta | observación archivada posterior |
| El señuelo de YouTube fue reciclado | alta | observación posterior |
| El operador reutiliza alias/nombres | media | repetición en artefactos, pero no excluyente |
| Operador centroeuropeo/eslovaco | media | indicios convergentes débiles |
| Identidad personal concreta | no establecida | sin evidencia suficiente |

## 6. Recomendaciones de uso OSINT

1. No republicar URLs exactas ni handles fuera de la versión restringida.
2. Si se requiere verificación viva, hacerla desde infraestructura de investigación controlada y documentar fecha/resultado.
3. Tratar snapshots y capturas como evidencia primaria OSINT; no depender de disponibilidad futura.
4. Priorizar hashes/artefactos host para defensa operativa.
5. Separar siempre «observado», «archivado», «histórico», «inferido» e «hipótesis».

## 7. Fuentes internas

- `reports/analysis/TIMELINE-Y-OSINT.md`
- `reports/analysis/PDF-Y-PERFIL.md`
- `reports/analysis/TREZ-DEADDROP-FALLBACK.md`
- `docs/04_OSINT_Y_CAMPANA_GMINST4LL.md` — documento histórico inicial; usar este anexo como referencia normalizada vigente
