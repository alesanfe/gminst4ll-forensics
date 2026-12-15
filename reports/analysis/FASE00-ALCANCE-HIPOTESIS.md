# Fase 00 — Alcance, hipótesis y reglas del examen (cierre formal v2)
Fecha: 2026-12-15. Operador: análisis asistido.

## F00-001 Preguntas forenses prioritarias
1. ¿Qué descarga/ejecuta cada componente y qué evidencia lo respalda? → Fases 04-07, 13
2. ¿Qué persiste y cómo sobrevive a reinicios? → Fases 05, 13
3. ¿Qué roba y cómo exfiltra? → Fases 04, 07, 13
4. ¿Cómo se comunica (dead-drops, C2, fallback)? → Fases 04, 07, 09, 13
5. ¿Qué capacidades son reales vs inferidas? → matriz de certeza (F00-004)
6. ¿Quién lo opera y con qué confianza puede atribuirse? → Fases 09, 14

## F00-004 Glosario de certeza (vinculante en todo el corpus)
- **confirmado en artefacto**: presente en bytes/estructura del fichero (ej.: PDB `token_extractor.pdb`)
- **inferido estáticamente**: deducido de código/strings sin ejecución (ej.: regex clipper en IL)
- **observado dinámicamente**: visto en ejecución controlada en el lab (ej.: kamzat resolviendo dropbox.com)
- **corroborado en endpoint**: no aplicable — no hay endpoint víctima real
- **probable**: inferencia fuerte sin confirmación directa
- **no observado**: buscado y no encontrado en la fuente disponible
- **no evaluado**: fuente inexistente o técnica no aplicada

## F00-003 Registro de hipótesis
| ID | Hipótesis | A favor | En contra | Prueba de refutación | Estado |
|---|---|---|---|---|---|
| H1 | TREZ_cor es dropper autocontenido con payload en overlay cifrado | overlay 861MB alta entropía | sin magic conocido | reversing del stub (F04) | ABIERTA |
| H2 | TREZ→SystemSP→github payloads→Pulsar es la cadena completa | strings embebidos, scripts SystemSP, OSINT | — | dinámica completa en lab | PARCIAL CONFIRMADA dinámicamente (primeros eslabones) |
| H3 | Anti-VM de Pulsar bloquea ejecución en VirtualBox | strings anti-VM en IL | **pulsar corre residente en el lab** | — | REFUTADA en la práctica |
| H4 | Clipper multi-moneda activo en runtime | regex 9 monedas en código decompilado | depende de config C2 | test portapapeles en lab | EN PRUEBA (exp-master) |
| H5 | Operador en entorno eslovaco | sk-SK, comentarios eslovacos, Nepomenovaný, milan/max | nombres pueden ser señuelo | atribución real inalcanzable | PROBABLE (confianza media) |
| H6 | safeboot se usa para instalar AV-killer con defensas inactivas | secuencia bcdedit en strings y babuchen.bat | no observada aún | ejecución completa con red | ABIERTA |

## F00-012 Matriz de disponibilidad de evidencia
| Fuente | Estado |
|---|---|
| Muestras originales | DISPONIBLE (hashes verificados) |
| Endpoint víctima / imagen disco | NO DISPONIBLE — fases 10 condicionales cerradas |
| RAM/hiberfil víctima real | NO DISPONIBLE — fase 11 condicional; **sustituto: dumps del lab** |
| PCAP víctima | NO DISPONIBLE — **sustituto: telemetría sysmon/FakeNet del lab** |
| Logs proxy/DNS víctima | NO DISPONIBLE |
| OSINT activo (pastebins/github) | PARCIAL — preservado en backup framework; C2s probablemente muertos |
| Lab aislado autorizado | DISPONIBLE y operativo (gminst4ll-analysis) |

## F00-005/006 Seguridad y secretos
- Ejecución solo en VM sin salida a internet (host-only + FakeNet). Prohibido contacto C2 real.
- Token/chat ID Telegram y datos OSINT personales: zona restringida (framework backup), no publicar en informes externos.

## H-TREZ-GATE-SEEDING-20261215 — gate TREZ tras fallback Pastebin

**Estado:** parcialmente refutada en su forma simple / requiere refinamiento.  
**Evidencia:** EV-DYN-SEEDEXP-20261215, EV-REV-TREZ-ENDGAME-20261215.

Hipótesis original: TREZ no descargaba SystemSP porque no encontraba tokens Discord válidos que exfiltrar. Tras sembrar una clave `os_crypt` DPAPI y tokens sintéticos en tres formatos (crudo, `v10`, texto claro), con Sysmon e infra v3 verificados, TREZ repitió Reddit→Pastebin y salió en <10 segundos sin Telegram/Dropbox/E3s5iTTz ni artefactos. Por tanto la ausencia genérica de tokens no basta como explicación. Debe refinarse a: scan incompatible con la estructura sembrada, excepción/abort durante scan-exfiltración, o condición previa adicional.

El reversing dirigido indica que el orden diseñado es descarga/validación de `%PROGRAMDATA%\archive.rar` antes de escritura y ejecución del batch/VBS; el `wait_loop` del batch no es una causa plausible de impedir la descarga inicial.
