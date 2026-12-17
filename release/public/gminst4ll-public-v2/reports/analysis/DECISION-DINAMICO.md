# Decisión formal sobre análisis dinámico

**Fecha:** 2026-12-14 | **Tareas:** P2-015..026

## Decisión: DIFERIDO — no ejecutar en el entorno actual

El análisis dinámico de estas muestras requiere **VM Windows aislada, con GUI, sin red real** (FakeNet/INetSim), snapshots y tooling (Procmon, Sysmon, Wireshark, x64dbg/dnSpy). El entorno actual es el **host de trabajo del usuario** — ejecutar aquí malware real, aun con AV desactivado, es inaceptable: el propio caso documenta sabotaje de Windows Update, killer AV, safeboot forzado y anti-forense. La documentación original ya registró la VM como no funcional en este equipo.

## Lo que queda pendiente para el laboratorio (backlog diferido)

| Tarea | Objetivo | Prioridad lab |
|---|---|---|
| P2-016/017 | Procmon + FakeNet durante ejecución de TREZ_cor | alta — confirma persistencia, archive.rar, orden Reddit/Pastebin |
| P2-018 | captura de red real vs INetSim | alta — exfil Telegram observable |
| P2-019 | mutex `Global\{TOKEN-EX-}` (inferido) | media |
| P2-020 | comportamiento sin red (degradación) | media |
| P2-021/022 | memoria + extracción config AES-GCM de Pulsar (hook runtime o Volatility) | alta — único camino real a la config |
| P2-023 | API Monitor para clipper/clipboard | media — resolvería la hipótesis de 9 monedas |
| P2-024..026 | capture.pcapng real, Sysmon EVTx, integración a evidencia | con las anteriores |

## Criterios de aceptación para ejecutar algún día

1. VM Windows desechable, snapshot limpio, sin acceso a red real ni al host.
2. Red simulada (INetSim) o vlan aislada con sinkhole.
3. Copias de trabajo desde `derived/` — nunca originales.
4. Resultados a `evidence/dynamic/` con cadena de custodia.

**Estado backlog:** P2-015 cerrada con esta decisión documentada; P2-016..026 = **DIFERIDO** (no cancelado) a la espera de laboratorio.
