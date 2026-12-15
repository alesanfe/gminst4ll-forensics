# Correlación endpoint-red: atribución de proceso para dominios de campaña

Fecha: 2026-12-16. Método: Sysmon EID 22 (DNS por proceso) + EID 3 (conexión por proceso) contra dominios de la campaña. Script: `scripts/detection/correlate_suricata_sysmon.py`.

## Atribución directa Sysmon (dominio → proceso)

| dominio | proceso | eventos | EIDs | ventana |
|---|---|---:|---|---|
| `pastebin.com` | `<unknown process>` | 2 | [22] | 2026-12-15T11:22:43 .. 11:22:43 |
| `www.reddit.com` | `C:\tools\TREZ_cor.exe` | 1 | [22] | 2026-12-15T11:22:42 .. 11:22:42 |

## Secuencia DNS→conexión mismo proceso (ventana 120s)

- `2026-12-15T11:22:42` `C:\tools\TREZ_cor.exe` consultó `www.reddit.com`: 11:22:42→127.0.0.1:443
- `2026-12-15T11:22:43` `<unknown process>` consultó `pastebin.com`: 11:22:43→127.0.0.1:443; 11:22:43→127.0.0.1:443
- `2026-12-15T11:22:43` `<unknown process>` consultó `pastebin.com`: 11:22:43→127.0.0.1:443; 11:22:43→127.0.0.1:443

## Solape temporal Suricata↔Sysmon

Alertas hunting Suricata disponibles: 27. Los PCAPs replayados (00:31–08:50 UTC) y las exportaciones Sysmon analizadas (11:18–12:5x UTC) pertenecen a campañas/ventanas distintas, por lo que no existe join temporal directo entre ambas fuentes en el corpus actual. La atribución de proceso mostrada arriba procede de Sysmon de la misma campaña SystemSP y es evidencia independiente que cubre exactamente la función que Suricata no puede: identificar el proceso origen.

**Lección de laboratorio:** en futuras campañas, Sysmon y captura PCAP deben activarse en la misma ventana para que el join temporal alerta↔proceso sea directamente comprobable.
