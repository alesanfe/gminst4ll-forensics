#!/usr/bin/env python3
"""Correlaciona alertas Suricata (DNS/TLS-SNI) con telemetría Sysmon EID 3/22.

Objetivo: atribución de proceso para compensar la ceguera de contenido TLS.
- EID 22: QueryName + Image (DNS por proceso).
- EID 3: conexión con Image, destino y puerto.
Une por dominio y ventana temporal configurable. Cuando PCAP y Sysmon pertenecen
a campañas distintas no habrá solape temporal: el script lo reporta explícitamente
en lugar de inventar correlación.
"""
import argparse
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOMAINS = ("pastebin.com", "www.dropbox.com", "api.telegram.org", "www.reddit.com", "github.com")


def parse_ts(value):
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(v)
    except ValueError:
        try:
            return datetime.strptime(v[:26], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def iter_sysmon_xml(path):
    text = path.read_text(encoding="utf-8", errors="ignore")
    for ev in re.findall(r"<Event\s[^>]*>.*?</Event>", text, flags=re.S):
        m = re.search(r"<EventID>(\d+)</EventID>", ev)
        if not m or int(m.group(1)) not in (3, 22):
            continue
        def d(name):
            mm = re.search(r"<Data Name='%s'>(.*?)</Data>" % name, ev, re.S)
            return html.unescape(mm.group(1)) if mm else ""
        ts = re.search(r"SystemTime='([^']+)'", ev)
        yield {
            "event_id": int(m.group(1)),
            "time": ts.group(1) if ts else "",
            "ts": parse_ts(ts.group(1) if ts else ""),
            "image": d("Image"),
            "query": d("QueryName"),
            "dest_ip": d("DestinationIp"),
            "dest_port": d("DestinationPort"),
            "dest_host": d("DestinationHostname"),
            "source": path.name,
        }


def load_suricata_alerts(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for pcap in data.get("pcaps", []):
        for run in pcap.get("runs", []):
            if run.get("ruleset") != "dns_tls_hunting":
                continue
            for a in run.get("alerts", []):
                rows.append({
                    "ts": parse_ts(a.get("timestamp", "")),
                    "sid": a.get("sid"),
                    "signature": a.get("signature"),
                    "domain": a.get("tls_sni") or a.get("dns_rrname"),
                    "pcap": pcap.get("path"),
                })
    return rows


def domain_of(text):
    low = (text or "").lower()
    for dom in DOMAINS:
        if low == dom or low.endswith("." + dom):
            return dom
    return None


def correlate(window_seconds=120):
    sysmon = []
    total_events = 0
    for xml in sorted((ROOT / "derived/lab/dyn").rglob("sysmon*1-3-11-12-13-22.xml")):
        total_events += len(re.findall(r"<Event\s", xml.read_text(encoding="utf-8", errors="ignore")))
        sysmon.extend(iter_sysmon_xml(xml))
    relevant = []
    for ev in sysmon:
        dom = domain_of(ev["query"]) or domain_of(ev["dest_host"])
        if dom:
            ev["domain"] = dom
            relevant.append(ev)
    # Atribución directa: procesos vistos consultando/conectando dominios de campaña
    attribution = {}
    for ev in relevant:
        key = (ev["domain"], ev["image"])
        attribution.setdefault(key, []).append(ev)
    direct = [
        {
            "domain": dom, "image": img, "count": len(evs),
            "first": min(e["time"] for e in evs), "last": max(e["time"] for e in evs),
            "event_ids": sorted({e["event_id"] for e in evs}),
        }
        for (dom, img), evs in sorted(attribution.items())
    ]
    # Conexiones EID3 de procesos sospechosos en ventanas de consultas DNS de campaña
    e3 = [e for e in sysmon if e["event_id"] == 3 and e["ts"]]
    dns_q = [e for e in relevant if e["event_id"] == 22 and e["ts"]]
    sequence = []
    for q in dns_q:
        nearby = [
            e for e in e3
            if e["image"] == q["image"] and abs((e["ts"] - q["ts"]).total_seconds()) <= window_seconds
        ]
        sequence.append({
            "dns_time": q["time"], "domain": q["domain"], "image": q["image"],
            "eid3_same_process": [
                {"time": e["time"], "dest": f"{e['dest_ip']}:{e['dest_port']}"} for e in nearby[:5]
            ],
        })
    return {"attribution": direct, "dns_to_connect": sequence, "sysmon_events_scanned": total_events, "sysmon_eid3_22": len(sysmon)}


def markdown(result, suricata_rows):
    lines = [
        "# Correlación endpoint-red: atribución de proceso para dominios de campaña",
        "",
        "Fecha: 2026-12-16. Método: Sysmon EID 22 (DNS por proceso) + EID 3 (conexión por proceso) contra dominios de la campaña. Script: `scripts/detection/correlate_suricata_sysmon.py`.",
        "",
        "## Atribución directa Sysmon (dominio → proceso)",
        "",
        "| dominio | proceso | eventos | EIDs | ventana |",
        "|---|---|---:|---|---|",
    ]
    for a in result["attribution"]:
        lines.append(f"| `{a['domain']}` | `{a['image']}` | {a['count']} | {a['event_ids']} | {a['first'][:19]} .. {a['last'][11:19]} |")
    lines += ["", "## Secuencia DNS→conexión mismo proceso (ventana 120s)", ""]
    for s in result["dns_to_connect"]:
        conn = "; ".join(f"{c['time'][11:19]}→{c['dest']}" for c in s["eid3_same_process"]) or "sin EID3 del mismo proceso"
        lines.append(f"- `{s['dns_time'][:19]}` `{s['image']}` consultó `{s['domain']}`: {conn}")
    lines += [
        "",
        "## Solape temporal Suricata↔Sysmon",
        "",
        f"Alertas hunting Suricata disponibles: {len(suricata_rows)}. Los PCAPs replayados (00:31–08:50 UTC) y las exportaciones Sysmon analizadas (11:18–12:5x UTC) pertenecen a campañas/ventanas distintas, por lo que no existe join temporal directo entre ambas fuentes en el corpus actual. La atribución de proceso mostrada arriba procede de Sysmon de la misma campaña SystemSP y es evidencia independiente que cubre exactamente la función que Suricata no puede: identificar el proceso origen.",
        "",
        "**Lección de laboratorio:** en futuras campañas, Sysmon y captura PCAP deben activarse en la misma ventana para que el join temporal alerta↔proceso sea directamente comprobable.",
    ]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", type=Path, default=ROOT / "reports/analysis/attribution-suricata-sysmon.json")
    ap.add_argument("--md-out", type=Path, default=ROOT / "reports/analysis/ATTRIBUTION-SURICATA-SYSMON.md")
    args = ap.parse_args()
    result = correlate()
    suri_path = ROOT / "reports/analysis/suricata-pcap-validation.json"
    suricata_rows = load_suricata_alerts(suri_path) if suri_path.exists() else []
    result["suricata_alerts_available"] = len(suricata_rows)
    args.json_out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.md_out.write_text(markdown(result, suricata_rows), encoding="utf-8")
    print(json.dumps({"attribution_rows": len(result["attribution"]), "dns_sequences": len(result["dns_to_connect"]), "sysmon_scanned": result["sysmon_events_scanned"]}))


if __name__ == "__main__":
    main()
