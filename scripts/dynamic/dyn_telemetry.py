"""Ingesta pasiva de telemetría Sysmon XML capturada en la VM aislada (LOG primer corte).

Los exports Sysmon son secuencias de elementos <Event> concatenados sin raíz
única; se envuelven en una raíz sintética y se parsean con ElementTree. Nunca
ejecuta ni reabre payloads — solo telemetría ya capturada.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DYN = REPO / "derived" / "lab" / "dyn"

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

EVENT_NAMES = {
    1: "process-create", 2: "file-create-time", 3: "network-connect",
    5: "process-terminated", 7: "image-loaded", 8: "create-remote-thread",
    9: "raw-access-read", 10: "process-access", 11: "file-create",
    12: "registry-create-delete", 13: "registry-value-set", 14: "registry-rename",
    15: "file-create-stream-hash", 22: "dns-query", 23: "file-delete",
    25: "process-tampering", 26: "file-delete-logged",
}


def parse_sysmon_events(path: Path, max_bytes: int = 60 * 1024 * 1024) -> list[dict]:
    """Parsea un export Sysmon XML a eventos normalizados {id, ts, data}."""
    if path.stat().st_size > max_bytes:
        return []
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        root = ET.fromstring(f"<Events>{raw}</Events>")
    except ET.ParseError:
        return []
    events: list[dict] = []
    for event in root.findall(f"{NS}Event"):
        system = event.find(f"{NS}System")
        if system is None:
            continue
        eid_el = system.find(f"{NS}EventID")
        ts_el = system.find(f"{NS}TimeCreated")
        data: dict[str, str] = {}
        eventdata = event.find(f"{NS}EventData")
        if eventdata is not None:
            for item in eventdata.findall(f"{NS}Data"):
                name = item.get("Name")
                if name and item.text:
                    data[name] = item.text
        if eid_el is not None and eid_el.text:
            events.append({
                "id": int(eid_el.text),
                "ts": (ts_el.get("SystemTime") if ts_el is not None else "") or "",
                "data": data,
            })
    return events


def summarize_events(events: list[dict]) -> dict:
    """Resumen cuantitativo: conteos por tipo, procesos, red, DNS, registro, rango temporal."""
    by_id: Counter = Counter()
    processes: Counter = Counter()
    dest_hosts: Counter = Counter()
    dest_ips: Counter = Counter()
    dns_queries: Counter = Counter()
    registry: Counter = Counter()
    images_loaded: Counter = Counter()
    timestamps: list[str] = []
    for event in events:
        eid = event["id"]
        by_id[eid] += 1
        if event["ts"]:
            timestamps.append(event["ts"])
        data = event["data"]
        if eid == 1 and data.get("Image"):
            processes[data["Image"].split("\\")[-1].lower()] += 1
        elif eid == 3:
            if data.get("DestinationHostname"):
                dest_hosts[data["DestinationHostname"]] += 1
            if data.get("DestinationIp"):
                dest_ips[data["DestinationIp"]] += 1
        elif eid == 22 and data.get("QueryName"):
            dns_queries[data["QueryName"]] += 1
        elif eid in (12, 13, 14) and data.get("TargetObject"):
            registry[data["TargetObject"]] += 1
        elif eid == 7 and data.get("ImageLoaded"):
            images_loaded[data["ImageLoaded"].split("\\")[-1].lower()] += 1
    return {
        "total": len(events),
        "by_type": {f"{eid} {EVENT_NAMES.get(eid, 'otros')}": count
                    for eid, count in sorted(by_id.items())},
        "ts_first": min(timestamps) if timestamps else None,
        "ts_last": max(timestamps) if timestamps else None,
        "top_processes": processes.most_common(10),
        "top_dest_hostnames": dest_hosts.most_common(10),
        "top_dest_ips": dest_ips.most_common(10),
        "top_dns": dns_queries.most_common(10),
        "top_registry": registry.most_common(10),
        "top_images_loaded": images_loaded.most_common(10),
    }


def ingest_sysmon(dyn_root: Path | None = None) -> list[dict]:
    """Ingesta todos los exports Sysmon XML bajo derived/lab/dyn."""
    root = dyn_root or DYN
    sessions: list[dict] = []
    if not root.exists():
        return sessions
    for xml_file in sorted(root.rglob("*sysmon*.xml")):
        events = parse_sysmon_events(xml_file)
        summary = summarize_events(events)
        summary["file"] = str(xml_file.relative_to(REPO)).replace("\\", "/")
        summary["session"] = xml_file.parent.name
        sessions.append(summary)
    return sessions
