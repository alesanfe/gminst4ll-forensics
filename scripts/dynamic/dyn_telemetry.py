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


def ingest_sysmon(dyn_root: Path | None = None, artifact_names: set[str] | None = None) -> list[dict]:
    """Ingesta todos los exports Sysmon XML bajo derived/lab/dyn. Si se pasan
    nombres de artefactos del corpus, añade la correlación por fichero."""
    root = dyn_root or DYN
    sessions: list[dict] = []
    if not root.exists():
        return sessions
    for xml_file in sorted(root.rglob("*sysmon*.xml")):
        events = parse_sysmon_events(xml_file)
        summary = summarize_events(events)
        summary["file"] = str(xml_file.relative_to(REPO)).replace("\\", "/")
        summary["session"] = xml_file.parent.name
        if artifact_names:
            summary["correlation"] = correlate_artifacts(events, artifact_names)
        sessions.append(summary)
    return sessions

EXECUTABLE_SUFFIXES = ('.exe', '.bat', '.dll', '.ps1', '.vbs')
CORRELATION_KEYS = ('Image', 'TargetFilename', 'ImageLoaded', 'SourceImage')


def correlate_artifacts(events: list[dict], artifact_names: set[str]) -> dict:
    """Correlación LOG: qué artefactos registrados aparecen en la telemetría.

    Busca nombres exactos de artefactos ejecutables del corpus en rutas de
    imagen/fichero de los eventos. Devuelve {nombre: {eventos, tipos, primera}}.
    """
    sep = chr(92)
    hits: dict[str, dict] = {}
    for event in events:
        seen_in_event: set[str] = set()
        for key in CORRELATION_KEYS:
            value = event['data'].get(key, '')
            if not value:
                continue
            base = value.split(sep)[-1].lower()
            if base in artifact_names and base not in seen_in_event:
                seen_in_event.add(base)
                entry = hits.setdefault(base, {'events': 0, 'types': set(), 'first_ts': None})
                entry['events'] += 1
                entry['types'].add(event['id'])
                if event['ts'] and (entry['first_ts'] is None or event['ts'] < entry['first_ts']):
                    entry['first_ts'] = event['ts']
    return {name: {'events': h['events'], 'types': sorted(h['types']), 'first_ts': h['first_ts']}
            for name, h in sorted(hits.items())}


def registry_executable_names(reg: dict) -> set[str]:
    return {a['name'].lower() for a in reg.get('artifacts', [])
            if a.get('name', '').lower().endswith(EXECUTABLE_SUFFIXES)}

TEXT_SUFFIXES = ('.txt', '.log', '.jsonl', '.csv', '.md', '.json')


def search_dyn_logs(query: str, dyn_root: Path | None = None, max_file_bytes: int = 8 * 1024 * 1024,
                    max_files: int = 400, max_results: int = 200) -> dict:
    """Búsqueda global pasiva sobre la telemetría textual capturada.

    Substring case-insensitive línea a línea con procedencia (sesión/fichero) y
    número de línea. XML excluido por ruido (Sysmon tiene vista dedicada); los
    ficheros oversize se truncan documentándolo. """
    root = dyn_root or DYN
    results: list[dict] = []
    scanned = skipped = 0
    if not root.exists() or not query.strip():
        return {'query': query, 'results': results, 'scanned': scanned, 'skipped': skipped}
    needle = query.lower()
    for file in sorted(root.rglob('*')):
        if scanned >= max_files or len(results) >= max_results:
            break
        if not file.is_file() or file.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            size = file.stat().st_size
        except OSError:
            continue
        if size == 0 or size > max_file_bytes:
            skipped += 1
            continue
        scanned += 1
        try:
            lines = file.read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            skipped += 1
            continue
        for lineno, line in enumerate(lines, 1):
            if needle in line.lower():
                results.append({
                    'file': str(file.relative_to(REPO)).replace(chr(92), '/'),
                    'session': file.parent.name, 'line': lineno,
                    'text': line.strip()[:240],
                })
                if len(results) >= max_results:
                    break
    return {'query': query, 'results': results, 'scanned': scanned, 'skipped': skipped}

def parse_pcap_header(path: Path) -> dict | None:
    """Parseo pasivo de cabeceras pcap clásicas (sin contenido de paquetes).

    Cuenta registros de paquete y extrae rango temporal/tamaños. Soporta
    endianness por magic; pcapng y truncados se documentan sin fallar. """
    import struct
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) < 24:
        return {'file': None, 'error': 'truncado o vacío', 'packets': 0}
    magic = data[:4]
    if magic == bytes.fromhex('d4c3b2a1'):
        endian = '<'
    elif magic == bytes.fromhex('a1b2c3d4'):
        endian = '>'
    elif magic == bytes.fromhex('0a0d0d0a'):
        return {'error': 'pcapng (no soportado en este corte)', 'packets': 0}
    else:
        return {'error': f'magic desconocido {magic.hex()}', 'packets': 0}
    offset = 24
    count = 0
    total_bytes = 0
    ts_first = ts_last = None
    while offset + 16 <= len(data):
        ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack_from(endian + 'IIII', data, offset)
        if incl_len > 16 * 1024 * 1024:
            break  # corrupto: no seguir escaneando basura
        offset += 16 + incl_len
        count += 1
        total_bytes += incl_len
        ts_first = ts_sec if ts_first is None else min(ts_first, ts_sec)
        ts_last = ts_sec if ts_last is None else max(ts_last, ts_sec)
    from datetime import datetime, timezone
    fmt = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z') if t else None
    return {'packets': count, 'bytes': total_bytes, 'ts_first': fmt(ts_first), 'ts_last': fmt(ts_last)}


def inventory_captures(dyn_root: Path | None = None) -> dict:
    """Inventario pasivo de capturas de red: pcaps parseados + frames C2 por sesión."""
    root = dyn_root or DYN
    pcaps: list[dict] = []
    frames: dict[str, int] = {}
    if not root.exists():
        return {'pcaps': pcaps, 'frames': frames}
    for file in sorted(root.rglob('*')):
        if not file.is_file():
            continue
        low = file.name.lower()
        if low.endswith(('.pcap', '.pcapng')):
            info = parse_pcap_header(file) or {'error': 'ilegible', 'packets': 0}
            info['file'] = str(file.relative_to(REPO)).replace(chr(92), '/')
            info['session'] = file.parent.name
            info['size'] = file.stat().st_size
            pcaps.append(info)
        elif low.endswith('.bin') and 'frame' in low:
            key = str(file.parent.relative_to(root)).replace(chr(92), '/')
            frames[key] = frames.get(key, 0) + 1
    return {'pcaps': pcaps, 'frames': frames}

def decode_pcap_conversations(path: Path, max_packets: int = 200000) -> dict:
    """Decodificación pasiva de paquetes: conversaciones agregadas por endpoints.

    Soporta linktype 1 (Ethernet) y 12 (raw IP) —los exports del lab son raw IP—.
    Solo cabeceras IP/TCP/UDP: sin reconstruir payload. """
    import struct
    from collections import Counter
    try:
        data = path.read_bytes()
    except OSError:
        return {'error': 'ilegible'}
    if len(data) < 24 or data[:4] != bytes.fromhex('d4c3b2a1'):
        return {'error': 'no es pcap LE clásico'}
    linktype = struct.unpack_from('<I', data, 20)[0]
    if linktype not in (1, 12):
        return {'error': f'linktype {linktype} no soportado'}
    eth_offset = 14 if linktype == 1 else 0
    convs: Counter = Counter()
    protos: Counter = Counter()
    offset = 24
    parsed = 0
    while offset + 16 <= len(data) and parsed < max_packets:
        _ts, _us, incl, _orig = struct.unpack_from('<IIII', data, offset)
        if incl > 16 * 1024 * 1024:
            break
        pkt = data[offset + 16:offset + 16 + incl]
        offset += 16 + incl
        parsed += 1
        if len(pkt) < eth_offset + 20:
            continue
        ip = pkt[eth_offset:]
        if (ip[0] >> 4) != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src = '.'.join(str(b) for b in ip[12:16])
        dst = '.'.join(str(b) for b in ip[16:20])
        sport = dport = 0
        if proto in (6, 17) and len(ip) >= ihl + 4:
            sport, dport = struct.unpack_from('>HH', ip, ihl)
        proto_name = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(proto, str(proto))
        protos[proto_name] += 1
        convs[(src, sport, dst, dport, proto_name)] += 1
    top = [{'src': k[0], 'sport': k[1], 'dst': k[2], 'dport': k[3], 'proto': k[4], 'packets': v}
           for k, v in convs.most_common(20)]
    hosts: Counter = Counter()
    for (src, _sp, dst, _dp, _pr), count in convs.items():
        hosts[src] += count
        hosts[dst] += count
    return {'parsed': parsed, 'protocols': dict(protos.most_common()),
            'conversations': top, 'unique_conversations': len(convs),
            'top_hosts': hosts.most_common(10)}

ERROR_KEYWORDS = ('error', 'fail', 'denied', 'exception', 'cannot', 'unable', 'refused')


REPEATED_ERRORS_CACHE: dict = {'ts': 0.0, 'data': None}


def find_repeated_errors(dyn_root: Path | None = None, max_file_bytes: int = 8 * 1024 * 1024,
                         min_count: int = 5, max_files: int = 400, max_age: int = 600) -> list[dict]:
    """Errores repetidos en telemetría textual: normaliza líneas (sin timestamps,
    rutas ni números) y cuenta recurrencias con procedencia. LOG: errores repetidos."""
    import re
    import time
    if dyn_root is None:
        now = time.time()
        if REPEATED_ERRORS_CACHE['data'] is not None and now - REPEATED_ERRORS_CACHE['ts'] < max_age:
            return REPEATED_ERRORS_CACHE['data']
    root = dyn_root or DYN
    patterns: dict[str, dict] = {}
    if not root.exists():
        return []
    scanned = 0
    for file in sorted(root.rglob('*')):
        if scanned >= max_files:
            break
        if not file.is_file() or file.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            size = file.stat().st_size
        except OSError:
            continue
        if size == 0 or size > max_file_bytes:
            continue
        scanned += 1
        try:
            lines = file.read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            continue
        for line in lines:
            low = line.lower()
            if not any(k in low for k in ERROR_KEYWORDS):
                continue
            norm = re.sub(r'\d{4}[-/]\d{2}[-/]\d{2}[T ][\d:.]+Z?', '', low)
            norm = re.sub(r'0x[0-9a-f]+', '0x…', norm)
            norm = re.sub(r'\d+', 'N', norm)
            norm = re.sub(r'\s+', ' ', norm).strip()[:160]
            if len(norm) < 20:
                continue
            entry = patterns.setdefault(norm, {'count': 0, 'sources': set(), 'example': line.strip()[:200]})
            entry['count'] += 1
            entry['sources'].add(file.parent.name)
    rows = [
        {'pattern': pat, 'count': e['count'], 'sessions': sorted(e['sources'])[:6], 'example': e['example']}
        for pat, e in patterns.items() if e['count'] >= min_count
    ]
    rows.sort(key=lambda r: -r['count'])
    if dyn_root is None:
        REPEATED_ERRORS_CACHE['data'] = rows
        REPEATED_ERRORS_CACHE['ts'] = time.time()
    return rows



# ---------------------------------------------------------------------------
# Correlación req/resp: infra-server hits ↔ Sysmon network-connect
# ---------------------------------------------------------------------------

INFRA_HITS = DYN / "infra_hits_now.log"


def parse_infra_hits(path: "Path | None" = None, max_bytes: int = 20 * 1024 * 1024) -> list[dict]:
    """Parsea el log del infra-server simulado a entradas tipadas.

    Formatos: `TS DNS src qname=Q qtype=T answer=ANS`,
    `TS HTTP proto src METHOD host/path len=N sha256=S ua=UA`,
    `TS HTTP-RESP proto src METHOD host/path status=C bytes=N label=L`,
    líneas de control (INFRA-START/-LISTEN) como tipo ctrl."""
    import re as _re
    path = path or INFRA_HITS
    entries: list[dict] = []
    if not path.exists():
        return entries
    try:
        raw = path.read_bytes()[:max_bytes].decode("utf-8", "replace")
    except OSError:
        return entries
    pat = _re.compile(r"^(\S+)\s+(\S+)\s+(.*)$")
    for lineno, line in enumerate(raw.splitlines(), 1):
        m = pat.match(line.strip())
        if not m:
            continue
        ts, kind, rest = m.groups()
        entry = {"ts": ts, "kind": kind, "line": lineno}
        if kind == "DNS":
            mm = _re.match(r"(\S+)\s+qname=(\S+)\s+qtype=(\S+)\s+answer=(\S*)", rest)
            if mm:
                entry.update(src=mm.group(1), qname=mm.group(2), answer=mm.group(4))
                entries.append(entry)
        elif kind in ("HTTP", "HTTP-RESP"):
            mm = _re.match(r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", rest)
            if mm:
                proto, src, method, target, tail = mm.groups()
                port = src.rsplit(":", 1)[-1]
                entry.update(proto=proto, src=src, src_port=port, method=method, target=target)
                for kv in _re.finditer(r"(\w+)=([^\s]+)", tail):
                    entry[kv.group(1)] = kv.group(2)
                entries.append(entry)
        elif kind == "HTTP-POST-SAVED":
            entry["detail"] = rest
            entries.append(entry)
    return entries


def correlate_reqresp(entries: list[dict]) -> dict:
    """Empareja peticiones HTTP con sus respuestas por (proto, src_port, method, target).

    Devuelve pares con latencia, peticiones huérfanas y respuestas sin petición."""
    from datetime import datetime as _dt

    def parse_ts(ts: str) -> float:
        try:
            return _dt.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except Exception:
            return 0.0

    pending: dict[tuple, dict] = {}
    pairs: list[dict] = []
    orphan_resp: list[dict] = []
    for e in entries:
        key = (e.get("proto"), e.get("src_port"), e.get("method"), e.get("target"))
        if e["kind"] == "HTTP":
            pending[key] = e
        elif e["kind"] == "HTTP-RESP":
            req = pending.pop(key, None)
            if req is None:
                orphan_resp.append(e)
            else:
                pairs.append({
                    "req": req, "resp": e,
                    "latency_ms": round((parse_ts(e["ts"]) - parse_ts(req["ts"])) * 1000),
                    "key": key,
                })
    return {
        "pairs": pairs,
        "orphan_requests": list(pending.values()),
        "orphan_responses": orphan_resp,
        "total_http": len([e for e in entries if e["kind"] == "HTTP"]),
        "total_resp": len([e for e in entries if e["kind"] == "HTTP-RESP"]),
    }


def attribute_processes(entries: list[dict], sysmon_events: list[dict],
                        tolerance_s: float = 5.0) -> dict:
    """Atribuye hits de infra a procesos vía SourcePort exacto + ventana temporal.

    El divert loopback preserva el socket cliente: el puerto efímero que ve el
    infra-server es el mismo SourcePort que Sysmon registra en EID 3."""
    from datetime import datetime as _dt

    def parse_ts(ts: str) -> float:
        try:
            return _dt.fromisoformat(ts.replace("Z", "+00:00").replace(" ", "T")).timestamp()
        except Exception:
            return 0.0

    net_events = []
    for ev in sysmon_events:
        if ev.get("id") != 3:
            continue
        d = ev.get("data", {})
        try:
            net_events.append({
                "ts": parse_ts(ev.get("ts") or d.get("UtcTime", "")),
                "src_port": d.get("SourcePort", ""),
                "image": d.get("Image", "?"),
                "dest": f"{d.get('DestinationHostname') or d.get('DestinationIp', '?')}:{d.get('DestinationPort', '?')}",
                "pid": d.get("ProcessId", "?"),
            })
        except Exception:
            continue
    hits = [e for e in entries if e["kind"] in ("HTTP", "DNS")]
    attributed: list[dict] = []
    unattributed: list[dict] = []
    for hit in hits:
        hit_ts = parse_ts(hit["ts"])
        sport = hit.get("src", "").rsplit(":", 1)[-1]
        best = None
        for nev in net_events:
            if nev["src_port"] == sport and abs(nev["ts"] - hit_ts) <= tolerance_s:
                if best is None or abs(nev["ts"] - hit_ts) < abs(best["ts"] - hit_ts):
                    best = nev
        row = {"hit": hit, "process": best}
        (attributed if best else unattributed).append(row)
    return {
        "attributed": attributed,
        "unattributed": unattributed,
        "net_events": len(net_events),
        "hits": len(hits),
    }
