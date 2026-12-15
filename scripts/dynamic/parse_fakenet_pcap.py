#!/usr/bin/env python3
"""Resumidor forense ligero para PCAPs DLT_RAW generados por FakeNet/WinDivert.

No depende de scapy/dpkt. Extrae conteos, flujos, DNS, ClientHello TLS (SNI/ALPN)
y peticiones HTTP en claro. Está orientado a evidencia reproducible del laboratorio
GMinst4ll, no a una reimplementación completa de Wireshark.
"""

import argparse
import hashlib
import json
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

DNS_PORT = 53
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")


def ts_iso(sec, frac, scale):
    return datetime.fromtimestamp(sec + frac * scale, timezone.utc).isoformat(timespec="microseconds")


def ipv4(data):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if len(data) < ihl or ihl < 20:
        return None
    total_len = struct.unpack("!H", data[2:4])[0]
    proto = data[9]
    src = ".".join(str(x) for x in data[12:16])
    dst = ".".join(str(x) for x in data[16:20])
    payload = data[ihl:total_len] if total_len <= len(data) else data[ihl:]
    return {"src": src, "dst": dst, "proto": proto, "payload": payload, "total_len": total_len}


def udp(datagram):
    if len(datagram) < 8:
        return None
    sport, dport, length, _checksum = struct.unpack("!HHHH", datagram[:8])
    return sport, dport, datagram[8:length] if length <= len(datagram) else datagram[8:]


def tcp(segment):
    if len(segment) < 20:
        return None
    sport, dport, seq, ack, off_flags, window, checksum, urgent = struct.unpack("!HHIIHHHH", segment[:20])
    offset = ((off_flags >> 12) & 0xF) * 4
    if offset < 20 or len(segment) < offset:
        return None
    flags = off_flags & 0x01FF
    return sport, dport, seq, ack, flags, segment[offset:]


def dns_name(data, offset, depth=0):
    if depth > 12:
        return None, offset
    labels = []
    pos = offset
    jumped = False
    end = None
    while pos < len(data):
        length = data[pos]
        if length == 0:
            pos += 1
            if not jumped:
                end = pos
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                return None, end or pos
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            sub, _ = dns_name(data, ptr, depth + 1)
            if sub is None:
                return None, end or pos + 2
            labels.append(sub)
            pos += 2
            jumped = True
            break
        if length & 0xC0:
            return None, end or pos
        pos += 1
        if pos + length > len(data):
            return None, end or pos
        labels.append(data[pos:pos + length].decode("ascii", "replace"))
        pos += length
    return ".".join(x for x in labels if x), (end if end is not None else pos)


def parse_dns(payload):
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    pos = 12
    questions = []
    for _ in range(qdcount):
        qname, pos = dns_name(payload, pos)
        if qname is None or pos + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack("!HH", payload[pos:pos + 4])
        pos += 4
        questions.append({"name": qname, "type": qtype, "class": qclass})
    answers = []
    for _ in range(ancount):
        _name, pos = dns_name(payload, pos)
        if pos + 10 > len(payload):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", payload[pos:pos + 10])
        pos += 10
        rdata = payload[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            answers.append({"type": "A", "data": ".".join(str(x) for x in rdata), "ttl": ttl})
        elif rtype == 5:
            cname, _end = dns_name(payload, pos - rdlen)
            answers.append({"type": "CNAME", "data": cname, "ttl": ttl})
        elif rtype == 28 and rdlen == 16:
            answers.append({"type": "AAAA", "data": rdata.hex(), "ttl": ttl})
    return {
        "id": txid,
        "qr": bool(flags & 0x8000),
        "rcode": flags & 0xF,
        "questions": questions,
        "answers": answers,
    }


def parse_tls_client_hello(payload):
    if len(payload) < 9 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    record_len = struct.unpack("!H", payload[3:5])[0]
    if len(payload) < 5 + record_len or payload[5] != 0x01:
        return None
    hs_len = int.from_bytes(payload[6:9], "big")
    end = min(len(payload), 9 + hs_len)
    pos = 9
    if end < pos + 34:
        return None
    pos += 2 + 32
    if pos >= end:
        return None
    session_len = payload[pos]
    pos += 1 + session_len
    if pos + 2 > end:
        return None
    cipher_len = struct.unpack("!H", payload[pos:pos + 2])[0]
    cipher_count = cipher_len // 2
    pos += 2 + cipher_len
    if pos >= end:
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > end:
        return {"sni": None, "alpn": [], "cipher_count": cipher_count}
    ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
    pos += 2
    ext_end = min(end, pos + ext_total)
    sni = None
    alpn = []
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
        pos += 4
        edata = payload[pos:pos + elen]
        pos += elen
        if etype == 0 and len(edata) >= 5:
            list_len = struct.unpack("!H", edata[:2])[0]
            npos = 2
            while npos + 3 <= min(len(edata), 2 + list_len):
                ntype = edata[npos]
                nlen = struct.unpack("!H", edata[npos + 1:npos + 3])[0]
                npos += 3
                if ntype == 0 and npos + nlen <= len(edata):
                    sni = edata[npos:npos + nlen].decode("ascii", "replace")
                    break
                npos += nlen
        elif etype == 16 and len(edata) >= 2:
            total = struct.unpack("!H", edata[:2])[0]
            npos = 2
            while npos < min(len(edata), 2 + total):
                plen = edata[npos]
                npos += 1
                if npos + plen > len(edata):
                    break
                alpn.append(edata[npos:npos + plen].decode("ascii", "replace"))
                npos += plen
    return {"sni": sni, "alpn": alpn, "cipher_count": cipher_count}


def parse_http(payload):
    if not payload.startswith(HTTP_METHODS):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    try:
        request_line = lines[0].decode("iso-8859-1", "replace")
    except Exception:
        return None
    host = None
    for line in lines[1:]:
        if line.lower().startswith(b"host:"):
            host = line.split(b":", 1)[1].strip().decode("iso-8859-1", "replace")
            break
    parts = request_line.split(" ")
    return {
        "method": parts[0] if parts else "",
        "target": parts[1] if len(parts) > 1 else "",
        "version": parts[2] if len(parts) > 2 else "",
        "host": host,
    }


def parse_pcap(path: Path):
    raw = path.read_bytes()
    result = {
        "file": str(path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
        "packets": 0,
        "errors": 0,
        "first_ts": None,
        "last_ts": None,
        "protocol_counts": Counter(),
        "dns": [],
        "tls_client_hellos": [],
        "http_requests": [],
        "flows": defaultdict(lambda: {"packets": 0, "bytes": 0}),
    }
    if len(raw) < 24:
        result["errors"] += 1
        return result
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, scale = "<", 1e-6
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, scale = ">", 1e-6
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, scale = "<", 1e-9
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, scale = ">", 1e-9
    else:
        result["errors"] += 1
        return result
    linktype = struct.unpack(endian + "I", raw[20:24])[0]
    result["linktype"] = linktype
    pos = 24
    while pos + 16 <= len(raw):
        sec, frac, incl_len, _orig_len = struct.unpack(endian + "IIII", raw[pos:pos + 16])
        pos += 16
        pkt = raw[pos:pos + incl_len]
        pos += incl_len
        result["packets"] += 1
        iso = ts_iso(sec, frac, scale)
        if result["first_ts"] is None:
            result["first_ts"] = iso
        result["last_ts"] = iso
        if linktype != 12:  # DLT_RAW; los PCAP de esta campaña usan raw IPv4/IPv6
            result["errors"] += 1
            continue
        ip = ipv4(pkt)
        if ip is None:
            result["protocol_counts"]["non-ipv4"] += 1
            continue
        proto = ip["proto"]
        result["protocol_counts"][{6: "tcp", 17: "udp", 1: "icmp"}.get(proto, str(proto))] += 1
        if proto == 17:
            parsed_udp = udp(ip["payload"])
            if not parsed_udp:
                continue
            sport, dport, payload = parsed_udp
            flow = f"udp {ip['src']}:{sport} -> {ip['dst']}:{dport}"
            result["flows"][flow]["packets"] += 1
            result["flows"][flow]["bytes"] += len(pkt)
            if sport == DNS_PORT or dport == DNS_PORT:
                dns = parse_dns(payload)
                if dns and dns["questions"]:
                    result["dns"].append({
                        "ts": iso,
                        "src": ip["src"], "sport": sport, "dst": ip["dst"], "dport": dport,
                        "response": dns["qr"], "rcode": dns["rcode"],
                        "name": dns["questions"][0]["name"],
                        "qtype": dns["questions"][0]["type"],
                        "answers": dns["answers"],
                    })
        elif proto == 6:
            parsed_tcp = tcp(ip["payload"])
            if not parsed_tcp:
                continue
            sport, dport, seq, ack, flags, payload = parsed_tcp
            flow = f"tcp {ip['src']}:{sport} -> {ip['dst']}:{dport}"
            result["flows"][flow]["packets"] += 1
            result["flows"][flow]["bytes"] += len(pkt)
            if payload:
                hello = parse_tls_client_hello(payload)
                if hello:
                    result["tls_client_hellos"].append({
                        "ts": iso, "src": ip["src"], "sport": sport, "dst": ip["dst"], "dport": dport,
                        **hello,
                    })
                http = parse_http(payload)
                if http:
                    result["http_requests"].append({
                        "ts": iso, "src": ip["src"], "sport": sport, "dst": ip["dst"], "dport": dport,
                        **http,
                    })
    flows = [
        {"flow": key, **value}
        for key, value in sorted(result["flows"].items(), key=lambda kv: kv[1]["bytes"], reverse=True)
    ]
    result["flows"] = flows[:100]
    result["protocol_counts"] = dict(result["protocol_counts"])
    result["dns_counts"] = dict(Counter(x["name"] for x in result["dns"]).most_common(100))
    result["tls_sni_counts"] = dict(Counter(x["sni"] or "<none>" for x in result["tls_client_hellos"]).most_common(100))
    return result


def interesting(name):
    low = (name or "").lower()
    return any(x in low for x in ("pastebin", "dropbox", "github", "telegram", "reddit"))


def markdown(summary):
    lines = [
        f"# Resumen PCAP: `{summary['file']}`",
        "",
        f"- SHA256: `{summary['sha256']}`",
        f"- Tamaño/paquetes: {summary['size']} bytes / {summary['packets']} paquetes",
        f"- Ventana: `{summary['first_ts']}` .. `{summary['last_ts']}`",
        f"- Protocolos: `{summary['protocol_counts']}`",
        "",
        "## DNS relevante a infraestructura simulada",
        "",
        "| ts | tipo | nombre | respuestas | origen -> destino |",
        "|---|---|---|---|---|",
    ]
    dns_hits = [x for x in summary["dns"] if interesting(x["name"])]
    if not dns_hits:
        lines.append("| - | - | sin hits | - | - |")
    for x in dns_hits[:200]:
        kind = "resp" if x["response"] else "query"
        answers = ",".join(a["data"] for a in x["answers"]) or "-"
        lines.append(f"| {x['ts']} | {kind} | `{x['name']}` | `{answers}` | `{x['src']}:{x['sport']} -> {x['dst']}:{x['dport']}` |")
    lines += ["", "## ClientHello TLS relevantes", "", "| ts | SNI | ALPN | ciphers | origen -> destino |", "|---|---|---|---|---|"]
    tls_hits = [x for x in summary["tls_client_hellos"] if interesting(x["sni"])]
    if not tls_hits:
        lines.append("| - | sin hits | - | - | - |")
    for x in tls_hits[:200]:
        lines.append(f"| {x['ts']} | `{x['sni']}` | `{','.join(x['alpn'])}` | {x['cipher_count']} | `{x['src']}:{x['sport']} -> {x['dst']}:{x['dport']}` |")
    lines += ["", "## HTTP en claro", "", "| ts | método | host | target | origen -> destino |", "|---|---|---|---|---|"]
    if not summary["http_requests"]:
        lines.append("| - | - | - | - | - |")
    for x in summary["http_requests"][:200]:
        lines.append(f"| {x['ts']} | {x['method']} | `{x['host']}` | `{x['target'][:100]}` | `{x['src']}:{x['sport']} -> {x['dst']}:{x['dport']}` |")
    lines += ["", "## Flujos principales por bytes", "", "| flujo | paquetes | bytes |", "|---|---|---|"]
    for x in summary["flows"][:30]:
        lines.append(f"| `{x['flow']}` | {x['packets']} | {x['bytes']} |")
    lines += [
        "",
        "**Nota:** el PCAP no atribuye proceso por sí mismo. Los ClientHello hacia infraestructura simulada deben correlacionarse con Sysmon/EID3, logs del proveedor y línea temporal de lanzamiento antes de atribuirlos al malware.",
    ]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps", nargs="+", type=Path)
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    args = ap.parse_args()
    summaries = [parse_pcap(path) for path in args.pcaps]
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summaries, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text("\n---\n\n".join(markdown(x) for x in summaries), encoding="utf-8")
    for summary in summaries:
        print(f"{summary['file']}: packets={summary['packets']} dns={len(summary['dns'])} tls={len(summary['tls_client_hellos'])} http={len(summary['http_requests'])}")


if __name__ == "__main__":
    main()
