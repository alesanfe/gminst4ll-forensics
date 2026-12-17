#!/usr/bin/env python3
"""Convierte un EVTX de Sysmon en tablas de timeline útiles para análisis proceso-a-proceso."""
import argparse
import csv
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

try:
    from evtx import PyEvtxParser
except ImportError:
    PyEvtxParser = None
try:
    from Evtx.Evtx import Evtx
except ImportError:
    Evtx = None

if PyEvtxParser is not None:
    class FastEvtxRecord:
        def __init__(self, xml_text):
            self._xml_text = xml_text

        def xml(self):
            return self._xml_text

    class FastEvtx:
        def __init__(self, path):
            self._parser = PyEvtxParser(path)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def records(self):
            for record in self._parser.records():
                yield FastEvtxRecord(record.get("data", ""))

    Evtx = FastEvtx

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
TIMELINE_EVENT_IDS = {1, 2, 3, 5, 7, 11, 12, 13, 14, 15, 17, 18, 22, 23, 26}
DEFAULT_PATTERN = r"TREZ|archive\.rar|TXT1|TXT2|SystemSP|UnRAR|WinRAR|7z\.exe|wscript|cscript|cmd\.exe|powershell|timeout\.exe|bcdedit|shutdown\.exe|userinit|pastebin|reddit|telegram|dropbox|github|VCRUNTIME|seksys7netsy|discord|leveldb|\.ldb|\.log|rodendron|babuchen|max\.vbs|WinStatChecking"


def parse_dt(value):
    if not value:
        return None
    try:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        if "." in text:
            head, tail = text.split(".", 1)
            frac = tail
            tz = ""
            for marker in ("+", "-"):
                if marker in tail:
                    pos = tail.index(marker)
                    frac = tail[:pos]
                    tz = tail[pos:]
                    break
            text = head + "." + frac[:6].ljust(6, "0") + tz
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z") if dt else ""


def parse_record(xml):
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    system = root.find(NS + "System")
    if system is None:
        return None
    event_id_text = system.findtext(NS + "EventID") or ""
    try:
        event_id = int(event_id_text)
    except ValueError:
        return None
    time_el = system.find(NS + "TimeCreated")
    time_text = time_el.attrib.get("SystemTime", "") if time_el is not None else ""
    record_el = system.find(NS + "EventRecordID")
    try:
        record_id = int(record_el.text) if record_el is not None and record_el.text else None
    except ValueError:
        record_id = None
    data = {}
    event_data = root.find(NS + "EventData")
    if event_data is not None:
        for item in event_data.findall(NS + "Data"):
            data[item.attrib.get("Name", "")] = item.text or ""
    return {
        "event_id": event_id,
        "time": time_text,
        "dt": parse_dt(time_text),
        "record": record_id,
        "data": data,
    }


def in_window(dt, start, end):
    if dt is None:
        return False
    if start and dt < start:
        return False
    if end and dt > end:
        return False
    return True


def compact(data):
    keys = [
        "UtcTime", "ProcessGuid", "ProcessId", "Image", "CommandLine", "CurrentDirectory", "User",
        "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "Hashes",
        "SourceImage", "SourceProcessId", "TargetImage", "TargetProcessId", "TargetFilename", "CreationUtcTime",
        "EventType", "TargetObject", "Details", "DestinationHostname", "DestinationIp", "DestinationPort",
        "Protocol", "Initiated", "QueryName", "QueryStatus", "QueryResults", "ImageLoaded", "GrantedAccess",
        "CallTrace", "RuleName", "Status", "TerminalSessionId", "IntegrityLevel", "LogonGuid", "LogonId",
    ]
    return {k: v for k, v in data.items() if k in keys and v not in (None, "")}


def iter_xml_records(path):
    if PyEvtxParser is not None:
        for record in PyEvtxParser(path).records():
            yield record.get("data", "")
        return
    if Evtx is None:
        raise RuntimeError("ni evtx.PyEvtxParser ni Evtx.Evtx están disponibles")
    with Evtx(path) as log:
        for record in log.records():
            yield record.xml()


def write_csv_header(writer, fields):
    writer.writeheader()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("evtx")
    parser.add_argument("outdir")
    parser.add_argument("--start", default="")
    parser.add_argument("--end", default="")
    parser.add_argument("--pattern", default=DEFAULT_PATTERN)
    args = parser.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    start = parse_dt(args.start) if args.start else None
    end = parse_dt(args.end) if args.end else None
    rx = re.compile(args.pattern, re.I)

    counts = Counter()
    counts_by_hour = Counter()
    total = 0
    selected = 0
    min_dt = None
    max_dt = None

    timeline_path = outdir / "sysmon-timeline.jsonl"
    key_path = outdir / "sysmon-key-events.txt"
    proc_path = outdir / "sysmon-processes.csv"
    files_path = outdir / "sysmon-files.csv"
    registry_path = outdir / "sysmon-registry.csv"
    network_path = outdir / "sysmon-network.csv"

    with open(timeline_path, "w", encoding="utf-8") as timeline, open(key_path, "w", encoding="utf-8") as key_out, open(proc_path, "w", newline="", encoding="utf-8") as proc_f, open(files_path, "w", newline="", encoding="utf-8") as files_f, open(registry_path, "w", newline="", encoding="utf-8") as reg_f, open(network_path, "w", newline="", encoding="utf-8") as net_f:
        proc_writer = csv.DictWriter(proc_f, fieldnames=["time", "record", "event_id", "process_id", "image", "command_line", "parent_process_id", "parent_image", "parent_command_line", "user", "hashes"])
        file_writer = csv.DictWriter(files_f, fieldnames=["time", "record", "event_id", "image", "process_id", "target_filename", "creation_utc_time", "user"])
        reg_writer = csv.DictWriter(reg_f, fieldnames=["time", "record", "event_id", "event_type", "image", "process_id", "target_object", "details", "user"])
        net_writer = csv.DictWriter(net_f, fieldnames=["time", "record", "event_id", "image", "process_id", "query_name", "query_status", "query_results", "destination_hostname", "destination_ip", "destination_port", "protocol", "initiated", "user"])
        for writer in (proc_writer, file_writer, reg_writer, net_writer):
            write_csv_header(writer, None)

        with Evtx(args.evtx) as log:
            for rec in log.records():
                total += 1
                xml_text = rec.xml()
                parsed = parse_record(xml_text)
                if not parsed:
                    continue
                event_id = parsed["event_id"]
                dt = parsed["dt"]
                data = parsed["data"]
                counts[event_id] += 1
                if dt:
                    if min_dt is None or dt < min_dt:
                        min_dt = dt
                    if max_dt is None or dt > max_dt:
                        max_dt = dt
                    counts_by_hour[dt.strftime("%Y-%m-%dT%H:00Z")] += 1
                if not in_window(dt, start, end):
                    continue
                is_key = bool(rx.search(xml_text))
                if event_id in TIMELINE_EVENT_IDS:
                    selected += 1
                    timeline.write(json.dumps({"record": parsed["record"], "event_id": event_id, "time": parsed["time"], "data": compact(data)}, ensure_ascii=False, sort_keys=True) + "\n")
                row_base = {"time": parsed["time"], "record": parsed["record"], "event_id": event_id}
                if event_id in (1, 5):
                    proc_writer.writerow({**row_base, "process_id": data.get("ProcessId", ""), "image": data.get("Image", ""), "command_line": data.get("CommandLine", ""), "parent_process_id": data.get("ParentProcessId", ""), "parent_image": data.get("ParentImage", ""), "parent_command_line": data.get("ParentCommandLine", ""), "user": data.get("User", ""), "hashes": data.get("Hashes", "")})
                if event_id in (11, 15, 23, 26):
                    file_writer.writerow({**row_base, "image": data.get("Image", ""), "process_id": data.get("ProcessId", ""), "target_filename": data.get("TargetFilename", ""), "creation_utc_time": data.get("CreationUtcTime", ""), "user": data.get("User", "")})
                if event_id in (12, 13, 14):
                    reg_writer.writerow({**row_base, "event_type": data.get("EventType", ""), "image": data.get("Image", ""), "process_id": data.get("ProcessId", ""), "target_object": data.get("TargetObject", ""), "details": data.get("Details", ""), "user": data.get("User", "")})
                if event_id in (3, 22):
                    net_writer.writerow({**row_base, "image": data.get("Image", ""), "process_id": data.get("ProcessId", ""), "query_name": data.get("QueryName", ""), "query_status": data.get("QueryStatus", ""), "query_results": data.get("QueryResults", ""), "destination_hostname": data.get("DestinationHostname", ""), "destination_ip": data.get("DestinationIp", ""), "destination_port": data.get("DestinationPort", ""), "protocol": data.get("Protocol", ""), "initiated": data.get("Initiated", ""), "user": data.get("User", "")})
                if is_key:
                    interesting = []
                    for key in ("Image", "CommandLine", "TargetFilename", "TargetObject", "Details", "QueryName", "DestinationHostname", "DestinationIp", "DestinationPort", "ParentImage", "ParentCommandLine", "SourceImage", "TargetImage"):
                        if data.get(key):
                            interesting.append(f"{key}={data[key]}")
                    key_out.write(f"EID{event_id} {parsed['time']} rec={parsed['record']} " + " | ".join(interesting) + "\n")

    summary = {
        "evtx": str(args.evtx),
        "total_records": total,
        "min_time": iso(min_dt),
        "max_time": iso(max_dt),
        "window_start": args.start,
        "window_end": args.end,
        "selected_timeline_records": selected,
        "counts_by_event_id": {str(k): counts[k] for k in sorted(counts)},
        "counts_by_hour": {k: counts_by_hour[k] for k in sorted(counts_by_hour)},
    }
    with open(outdir / "sysmon-summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2, sort_keys=True)
    print(json.dumps({"total_records": total, "selected_timeline_records": selected, "min_time": summary["min_time"], "max_time": summary["max_time"]}, sort_keys=True))


if __name__ == "__main__":
    main()
