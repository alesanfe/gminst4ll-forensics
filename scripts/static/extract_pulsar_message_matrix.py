"""Extract the protobuf-net IMessage subtype matrix from the decompiled Pulsar.Common source.

Input is the ILSpy/decompiler output preserved under derived/dotnet/decomp. The important
ordering fact is that TypeRegistry registers GetPacketTypes() in reflection/metadata order;
the decompiled source preserves that order closely enough that the dynamically observed IDs
match exactly (21, 36, 37, 59, 60, 94, 95, 123, 124).
"""
import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "derived" / "dotnet" / "decomp" / "pulsar-common-decomp" / "pulsar.common.decompiled.cs"
OUTDIR = ROOT / "detection" / "protocols"

OBSERVED = {
    11: "respuesta GetSystemInfo validada en laboratorio",
    14: "respuesta directorio keylogger validada en laboratorio",
    21: "estado clipboard validado en laboratorio",
    36: "identificación cliente validada en laboratorio",
    37: "respuesta/aceptación C2 validada en laboratorio",
    59: "solicitud clipper BTC validada en laboratorio",
    60: "respuesta clipper BTC validada en laboratorio",
    94: "consulta procesos validada en laboratorio",
    95: "respuesta procesos validada en laboratorio",
    123: "consulta drives validada en laboratorio",
    124: "respuesta drives validada en laboratorio",
}

CLIENT_GENERATED_EXACT = {
    "ClientIdentification", "SetStatus", "SetUserActiveWindowStatus", "SetUserClipboardStatus",
    "SetUserStatus", "SendClipboardData", "PingResponse", "DoGetAddress", "SetStatusFileManager",
}
SERVER_GENERATED_EXACT = {
    "PingRequest", "ClientIdentificationResult", "FileTransferRequest", "FileTransferCancel",
    "DoSendAddress", "ReverseProxyConnect", "ReverseProxyDisconnect",
}
BIDIRECTIONAL_EXACT = {"FileTransferChunk", "FileTransferComplete", "ReverseProxyData"}
UNKNOWN_EXACT = {"KematianZipMessage"}

INTRUSIVE_NAMESPACES = (
    "Monitoring.HVNC", "Monitoring.RemoteDesktop", "Webcam", "Audio", "Monitoring.Passwords",
    "Monitoring.KeyLogger", "Monitoring.Clipboard", "Administration.RemoteShell",
)
DISRUPTIVE_NAMESPACES = ("FunStuff", "ClientManagement", "Administration.Actions")
CONTROL_NAMESPACES = (
    "Administration.TaskManager", "Administration.RegistryEditor", "Administration.FileManager",
    "Administration.TCPConnections", "QuickCommands", "UserSupport", "Monitoring.VirtualMonitor",
)
QUERY_NAMESPACES = ("Administration.SystemInfo", "Administration.StartupManager", "Monitoring.Query", "Preview")


def find_body(text: str, start: int):
    open_pos = text.find("{", start)
    if open_pos < 0:
        return "", -1
    depth = 0
    in_str = False
    in_char = False
    esc = False
    i = open_pos
    while i < len(text):
        ch = text[i]
        if esc:
            esc = False
        elif ch == "\\" and (in_str or in_char):
            esc = True
        elif ch == '"' and not in_char:
            in_str = not in_str
        elif ch == "'" and not in_str:
            in_char = not in_char
        elif not in_str and not in_char:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_pos + 1:i], i
        i += 1
    return text[open_pos + 1:], len(text)


def infer_direction(name: str) -> str:
    if name in BIDIRECTIONAL_EXACT:
        return "bidirectional_data_transfer"
    if name in UNKNOWN_EXACT:
        return "unknown"
    if name in CLIENT_GENERATED_EXACT or name.endswith("Response"):
        return "client_to_server"
    if name in SERVER_GENERATED_EXACT or name.startswith(("Do", "Get", "Start", "Add")):
        return "server_to_client"
    return "unknown"


def infer_category(namespace: str, name: str) -> str:
    if any(x in namespace for x in INTRUSIVE_NAMESPACES):
        return "vigilancia/control-intrusivo"
    if any(x in namespace for x in DISRUPTIVE_NAMESPACES):
        return "disruptivo/persistencia/elevación"
    if any(x in namespace for x in CONTROL_NAMESPACES):
        return "control-remoto/administración"
    if any(x in namespace for x in QUERY_NAMESPACES):
        return "consulta/telemetría"
    if "ReverseProxy" in namespace:
        return "proxy/c2-channel"
    if name in ("PingRequest", "PingResponse", "ClientIdentification", "ClientIdentificationResult"):
        return "core/c2"
    return "otros/core"


def extract():
    text = SRC.read_text(encoding="utf-8", errors="ignore")
    namespaces = [(m.start(), m.group(1)) for m in re.finditer(r"^namespace\s+([\w.]+)\s*$", text, re.M)]
    class_re = re.compile(r"public\s+(?:sealed\s+|abstract\s+)?class\s+(\w+)\s*:\s*IMessage\b")
    rows = []
    for idx, match in enumerate(class_re.finditer(text), 1):
        name = match.group(1)
        namespace = next((ns for pos, ns in reversed(namespaces) if pos < match.start()), "")
        body, _ = find_body(text, match.end())
        fields = []
        for pm in re.finditer(r"\[ProtoMember\((\d+)\)\]\s*(?:\r?\n\s*)public\s+([^;\r\n{}]+?)\s+(\w+)\s*\{", body):
            fields.append({
                "member": int(pm.group(1)),
                "type": " ".join(pm.group(2).split()),
                "name": pm.group(3),
            })
        rows.append({
            "subtype": idx,
            "message": name,
            "namespace": namespace,
            "direction": infer_direction(name),
            "category": infer_category(namespace, name),
            "fields": fields,
            "field_count": len(fields),
            "dynamic_evidence": OBSERVED.get(idx, ""),
            "confidence": "observed_dynamic" if idx in OBSERVED else "inferred_metadata_order",
        })
    return rows


def main():
    rows = extract()
    OUTDIR.mkdir(parents=True, exist_ok=True)
    json_path = OUTDIR / "pulsar_protobuf_matrix.json"
    csv_path = OUTDIR / "pulsar_protobuf_matrix.csv"
    validation = {
        "expected_observed_ids": sorted(OBSERVED),
        "all_observed_ids_present_in_matrix": sorted(OBSERVED) == [x for x in sorted(OBSERVED) if 1 <= x <= len(rows)],
        "key_matches": {
            str(x): next((r["message"] for r in rows if r["subtype"] == x), None) for x in sorted(OBSERVED)
        },
    }
    json_path.write_text(json.dumps({
        "source": str(SRC.relative_to(ROOT)),
        "ordering_model": "TypeRegistry reflection/metadata order; validated by observed subtype IDs",
        "count": len(rows),
        "validation": validation,
        "messages": rows,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        fieldnames = ["subtype", "message", "namespace", "direction", "category", "field_count", "fields", "dynamic_evidence", "confidence"]
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({
                **{k: row[k] for k in fieldnames if k != "fields"},
                "fields": "; ".join(f"{f['member']}:{f['type']} {f['name']}" for f in row["fields"]),
            })
    print(json.dumps({"count": len(rows), "json": str(json_path), "csv": str(csv_path)}, indent=2))


if __name__ == "__main__":
    main()
