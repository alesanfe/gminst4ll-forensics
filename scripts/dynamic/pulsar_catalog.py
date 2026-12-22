#!/usr/bin/env python3
"""pulsar_catalog.py — catálogo documentado/simulado del protocolo Pulsar.

Implementa la base PUL-001..054 sin activar capacidades: parsea la matriz de
126 mensajes, clasifica tratamiento defensivo, genera fixtures sintéticos para
tipos serializables simples y decodifica frames capturados en evidencias.
"""
from __future__ import annotations

import base64
import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
MATRIX_CSV = REPO / "detection" / "protocols" / "pulsar_protobuf_matrix.csv"
MATRIX_JSON = REPO / "detection" / "protocols" / "pulsar_protobuf_matrix.json"
MATRIX_REPORT = "reports/analysis/PULSAR-PROTOBUF-MATRIX.md"

FRAME_DIRS = [
    Path("derived/lab/dyn/capstone-20261221/evidence/c2_frames"),
    Path("derived/lab/dyn/pulsar-c2-run"),
    Path("derived/lab/console/c2_frames"),
]

SKIP_TYPES = (
    "StartupItem", "List<", "RegValueData", "RegSeekerMatch", "TcpConnection",
    "ProcessAction", "ShutdownAction", "FileType", "RegistryValueKind", "UserStatus",
    "MouseAction", "Resolution", "RemoteDesktopStatus", "RemoteWebcamStatus", "Enum",
    "FileChunk", "FileSystemEntry", "Drive", "RecoveredAccount", "QueryBrowsers",
)

CATEGORY_TITLES = {
    "core/c2": "Núcleo C2",
    "consulta/telemetría": "Consulta / telemetría",
    "control-remoto/administración": "Control remoto / administración",
    "vigilancia/control-intrusivo": "Vigilancia / control intrusivo",
    "disruptivo/persistencia/elevación": "Disruptivo / persistencia / elevación",
    "proxy/c2-channel": "Proxy / canal C2",
    "otros/core": "Core legacy / otros",
}

EXPLICIT_PAIRS = {
    17: 18,
    36: 37,
    54: 14,
    59: 60,
    94: 95,
    96: 11,
    99: 100,
    103: 104,
    121: 122,
    123: 124,
}

BLOCKED_NOTE = "activación remota deshabilitada por diseño; solo documentación, detección o replay sintético"


def wvarint(value: int) -> bytes:
    out = bytearray()
    value &= (1 << 64) - 1
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def rvarint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    raise ValueError("truncated varint")


def wrap_subtype(subtype: int, inner: bytes) -> bytes:
    key = wvarint((subtype << 3) | 2)
    return key + wvarint(len(inner)) + inner


def parse_field_spec(spec: str) -> list[tuple[int, str, str]]:
    fields = []
    for part in spec.split(";"):
        part = part.strip()
        if not part:
            continue
        match = re.match(r"(\d+):\s*(\S+)\s+(\w+)", part)
        if match:
            fields.append((int(match.group(1)), match.group(2), match.group(3)))
    return fields


def encodable_field_type(ftype: str) -> bool:
    return not any(marker in ftype for marker in SKIP_TYPES)


def encode_field(num: int, ftype: str, raw: str) -> bytes:
    raw = raw.strip()
    if raw == "":
        return b""
    kind = ftype.lower()
    if kind == "string":
        value = raw.encode("utf-8")
        return wvarint((num << 3) | 2) + wvarint(len(value)) + value
    if kind in ("int", "uint", "long", "ushort", "byte", "int?") or kind.startswith("enum"):
        return wvarint((num << 3) | 0) + wvarint(int(raw, 0))
    if kind == "bool":
        return wvarint((num << 3) | 0) + wvarint(1 if raw.lower() in ("1", "true", "si", "yes") else 0)
    if kind == "byte[]":
        try:
            value = base64.b64decode(raw, validate=True)
        except Exception:
            value = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", raw))
        return wvarint((num << 3) | 2) + wvarint(len(value)) + value
    raise ValueError(f"tipo no soportado: {ftype}")


def decode_fields(msg: bytes, limit: int = 80) -> list[dict[str, Any]]:
    fields = []
    pos = 0
    while pos < len(msg) and len(fields) < limit:
        try:
            key, pos = rvarint(msg, pos)
        except ValueError:
            fields.append({"field": None, "wire": None, "error": "varint truncado"})
            break
        field, wire = key >> 3, key & 7
        item: dict[str, Any] = {"field": field, "wire": wire}
        if wire == 0:
            try:
                value, pos = rvarint(msg, pos)
                item.update({"type": "varint", "value": value})
            except ValueError:
                item["error"] = "varint truncado"
        elif wire == 2:
            try:
                length, pos = rvarint(msg, pos)
            except ValueError:
                item["error"] = "longitud truncada"
                fields.append(item)
                break
            value = msg[pos:pos + length]
            pos += length
            item.update({"type": "bytes", "length": length, "hex": value[:64].hex(),
                         "truncated": length > 64})
            try:
                text = value.decode("utf-8")
                if text.isprintable() and len(text) <= 500:
                    item["text"] = text
            except UnicodeDecodeError:
                pass
        elif wire == 5:
            item.update({"type": "fixed32", "hex": msg[pos:pos + 4].hex()})
            pos += 4
        elif wire == 1:
            item.update({"type": "fixed64", "hex": msg[pos:pos + 8].hex()})
            pos += 8
        else:
            item["error"] = f"wire type {wire} no soportado"
            fields.append(item)
            break
        fields.append(item)
    return fields


def decode_frame(data: bytes, matrix: dict[int, dict[str, Any]] | None = None) -> dict[str, Any]:
    try:
        key, pos = rvarint(data, 0)
        subtype = key >> 3
        outer_wire = key & 7
        length, pos = rvarint(data, pos)
        inner = data[pos:pos + length]
        meta = (matrix or {}).get(subtype, {})
        return {
            "ok": outer_wire == 2 and len(inner) == length,
            "outer_wire": outer_wire,
            "subtype": subtype,
            "message": meta.get("message", "?"),
            "direction": meta.get("direction", "?"),
            "category": meta.get("category", "?"),
            "declared_length": length,
            "inner_length": len(inner),
            "trailing": max(0, len(data) - (pos + length)),
            "fields": decode_fields(inner),
            "inner_hex": inner.hex(),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "subtype": -1, "message": "DECODE-ERR", "direction": "?", "category": "?",
                "error": str(exc), "fields": [], "inner_hex": data.hex()}


def load_matrix(path: Path = MATRIX_CSV) -> dict[int, dict[str, Any]]:
    rows: dict[int, dict[str, Any]] = {}
    with open(path, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            subtype = int(row["subtype"])
            row["subtype"] = subtype
            row["field_count"] = int(row["field_count"])
            row["parsed_fields"] = parse_field_spec(row["fields"])
            rows[subtype] = row
    return rows


def matrix_validation(path: Path = MATRIX_JSON) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("validation", {})
    except (OSError, json.JSONDecodeError):
        return {}


def response_name_candidates(message: str) -> list[str]:
    candidates = []
    if message.endswith("Request"):
        candidates.append(message[:-7] + "Response")
    candidates.append(message + "Response")
    if not message.startswith("Get"):
        candidates.append("Get" + message + "Response")
    return candidates


def build_pair_map(matrix: dict[int, dict[str, Any]]) -> dict[int, int]:
    pairs = dict(EXPLICIT_PAIRS)
    by_name = {row["message"]: subtype for subtype, row in matrix.items()}
    for subtype, row in matrix.items():
        if subtype in pairs or row["direction"] != "server_to_client":
            continue
        for candidate in response_name_candidates(row["message"]):
            if candidate in by_name:
                pairs[subtype] = by_name[candidate]
                break
    for source, target in list(pairs.items()):
        pairs.setdefault(target, source)
    return pairs


def treatment_for(row: dict[str, Any]) -> dict[str, str]:
    category = row["category"]
    message = row["message"]
    direction = row["direction"]
    observed = row["confidence"] == "observed_dynamic"
    if category == "core/c2":
        mode = "documentado"
        treatment = "núcleo de sesión; decodificar y correlacionar sin activación adicional"
    elif category == "consulta/telemetría":
        mode = "aislado" if observed else "documentado"
        treatment = "consulta/reconocimiento; visor de evidencias y replay de respuestas capturadas"
    elif category == "vigilancia/control-intrusivo":
        mode = "simulado"
        treatment = "capacidad sensible; fixtures sintéticos/ficticios, " + BLOCKED_NOTE
    elif category == "proxy/c2-channel":
        mode = "bloqueado"
        treatment = "proxy/pivoting no activable; solo decodificación, detección y documentación"
    elif category == "disruptivo/persistencia/elevación":
        mode = "bloqueado"
        treatment = "capacidad disruptiva/persistente/elevación; detección y registro, no ejercicio dinámico"
    elif category == "control-remoto/administración":
        if direction == "server_to_client" and (message.startswith(("Do", "FileTransfer")) or subtype_is_legacy_action(row)):
            mode = "simulado"
            treatment = "acción de administración; documentar con fixtures/snapshots, ejecución remota deshabilitada"
        else:
            mode = "documentado"
            treatment = "respuesta o consulta administrativa; visor de evidencias/decodificación"
    else:
        mode = "simulado" if direction == "server_to_client" else "documentado"
        treatment = "mensaje legacy/core; tratamiento conservador hasta caracterización completa"
    if observed and mode != "bloqueado":
        treatment += "; evidencia dinámica existente"
    return {"mode": mode, "treatment": treatment}


def subtype_is_legacy_action(row: dict[str, Any]) -> bool:
    return row["message"].startswith(("Add", "Start", "Stop", "Reverse"))


def fixture_value(ftype: str, name: str) -> str:
    lower = name.lower()
    kind = ftype.lower()
    if kind == "string":
        if "url" in lower or "host" in lower:
            return "https://fixture.invalid/"
        if "command" in lower:
            return "echo FIXTURE_NO_EXEC"
        if "script" in lower:
            return "Write-Output FIXTURE_ONLY"
        if "address" in lower:
            return "fixture-btc-address-not-real"
        if "path" in lower or "file" in lower or "directory" in lower:
            return r"C:\fixture\lab-only"
        if "key" in lower:
            return r"HKCU\Software\FixtureLab"
        if "type" in lower:
            return "BTC-FIXTURE"
        if "clipboard" in lower:
            return "fixture clipboard text"
        if "window" in lower or "title" in lower or "caption" in lower:
            return "Fixture Window"
        return "fixture-lab"
    if kind == "bool":
        return "false"
    if kind == "byte[]":
        return base64.b64encode(b"FIXTURE").decode("ascii")
    return "1"


def fixture_for(row: dict[str, Any]) -> dict[str, Any] | None:
    fields = row["parsed_fields"]
    if not all(encodable_field_type(ftype) for _num, ftype, _name in fields):
        return None
    inner = b""
    values = {}
    try:
        for num, ftype, name in fields:
            value = fixture_value(ftype, name)
            values[str(num)] = {"name": name, "type": ftype, "value": value}
            inner += encode_field(num, ftype, value)
    except (ValueError, TypeError):
        return None
    frame = wrap_subtype(row["subtype"], inner)
    return {
        "hex": frame.hex(),
        "bytes": len(frame),
        "values": values,
        "synthetic": True,
        "note": "fixture sintético para decodificación/validación; no es una instrucción operativa ni debe transmitirse",
    }


def scan_frames(repo: Path, matrix: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    frames = []
    for rel_dir in FRAME_DIRS:
        root = repo / rel_dir
        if not root.exists():
            continue
        for path in sorted(root.glob("*.bin")):
            try:
                data = path.read_bytes()
            except OSError:
                continue
            decoded = decode_frame(data, matrix)
            stamp_ms = None
            match = re.match(r"(\d{13})(?:_(\d+\.\d+\.\d+\.\d+)_(\d+))?_frame(\d+)\.bin$", path.name)
            endpoint = {"ip": None, "port": None, "frame_index": None}
            if match:
                stamp_ms = int(match.group(1))
                endpoint = {"ip": match.group(2), "port": int(match.group(3)) if match.group(3) else None,
                            "frame_index": int(match.group(4))}
                ts = datetime.fromtimestamp(stamp_ms / 1000, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            else:
                prefix = re.match(r"(\d{13})_", path.name)
                if prefix:
                    stamp_ms = int(prefix.group(1))
                    ts = datetime.fromtimestamp(stamp_ms / 1000, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                else:
                    ts = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            rel = path.relative_to(repo).as_posix() if path.is_relative_to(repo) else path.as_posix()
            frames.append({
                "path": rel,
                "name": path.name,
                "source": rel_dir.as_posix(),
                "size": len(data),
                "timestamp_ms": stamp_ms if stamp_ms is not None else int(path.stat().st_mtime * 1000),
                "ts": ts,
                **endpoint,
                "hex": data.hex(),
                **decoded,
            })
    frames.sort(key=lambda item: item["timestamp_ms"])
    return frames


def attach_frame_coverage(entries: list[dict[str, Any]], frames: list[dict[str, Any]]) -> None:
    by_subtype: dict[int, list[dict[str, Any]]] = {}
    for frame in frames:
        by_subtype.setdefault(frame["subtype"], []).append(frame)
    for entry in entries:
        seen = by_subtype.get(entry["subtype"], [])
        entry["frames"] = seen
        entry["frame_count"] = len(seen)
        entry["frame_sources"] = sorted({frame["source"] for frame in seen})
        if seen and entry["confidence"] != "observed_dynamic":
            entry["coverage_note"] = "frame capturado presente pero matriz no marcada observed_dynamic"
        elif seen:
            entry["coverage_note"] = "frame capturado presente"
        else:
            entry["coverage_note"] = "sin frame capturado"


def build_catalog(repo: Path = REPO, include_frames: bool = True) -> dict[str, Any]:
    matrix = load_matrix(repo / "detection" / "protocols" / "pulsar_protobuf_matrix.csv" if repo != REPO else MATRIX_CSV)
    pairs = build_pair_map(matrix)
    entries = []
    for subtype, row in sorted(matrix.items()):
        treatment = treatment_for(row)
        fixture = fixture_for(row)
        entry = {
            **row,
            "category_title": CATEGORY_TITLES.get(row["category"], row["category"]),
            "pair": pairs.get(subtype),
            "fixture": fixture,
            "fixture_available": fixture is not None,
            **treatment,
        }
        entries.append(entry)
    frames = scan_frames(repo, matrix) if include_frames else []
    attach_frame_coverage(entries, frames)
    validation = matrix_validation(repo / "detection" / "protocols" / "pulsar_protobuf_matrix.json" if repo != REPO else MATRIX_JSON)
    return {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "entries": entries,
        "frames": frames,
        "validation": validation,
        "summary": catalog_summary(entries, frames, validation),
        "matrix_report": MATRIX_REPORT,
    }


def catalog_summary(entries: list[dict[str, Any]], frames: list[dict[str, Any]], validation: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "total": len(entries),
        "server_to_client": sum(1 for entry in entries if entry["direction"] == "server_to_client"),
        "client_to_server": sum(1 for entry in entries if entry["direction"] == "client_to_server"),
        "bidirectional": sum(1 for entry in entries if entry["direction"] == "bidirectional_data_transfer"),
        "unknown": sum(1 for entry in entries if entry["direction"] == "unknown"),
        "observed": sum(1 for entry in entries if entry["confidence"] == "observed_dynamic"),
        "with_frames": sum(1 for entry in entries if entry.get("frame_count")),
        "frames_total": len(frames),
        "frame_subtypes": len({frame["subtype"] for frame in frames}),
        "fixtures": sum(1 for entry in entries if entry["fixture_available"]),
        "modes": {},
        "categories": {},
        "expected_observed_ids": validation.get("expected_observed_ids", []),
        "all_observed_ids_present_in_matrix": validation.get("all_observed_ids_present_in_matrix"),
    }
    for entry in entries:
        summary["modes"][entry["mode"]] = summary["modes"].get(entry["mode"], 0) + 1
        cat = summary["categories"].setdefault(entry["category"], {
            "title": entry["category_title"], "total": 0, "observed": 0, "frames": 0,
            "fixtures": 0, "modes": {},
        })
        cat["total"] += 1
        cat["observed"] += 1 if entry["confidence"] == "observed_dynamic" else 0
        cat["frames"] += 1 if entry.get("frame_count") else 0
        cat["fixtures"] += 1 if entry["fixture_available"] else 0
        cat["modes"][entry["mode"]] = cat["modes"].get(entry["mode"], 0) + 1
    return summary


def correlate_frames(frames: list[dict[str, Any]], matrix: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    pairs = build_pair_map(matrix)
    correlations = []
    used = set()
    for index, frame in enumerate(frames):
        if index in used or frame["subtype"] not in pairs:
            continue
        pair_subtype = pairs[frame["subtype"]]
        for other_index in range(index + 1, len(frames)):
            other = frames[other_index]
            if other_index in used or other["subtype"] != pair_subtype:
                continue
            if frame.get("ip") and other.get("ip") and (frame.get("ip"), frame.get("port")) != (other.get("ip"), other.get("port")):
                continue
            delta = other["timestamp_ms"] - frame["timestamp_ms"]
            if delta < 0 or delta > 10000:
                continue
            correlations.append({
                "request": frame if frame["direction"] == "server_to_client" else other,
                "response": other if frame["direction"] == "server_to_client" else frame,
                "delta_ms": delta,
                "subtype_pair": sorted({frame["subtype"], other["subtype"]}),
            })
            used.add(index)
            used.add(other_index)
            break
    return correlations


def frame_anomalies(frames: list[dict[str, Any]], matrix: dict[int, dict[str, Any]]) -> list[str]:
    anomalies = []
    for frame in frames:
        prefix = f"{frame['name']} (subtype {frame.get('subtype')})"
        if not frame.get("ok"):
            anomalies.append(prefix + f": frame truncado, longitud inconsistente o outer wire={frame.get('outer_wire', '?')} (esperado 2)")
        if frame.get("subtype") not in matrix:
            anomalies.append(prefix + ": subtype fuera de matriz")
        if frame.get("trailing"):
            anomalies.append(prefix + f": {frame['trailing']} bytes trailing tras inner")
    return anomalies
