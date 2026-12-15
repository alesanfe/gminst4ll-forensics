"""Update consolidated IoC CSVs and the STIX 2.1 bundle from confirmed findings."""
import csv
import json
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IOC = ROOT / "detection" / "iocs"
STIX = ROOT / "detection" / "stix" / "stix_bundle.json"
NS = uuid.UUID("6f4f40f4-6c21-4c90-9e31-7dbab2f164d5")
NOW = "2026-12-15T00:00:00.000Z"

URL_ROWS = [
    ("https://pastebin.com/raw/H2JvSRJP", "pulsar config dead-drop"),
    ("https://github.com/boycots563/wlt56/raw/main/kamzat.exe", "postevak kamzat reinstaller"),
    ("https://www.dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar?rlkey=p7btu00r5x0gxiqnfafb5py44&st=qpo45q9p&dl=1", "exact SystemSP stage-2 download URL"),
    ("https://www.dropbox.com/scl/fi/6a2vcfj0buo9uzl64j8ql/start.zip?rlkey=sfg2miynn83439d9gvulbozpk&st=frudpopu&dl=1", "dropbox start.zip stage-3 downloader; nuevo 2026-12-14 max.pyc"),
]
MUTEX_ROWS = [
    ("126cc3d8-6874-4a8f-8938-217d6f35d25e", "Pulsar HAX1 mutex"),
]
BSEP = chr(92)
ARTIFACT_ROWS = [
    ("%TEMP%" + BSEP + "RuntimeBroker.exe", "postevak reinstaller masquerade", "postevak layer4-final.py"),
    ("%TEMP%" + BSEP + "patchupdate411.flag", "kamzat/WCA execution-once marker", "max.pyc and WCA-Host"),
    ("%TEMP%" + BSEP + "seksys7netsy", "TREZ execution/reinfection marker; fake System Exception path", "TREZ reversing+dynamic"),
    ("C:" + BSEP + "ProgramData" + BSEP + "TXT1", "SystemSP staging marker", "embedded dlldll.bat"),
    ("C:" + BSEP + "ProgramData" + BSEP + "TXT2", "SystemSP completion marker", "embedded dlldll.bat/SystemSP"),
    ("C:" + BSEP + "ProgramData" + BSEP + "archive.rar", "downloaded SystemSP archive", "TREZ dynamic"),
    ("C:" + BSEP + "ProgramData" + BSEP + "SystemSP" + BSEP + "SystemSP" + BSEP + "max.vbs", "extracted SystemSP launcher", "SystemSP.rar"),
    ("Service Runtime Management Agent.exe", "Pulsar installed filename", "Pulsar encrypted config"),
]


def upsert_csv(path: Path, fieldnames: list[str], rows: list[tuple], key_index: int = 0) -> int:
    existing = []
    if path.exists():
        with path.open(newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                if row and row.get(fieldnames[0]):
                    row.pop(None, None)
                    existing.append(row)
    keys = {row[fieldnames[key_index]] for row in existing}
    added = 0
    for values in rows:
        row = dict(zip(fieldnames, values))
        if row[fieldnames[key_index]] not in keys:
            existing.append(row)
            keys.add(row[fieldnames[key_index]])
            added += 1
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(existing)
    return added


def sid(kind: str, seed: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + ':' + seed)}"


def add_indicator(objects: list[dict], name: str, pattern: str, description: str, malware_id: str) -> bool:
    ind_id = sid("indicator", pattern)
    if any(o.get("id") == ind_id for o in objects):
        return False
    objects.append({
        "type": "indicator", "spec_version": "2.1", "id": ind_id,
        "created": NOW, "modified": NOW, "name": name,
        "description": description, "pattern": pattern, "pattern_type": "stix",
        "valid_from": NOW,
    })
    objects.append({
        "type": "relationship", "spec_version": "2.1", "id": sid("relationship", ind_id + " indicates " + malware_id),
        "created": NOW, "modified": NOW, "relationship_type": "indicates",
        "source_ref": ind_id, "target_ref": malware_id,
    })
    return True


def normalize_stix_objects(objects: list[dict]) -> int:
    """Normaliza advertencias STIX 2.1 sin cambiar identificadores ni relaciones."""
    changed = 0
    malware_type_map = {"stealer": "spyware", "loader": "downloader"}
    threat_actor_type_map = {"cybercriminal": "criminal"}
    for obj in objects:
        if obj.get("type") == "malware" and obj.get("malware_types"):
            mapped = []
            for value in obj["malware_types"]:
                value = malware_type_map.get(value, value)
                if value not in mapped:
                    mapped.append(value)
            if mapped != obj["malware_types"]:
                obj["malware_types"] = mapped
                changed += 1
        elif obj.get("type") == "threat-actor" and obj.get("threat_actor_types"):
            mapped = [threat_actor_type_map.get(value, value) for value in obj["threat_actor_types"]]
            if mapped != obj["threat_actor_types"]:
                obj["threat_actor_types"] = mapped
                changed += 1
        elif obj.get("type") == "indicator" and not obj.get("description"):
            obj["description"] = f"Indicador de compromiso confirmado en el análisis GMinst4ll: {obj.get('name', obj.get('pattern', 'sin nombre'))}."
            changed += 1
    return changed


def update_stix() -> dict:
    bundle = json.loads(STIX.read_text(encoding="utf-8"))
    objects = bundle["objects"]
    normalized = normalize_stix_objects(objects)
    malware_id = next(o["id"] for o in objects if o.get("type") == "malware")
    added = 0
    for url, role in URL_ROWS:
        added += add_indicator(objects, f"url {role}", f"[url:value = '{url}']", f"Confirmed 2026-12-15: {role}", malware_id)
    for mutex, note in MUTEX_ROWS:
        added += add_indicator(objects, f"mutex {note}", f"[mutex:name = '{mutex}']", note, malware_id)
    for filename in ["RuntimeBroker.exe", "Service Runtime Management Agent.exe"]:
        pattern = f"[file:name = '{filename}']"
        added += add_indicator(objects, f"filename {filename}", pattern, "Host artifact/masquerading name confirmed in static or dynamic analysis", malware_id)
    if added or normalized:
        STIX.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"added": added, "normalized": normalized}


def main() -> None:
    stix_result = update_stix()
    added = {
        "urls": upsert_csv(IOC / "urls.csv", ["url", "role"], URL_ROWS),
        "mutex": upsert_csv(IOC / "mutex.csv", ["mutex", "note"], MUTEX_ROWS),
        "artifacts": upsert_csv(IOC / "artifacts.csv", ["artifact", "role", "source"], ARTIFACT_ROWS),
        "stix_indicators": stix_result["added"],
        "stix_normalized": stix_result["normalized"],
    }
    print(json.dumps(added, indent=2))


if __name__ == "__main__":
    main()
