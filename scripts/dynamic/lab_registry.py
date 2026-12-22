#!/usr/bin/env python3
"""lab_registry.py — registro universal de artefactos (ART-001..030, v0.1).

Escanea las fuentes de muestras del laboratorio y genera
derived/lab/console/registry.json con una ficha por archivo unico (sha256):
id estable, nombre original, tipo, tamaño, hashes, entropia, procedencia,
familia/campaña (inferida por ruta+nombre) y estado de analisis.

Uso: python scripts/dynamic/lab_registry.py
"""
from __future__ import annotations

import hashlib
import json
import math
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "derived" / "lab" / "console" / "registry.json"

SOURCES = [
    ("malware_samples", REPO / "malware_samples", "repo-malware_samples"),
    ("extraction", REPO / "derived" / "extraction", "extraccion-gminst4ll"),
    ("wave1", REPO / "derived" / "osint-git-20261221" / "triage-wave1", "wlt56-git-recovery"),
    ("wlt56-tree", REPO / "derived" / "osint-git-20261221" / "wlt56-history", "wlt56-git-checkout"),
]
SKIP_EXT = {".txt", ".md", ".yara", ".yar", ".py", ".json", ".csv", ".log"}
MAX_BYTES = 30 * 1024 * 1024  # no hash de gigantes (toolchains de analisis)

FAMILIES = {
    "windate32": ("windate32", "WinDate32 RAT"),
    "appy": ("windate32", "WinDate32 RAT"),
    "pulsar": ("pulsar", "Pulsar RAT"),
    "beket": ("pulsar", "Pulsar RAT"),
    "fixer": ("clipper", "Clipper/miner"),
    "lulilo": ("clipper", "Clipper/miner"),
    "max.exe": ("clipper", "Clipper/miner"),
    "wca": ("wca", "WCA dropper"),
    "windows compatibility": ("wca", "WCA dropper"),
    "compatibility_agent": ("wca", "WCA dropper"),
    "akuzativ": ("akuzativ", "akuzativ bootstrapper"),
    "service runtime observer": ("akuzativ", "akuzativ bootstrapper"),
    "trez": ("trez", "TREZ/systemsp"),
    "systemsp": ("trez", "TREZ/systemsp"),
    "zachar": ("lure", "Señuelos/legit"),
    "prysmax": ("prysmax", "Prysmax stealer"),
}
WAVE1 = {"mims", "bazuken", "baguvix", "x3imvjlb", "photos_2024", "zzzzz", "buxs",
         "zuwax", "parohy", "bathman", "kamzat", "maximusz", "postevak", "usb_file_downloader"}


def detect_type(data: bytes, name: str) -> str:
    if data[:2] == b"MZ":
        peoff = int.from_bytes(data[0x3C:0x40], "little")
        if peoff + 6 < len(data) and data[peoff:peoff + 4] == b"PE\0\0":
            return "PE"
        return "MZ-stub"
    if data[:4] == b"PK\x03\x04":
        return "ZIP"
    if data[:7] == b"Rar!\x1a\x07":
        return "RAR"
    low = name.lower()
    for ext, t in ((".bat", "BAT"), (".cmd", "BAT"), (".ps1", "PS1"),
                   (".vbs", "VBS"), (".lua", "Lua"), (".py", "Python"),
                   (".dll", "DLL"), (".bin", "binario")):
        if low.endswith(ext):
            return t
    if b"PYINSTALLER" in data[:200000].upper():
        return "PyInstaller"
    printable = sum(1 for b in data[:512] if 32 <= b < 127 or b in (9, 10, 13))
    return "script/texto" if data and printable / len(data[:512]) > 0.9 else "binario"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def family_of(relpath: str) -> tuple[str, str]:
    low = relpath.lower()
    for key, fam in FAMILIES.items():
        if key in low:
            return fam
    stem = Path(low).stem.split(".")[0]
    if stem in WAVE1:
        return ("wave1", "Primera ola wlt56")
    return ("sin-clasificar", "Sin clasificar")


def scan_file(path: Path, source: str, provenance: str) -> dict | None:
    try:
        data = path.read_bytes()
    except (PermissionError, OSError) as e:
        return {"id": None, "name": path.name, "path": str(path.relative_to(REPO)),
                "source": source, "error": f"lectura denegada ({type(e).__name__})"}
    if len(data) > MAX_BYTES:
        return None
    sha256 = hashlib.sha256(data).hexdigest()
    sample = data[:262144]
    fam, fam_label = family_of(str(path.relative_to(REPO)))
    rec = {
        "id": sha256,
        "name": path.name,
        "path": str(path.relative_to(REPO)),
        "source": source,
        "provenance": provenance,
        "size": len(data),
        "sha256": sha256,
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "type": detect_type(data, path.name),
        "entropy": round(entropy(sample), 3),
        "family": fam,
        "family_label": fam_label,
        "acquired": time.strftime("%Y-%m-%d", time.localtime(path.stat().st_mtime)),
        "analysis_state": "pendiente",
        "tags": [],
    }
    if rec["type"] == "PE":
        peoff = int.from_bytes(data[0x3C:0x40], "little")
        if peoff + 10 < len(data):
            import datetime
            ts = int.from_bytes(data[peoff + 8:peoff + 12], "little")
            rec["pe_timestamp"] = (datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat() if ts else "0 (anulado)")
            mach = int.from_bytes(data[peoff + 4:peoff + 6], "little")
            rec["arch"] = {0x8664: "x64", 0x14C: "x86"}.get(mach, hex(mach))
        if b"PYINSTALLER" in data[:2 * 1024 * 1024].upper():
            rec["tags"].append("pyinstaller")
        if b"/rustc/" in data[:2 * 1024 * 1024]:
            rec["tags"].append("rust")
        if rec["entropy"] > 7.5:
            rec["tags"].append("packed?")
    return rec


def main() -> int:
    records: dict[str, dict] = {}
    errors = []
    for source, root, prov in SOURCES:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() in SKIP_EXT:
                continue
            if ".git" in path.parts or "_work" in path.parts:
                continue
            rec = scan_file(path, source, prov)
            if rec is None:
                continue
            if rec.get("id") is None:
                errors.append(rec)
                continue
            key = rec["id"]
            if key in records:
                records[key].setdefault("aliases", [])
                if rec["path"] not in records[key].get("aliases", []) + [records[key]["path"]]:
                    records[key].setdefault("aliases", []).append(rec["path"])
            else:
                records[key] = rec
    # blobs git-only del historial wlt56 (33 archivos unicos, incl. borrados)
    hist = REPO / "derived" / "osint-git-20261221" / "wlt56-history"
    git_only = 0
    if (hist / ".git").exists():
        try:
            out = subprocess.run(["git", "-C", str(hist), "rev-list", "--all", "--objects"],
                                 capture_output=True, text=True, timeout=60).stdout
            seen = {}
            for line in out.splitlines():
                parts = line.split(" ", 1)
                if len(parts) == 2 and "." in parts[1] and "/" not in parts[1]:
                    seen.setdefault(parts[1], parts[0])
            for name, sha in sorted(seen.items()):
                if name.lower().endswith(tuple(SKIP_EXT)):
                    continue
                blob = subprocess.run(["git", "-C", str(hist), "cat-file", "blob", sha],
                                      capture_output=True, timeout=30).stdout
                if not blob or len(blob) > MAX_BYTES:
                    continue
                sha256 = hashlib.sha256(blob).hexdigest()
                if sha256 in records:
                    continue
                fam, fam_label = family_of(name)
                records[sha256] = {
                    "id": sha256, "name": name, "path": f"git-blob:{sha[:12]}",
                    "source": "wlt56-git-blob", "provenance": "wlt56-git-history (borrado del checkout)",
                    "size": len(blob), "sha256": sha256,
                    "sha1": hashlib.sha1(blob).hexdigest(), "md5": hashlib.md5(blob).hexdigest(),
                    "type": detect_type(blob, name), "entropy": round(entropy(blob[:262144]), 3),
                    "family": fam, "family_label": fam_label,
                    "acquired": "2026-12-21", "analysis_state": "pendiente", "tags": ["git-only"],
                }
                git_only += 1
        except Exception as e:  # noqa: BLE001
            errors.append({"error": f"git scan: {e}"})
    registry = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "artifact_count": len(records),
        "git_only_count": git_only,
        "errors": errors,
        "artifacts": sorted(records.values(), key=lambda r: (r["family"], r["name"].lower())),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(registry, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"registry: {len(records)} artefactos unicos ({git_only} solo-git), {len(errors)} errores -> {OUT}")
    by_type = Counter(r["type"] for r in records.values())
    print("tipos:", dict(by_type.most_common()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
