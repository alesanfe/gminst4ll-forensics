"""Enriched static triage for the gminst4ll corpus.

Produces machine-readable artifact cards from existing samples and PE metadata.
The script is read-only and does not execute samples.
"""
import csv
import hashlib
import json
import os
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "derived" / "triage" / "samples"
OUT = ROOT / "derived" / "triage" / "out"

DLL_CHARS = [
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
]

PROVENANCE = {
    "GMinst4ll 2.03.rar": "contenedor RAR distribuido como señuelo/minero; contiene la cadena inicial",
    "TREZ_cor 4.52.3.exe": "dropper/stealer Rust extraído del contenedor GMinst4ll",
    "SystemSP.rar": "segunda etapa descargada por TREZ desde Dropbox; password zoroz",
    "rodendron.vbs": "componente extraído de SystemSP.rar",
    "kamzat.exe": "downloader PyInstaller; idéntico a Windows_Compatibility_Agent.exe en max.pyc",
    "Windows_Compatibility_Agent.exe": "copia/variante de distribución del downloader kamzat",
    "Windows_Compatibility_Agent_Host.exe": "componente de mantenimiento/limpieza PyInstaller",
    "postevak.exe": "dropper PyInstaller multicapa que reinstala kamzat como RuntimeBroker.exe",
    "appy.exe": "loader nativo base64_loader que materializa Pulsar RAT .NET",
    "beket.rar": "contenedor origen del componente Pulsar/appy",
}


def hashes(path: Path):
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            for x in h.values():
                x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


def decode_flags(value: int):
    return [name for bit, name in DLL_CHARS if value & bit]


def pe_info(path: Path):
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except Exception as exc:
        return {"is_pe": False, "pe_error": str(exc)[:160]}
    oh = pe.OPTIONAL_HEADER
    sec_dir = oh.DATA_DIRECTORY[4]
    info = {
        "is_pe": True,
        "machine": hex(pe.FILE_HEADER.Machine),
        "subsystem": oh.Subsystem,
        "timestamp_raw": hex(pe.FILE_HEADER.TimeDateStamp),
        "entrypoint": hex(oh.AddressOfEntryPoint),
        "imagebase": hex(oh.ImageBase),
        "dllcharacteristics": hex(oh.DllCharacteristics),
        "mitigations": decode_flags(oh.DllCharacteristics),
        "authenticode_directory": {"virtual_address": hex(sec_dir.VirtualAddress), "size": hex(sec_dir.Size)},
        "authenticode_signed": bool(sec_dir.VirtualAddress and sec_dir.Size),
        "sections": [],
        "imports": {},
        "pdb_paths": [],
        "tls_callbacks": [],
    }
    try:
        info["loadconfig"] = {
            "size": pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.Size,
            "guardflags": hex(getattr(pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct, "GuardFlags", 0)),
        }
    except Exception:
        info["loadconfig"] = None
    for s in pe.sections:
        raw = s.get_data()[: min(s.SizeOfRawData, 1024 * 1024)]
        # pefile exposes section entropy directly; use it as canonical.
        info["sections"].append({
            "name": s.Name.rstrip(b"\0").decode("latin1", "replace"),
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 3),
            "characteristics": hex(s.Characteristics),
        })
    try:
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin1", "replace")
            info["imports"][dll] = [imp.name.decode("latin1", "replace") for imp in entry.imports if imp.name]
    except Exception:
        pass
    try:
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            entry = getattr(dbg, "entry", None)
            if entry and hasattr(entry, "PdbFileName"):
                info["pdb_paths"].append(entry.PdbFileName.decode("latin1", "replace").rstrip("\0"))
    except Exception:
        pass
    # CLR header presence distinguishes native loaders from direct .NET assemblies.
    clr = oh.DATA_DIRECTORY[14]
    info["clr_header_present"] = bool(clr.VirtualAddress and clr.Size)
    pe.close()
    return info


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def ads_zone_identifier(path: Path):
    # Works on NTFS when the original file still carries the ADS. Copies under
    # derived/ normally do not preserve it, so absence is a limitation rather
    # than proof of no MOTW.
    try:
        data = Path(str(path) + ":Zone.Identifier").read_bytes()
        return {"present": True, "bytes": len(data), "preview": data[:200].decode("utf-8", "replace")}
    except Exception:
        return {"present": False, "note": "no Zone.Identifier readable in preserved copy"}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    tlsh_matrix = load_json(OUT / "tlsh_matrix.json", {}).get("sigs", {})
    ssdeep_rows = {}
    ssdeep_csv = OUT / "ssdeep.csv"
    if ssdeep_csv.exists():
        with ssdeep_csv.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                ssdeep_rows[row["name"]] = row

    cards = []
    for path in sorted(SAMPLES.iterdir(), key=lambda p: p.name.lower()):
        if not path.is_file():
            continue
        rec = {
            "name": path.name,
            "size": path.stat().st_size,
            "hashes": hashes(path),
            "tlsh": tlsh_matrix.get(path.name),
            "ssdeep": ssdeep_rows.get(path.name, {}).get("ssdeep"),
            "provenance": PROVENANCE.get(path.name, "sin procedencia específica registrada"),
            "pe": pe_info(path) if path.suffix.lower() == ".exe" else {"is_pe": path.read_bytes()[:2] == b"MZ"},
        }
        original_candidates = list((ROOT / "malware_samples").glob(f"*/{path.name}"))
        rec["zone_identifier"] = ads_zone_identifier(original_candidates[0]) if original_candidates else {"present": False, "note": "original preserved file not found for ADS check"}
        cards.append(rec)

    (OUT / "artifact-cards.json").write_text(json.dumps(cards, indent=2, ensure_ascii=False), encoding="utf-8")
    with (OUT / "artifact-cards.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = ["name", "size", "sha256", "tlsh", "ssdeep", "signed", "mitigations", "provenance"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for c in cards:
            writer.writerow({
                "name": c["name"], "size": c["size"], "sha256": c["hashes"]["sha256"],
                "tlsh": c.get("tlsh"), "ssdeep": c.get("ssdeep"),
                "signed": c["pe"].get("authenticode_signed"),
                "mitigations": "|".join(c["pe"].get("mitigations", [])),
                "provenance": c["provenance"],
            })
    print(json.dumps({"cards": len(cards), "out": str(OUT / "artifact-cards.json")}, indent=2))


if __name__ == "__main__":
    main()
