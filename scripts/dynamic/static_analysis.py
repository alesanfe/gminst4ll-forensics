#!/usr/bin/env python3
"""static_analysis.py — analizadores estáticos universales pasivos (STA-001..020).

Todo es análisis sin ejecución: PE vía pefile, contenedores ZIP, detección
PyInstaller/packing, clasificación de scripts y escaneo YARA con las reglas del
propio repositorio. Nada aquí ejecuta ni despacha la muestra.
"""
from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
YARA_DIR = REPO / "detection" / "yara"

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None

try:
    import yara
except ImportError:  # pragma: no cover
    yara = None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts if c), 2)


def detect_format(path: Path, data: bytes) -> str:
    if data[:2] == b"MZ":
        return "PE"
    if data[:4] == b"PK\x03\x04":
        return "ZIP"
    if data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00":
        return "RAR"
    if data[:4] == b"\x7fELF":
        return "ELF"
    ext = path.suffix.lower()
    return {
        ".bat": "BAT", ".cmd": "BAT", ".ps1": "PS1", ".vbs": "VBS",
        ".py": "Python", ".lua": "Lua", ".txt": "texto", ".js": "JS",
    }.get(ext, "binario")


# ------------------------------------------------------------------- PE
MACHINE = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64"}
SUBSYSTEM = {1: "native", 2: "windows-gui", 3: "windows-console", 9: "ce", 10: "efi"}


def analyze_pe(path: Path | None = None, data: bytes | None = None) -> dict:
    if pefile is None:
        return {"error": "pefile no instalado"}
    result: dict = {"format": "PE"}
    if data is None and path is not None:
        try:
            data = path.read_bytes()
        except OSError as exc:
            return {"format": "PE", "error": f"no legible: {exc}"}
    try:
        pe = pefile.PE(data=data, fast_load=False) if data is not None else pefile.PE(str(path), fast_load=False)
    except Exception as exc:  # noqa: BLE001
        return {"format": "PE", "error": f"no parseable: {exc}"}
    header = {
        "machine": MACHINE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "timestamp": datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "timestamp_raw": pe.FILE_HEADER.TimeDateStamp,
        "subsystem": SUBSYSTEM.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
        "dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        "entrypoint": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "imphash": pe.get_imphash(),
        "sections_count": pe.FILE_HEADER.NumberOfSections,
        "is dotnet": hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR"),
    }
    result["header"] = header
    warnings = []
    if pe.FILE_HEADER.TimeDateStamp in (0, 0xFFFFFFFF) or pe.FILE_HEADER.TimeDateStamp > 1767225600:
        warnings.append("timestamp de compilación anómalo (borrado/futuro — timestomping frecuente)")
    sections = []
    high_entropy = 0
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode(errors="replace")
        ent = round(section.get_entropy(), 2)
        if ent > 7.0 and section.Misc_VirtualSize > 0x1000:
            high_entropy += 1
        sections.append({
            "name": name, "vsize": section.Misc_VirtualSize, "raw": section.SizeOfRawData,
            "entropy": ent, "flags": hex(section.Characteristics),
        })
        if name.upper().startswith(("UPX", ".UPX")):
            warnings.append(f"sección {name}: packing UPX")
    result["sections"] = sections
    if high_entropy:
        warnings.append(f"{high_entropy} secciones con entropía >7.0 — posible packing/cifrado")
    if header["is dotnet"]:
        warnings.append("binario .NET (CLR) — analizable con dnSpy/ILSpy")
    imports = []
    dlls = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="replace")
            dlls.append(dll)
            funcs = [imp.name.decode(errors="replace") if imp.name else f"ord{imp.ordinal}" for imp in entry.imports]
            imports.append({"dll": dll, "functions": funcs})
    result["imports"] = imports
    result["imports_count"] = sum(len(i["functions"]) for i in imports)
    result["dlls"] = dlls
    if result["imports_count"] < 5 and not header["is dotnet"]:
        warnings.append(f"solo {result['imports_count']} imports — patrón de packing/loader")
    suspicious = []
    interesting = {"virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread",
                   "setwindowshookex", "getasynckeystate", "cryptdecrypt", "isdebuggerpresent",
                   "checkremotedebuggerpresent", "regsetvalue", "internetopen", "winexec", "shellexecute"}
    for imp in imports:
        for func in imp["functions"]:
            if func.lower() in interesting:
                suspicious.append(f"{imp['dll']}!{func}")
    result["suspicious_imports"] = sorted(set(suspicious))
    # overlay y firma
    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset and data is not None:
        result["overlay_size"] = len(data) - overlay_offset
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    result["signed"] = bool(security.Size)
    if result["signed"]:
        warnings.append("contiene firma Authenticode (validación pendiente — verificar validez, no solo presencia)")
    # PyInstaller / builders en overlay
    tail = data[-4096 * 16:] if data is not None else b""
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in tail or b"pyi-" in tail.lower():
        result["pyinstaller"] = True
        warnings.append("PyInstaller detectado (cookie MEI en overlay) — extraer con pyinstxtractor")
    result["warnings"] = warnings
    pe.close()
    return result


# ------------------------------------------------------------------- scripts
GENERIC_SCRIPT_RULES = [
    ("ejecución", r"(?i)start\s+|cmd\s+/c|powershell|wscript|cscript|msiexec|rundll32|regsvr32", "ejecuta intérpretes/binarios"),
    ("descarga", r"(?i)curl|wget|certutil\s+-urlcache|bitsadmin|downloadstring|invoke-webrequest|xmlhttp", "descarga contenido remoto"),
    ("persistencia", r"(?i)reg\s+add[^\n]*run|schtasks|startup|currentversion\\run", "persistencia"),
    ("ofuscación", r"(?i)base64|frombase64|-enc\b|charcode|chr\(|\\x[0-9a-f]{2}.*\\x[0-9a-f]{2}", "ofuscación/decodificación"),
    ("recon", r"(?i)ipconfig|systeminfo|whoami|tasklist|net\s+user", "reconocimiento"),
    ("red-c2", r"(?i)https?://|telegram|discord\.com/api|pastebin", "comunicaciones externas"),
    ("anti-análisis", r"(?i)vbox|vmware|virtualbox|sandbox|debugger|wireshark|procmon", "chequeos anti-análisis/anti-VM"),
    ("destrozador", r"(?i)del\s+/[fq]|rmdir|format\s|shutdown\s|vssadmin\s+delete", "borrado/disruptivo"),
    ("clipboard-clipper", r"(?i)clipboard|bc1[a-z0-9]|wallet|bitcoin|monero", "clipper/cripto"),
    ("junk-vars", r"(?i)^\s*set\s+[a-z]{12,}=", "variables basura (políglota BAT)"),
]


def analyze_script(path: Path, data: bytes) -> dict:
    text = data[:256 * 1024].decode("utf-8", "replace")
    flags = []
    for name, pattern, note in GENERIC_SCRIPT_RULES:
        hits = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.search(pattern, line):
                hits.append({"line": lineno, "text": line.strip()[:140]})
        if hits:
            flags.append({"name": name, "note": note, "count": len(hits), "evidence": hits[:4]})
    return {
        "lines": text.count("\n") + 1,
        "flags": flags,
        "sha256": hashlib.sha256(data).hexdigest(),
        "truncated": len(data) > 256 * 1024,
    }


# ------------------------------------------------------------------- contenedores
def analyze_zip(path: Path | None = None, data: bytes | None = None) -> dict:
    result: dict = {"format": "ZIP"}
    try:
        source = io.BytesIO(data) if data is not None else path
        with zipfile.ZipFile(source) as archive:
            entries = []
            for info in archive.infolist()[:200]:
                entries.append({
                    "name": info.filename, "size": info.file_size, "compressed": info.compress_size,
                    "encrypted": bool(info.flag_bits & 0x1),
                })
            result["entries"] = entries
            result["count"] = len(archive.infolist())
            result["encrypted_entries"] = sum(1 for entry in entries if entry["encrypted"])
    except (zipfile.BadZipFile, OSError) as exc:
        result["error"] = str(exc)
    return result


# ------------------------------------------------------------------- YARA
_YARA_CACHE: dict[tuple, "object"] = {}


def yara_scan(path: Path | None = None, data: bytes | None = None) -> list[dict]:
    if yara is None or not YARA_DIR.exists():
        return []
    key = tuple(sorted(p.name for p in YARA_DIR.glob("*.yar")))
    if key not in _YARA_CACHE:
        files = {p.stem: str(p) for p in YARA_DIR.glob("*.yar")}
        try:
            _YARA_CACHE[key] = yara.compile(filepaths=files)
        except Exception:  # noqa: BLE001
            _YARA_CACHE[key] = None
    rules = _YARA_CACHE.get(key)
    if rules is None:
        return []
    try:
        if data is not None:
            matches = rules.match(data=data, timeout=15)
        else:
            matches = rules.match(str(path), timeout=15)
    except Exception:  # noqa: BLE001
        return []
    return [{"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags)} for m in matches]


# ------------------------------------------------------------------- despacho
def analyze_file(path: Path | None = None, max_bytes: int = 30 * 1024 * 1024,
                 data: bytes | None = None, name: str = "muestra.bin") -> dict:
    if data is None:
        if path is None or not path.exists():
            return {"available": False, "reason": "fichero no presente en disco"}
        if path.stat().st_size > max_bytes:
            return {"available": False, "reason": f"demasiado grande ({path.stat().st_size:,} bytes) para análisis en caliente"}
        try:
            data = path.read_bytes()
        except (PermissionError, OSError) as exc:
            return {"available": False, "reason": f"lectura bloqueada: {exc}"}
    elif len(data) > max_bytes:
        return {"available": False, "reason": f"demasiado grande ({len(data):,} bytes) para análisis en caliente"}
    probe = path if path is not None else Path(name)
    fmt = detect_format(probe, data)
    result: dict = {"available": True, "format": fmt, "size": len(data),
                    "entropy": entropy(data[:256 * 1024])}
    if fmt == "PE":
        result.update(analyze_pe(path, data=data))
    elif fmt == "ZIP":
        result.update(analyze_zip(path, data=data))
    elif fmt in {"BAT", "PS1", "VBS", "Python", "Lua", "JS", "texto", "binario"}:
        if fmt != "binario" or data[:200].lstrip()[:1] in {b"@"}:
            result["script"] = analyze_script(probe, data)
    result["yara"] = yara_scan(path, data=data)
    return result
