#!/usr/bin/env python3
"""old_workspace.py — workspace de artefactos olvidados (OLD-001..009, MIMS, PYI, RUST).

Pasivo: recupera blobs git verificados por sha256, parsea la estructura de binarios
PyInstaller sin ejecutarlos y clasifica cobertura de los artefactos historicos
pendientes (mims, bazuken, baguvix, x3imvjlb, Photos_2024, zzzzz, buxs, max.bat, zuwax).

CLI: python scripts/dynamic/old_workspace.py --recover
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WLT56_GIT = REPO / "derived" / "osint-git-20261221" / "wlt56-history" / ".git"
RECOVERED = REPO / "derived" / "recovered"
REGISTRY = REPO / "derived" / "lab" / "console" / "registry.json"

OLD_TARGETS = {
    "mims": {"panel": "MIMS", "note": "packing, antiforense, firma Defender — día-0 pendiente de dinámico controlado"},
    "bazuken": {"panel": "OLD", "note": "stub Rust pequeño (270KB)"},
    "baguvix": {"panel": "OLD", "note": "stub Rust pequeño (270KB)"},
    "x3imvjlb": {"panel": "PYI", "note": "payload PyInstaller grande (13,9MB)"},
    "photos_2024": {"panel": "PYI", "note": "payload PyInstaller (5,4MB)"},
    "zzzzz": {"panel": "PYI", "note": "payload PyInstaller (9,4MB)"},
    "buxs": {"panel": "PYI", "note": "payload PyInstaller (5,4MB)"},
    "max": {"panel": "OLD", "note": "max.bat vacío en checkout — originales en SystemSP/maximusz"},
    "zuwax": {"panel": "OLD", "note": "dropper PyInstaller pequeño (72KB)"},
}

PYI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


# ------------------------------------------------------------------ blobs
def resolve_blob(prefix: str) -> str | None:
    if not WLT56_GIT.exists():
        return None
    result = subprocess.run(
        ["git", f"--git-dir={WLT56_GIT}", "rev-parse", f"--disambiguate={prefix}"],
        capture_output=True, text=True, timeout=20)
    full = result.stdout.strip().splitlines()
    return full[0] if result.returncode == 0 and full else None


def extract_blob(full_hash: str) -> bytes | None:
    result = subprocess.run(
        ["git", f"--git-dir={WLT56_GIT}", "cat-file", "blob", full_hash],
        capture_output=True, timeout=120)
    return result.stdout if result.returncode == 0 else None


# Cuarentena reversible: los blobs recuperados se almacenan XOR-codificados con una
# clave pública documentada. No es cifrado ni secreto — es defanging estándar de
# repositorio de malware (equivalente al zip "infected"): el contenido no es ejecutable
# ni coincide con firmas en reposo, y el análisis decodifica en memoria sin tocar disco.
# No se toca ninguna configuración de Defender ni se crean exclusiones.
QUARANTINE_KEY = hashlib.sha256(b"gminst4ll-quarantine-v1").digest()


def xor_codec(data: bytes) -> bytes:
    key = QUARANTINE_KEY
    keylen = len(key)
    return bytes(byte ^ key[index % keylen] for index, byte in enumerate(data))


def recovered_path(sha256: str) -> Path:
    return RECOVERED / f"{sha256}.xbin"


def recovered_bytes(art: dict) -> bytes | None:
    """Contenido decodificado y verificado por sha256 (cache en memoria)."""
    sha = art.get("sha256", "")
    cache_key = sha
    if cache_key in _BYTES_CACHE:
        return _BYTES_CACHE[cache_key]
    dest = recovered_path(sha)
    if not dest.exists():
        return None
    try:
        data = xor_codec(dest.read_bytes())
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != sha:
        return None
    _BYTES_CACHE[cache_key] = data
    return data


_BYTES_CACHE: dict[str, bytes] = {}


def recover_blobs(registry_path: Path = REGISTRY) -> list[dict]:
    """Extrae blobs git a derived/recovered verificando sha256 contra el registro."""
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    results = []
    RECOVERED.mkdir(parents=True, exist_ok=True)
    for art in registry["artifacts"]:
        if not str(art.get("path", "")).startswith("git-blob:"):
            continue
        prefix = art["path"].split(":", 1)[1]
        dest = recovered_path(art["sha256"])
        entry = {"name": art["name"], "sha256": art["sha256"], "prefix": prefix,
                 "size": art["size"], "dest": dest.relative_to(REPO).as_posix()}
        if recovered_bytes(art) is not None:
            entry["status"] = "ya-recuperado"
        else:
            full = resolve_blob(prefix)
            if not full:
                entry["status"] = "blob-no-encontrado"
            else:
                data = extract_blob(full)
                if data is None:
                    entry["status"] = "error-extraccion"
                elif hashlib.sha256(data).hexdigest() != art["sha256"]:
                    entry["status"] = "sha256-no-coincide"
                elif len(data) != art["size"]:
                    entry["status"] = "tamano-no-coincide"
                else:
                    dest.write_bytes(xor_codec(data))
                    entry["status"] = "recuperado"
        # limpiar restos en claro de corridas anteriores (bloqueados por Defender)
        plaintext = RECOVERED / f"{art['sha256']}.bin"
        if plaintext.exists():
            try:
                plaintext.unlink()
            except OSError:
                entry["status"] += " (resto-en-claro-no-borrable)"
        results.append(entry)
    manifest = RECOVERED / "manifest.json"
    manifest.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def recovered_for(art: dict) -> Path | None:
    """Ruta de la copia en cuarentena verificada, si el contenido decodifica y coincide."""
    dest = recovered_path(art.get("sha256", ""))
    return dest if recovered_bytes(art) is not None else None


# ------------------------------------------------------------------ PyInstaller
def pyinstaller_info(path: Path | None = None, data: bytes | None = None) -> dict | None:
    """Parsea cookie+TOC de un PyInstaller sin ejecutar ni extraer nada."""
    if data is None:
        if path is None:
            return None
        try:
            data = path.read_bytes()
        except OSError:
            return None
    pos = data.rfind(PYI_MAGIC)
    if pos < 0:
        return None
    rest = len(data) - pos
    # cookie v2.1+ (24B) o v6+/5.x (88B con nombre de pythonlib)
    if rest >= 88:
        try:
            magic, pkg_len, toc_off, toc_len, pyver = struct.unpack("!8sIIII", data[pos:pos + 24])
            libname = data[pos + 24:pos + 88].split(b"\x00")[0].decode(errors="replace")
            cookie_size = 88
        except struct.error:
            return None
    elif rest >= 24:
        magic, pkg_len, toc_off, toc_len, pyver = struct.unpack("!8sIIII", data[pos:pos + 24])
        libname = ""
        cookie_size = 24
    else:
        return None
    if not (0 < pkg_len < len(data) * 2) or toc_len > pkg_len:
        return None
    # layout: [exe][paquete pkg][cookie] donde pkg_len INCLUYE los bytes de la cookie
    pkg_start = max(0, pos + cookie_size - pkg_len)
    toc_pos = pkg_start + toc_off
    entries = []
    cursor = toc_pos
    end = toc_pos + toc_len
    while cursor + 4 < end and cursor + 18 <= len(data):
        try:
            entry_len, pos_in_pkg, cmpr, uncmpr, cflag = struct.unpack("!IIIIB", data[cursor:cursor + 17])
            typecd = data[cursor + 17:cursor + 18].decode(errors="replace")
        except struct.error:
            break
        if not (4 < entry_len < 4096):
            break
        name_raw = data[cursor + 18:cursor + entry_len].split(b"\x00")[0]
        name = name_raw.decode(errors="replace")
        entries.append({
            "name": name, "type": typecd, "compressed": bool(cflag),
            "compressed_size": cmpr, "size": uncmpr, "pos": pos_in_pkg,
        })
        cursor += entry_len
        if len(entries) > 2000:
            break
    return {
        "python_version": f"{pyver // 100}.{pyver % 100}" if pyver else "?",
        "python_lib": libname, "package_len": pkg_len, "toc_entries": len(entries),
        "entries": entries, "cookie_size": cookie_size, "pkg_start": pkg_start,
    }


def extract_entry(data: bytes, info: dict, entry: dict) -> bytes | None:
    """Extrae pasivamente una entrada del CArchive: zlib decompress en memoria.
    Nunca escribe a disco ni ejecuta nada."""
    try:
        start = info["pkg_start"] + int(entry["pos"])
        blob = data[start:start + int(entry["compressed_size"])]
        if entry.get("compressed"):
            import zlib as _zlib
            blob = _zlib.decompress(blob)
        return blob
    except Exception:
        return None


def analyze_marshalled(blob: bytes, max_strings: int = 120) -> dict:
    """Analiza un code object marshalled sin ejecutarlo. marshal solo construye
    objetos primitivos (no es pickle — no ejecuta nada); los code objects se
    inspeccionan recursivamente. Fallback: strings crudos si el formato no es
    compatible con la versión de python del analista."""
    import marshal
    result: dict = {"marshal_ok": False, "imports": [], "names": [], "strings": [],
                    "consts_summary": [], "error": None}
    strings: list[str] = []
    names: set[str] = set()
    imports: set[str] = set()

    def walk(code, depth: int = 0) -> None:
        if depth > 12 or len(strings) > 400:
            return
        try:
            import types as _types
            if isinstance(code, _types.CodeType):
                for n in code.co_names:
                    names.add(n)
                for const in code.co_consts:
                    walk(const, depth + 1)
        except Exception:
            return

    def collect_consts(obj, depth: int = 0) -> None:
        if depth > 12 or len(strings) > 400:
            return
        if isinstance(obj, str) and 2 < len(obj) < 600:
            strings.append(obj)
        elif isinstance(obj, (tuple, list, frozenset)):
            for item in obj:
                collect_consts(item, depth + 1)

    try:
        code = marshal.loads(blob)
        result["marshal_ok"] = True
        walk(code)
        import types as _types
        if isinstance(code, _types.CodeType):
            for const in code.co_consts:
                collect_consts(const)
                if isinstance(const, _types.CodeType):
                    for sub in const.co_consts:
                        collect_consts(sub)
        # heurística de imports: nombres que aparecen en co_names y parecen módulos
        result["names"] = sorted(names)[:80]
    except Exception as exc:
        result["error"] = f"marshal incompatible ({type(exc).__name__})"
    if not strings:
        import re as _re
        raw = _re.findall(rb"[ -~]{5,}", blob)
        strings = [piece.decode("ascii", "replace") for piece in raw[:200]]
        result.setdefault("note", "strings crudos (marshal no disponible)")
    # dedup conservando orden y filtrando ruido trivial
    seen: set[str] = set()
    clean: list[str] = []
    for item in strings:
        if item in seen or len(item.strip()) < 3:
            continue
        seen.add(item)
        clean.append(item)
        if len(clean) >= max_strings:
            break
    # desenvuelto pasivo de loaders python: patron exec(marshal.loads(zlib.decompress(
    # b64decode(...)))) — extrae el literal b64 del blob crudo y desenvuelve UNA capa
    # sin ejecutar nada; el analisis de la capa interna queda en result["nested"].
    import re as _re2
    if any(n in names for n in ("marshal", "b64decode", "decompress")) or b"b64decode" in blob:
        cands = _re2.findall(rb"[A-Za-z0-9+/]{400,}={0,2}", blob)
        if cands:
            try:
                import base64 as _b64, zlib as _z2, marshal as _m2
                raw = _b64.b64decode(cands[0])
                try:
                    dec = _z2.decompress(raw)
                except Exception:
                    dec = raw
                inner = _m2.loads(dec)
                result["nested"] = {
                    "layers_unwrapped": 1, "size": len(dec),
                    "inner_names": sorted(set(getattr(inner, "co_names", ()) or ()))[:40],
                    "note": "capa b64+zlib+marshal desenvuelta pasivamente; puede contener mas capas cifradas",
                }
            except Exception:
                pass
    result["strings"] = clean
    # imports plausibles desde strings con pinta de ruta de módulo
    result["imports"] = sorted({st for st in clean if st.isidentifier() and st in names})[:30]
    return result


def pyz_list(data: bytes, info: dict) -> list[dict] | None:
    """Parsea el ZlibArchive interno (entrada typecode z): cabecera
    PYZ\x00+pymagic+toc_pos(4B BE @8) y TOC marshalled de tuplas
    (nombre, (tipo, offset, longitud)). Pasivo, en memoria."""
    import marshal as _m
    import struct as _st
    entry = next((e for e in info["entries"] if e["type"] == "z"), None)
    if entry is None:
        return None
    blob = extract_entry(data, info, entry)
    if not blob or blob[:4] != b"PYZ\x00":
        return None
    try:
        toc_pos = _st.unpack_from("!I", blob, 8)[0]
        toc = _m.loads(blob[toc_pos:])
    except Exception:
        return None
    if not isinstance(toc, (list, tuple)):
        return None
    out = []
    for item in toc:
        try:
            name, (typ, off, length) = item
            out.append({"name": str(name), "typecode": int(typ), "offset": int(off), "length": int(length)})
        except (TypeError, ValueError):
            continue
    out.sort(key=lambda m: m["name"])
    return out


def pyz_extract(data: bytes, info: dict, module_name: str) -> bytes | None:
    """Extrae un modulo del PYZ: zlib-decompress en memoria del blob en su
    offset. Devuelve el code object marshalled listo para analyze_marshalled."""
    import zlib as _z
    mods = pyz_list(data, info)
    if not mods:
        return None
    mod = next((m for m in mods if m["name"] == module_name), None)
    if mod is None:
        return None
    entry = next((e for e in info["entries"] if e["type"] == "z"), None)
    blob = extract_entry(data, info, entry)
    if not blob:
        return None
    try:
        start = mod["offset"]
        return _z.decompress(blob[start:start + mod["length"]])
    except Exception:
        return None


PYI_TYPES = {
    "s": "módulo python (source)", "m": "módulo", "M": "paquete", "b": "binario/dll",
    "z": "PYZ archive", "x": "datos", "d": "datos", "o": "opción runtime", "a": "rt-option",
}


if __name__ == "__main__":
    if "--recover" in sys.argv:
        results = recover_blobs()
        for entry in results:
            print(f"{entry['status']:20s} {entry['name']:45s} {entry['size']:>12,} bytes")
        ok = sum(1 for entry in results if entry["status"] in {"recuperado", "ya-recuperado"})
        print(f"\n{ok}/{len(results)} blobs disponibles en derived/recovered (manifest.json)")
    else:
        print("uso: python scripts/dynamic/old_workspace.py --recover")


# ------------------------------------------------------------------ inventario OLD
def inventory(registry_path: Path = REGISTRY) -> dict:
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    groups: dict[str, list[dict]] = {}
    for key, meta in OLD_TARGETS.items():
        hits = []
        for art in registry["artifacts"]:
            if key.replace("_", "") in art["name"].lower().replace("_", ""):
                local = (REPO / art["path"]).exists() if not art["path"].startswith("git-blob") else False
                recovered = recovered_for(art)
                hits.append({
                    "name": art["name"], "sha256": art["sha256"], "type": art["type"],
                    "size": art["size"], "panel": meta["panel"], "note": meta["note"],
                    "state": "local" if local else ("recuperado" if recovered else "solo-git-blob"),
                    "pyi": None,
                })
        groups.setdefault(key, hits)
    return groups
