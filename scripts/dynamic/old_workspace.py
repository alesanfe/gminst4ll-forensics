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


# ------------------------------------------------------------------ loaders Python por capas
def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_code_object(blob: bytes):
    """Carga pasiva de un code object marshal; admite pyc con cabecera de 16 bytes."""
    import marshal
    import types
    candidates = [(blob, 0)]
    if len(blob) > 16:
        candidates.append((blob[16:], 16))
    for candidate, offset in candidates:
        try:
            code = marshal.loads(candidate)
        except Exception:
            continue
        if isinstance(code, types.CodeType):
            return code, offset
    return None, 0


def _is_code_object_like(obj) -> bool:
    import types
    if isinstance(obj, types.CodeType):
        return True
    cls = type(obj)
    if not cls.__module__.startswith("xdis.codetype"):
        return False
    return all(hasattr(obj, attr) for attr in ("co_consts", "co_names", "co_name"))


def _load_xdis_code_object(blob: bytes):
    try:
        from xdis.unmarshal import load_code
    except Exception:
        return None, None
    for magic_int in (3627, 3626, 3625, 3624, 3620, 3608):
        try:
            code = load_code(blob, magic_int)
        except Exception:
            continue
        if _is_code_object_like(code):
            return code, magic_int
    return None, None


def _load_any_code_object(blob: bytes):
    code, offset = _load_code_object(blob)
    if code is not None:
        return code, offset, "cpython-marshal"
    code, magic_int = _load_xdis_code_object(blob)
    if code is not None:
        return code, 0, f"xdis-python314-marshal-{magic_int}"
    return None, 0, None


def _xdis314_instructions(code):
    try:
        import xdis
        from xdis.opcodes.opcode_3x import opcode_314
        return list(xdis.get_instructions_bytes(code, opcode_314))
    except Exception:
        return None


def xdis_function_instructions(data: bytes, function_name: str, include_caches: bool = False) -> list[dict] | None:
    """Desensambla pasivamente una función marshal Python 3.14 con xdis si está disponible."""
    code, _offset, _marshal_format = _load_any_code_object(data)
    if code is None:
        return None

    def find(obj):
        if _is_code_object_like(obj):
            if obj.co_name == function_name:
                return obj
            for const in obj.co_consts:
                found = find(const)
                if found is not None:
                    return found
        elif isinstance(obj, (tuple, list, frozenset)):
            for item in obj:
                found = find(item)
                if found is not None:
                    return found
        return None

    target = find(code)
    if target is None:
        return None
    instructions = _xdis314_instructions(target)
    if instructions is None:
        return None
    rows = []
    for ins in instructions:
        if not include_caches and ins.opname == "CACHE":
            continue
        value = ins.argval
        if isinstance(value, str):
            value = _redact_secret(value)
        elif value is not None and not isinstance(value, (int, float, bool)):
            value = _redact_secret(repr(value)[:240])
        rows.append({
            "offset": int(ins.offset), "opname": ins.opname, "arg": ins.arg,
            "argval": value, "starts_line": ins.starts_line,
        })
    return rows


def _b64_zlib_unwrap(blob: bytes):
    """Extrae el primer candidato base64 largo que realmente decodifica zlib."""
    import base64
    import re
    import zlib
    candidates = sorted(set(re.findall(rb"[A-Za-z0-9+/]{400,}={0,2}", blob)), key=len, reverse=True)
    for candidate in candidates[:10]:
        try:
            compressed = base64.b64decode(candidate, validate=True)
            output = zlib.decompress(compressed)
        except Exception:
            continue
        if output and output != blob:
            return output, {"encoded_size": len(candidate), "compressed_size": len(compressed)}
    return None, {}


def _is_load_var(ins) -> bool:
    return ins.opname in {"LOAD_NAME", "LOAD_FAST", "LOAD_GLOBAL", "LOAD_DEREF"}


def _bytemap_unwrap(code) -> dict | None:
    """Invierte el esquema encrypted[a]^i==encrypted[b] + XOR byte a byte.

    La lectura de opcodes con dis es pasiva: no ejecuta el code object. El patrón
    es el usado por postevak/x3imvjlb; las posiciones centinela se extraen del
    bytecode en vez de quedar hardcodeadas por muestra.
    """
    import dis
    import types
    import zlib
    encrypted = None
    for const in code.co_consts:
        if isinstance(const, (tuple, list)) and len(const) > 512:
            if all(isinstance(x, int) and 0 <= x <= 255 for x in const):
                encrypted = list(const)
                break
    if encrypted is None:
        return None
    try:
        instructions = list(dis.get_instructions(code))
    except Exception:
        return None
    sentinels = None
    for idx in range(len(instructions) - 8):
        seq = instructions[idx:idx + 9]
        if not (_is_load_var(seq[0]) and isinstance(seq[0].argval, str)):
            continue
        varname = seq[0].argval
        if not (seq[1].opname == "LOAD_CONST" and isinstance(seq[1].argval, int)):
            continue
        if not (seq[2].opname == "BINARY_SUBSCR" and _is_load_var(seq[3]) and seq[3].argval == "i"):
            continue
        if not (seq[4].opname == "BINARY_OP" and "^" in seq[4].argrepr):
            continue
        if not (_is_load_var(seq[5]) and seq[5].argval == varname):
            continue
        if not (seq[6].opname == "LOAD_CONST" and isinstance(seq[6].argval, int)):
            continue
        if not (seq[7].opname == "BINARY_SUBSCR" and seq[8].opname == "COMPARE_OP"):
            continue
        sentinels = (seq[1].argval, seq[6].argval)
        break
    if sentinels is None:
        return None
    first, second = sentinels
    if not (0 <= first < second < len(encrypted)):
        return None
    key = encrypted[first] ^ encrypted[second]
    if not 1 <= key <= 99 or (encrypted[first] ^ key) != encrypted[second]:
        return None
    stripped = encrypted[:first] + encrypted[first + 1:second] + encrypted[second + 1:]
    try:
        output = zlib.decompress(bytes(value ^ key for value in stripped))
    except Exception:
        return None
    lambda_xor = False
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            ops = list(dis.get_instructions(const))
            if any(op.opname == "BINARY_OP" and "^" in op.argrepr for op in ops):
                if any(op.opname in {"LOAD_GLOBAL", "LOAD_NAME"} and op.argval == "i" for op in ops):
                    lambda_xor = True
    return {
        "data": output, "xor_key": key, "sentinel_positions": [first, second],
        "encrypted_len": len(encrypted), "stripped_len": len(stripped),
        "lambda_xor_i": lambda_xor,
    }


def _marshal_ip_table_unwrap(code) -> dict | None:
    """Desenvuelve falsas IPv4 cuando el wrapper ip_table sigue compilado en marshal."""
    import base64
    import re
    import zlib
    table = None
    for const in code.co_consts:
        if isinstance(const, (tuple, list)) and len(const) >= 16:
            if all(isinstance(value, str) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value) for value in const):
                table = list(const)
                break
    if table is None:
        return None
    try:
        encoded = bytes(int(part) for value in table for part in value.split("."))
        compressed = base64.b64decode(encoded, validate=True)
        output = zlib.decompress(compressed)
    except Exception:
        return None
    return {"data": output, "ip_table_entries": len(table), "encoded_size": len(encoded)}


def _marshal_chunked_unwrap(code) -> dict | None:
    """Desenvuelve fire/water/earth/wind cuando el wrapper sigue compilado en marshal."""
    import base64
    import dis
    import zlib
    try:
        instructions = list(dis.get_instructions(code))
    except Exception:
        return None
    chunks: dict[str, tuple[str, int, int]] = {}
    for idx in range(len(instructions) - 4):
        seq = instructions[idx:idx + 5]
        if seq[0].opname != "LOAD_CONST" or not isinstance(seq[0].argval, str) or len(seq[0].argval) < 100:
            continue
        if not (seq[1].opname == "LOAD_CONST" and isinstance(seq[1].argval, int)):
            continue
        if not (seq[2].opname == "LOAD_CONST" and isinstance(seq[2].argval, int)):
            continue
        if seq[3].opname != "BINARY_SLICE" or seq[4].opname not in {"STORE_NAME", "STORE_FAST", "STORE_GLOBAL"}:
            continue
        name = str(seq[4].argval)
        chunks[name] = (seq[0].argval, seq[1].argval, seq[2].argval)
    if len(chunks) < 2:
        return None
    order: list[str] = []
    seen_b64 = False
    for ins in instructions:
        if "b64decode" in ins.argrepr:
            seen_b64 = True
            continue
        if seen_b64 and _is_load_var(ins) and ins.argval in chunks and ins.argval not in order:
            order.append(ins.argval)
    if len(order) < 2:
        order = list(chunks)
    parts = []
    ranges = []
    for name in order:
        text, lower, upper = chunks[name]
        parts.append(text[lower:upper])
        ranges.append({"name": name, "lower": lower, "upper": upper, "slice_len": upper - lower})
    try:
        output = zlib.decompress(base64.b64decode("".join(parts), validate=True))
    except Exception:
        return None
    return {"data": output, "variables": order, "slice_ranges": ranges}


def _const_int(node) -> int | None:
    import ast
    try:
        value = ast.literal_eval(node) if node is not None else None
    except Exception:
        return None
    return value if isinstance(value, int) else None


def _eval_string_expr(node, env: dict[str, str], depth: int = 0) -> str | None:
    import ast
    if depth > 30:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_string_expr(node.left, env, depth + 1)
        right = _eval_string_expr(node.right, env, depth + 1)
        if left is not None and right is not None:
            return left + right
    return None


def _python_bytemap_unwrap(text: str) -> dict | None:
    """Invierte el byte-map XOR cuando el wrapper ya es fuente Python."""
    import ast
    import re
    import zlib
    match = re.search(r"(?m)^\s*encrypted\s*=\s*(\[[0-9\s,]+\])", text)
    if not match:
        return None
    try:
        encrypted = ast.literal_eval(match.group(1))
    except (SyntaxError, ValueError, MemoryError):
        return None
    if not isinstance(encrypted, list) or len(encrypted) < 512:
        return None
    if not all(isinstance(value, int) and 0 <= value <= 255 for value in encrypted):
        return None
    sentinel = re.search(r"encrypted\[(\d+)\]\s*\^\s*i\s*==\s*encrypted\[(\d+)\]", text)
    if sentinel is None:
        return None
    first, second = int(sentinel.group(1)), int(sentinel.group(2))
    if not (0 <= first < second < len(encrypted)):
        return None
    key = encrypted[first] ^ encrypted[second]
    if not 1 <= key <= 99 or (encrypted[first] ^ key) != encrypted[second]:
        return None
    stripped = encrypted[:first] + encrypted[first + 1:second] + encrypted[second + 1:]
    try:
        output = zlib.decompress(bytes(value ^ key for value in stripped))
    except Exception:
        return None
    return {
        "data": output, "xor_key": key, "sentinel_positions": [first, second],
        "encrypted_len": len(encrypted), "stripped_len": len(stripped),
    }


def _python_chunked_unwrap(text: str) -> dict | None:
    """Evalúa solo constantes/slices de strings en wrappers Python fire+water+earth+wind."""
    import ast
    import base64
    import zlib
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    env: dict[str, str] = {}
    ranges = []
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        value = node.value
        if not (isinstance(value, ast.Subscript) and isinstance(value.value, ast.Constant) and isinstance(value.value.value, str)):
            continue
        if not isinstance(value.slice, ast.Slice):
            continue
        lower = _const_int(value.slice.lower)
        upper = _const_int(value.slice.upper)
        if lower is None or upper is None:
            continue
        sliced = value.value.value[lower:upper]
        if len(sliced) > 100:
            name = node.targets[0].id
            env[name] = sliced
            ranges.append({"name": name, "lower": lower, "upper": upper, "slice_len": len(sliced)})
    if len(env) < 2:
        return None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        is_b64 = (isinstance(func, ast.Attribute) and func.attr == "b64decode") or (isinstance(func, ast.Name) and func.id == "b64decode")
        if not is_b64:
            continue
        payload64 = _eval_string_expr(node.args[0], env)
        if not payload64 or len(payload64) < 100:
            continue
        try:
            output = zlib.decompress(base64.b64decode(payload64, validate=True))
        except Exception:
            continue
        return {"data": output, "variables": list(env), "slice_ranges": ranges}
    return None


def _python_ip_table_unwrap(text: str) -> dict | None:
    """Convierte la tabla de falsas IPv4 en bytes base64 y desenvuelve zlib."""
    import ast
    import base64
    import re
    import zlib
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    table = None
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        if node.targets[0].id != "ip_table" or not isinstance(node.value, (ast.List, ast.Tuple)):
            continue
        values = []
        for item in node.value.elts:
            if not (isinstance(item, ast.Constant) and isinstance(item.value, str)):
                values = []
                break
            values.append(item.value)
        if values:
            table = values
            break
    if not table or len(table) < 16:
        return None
    if not all(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value) for value in table):
        return None
    try:
        encoded = bytes(int(part) for value in table for part in value.split("."))
        compressed = base64.b64decode(encoded, validate=True)
        output = zlib.decompress(compressed)
    except Exception:
        return None
    return {"data": output, "ip_table_entries": len(table), "encoded_size": len(encoded)}


def _as_python_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or "\x00" in text:
        return None
    sample = text[:2048]
    printable = sum(1 for ch in sample if ch.isprintable() or ch in "\r\n\t")
    return text if printable / max(1, len(sample)) > 0.9 else None


def unwrap_python_loader(blob: bytes, max_steps: int = 10) -> dict:
    """Desenvuelve en memoria las capas conocidas de loaders Python sin ejecutarlas.

    Soporta los cuatro primitivos observados en la familia postevak/x3imvjlb:
    b64+zlib+marshal, XOR byte-map con centinelas, chunked-b64 fire/water/earth/wind
    y falsas IPv4 que codifican base64. Devuelve metadatos JSON-serializables y el
    payload final en la clave interna ``_final_bytes`` (que las vistas no exportan).
    """
    current = bytes(blob)
    layers: list[dict] = []
    for _step in range(max_steps):
        unwrapped = None
        transform = None
        input_kind = "unknown"
        code, pyc_offset = _load_code_object(current)
        if code is not None:
            input_kind = "pyc-marshal-code" if pyc_offset else "marshal-code"
            unwrapped = _bytemap_unwrap(code)
            if unwrapped is not None:
                transform = "xor-bytemap-zlib"
            if unwrapped is None:
                unwrapped = _marshal_ip_table_unwrap(code)
                if unwrapped is not None:
                    transform = "python-ip-table-b64-zlib"
            if unwrapped is None:
                unwrapped = _marshal_chunked_unwrap(code)
                if unwrapped is not None:
                    transform = "marshal-chunked-b64-zlib"
            if unwrapped is None:
                output, meta = _b64_zlib_unwrap(current)
                if output is not None:
                    unwrapped = {"data": output, **meta}
                    transform = "marshal-b64-zlib"
        if unwrapped is None:
            text = _as_python_text(current)
            if text is not None:
                input_kind = "python-source"
                unwrapped = _python_bytemap_unwrap(text)
                if unwrapped is not None:
                    transform = "xor-bytemap-zlib"
                if unwrapped is None:
                    unwrapped = _python_chunked_unwrap(text)
                    if unwrapped is not None:
                        transform = "python-chunked-b64-zlib"
                if unwrapped is None:
                    unwrapped = _python_ip_table_unwrap(text)
                    if unwrapped is not None:
                        transform = "python-ip-table-b64-zlib"
                if unwrapped is None:
                    output, meta = _b64_zlib_unwrap(current)
                    if output is not None:
                        unwrapped = {"data": output, **meta}
                        transform = "python-b64-zlib"
        if unwrapped is None or transform is None:
            break
        output = unwrapped.pop("data")
        if not output or output == current:
            break
        layer = {
            "transform": transform, "input_kind": input_kind,
            "input_size": len(current), "input_sha256": _sha256(current),
            "output_size": len(output), "output_sha256": _sha256(output),
        }
        out_code, _out_offset = _load_code_object(output)
        if out_code is not None:
            layer["output_names"] = sorted(set(getattr(out_code, "co_names", ()) or ()))[:40]
        layer.update(unwrapped)
        layers.append(layer)
        current = output
    final_profile = profile_python_source(current)
    final_kind = "python-source" if final_profile.get("ast_ok") else ("marshal-code" if _load_any_code_object(current)[0] is not None else "binary/unknown")
    if final_kind == "marshal-code":
        final_profile = profile_marshal_payload(current)
    return {
        "ok": bool(layers), "layers": layers, "final_size": len(current),
        "final_sha256": _sha256(current), "final_kind": final_kind,
        "final_profile": final_profile, "_final_bytes": current,
    }


def _redact_secret(value: str) -> str:
    import re
    return re.sub(r"\b(\d{8,12}):[A-Za-z0-9_-]{20,}", r"\1:<redactado>", value)


def profile_marshal_payload(data: bytes, max_strings: int = 120) -> dict:
    """Perfila un payload final marshalled sin ejecutarlo, usando constantes y bytecode."""
    import dis
    import re
    import types
    result: dict = {
        "ast_ok": False, "marshal_ok": False, "size": len(data), "sha256": _sha256(data), "lines": 0,
        "imports": [], "functions": [], "classes": [], "interesting_strings": [],
        "iocs": {"urls": [], "domains": [], "telegram_bot_ids": [], "telegram_chat_ids": [], "extension_ids": []},
        "telegram_token_fingerprints": [], "capabilities": [], "marshal_format": None,
    }
    code, _offset, marshal_format = _load_any_code_object(data)
    if code is None:
        return result
    result["marshal_ok"] = True
    result["marshal_format"] = marshal_format
    raw_strings: list[str] = []
    names: set[str] = set()
    functions: list[dict] = []
    chat_ids: list[str] = []
    seen_code: set[int] = set()

    def add_string(value: str) -> None:
        if 2 < len(value) < 700 and value not in raw_strings and len(raw_strings) < 4000:
            raw_strings.append(value)

    def walk_const(obj, depth: int = 0) -> None:
        if depth > 16:
            return
        if isinstance(obj, str):
            add_string(obj)
        elif _is_code_object_like(obj):
            walk_code(obj, depth + 1)
        elif isinstance(obj, (tuple, list, frozenset)):
            for item in obj:
                walk_const(item, depth + 1)

    def walk_code(obj, depth: int = 0) -> None:
        if depth > 16 or id(obj) in seen_code:
            return
        seen_code.add(id(obj))
        names.update(obj.co_names)
        if obj.co_name not in {"<module>", "<lambda>"}:
            functions.append({"name": obj.co_name, "line": obj.co_firstlineno, "end_line": None})
        if depth == 0:
            instructions = None
            if isinstance(obj, types.CodeType):
                try:
                    instructions = list(dis.get_instructions(obj))
                except Exception:
                    instructions = None
            if instructions:
                for idx, ins in enumerate(instructions[:-1]):
                    nxt = instructions[idx + 1]
                    if ins.opname == "LOAD_CONST" and isinstance(ins.argval, (int, str)) and re.fullmatch(r"\d{5,15}", str(ins.argval)):
                        if nxt.opname in {"STORE_NAME", "STORE_GLOBAL", "STORE_FAST"} and "CHAT_ID" in str(nxt.argval).upper():
                            if str(ins.argval) not in chat_ids:
                                chat_ids.append(str(ins.argval))
        for const in obj.co_consts:
            walk_const(const, depth + 1)

    walk_code(code)
    text = "\n".join(raw_strings + sorted(names))

    def unique(values):
        out = []
        for value in values:
            value = str(value).strip().rstrip(".,;)")
            if value and value not in out:
                out.append(value)
        return out

    urls = unique(re.findall(r"https?://[^\s\"'<>]+", text))
    domains = unique(re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gg|xyz|ru|su|info|top|me|cc|app)\b", text))
    bot_ids = []
    token_fingerprints = []
    for match in re.finditer(r"\b(\d{8,12}):([A-Za-z0-9_-]{20,})\b", text):
        bot_id, secret = match.groups()
        if bot_id not in bot_ids:
            bot_ids.append(bot_id)
        token_fingerprints.append({
            "bot_id": bot_id, "sha256": hashlib.sha256(match.group(0).encode()).hexdigest(),
            "secret_len": len(secret), "redacted": f"{bot_id}:<redactado>",
        })
    extension_ids = unique(re.findall(r"\b[a-p]{32}\b", text))
    result["iocs"] = {
        "urls": urls[:40], "domains": domains[:40], "telegram_bot_ids": bot_ids,
        "telegram_chat_ids": chat_ids, "extension_ids": extension_ids,
    }
    result["telegram_token_fingerprints"] = token_fingerprints
    text_low = text.lower()

    def capability(cap_id: str, description: str, needles: list[str], required: int) -> None:
        evidence = [needle for needle in needles if needle.lower() in text_low]
        if len(evidence) >= required:
            result["capabilities"].append({"id": cap_id, "description": description, "evidence": evidence})

    capability(
        "cdp-cookie-theft",
        "termina navegadores, los relanza con CDP remoto headless y vuelca cookies con Network.getAllCookies",
        ["taskkill", "--remote-debugging-port=", "localhost", "network.getallcookies", "webSocketDebuggerUrl"], 4)
    capability(
        "chromium-password-theft",
        "descifra contraseñas Chromium leyendo Login Data/Local State y la master key DPAPI con AES-GCM",
        ["Login Data", "Local State", "CryptUnprotectData", "MODE_GCM"], 3)
    capability(
        "firefox-cookie-theft",
        "extrae cookies/credenciales de perfiles Firefox",
        ["cookies.sqlite", "logins.json", "moz_cookies"], 2)
    capability(
        "gaming-platform-theft",
        "busca credenciales o datos de plataformas de juego como Steam/Epic/EA",
        ["GAMING_PLATFORMS", "steam.exe", "EpicGamesLauncher", "EALauncher"], 3)
    capability(
        "cryptowallet-file-theft",
        "copia carteras locales o datos asociados a wallets",
        ["exodus.wallet", "Litecoin", "Monero", "Electrum", "wallets"], 3)
    capability(
        "browser-extension-wallet-theft",
        "copia datos de extensiones MetaMask/OKX en navegadores Chromium",
        ["nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm", "mcohilncbfahbmgdjkbpemcciiolgcge", "Local Extension Settings"], 2)
    capability(
        "telegram-exfiltration",
        "comprime lo robado y lo exfiltra como documento a Telegram",
        ["api.telegram.org", "sendDocument", "TELEGRAM_TOKEN", "ZipFile"], 3)
    capability(
        "external-ip-discovery",
        "consulta api.ipify.org para etiquetar la exfiltración con la IP pública de la víctima",
        ["api.ipify.org"], 1)
    capability(
        "dropper-download-execute",
        "descarga ejecutables o archivos comprimidos y los lanza como proceso",
        ["requests", "download", "Popen", "run_as_admin_exe", "ShellExecuteW"], 3)
    capability(
        "password-protected-archive-stage",
        "descarga y extrae un ZIP/RAR protegido por contraseña como etapa intermedia",
        ["AESZipFile", "extractall", "password", "UnRAR.exe"], 2)
    capability(
        "hidden-install-directory",
        "crea o usa directorios ocultos mediante SetFileAttributesW",
        ["SetFileAttributesW", "make_hidden"], 2)
    capability(
        "single-run-flag",
        "usa patchupdate411.flag como marca local para no repetir la instalación",
        ["patchupdate411.flag"], 1)
    capability(
        "uac-elevation",
        "intenta elevar privilegios con ShellExecuteW/runas tras comprobar IsUserAnAdmin",
        ["IsUserAnAdmin", "ShellExecuteW", "runas"], 2)
    capability(
        "defender-exclusion-tampering",
        "intenta añadir exclusiones de rutas/procesos en Microsoft Defender",
        ["Add-MpPreference", "ExclusionPath", "ExclusionProcess"], 2)
    capability(
        "gpu-aware-miner-staging",
        "inventaría GPUs, filtra adaptadores virtuales y prepara ejecución asociada a minería wildrig",
        ["Win32_VideoController", "SUPPORTED_GPUS", "wildrig.exe", "powercfg"], 3)
    capability(
        "scheduled-task-persistence",
        "crea persistencia mediante schtasks/Register-ScheduledTask y una tarea WinCompUpdateTask",
        ["schtasks /create", "Register-ScheduledTask", "WinCompUpdateTask"], 2)
    capability(
        "hidden-command-execution",
        "ejecuta comandos sin ventana mediante STARTUPINFO/SW_HIDE/CREATE_NO_WINDOW y salida a DEVNULL",
        ["STARTF_USESHOWWINDOW", "SW_HIDE", "CREATE_NO_WINDOW", "DEVNULL"], 3)
    capability(
        "process-kill-cleanup",
        "mata procesos de etapas previas o interferencias con taskkill/Stop-Process",
        ["taskkill /IM", "Stop-Process -Force", "procgov.exe", "Process Guard Runtime Observer.exe"], 3)
    capability(
        "antiforensic-temp-prefetch-wipe",
        "borra TEMP/TMP/Windows Temp y Prefetch para destruir evidencia de ejecución",
        ["del /f /s /q", "C:\\Windows\\Prefetch", "patchupdate411.flag"], 3)
    capability(
        "dns-hijack-google-dns",
        "fija Google DNS 8.8.8.8 en interfaces y resetea la pila DNS/red",
        ["netsh interface ip set dns", "8.8.8.8", "ipconfig /flushdns"], 2)
    capability(
        "edge-task-cleanup",
        "elimina tareas MicrosoftEdgeMonitor/Update para limpiar o preparar la cadena",
        ["schtasks /delete", "MicrosoftEdgeMonitor", "MicrosoftEdgeUpdateTaskMachine"], 2)

    strings = []
    for value in raw_strings:
        clean = _redact_secret(value.replace("\n", "\\n"))
        if clean not in strings:
            strings.append(clean)
    keywords = re.compile(r"(?i)(https?://|telegram|ipify|cookie|password|wallet|metamask|local state|login data|remote-debugging|taskkill|sqlite|senddocument|extension|zip|aes|cryptunprotectdata|steam|epicgames|ealauncher|add-mppreference|wildrig|schtasks|powercfg|win32_videocontroller|unrar|lulilo|patchupdate411|prefetch|netsh interface|8\.8\.8\.8|create_no_window|devnull|stop-process)")
    interesting = [item for item in strings if keywords.search(item)]
    result["interesting_strings"] = interesting[:max_strings]
    result["functions"] = functions[:80]
    result["names"] = sorted(names)[:80]
    return result


def profile_python_source(data: bytes, max_strings: int = 120) -> dict:
    """Perfil AST/IOC de fuente Python recuperada, con secretos redactados."""
    import ast
    import re
    result: dict = {
        "ast_ok": False, "size": len(data), "sha256": _sha256(data), "lines": 0,
        "imports": [], "functions": [], "classes": [], "interesting_strings": [],
        "iocs": {"urls": [], "domains": [], "telegram_bot_ids": [], "telegram_chat_ids": [], "extension_ids": []},
        "telegram_token_fingerprints": [], "capabilities": [],
    }
    text = _as_python_text(data)
    if text is None:
        return result
    lines = text.splitlines()
    result["lines"] = len(lines)
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return result
    result["ast_ok"] = True
    imports: set[str] = set()
    functions = []
    classes = []
    strings: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.add((node.module or "") + ":" + ",".join(alias.name for alias in node.names))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append({"name": node.name, "line": node.lineno, "end_line": node.end_lineno})
        elif isinstance(node, ast.ClassDef):
            classes.append(node.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and 2 < len(node.value) < 700:
            clean = _redact_secret(node.value.replace("\n", "\\n"))
            if clean not in strings:
                strings.append(clean)
    result["imports"] = sorted(imports)
    result["functions"] = functions[:80]
    result["classes"] = classes[:40]

    def unique(values):
        out = []
        for value in values:
            value = value.strip().rstrip(".,;)")
            if value and value not in out:
                out.append(value)
        return out

    urls = unique(re.findall(r"https?://[^\s\"'<>]+", text))
    domains = unique(re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gg|xyz|ru|su|info|top|me|cc|app)\b", text))
    bot_ids = []
    token_fingerprints = []
    for match in re.finditer(r"\b(\d{8,12}):([A-Za-z0-9_-]{20,})\b", text):
        bot_id, secret = match.groups()
        if bot_id not in bot_ids:
            bot_ids.append(bot_id)
        token_fingerprints.append({
            "bot_id": bot_id, "sha256": hashlib.sha256(match.group(0).encode()).hexdigest(),
            "secret_len": len(secret), "redacted": f"{bot_id}:<redactado>",
        })
    chat_ids = unique(re.findall(r"(?i)chat_id\s*=\s*['\"](\d{5,15})['\"]", text))
    extension_ids = unique(re.findall(r"\b[a-p]{32}\b", text))
    result["iocs"] = {
        "urls": urls[:40], "domains": domains[:40], "telegram_bot_ids": bot_ids,
        "telegram_chat_ids": chat_ids, "extension_ids": extension_ids,
    }
    result["telegram_token_fingerprints"] = token_fingerprints

    def line_of(needle: str) -> int | None:
        needle_low = needle.lower()
        for number, line in enumerate(lines, 1):
            if needle_low in line.lower():
                return number
        return None

    def capability(cap_id: str, description: str, needles: list[str], required: int) -> None:
        evidence = []
        for needle in needles:
            number = line_of(needle)
            if number is not None:
                evidence.append(f"{needle} (L{number})")
        if len(evidence) >= required:
            result["capabilities"].append({"id": cap_id, "description": description, "evidence": evidence})

    capability(
        "cdp-cookie-theft",
        "termina navegadores, los relanza con CDP remoto headless y vuelca cookies con Network.getAllCookies",
        ["taskkill /F /IM", "--remote-debugging-port=", "localhost", "Network.getAllCookies", "webSocketDebuggerUrl"], 4)
    capability(
        "chromium-password-theft",
        "descifra contraseñas Chromium leyendo Login Data/Local State y la master key DPAPI con AES-GCM",
        ["Login Data", "Local State", "CryptUnprotectData", "AES.MODE_GCM", "SELECT origin_url"], 4)
    capability(
        "firefox-cookie-theft",
        "extrae cookies de perfiles Firefox desde cookies.sqlite/moz_cookies",
        ["cookies.sqlite", "moz_cookies"], 2)
    capability(
        "cryptowallet-file-theft",
        "copia carteras locales de Armory, Atomic, Bitcoin, Electrum, Exodus, Litecoin, Monero y otras",
        ["exodus.wallet", "Litecoin", "Monero", "Electrum", "wallets"], 4)
    capability(
        "browser-extension-wallet-theft",
        "copia datos de extensiones MetaMask/OKX en Chromium, Edge, Brave y Opera",
        ["nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm", "mcohilncbfahbmgdjkbpemcciiolgcge", "Local Extension Settings"], 3)
    capability(
        "telegram-exfiltration",
        "comprime lo robado en ZIP temporal y lo exfiltra como documento a Telegram con chat_id fijo",
        ["api.telegram.org", "sendDocument", "chat_id", "zipfile.ZipFile"], 3)
    capability(
        "external-ip-discovery",
        "consulta api.ipify.org para etiquetar la exfiltración con la IP pública de la víctima",
        ["api.ipify.org"], 1)

    keywords = re.compile(r"(?i)(https?://|telegram|ipify|cookie|password|wallet|metamask|local state|login data|remote-debugging|taskkill|sqlite|senddocument|extension|zip|aes|cryptunprotectdata)")
    interesting = [item for item in strings if keywords.search(item)]
    result["interesting_strings"] = interesting[:max_strings]
    return result


def analyze_marshalled(blob: bytes, max_strings: int = 120) -> dict:
    """Analiza un code object marshalled sin ejecutarlo. marshal solo construye
    objetos primitivos (no es pickle — no ejecuta nada); los code objects se
    inspeccionan recursivamente. Fallback: strings crudos si el formato no es
    compatible con la versión de python del analista."""
    result: dict = {"marshal_ok": False, "imports": [], "names": [], "strings": [],
                    "consts_summary": [], "error": None}
    strings: list[str] = []
    names: set[str] = set()
    imports: set[str] = set()

    def walk(code, depth: int = 0) -> None:
        if depth > 12 or len(strings) > 400:
            return
        try:
            if _is_code_object_like(code):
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
        code, _offset, marshal_format = _load_any_code_object(blob)
        if code is None:
            raise ValueError("bad marshal data")
        result["marshal_ok"] = True
        result["marshal_format"] = marshal_format
        walk(code)
        if _is_code_object_like(code):
            for const in code.co_consts:
                collect_consts(const)
                if _is_code_object_like(const):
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
    # desenvuelto pasivo de loaders python por capas. Nunca ejecuta code objects:
    # solo regex/AST/dis sobre constantes y zlib/base64/XOR aplicado a bytes.
    unwrapped = unwrap_python_loader(blob)
    if unwrapped["layers"]:
        chain = unwrapped["layers"]
        first = chain[0]
        result["nested"] = {
            "layers_unwrapped": len(chain), "size": first["output_size"],
            "inner_names": first.get("output_names", [])[:40],
            "note": "cadena de loader desenvuelta pasivamente en memoria; sin exec",
            "chain": chain,
            "final_size": unwrapped["final_size"],
            "final_sha256": unwrapped["final_sha256"],
            "final_kind": unwrapped["final_kind"],
            "final_profile": unwrapped["final_profile"],
        }
    result["strings"] = clean
    # imports plausibles desde strings con pinta de ruta de módulo
    result["imports"] = sorted({st for st in clean if st.isidentifier() and st in names})[:30]
    return result


def scan_pyinstaller_batch(registry_path: Path = REGISTRY, max_size: int = 30 * 1024 * 1024) -> dict:
    """Inventario pasivo por lote de entradas type-'s' y módulos PYZ.

    No escribe payloads ni ejecuta code objects: cada entrada se desenvuelve en
    memoria con ``unwrap_python_loader`` y el resultado exporta solo metadatos
    serializables (secretos redactados por los perfiles).
    """
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    rows = []
    skipped = []
    for art in registry.get("artifacts", []):
        if art.get("type") != "PE" or int(art.get("size", 0)) > max_size:
            continue
        data = None
        if str(art.get("path", "")).startswith("git-blob:"):
            data = recovered_bytes(art)
        else:
            artifact_path = REPO / str(art.get("path", ""))
            if artifact_path.exists():
                try:
                    data = artifact_path.read_bytes()
                except OSError:
                    data = None
        if data is None:
            skipped.append({"artifact": art.get("name"), "reason": "bytes no accesibles"})
            continue
        info = pyinstaller_info(data=data)
        if not info:
            continue
        pyz = pyz_list(data, info) or []
        stdlib = set(getattr(sys, "stdlib_module_names", set())) | {
            "annotationlib", "compression", "_ast_unparse", "_py_warnings",
        }
        third_party = sorted({
            mod["name"].split(".", 1)[0] for mod in pyz
            if mod["name"].split(".", 1)[0] not in stdlib and not mod["name"].startswith(("pyi", "pyimod"))
        })
        entries = [entry for entry in info["entries"] if entry["type"] == "s" and not entry["name"].startswith(("pyi", "pyimod"))]
        if not entries:
            skipped.append({"artifact": art.get("name"), "reason": "PyInstaller sin type-s propio"})
        for entry in entries:
            row = {
                "artifact": art["name"], "artifact_sha256": art["sha256"],
                "entry": entry["name"], "entry_size": entry["size"],
                "entry_compressed_size": entry["compressed_size"],
                "toc_entries": info["toc_entries"], "pyz_modules": len(pyz),
                "pyz_third_party": third_party[:80], "pyz_third_party_count": len(third_party),
            }
            try:
                blob = extract_entry(data, info, entry)
                if blob is None:
                    raise ValueError("entrada no extraíble")
                unwrapped = unwrap_python_loader(blob)
                profile = unwrapped.get("final_profile", {})
                row.update({
                    "entry_sha256": _sha256(blob),
                    "layers_unwrapped": len(unwrapped.get("layers", [])),
                    "transforms": [layer["transform"] for layer in unwrapped.get("layers", [])],
                    "xor_keys": [layer.get("xor_key") for layer in unwrapped.get("layers", []) if "xor_key" in layer],
                    "final_size": unwrapped.get("final_size"),
                    "final_sha256": unwrapped.get("final_sha256"),
                    "final_kind": unwrapped.get("final_kind"),
                    "marshal_format": profile.get("marshal_format"),
                    "capabilities": [cap["id"] for cap in profile.get("capabilities", [])],
                    "iocs": profile.get("iocs", {}),
                    "telegram_token_fingerprints": profile.get("telegram_token_fingerprints", []),
                    "function_names": [func["name"] for func in profile.get("functions", [])[:30]],
                    "interesting_strings": profile.get("interesting_strings", [])[:20],
                    "error": None,
                })
            except Exception as exc:
                row["error"] = f"{type(exc).__name__}: {exc}"
            rows.append(row)
    families = {}
    for row in rows:
        key = row.get("final_sha256") or "sin-final"
        families.setdefault(key, []).append(f"{row['artifact']}::{row['entry']}")
    return {
        "rows": rows, "skipped": skipped, "entry_count": len(rows),
        "artifacts_with_type_s": len({row["artifact"] for row in rows}),
        "unwrapped_count": sum(1 for row in rows if row.get("layers_unwrapped")),
        "prysmax_count": sum(1 for row in rows if any(cap.endswith("cookie-theft") or cap.endswith("password-theft") for cap in row.get("capabilities", []))),
        "final_families": [{"final_sha256": key, "members": values} for key, values in sorted(families.items())],
    }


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
