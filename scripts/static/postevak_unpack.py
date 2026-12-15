"""Static unpacker for the layered postevak.exe Python payload.

Read-only defensive analysis utility: it parses marshal/bytecode constants and
writes decoded layers, but never executes the recovered code.
"""
import argparse
import ast
import base64
import hashlib
import json
import marshal
import re
import zlib
from pathlib import Path

SENTINEL_A = 24027
SENTINEL_B = 27165


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_layer(outdir: Path, name: str, data: bytes, rows: list, kind: str) -> Path:
    path = outdir / name
    path.write_bytes(data)
    rows.append({"layer": name, "kind": kind, "size": len(data), "sha256": sha256(data)})
    return path


def unpack(pyc_path: Path, outdir: Path) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []

    # Layer 0: pyinstaller pyc. The module stores the encrypted bytes as a
    # tuple of integer constants. Two tuple positions form a key-check.
    raw_pyc = pyc_path.read_bytes()
    rows.append({"layer": pyc_path.name, "kind": "pyinstaller-pyc", "size": len(raw_pyc), "sha256": sha256(raw_pyc)})
    code = marshal.loads(raw_pyc[16:])
    encrypted = list(code.co_consts[0])
    keys = [i for i in range(1, 100) if (encrypted[SENTINEL_A] ^ i) == encrypted[SENTINEL_B]]
    if len(keys) != 1:
        raise ValueError(f"expected exactly one XOR key, got {keys}")
    key = keys[0]
    xored = bytes((x ^ key) for x in encrypted[:SENTINEL_A] + encrypted[SENTINEL_A + 1:SENTINEL_B] + encrypted[SENTINEL_B + 1:])
    layer1 = zlib.decompress(xored)
    write_layer(outdir, "layer1-xor-zlib.py", layer1, rows, "python-exec-wrapper")

    # Layer 1: exec(marshal.loads(zlib.decompress(base64.b64decode(...)))).
    m = re.search(rb"b64decode\(b'([A-Za-z0-9+/=]+)'\)", layer1)
    if not m:
        raise ValueError("layer1 base64 payload not found")
    layer2_marshal = zlib.decompress(base64.b64decode(m.group(1)))
    write_layer(outdir, "layer2.marshal.bin", layer2_marshal, rows, "marshal-code")
    code2 = marshal.loads(layer2_marshal)

    # Layer 2 splits the next base64 string into four noisy constants and
    # slices padding away: fire+water+earth+wind.
    co = code2.co_consts
    parts = [co[0][co[1]:co[2]], co[3][co[4]:co[5]], co[6][co[7]:co[8]], co[9][co[10]:co[11]]]
    layer3 = zlib.decompress(base64.b64decode("".join(parts)))
    write_layer(outdir, "layer3-ip-table.py", layer3, rows, "python-ip-table-wrapper")

    # Layer 3 encodes the next base64 blob as dotted-quad strings, then has
    # bulky junk comments. Parse only the literal assignment; do not execute.
    tree = ast.parse(layer3.decode("utf-8", "replace"))
    ip_table = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "ip_table":
            ip_table = ast.literal_eval(node.value)
            break
    if not ip_table:
        raise ValueError("ip_table assignment not found")
    encoded = bytes(int(x) for item in [value.split(".") for value in ip_table] for x in item)
    layer4 = zlib.decompress(base64.b64decode(encoded))
    write_layer(outdir, "layer4-final.py", layer4, rows, "python-final")

    manifest = {
        "input": str(pyc_path),
        "xor_key": key,
        "sentinel_positions": [SENTINEL_A, SENTINEL_B],
        "layers": rows,
        "note": "static decode only; recovered code was not executed",
    }
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pyc", type=Path, help="extracted osy9i65b.pyc from postevak.exe")
    ap.add_argument("outdir", type=Path)
    args = ap.parse_args()
    manifest = unpack(args.pyc, args.outdir)
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
