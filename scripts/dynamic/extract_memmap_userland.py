#!/usr/bin/env python3
"""Extrae solo rangos userland de un dump windows.memmap de Volatility 3 usando su tabla de mapeo."""
import argparse
import json
from pathlib import Path

USERLAND_LIMIT = 0x0000800000000000


def read_table_text(path):
    data = path.read_bytes()
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="ignore")
    if len(data) > 8 and data[1:2] == b"\x00":
        return data.decode("utf-16le", errors="ignore")
    return data.decode("utf-8", errors="ignore")


def parse_memmap(path):
    rows = []
    for line in read_table_text(path).splitlines():
        parts = line.split("\t")
        if len(parts) < 4 or not parts[0].startswith("0x"):
            continue
        try:
            rows.append({
                "virtual": int(parts[0], 16),
                "physical": int(parts[1], 16),
                "size": int(parts[2], 16),
                "file_offset": int(parts[3], 16),
            })
        except ValueError:
            continue
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=Path)
    parser.add_argument("memmap", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--map-out", type=Path)
    parser.add_argument("--limit", type=lambda value: int(value, 0), default=USERLAND_LIMIT)
    args = parser.parse_args()

    rows = parse_memmap(args.memmap)
    selected = [row for row in rows if row["virtual"] < args.limit]
    mapping = []
    output_offset = 0
    with args.dump.open("rb") as source, args.out.open("wb") as target:
        for row in selected:
            source.seek(row["file_offset"])
            data = source.read(row["size"])
            if len(data) != row["size"]:
                raise IOError(f"lectura corta en {row['file_offset']:#x}: {len(data)} de {row['size']}")
            target.write(data)
            item = dict(row)
            item["output_offset"] = output_offset
            mapping.append(item)
            output_offset += len(data)

    result = {
        "dump": str(args.dump),
        "memmap": str(args.memmap),
        "out": str(args.out),
        "limit": hex(args.limit),
        "input_rows": len(rows),
        "selected_rows": len(selected),
        "selected_bytes": output_offset,
        "mapping": mapping,
    }
    map_out = args.map_out or args.out.with_suffix(args.out.suffix + ".map.json")
    map_out.parent.mkdir(parents=True, exist_ok=True)
    map_out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"userland_extract rows={len(selected)}/{len(rows)} bytes={output_offset} out={args.out} map={map_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
