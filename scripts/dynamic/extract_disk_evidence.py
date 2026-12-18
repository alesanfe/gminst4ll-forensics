#!/usr/bin/env python3
"""Extrae evidencia selecta de un disco Windows RAW usando pytsk3, sin montarlo en el host."""
import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytsk3

CHUNK_SIZE = 8 * 1024 * 1024

EXACT_FILES = [
    "/ProgramData/dlldll.bat",
    "/ProgramData/dlldll.vbs",
    "/ProgramData/archive.rar",
    "/ProgramData/TXT1",
    "/ProgramData/TXT2",
    "/ProgramData/SystemSP.rar",
    "/tools/e3dbg-f26.jsonl",
    "/infra.zip",
    "/infra/logs/infra_hits.log",
    "/Windows/System32/drivers/etc/hosts",
    "/Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx",
    "/Windows/System32/winevt/Logs/System.evtx",
    "/Windows/System32/winevt/Logs/Application.evtx",
    "/Windows/System32/winevt/Logs/Security.evtx",
    "/Windows/System32/winevt/Logs/Windows PowerShell.evtx",
    "/Windows/System32/winevt/Logs/Microsoft-Windows-PowerShell%4Operational.evtx",
    "/Windows/System32/winevt/Logs/Microsoft-Windows-TaskScheduler%4Operational.evtx",
    "/Windows/System32/winevt/Logs/Microsoft-Windows-Windows Defender%4Operational.evtx",
    "/Windows/System32/config/SYSTEM",
    "/Windows/System32/config/SOFTWARE",
    "/Windows/System32/config/SECURITY",
    "/Windows/System32/config/SAM",
    "/Users/analyst/NTUSER.DAT",
]

RECURSIVE_DIRS = [
    "/tools/f26collect",
    "/ProgramData/SystemSP",
    "/Windows/System32/Tasks",
    "/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup",
]

INVENTORY_DIRS = [
    "/",
    "/ProgramData",
    "/tools",
    "/Users",
    "/Windows/System32/winevt/Logs",
]


def utc_iso(value):
    if value in (None, 0):
        return ""
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return str(value)


def as_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def sanitize_part(part):
    part = re.sub(r'[<>:"\\|?*\x00-\x1f]', "_", part)
    return part.rstrip(" .") or "_"


def output_rel(source_path):
    parts = [sanitize_part(p) for p in source_path.strip("/").split("/") if p]
    return Path(*parts)


def meta_record(entry_or_file):
    info = entry_or_file.info
    meta = info.meta
    name = info.name
    return {
        "meta_addr": getattr(meta, "addr", None) if meta else None,
        "size": getattr(meta, "size", None) if meta else None,
        "type": int(getattr(meta, "type", 0)) if meta else 0,
        "name_flags": int(getattr(name, "flags", 0)) if name else 0,
        "meta_flags": int(getattr(meta, "flags", 0)) if meta else 0,
        "mtime": utc_iso(getattr(meta, "mtime", 0)) if meta else "",
        "atime": utc_iso(getattr(meta, "atime", 0)) if meta else "",
        "ctime": utc_iso(getattr(meta, "ctime", 0)) if meta else "",
        "crtime": utc_iso(getattr(meta, "crtime", 0)) if meta else "",
    }


def entry_name(entry):
    try:
        return as_text(entry.info.name.name)
    except AttributeError:
        return ""


def is_dir_entry(entry):
    return bool(entry.info.meta and entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR)


def is_reg_entry(entry):
    return bool(entry.info.meta and entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG)


def copy_file(fs, source_path, out_root, manifest, errors):
    record = {"kind": "file", "source_path": source_path}
    try:
        file_obj = fs.open(source_path)
        record.update(meta_record(file_obj))
        size = int(file_obj.info.meta.size or 0) if file_obj.info.meta else 0
        rel = output_rel(source_path)
        out_path = out_root / rel
        out_path.parent.mkdir(parents=True, exist_ok=True)
        sha256 = hashlib.sha256()
        written = 0
        read_error = ""
        with open(out_path, "wb") as out:
            while written < size:
                want = min(CHUNK_SIZE, size - written)
                try:
                    data = file_obj.read_random(written, want)
                except Exception as exc:
                    read_error = f"read error at {written}: {exc}"
                    break
                if not data:
                    read_error = f"short read at {written}"
                    break
                out.write(data)
                sha256.update(data)
                written += len(data)
        record.update({
            "output_path": str(out_path),
            "bytes_written": written,
            "sha256": sha256.hexdigest(),
            "status": "ok" if written == size and not read_error else "incomplete",
        })
        if read_error:
            record["error"] = read_error
        try:
            meta = file_obj.info.meta
            if meta and meta.mtime:
                os.utime(out_path, (int(meta.atime or meta.mtime), int(meta.mtime)))
        except Exception:
            pass
    except Exception as exc:
        record.update({"status": "missing_or_unreadable", "error": str(exc)})
        errors.append({"source_path": source_path, "error": str(exc)})
    manifest.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    manifest.flush()
    return record


def copy_dir_recursive(fs, source_dir, out_root, manifest, errors, max_depth=10):
    results = []
    visited = set()

    def walk(path, depth):
        if depth > max_depth:
            errors.append({"source_path": path, "error": f"max depth {max_depth} exceeded"})
            return
        try:
            directory = fs.open_dir(path)
        except Exception as exc:
            manifest.write(json.dumps({"kind": "directory", "source_path": path, "status": "missing_or_unreadable", "error": str(exc)}, ensure_ascii=False, sort_keys=True) + "\n")
            errors.append({"source_path": path, "error": str(exc)})
            return
        count = 0
        for entry in directory:
            name = entry_name(entry)
            if not name or name in (".", ".."):
                continue
            child = path.rstrip("/") + "/" + name
            if is_reg_entry(entry):
                count += 1
                results.append(copy_file(fs, child, out_root, manifest, errors))
            elif is_dir_entry(entry):
                meta_addr = getattr(entry.info.meta, "addr", None) if entry.info.meta else None
                if meta_addr is not None and meta_addr in visited:
                    continue
                if meta_addr is not None:
                    visited.add(meta_addr)
                walk(child, depth + 1)
        manifest.write(json.dumps({"kind": "directory", "source_path": path, "status": "ok", "direct_files": count}, ensure_ascii=False, sort_keys=True) + "\n")
        manifest.flush()

    walk(source_dir, 0)
    return results


def inventory_dir(fs, path, writer):
    try:
        directory = fs.open_dir(path)
    except Exception as exc:
        writer.write(json.dumps({"inventory_dir": path, "error": str(exc)}, ensure_ascii=False, sort_keys=True) + "\n")
        return
    for entry in directory:
        name = entry_name(entry)
        if not name:
            continue
        rec = {"inventory_dir": path, "name": name}
        try:
            rec.update(meta_record(entry))
        except Exception as exc:
            rec["error"] = str(exc)
        writer.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    writer.flush()


def partition_rows(img):
    rows = []
    try:
        volume = pytsk3.Volume_Info(img)
        block_size = int(getattr(volume.info, "block_size", 512) or 512)
        for part in volume:
            rows.append({
                "addr": int(getattr(part, "addr", 0)),
                "start": int(getattr(part, "start", 0)),
                "len": int(getattr(part, "len", 0)),
                "flags": int(getattr(part, "flags", 0)),
                "desc": as_text(getattr(part, "desc", "")),
                "block_size": block_size,
            })
    except Exception as exc:
        rows.append({"error": str(exc), "block_size": 512})
    return rows


def select_windows_fs(img, rows):
    candidates = []
    alloc_flag = getattr(pytsk3, "TSK_VS_PART_FLAG_ALLOC", 1)
    for row in rows:
        if "error" in row:
            continue
        if row["len"] < 2048 or not (row["flags"] & alloc_flag):
            continue
        offset = row["start"] * row["block_size"]
        candidates.append((row["len"], row, offset))
    candidates.sort(reverse=True, key=lambda item: item[0])
    fallback = None
    for _length, row, offset in candidates:
        try:
            fs = pytsk3.FS_Info(img, offset=offset)
        except Exception:
            continue
        if fallback is None:
            fallback = (fs, row, offset)
        try:
            fs.open_dir("/Windows/System32")
            fs.open_dir("/ProgramData")
            return fs, row, offset, True
        except Exception:
            pass
    if fallback:
        return fallback[0], fallback[1], fallback[2], False
    try:
        fs = pytsk3.FS_Info(img)
        return fs, {"addr": 0, "start": 0, "len": 0, "flags": 0, "desc": "no partition table", "block_size": 512}, 0, False
    except Exception as exc:
        raise RuntimeError(f"no se pudo abrir un filesystem Windows: {exc}") from exc


def load_lists(args):
    exact = [] if args.no_defaults else list(EXACT_FILES)
    recursive = [] if args.no_defaults else list(RECURSIVE_DIRS)
    inventory = [] if args.no_defaults else list(INVENTORY_DIRS)
    if args.config:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        exact = list(config.get("exact_files", exact))
        recursive = list(config.get("recursive_dirs", recursive))
        inventory = list(config.get("inventory_dirs", inventory))
    exact.extend(args.exact_file or [])
    recursive.extend(args.recursive_dir or [])
    inventory.extend(args.inventory_dir or [])
    dedup = lambda items: list(dict.fromkeys(items))
    return dedup(exact), dedup(recursive), dedup(inventory)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("outdir")
    parser.add_argument("--max-depth", type=int, default=10)
    parser.add_argument("--config", help="JSON con claves exact_files/recursive_dirs/inventory_dirs; reemplaza los defaults de cada clave presente")
    parser.add_argument("--exact-file", action="append", help="ruta guest exacta adicional; puede repetirse")
    parser.add_argument("--recursive-dir", action="append", help="directorio guest adicional a copiar recursivo; puede repetirse")
    parser.add_argument("--inventory-dir", action="append", help="directorio guest adicional a inventariar; puede repetirse")
    parser.add_argument("--no-defaults", action="store_true", help="no usar las listas F26 por defecto")
    args = parser.parse_args()

    exact_files, recursive_dirs, inventory_dirs = load_lists(args)

    image = Path(args.image)
    out_root = Path(args.outdir)
    extracted_root = out_root / "extracted"
    out_root.mkdir(parents=True, exist_ok=True)
    extracted_root.mkdir(parents=True, exist_ok=True)

    img = pytsk3.Img_Info(str(image))
    rows = partition_rows(img)
    fs, selected_row, offset, confident = select_windows_fs(img, rows)

    errors = []
    extracted = []
    with open(out_root / "extraction-manifest.jsonl", "w", encoding="utf-8") as manifest, open(out_root / "inventory.jsonl", "w", encoding="utf-8") as inventory:
        for root in inventory_dirs:
            inventory_dir(fs, root, inventory)
        for source in exact_files:
            extracted.append(copy_file(fs, source, extracted_root, manifest, errors))
        for source in recursive_dirs:
            extracted.extend(copy_dir_recursive(fs, source, extracted_root, manifest, errors, max_depth=args.max_depth))

    summary = {
        "image": str(image),
        "image_size": image.stat().st_size,
        "lists": {"exact_files": exact_files, "recursive_dirs": recursive_dirs, "inventory_dirs": inventory_dirs},
        "partition_table": rows,
        "selected_partition": selected_row,
        "selected_offset": offset,
        "windows_fs_confident": confident,
        "files_ok": sum(1 for r in extracted if r.get("status") == "ok"),
        "files_incomplete": sum(1 for r in extracted if r.get("status") == "incomplete"),
        "files_missing": sum(1 for r in extracted if r.get("status") == "missing_or_unreadable"),
        "errors": errors,
    }
    with open(out_root / "extraction-summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2, sort_keys=True)
    print(json.dumps({k: summary[k] for k in ("files_ok", "files_incomplete", "files_missing", "windows_fs_confident", "selected_offset")}, sort_keys=True))


if __name__ == "__main__":
    main()
