#!/usr/bin/env python3
"""Escanea imágenes de memoria grandes buscando literales ASCII/UTF-16LE sin cargarlas completas."""
import argparse
import json
import re
try:
    import regex as regex_module
except ImportError:
    regex_module = None
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_TERMS = [
    r"C:\ProgramData\SystemSP",
    "SystemSP",
    "archive.rar",
    "dlldll.bat",
    "dlldll.vbs",
    "max.vbs",
    "babuchen.bat",
    "rodendron.vbs",
    "WinStatChecking.bat",
    "timeout /t 3600 /nobreak",
    "shutdown /r /t 5 /f",
    "TXT1",
    "TXT2",
    "safeboot",
    "wscript.exe",
    "powershell.exe",
    "UnRAR.exe",
    "Windows Compatibility Agent",
    "WinDate32",
    "WinMainTELE.vbs",
    "Runtime Management Agent",
    "Service Runtime Management Agent.exe",
    "start.zip",
    "appy.exe",
    "194.59.30.238",
]


def compile_patterns(terms, encoding, overlapped=False):
    encoded = []
    for term in terms:
        raw = term.encode("ascii") if encoding == "ascii" else term.encode("utf-16le")
        encoded.append((term, raw))
    encoded.sort(key=lambda item: len(item[1]), reverse=True)
    alternatives = b"|".join(re.escape(raw) for _, raw in encoded)
    if overlapped and regex_module is not None:
        pattern = regex_module.compile(alternatives)
        engine = "regex-overlapped"
    elif overlapped:
        pattern = re.compile(b"(?=(" + alternatives + b"))")
        engine = "re-lookahead"
    else:
        pattern = re.compile(alternatives)
        engine = "re-normal"
    max_len = max(len(raw) for _, raw in encoded)
    return pattern, encoded, max_len, engine


def printable_ascii(data):
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def decode_context(data, encoding):
    if encoding == "ascii":
        return printable_ascii(data)
    cut = len(data) - (len(data) % 2)
    return data[:cut].decode("utf-16le", errors="replace")


def scan_encoding(path, terms, encoding, chunk_size, context_size, max_samples, overlapped=False):
    pattern, encoded, max_len, engine = compile_patterns(terms, encoding, overlapped)
    overlap = max_len + context_size
    counts = {f"{term}|{encoding}": 0 for term in terms}
    last_end = {f"{term}|{encoding}": -1 for term in terms}
    first_offsets = {}
    samples = {}
    size = path.stat().st_size
    base = 0
    with path.open("rb") as fh:
        while base < size:
            logical_start = max(0, base - overlap)
            fh.seek(logical_start)
            wanted = chunk_size + (2 * overlap)
            data = fh.read(min(wanted, size - logical_start))
            if not data:
                break
            logical_end = min(base + chunk_size, size)
            if engine == "regex-overlapped":
                matches = pattern.finditer(data, overlapped=True)
            else:
                matches = pattern.finditer(data)
            for match in matches:
                absolute = logical_start + match.start()
                if absolute < base or absolute >= logical_end:
                    continue
                for term, raw in encoded:
                    if not data.startswith(raw, match.start()):
                        continue
                    key = f"{term}|{encoding}"
                    if absolute < last_end[key]:
                        continue
                    counts[key] += 1
                    last_end[key] = absolute + len(raw)
                    first_offsets.setdefault(key, hex(absolute))
                    if len(samples.setdefault(key, [])) < max_samples:
                        left = max(0, match.start() - context_size)
                        right = min(len(data), match.start() + len(raw) + context_size)
                        context = data[left:right]
                        samples[key].append({
                            "offset": hex(absolute),
                            "context": decode_context(context, encoding),
                            "context_hex_prefix": context[:64].hex(),
                        })
            if logical_end >= size:
                break
            base = logical_end
    return counts, first_offsets, samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--term", action="append", dest="terms", help="literal adicional; puede repetirse")
    parser.add_argument("--terms-file", type=Path, help="archivo UTF-8 con un literal por línea")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--encoding", choices=["both", "ascii", "utf16le"], default="both")
    parser.add_argument("--chunk-size", type=int, default=32 * 1024 * 1024)
    parser.add_argument("--context-size", type=int, default=96)
    parser.add_argument("--max-samples", type=int, default=3)
    parser.add_argument("--overlapped", action="store_true", help="contar solapamientos internos; mucho más lento en imágenes grandes")
    args = parser.parse_args()

    terms = list(args.terms or [])
    if args.terms_file:
        terms.extend(line.rstrip("\r\n") for line in args.terms_file.read_text(encoding="utf-8").splitlines() if line.strip())
    if not terms:
        terms = DEFAULT_TERMS
    terms = list(dict.fromkeys(terms))

    result = {
        "image": str(args.image),
        "size": args.image.stat().st_size,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "terms": terms,
        "counting": "literal scan; default fast non-overlapping union scan, with --overlapped for internal overlap counting",
        "counts": {},
        "first_offsets": {},
        "samples": {},
    }
    encodings = ["ascii", "utf16le"] if args.encoding == "both" else [args.encoding]
    for encoding in encodings:
        counts, first_offsets, samples = scan_encoding(
            args.image,
            terms,
            encoding,
            args.chunk_size,
            args.context_size,
            args.max_samples,
            args.overlapped,
        )
        result["counts"].update(counts)
        result["first_offsets"].update(first_offsets)
        result["samples"].update(samples)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    nonzero = sum(1 for value in result["counts"].values() if value)
    print(f"scan_complete image={args.image} terms={len(terms)} encodings={len(encodings)} nonzero={nonzero} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
