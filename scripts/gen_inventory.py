#!/usr/bin/env python3
"""Genera el inventario maestro de muestras originales (P0-013/P0-024).

Recorre malware_samples/ y produce:
  - evidence/inventory/inventory-master.json
  - evidence/inventory/INVENTORY_MASTER.md

Cada entrada: id estable (EV-xxx), ruta, nombre, tamano, sha256, tipo,
categoria logica y fecha de adquisicion documentada si existe.
Solo lectura: no modifica las muestras.
"""
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "malware_samples"
OUTDIR = ROOT / "evidence" / "inventory"
OUTDIR.mkdir(parents=True, exist_ok=True)

# Fecha de adquisicion documentada en la investigacion (bitacora/doc01)
ACQ = {
    "gminst4ll": "2026-06-11",
    "systemsp": "2026-06-11",
    "pulsar_rat": "2026-06-11",
    "github_c2": "2026-06-11",
    "rust_executables": "2026-06-11",
}

CATEGORIES = {
    "gminst4ll": "stage1-dropper",
    "systemsp": "stage2-defense-evasion",
    "pulsar_rat": "stage3-rat",
    "github_c2": "stage3-python-payloads",
    "rust_executables": "stage3-launcher",
}

# extensiones de artefactos de analisis preexistentes (no son muestras)
DERIVED_SUFFIXES = ("_hashes.txt", "_strings.txt", "_pe_info.txt", "_analisis.txt",
                    "_analysis.txt", "_blobs_analysis.txt")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def file_type(p):
    try:
        out = subprocess.run(["git", "check-attr", "export-ignore", str(p)],
                             capture_output=True)  # noop, keep simple
    except Exception:
        pass
    suffix = p.suffix.lower()
    return {
        ".rar": "RAR archive", ".exe": "PE executable", ".dll": "PE library",
        ".bat": "Batch script", ".vbs": "VBScript", ".txt": "Text", ".7z": "7-Zip archive",
        ".zip": "ZIP archive", ".pdf": "PDF document", ".ini": "INI config", ".ico": "Icon",
    }.get(suffix, suffix or "unknown")


def main():
    entries = []
    n = 0
    for p in sorted(SAMPLES.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        group = p.relative_to(SAMPLES).parts[0]
        is_derived_txt = p.name.endswith(DERIVED_SUFFIXES) or p.name in (
            "boycots563_significado.txt", "comparacion_kamzat_vs_wca.txt",
            "osint_actor_boycots563.txt", "nombres_tematicos_analisis.txt")
        n += 1
        entries.append({
            "id": f"EV-{n:03d}",
            "path": rel,
            "name": p.name,
            "group": group,
            "size": p.stat().st_size,
            "sha256": sha256_file(p),
            "type": file_type(p),
            "role": "analysis-artifact-preexisting" if is_derived_txt else "original-sample",
            "category": CATEGORIES.get(group, "unknown"),
            "acquisition_date": ACQ.get(group),
        })
    doc = {
        "inventory_id": "INV-MASTER-001",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generator": "scripts/gen_inventory.py",
        "scope": "malware_samples/ (originales) — hashes recalculados en tiempo de generacion",
        "entries": entries,
        "counts": {
            "total": len(entries),
            "original_samples": sum(1 for e in entries if e["role"] == "original-sample"),
            "analysis_artifacts": sum(1 for e in entries if e["role"] != "original-sample"),
        },
    }
    (OUTDIR / "inventory-master.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False), encoding="utf-8")

    lines = ["# Inventario maestro de muestras originales — INV-MASTER-001", "",
             f"Generado UTC: `{doc['generated_utc']}` por `scripts/gen_inventory.py` (solo lectura).", "",
             "Regla: los originales no se modifican; todo analisis se hace sobre copias en `derived/`.", "",
             "| ID | Ruta | Tamano | SHA256 | Tipo | Rol |", "|---|---|---|---|---|---|"]
    for e in entries:
        lines.append(f"| {e['id']} | `{e['path']}` | {e['size']:,} | `{e['sha256'][:16]}…` | {e['type']} | {e['role']} |")
    lines += ["", "Hashes completos en `inventory-master.json` (mismo directorio).", "",
              f"Totales: {doc['counts']['total']} entradas, "
              f"{doc['counts']['original_samples']} muestras originales, "
              f"{doc['counts']['analysis_artifacts']} artefactos de analisis preexistentes."]
    (OUTDIR / "INVENTORY_MASTER.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(doc["counts"]))


if __name__ == "__main__":
    main()
