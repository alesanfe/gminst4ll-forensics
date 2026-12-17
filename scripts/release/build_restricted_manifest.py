#!/usr/bin/env python3
"""Genera manifiesto íntegro de la versión restringida sin copiar evidencia.

El manifiesto cubre los archivos rastreados por Git en el árbol de trabajo. No incluye
`.git` ni artefactos derivados ignorados; tampoco copia valores sensibles.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tracked_files(root: Path) -> list[Path]:
    proc = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    return [root / line.strip() for line in proc.stdout.splitlines() if line.strip()]


def build(root: Path, out_dir: Path) -> tuple[Path, Path]:
    entries = []
    total_bytes = 0
    for path in sorted(tracked_files(root), key=lambda p: p.as_posix()):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel.startswith("release/public/") or "__pycache__" in rel or rel.endswith(".pyc"):
            continue
        if rel in {
            "release/restricted/RESTRICTED-RELEASE-MANIFEST.json",
            "release/restricted/RESTRICTED-RELEASE-MANIFEST.md",
        }:
            continue
        size = path.stat().st_size
        total_bytes += size
        entries.append({"path": rel, "size_bytes": size, "sha256": sha256_file(path)})

    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    manifest = {
        "generated_utc": generated,
        "version": "restricted-v2",
        "scope": "working-tree-nonignored-files",
        "note": "Incluye evidencia y muestras controladas; no es un artefacto público. No copia .git, artefactos derivados ignorados ni la copia pública generada.",
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "files": entries,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "RESTRICTED-RELEASE-MANIFEST.json"
    md_path = out_dir / "RESTRICTED-RELEASE-MANIFEST.md"
    json_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(
        "# Manifiesto de versión restringida — GMinst4ll v2\n\n"
        f"Generado UTC: `{generated}`\n\n"
        "Este manifiesto inventaría la versión restringida **sin copiarla** ni duplicar muestras. "
        "La versión restringida es el expediente controlado completo; la copia pública se genera por separado con redacción.\n\n"
        "## Resumen\n\n"
        f"- Archivos rastreados: **{len(entries)}**\n"
        f"- Tamaño total: **{total_bytes} bytes**\n"
        "- Cobertura: archivos del árbol de trabajo rastreados o no ignorados por Git.\n"
        "- Excluye: `.git`, artefactos derivados ignorados, la copia pública generada y los propios manifiestos regenerables.\n\n"
        "## Regla de custodia\n\n"
        "Este manifiesto no contiene secretos en claro, pero identifica rutas y hashes de evidencia. "
        "Debe tratarse como material restringido cuando acompañe al expediente completo.\n",
        encoding="utf-8",
    )
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--out-dir", default="release/restricted")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = root / out_dir
    json_path, md_path = build(root, out_dir)
    print(f"json={json_path}")
    print(f"md={md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
