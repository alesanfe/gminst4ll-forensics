#!/usr/bin/env python3
"""Valida una copia pública contra valores exactos aprendidos del expediente restringido.

No imprime ni persiste secretos: solo categoría, archivo, longitud y huella truncada.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_public_release as builder  # noqa: E402


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def occurrences(text: str, value: str) -> int:
    if re.fullmatch(r"[A-Za-z0-9_]+", value):
        return len(re.findall(rf"(?<![A-Za-z0-9_]){re.escape(value)}(?![A-Za-z0-9_])", text))
    return text.count(value)


def alias_occurrences(text: str, username: str) -> int:
    pattern = rf"(?i)(?:alias|seudónimo|operador|usuario)\s*[«\"']{re.escape(username)}[»\"']"
    return len(re.findall(pattern, text))


def validate(restricted_root: Path, public_root: Path) -> dict:
    values = builder.collect_sensitive_values(restricted_root)
    findings = []
    files = [p for p in public_root.rglob("*") if p.is_file()]
    forbidden = []
    for path in files:
        rel = path.relative_to(public_root).as_posix()
        if rel.startswith((".git/", "malware_samples/", "derived/", "evidence/dynamic/")):
            forbidden.append({"path": rel, "reason": "restricted-prefix"})
        if path.suffix.lower() in {".exe", ".dll", ".rar", ".zip", ".7z", ".pyc", ".bin", ".dat"}:
            forbidden.append({"path": rel, "reason": "binary-or-container-extension"})
        try:
            text = path.read_text(encoding="utf-8")
        except Exception:
            continue

        checks = [
            ("telegram_bot_token", "critical", values["tokens"]),
            ("telegram_chat_id", "critical", values["chat_ids"]),
            ("telegram_bot_id", "high", values["bot_ids"]),
            ("personal_or_operator_handle", "high", values["handles"]),
            ("email_address", "medium", values["emails"]),
            ("password_or_lab_credential", "critical", values["passwords"]),
        ]
        for category, severity, candidates in checks:
            for value in candidates:
                if not value:
                    continue
                count = occurrences(text, value)
                if count:
                    findings.append({
                        "severity": severity,
                        "category": category,
                        "path": rel,
                        "occurrences": count,
                        "value_length": len(value),
                        "value_sha256_16": fingerprint(value),
                    })
        for username in values["usernames"]:
            count = occurrences(text, username) if len(username) >= 5 else alias_occurrences(text, username)
            if count:
                findings.append({
                    "severity": "medium",
                    "category": "windows_or_operator_username",
                    "path": rel,
                    "occurrences": count,
                    "value_length": len(username),
                    "value_sha256_16": fingerprint(username),
                })

    severity_counts = {}
    category_counts = {}
    for finding in findings:
        severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1
        category_counts[finding["category"]] = category_counts.get(finding["category"], 0) + 1
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "restricted_root": restricted_root.name,
        "public_root": public_root.as_posix(),
        "files_scanned": len(files),
        "exact_value_findings": findings,
        "forbidden_artifacts": forbidden,
        "counts_by_severity": severity_counts,
        "counts_by_category": category_counts,
        "ok": not findings and not forbidden,
    }


def write_report(result: dict, json_path: Path, md_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [
        "# Validación exacta de versión pública — P3-016",
        "",
        f"Generado UTC: `{result['generated_utc']}`",
        "",
        "Esta validación compara la copia pública contra valores exactos aprendidos en memoria desde el expediente restringido. No copia secretos en claro.",
        "",
        "## Resumen",
        "",
        f"- Archivos escaneados: **{result['files_scanned']}**",
        f"- Coincidencias exactas de valores sensibles: **{len(result['exact_value_findings'])}**",
        f"- Artefactos prohibidos: **{len(result['forbidden_artifacts'])}**",
        f"- Resultado: **{'OK' if result['ok'] else 'BLOQUEADO'}**",
        "",
        "| Severidad | Hallazgos |",
        "|---|---:|",
    ]
    for severity, count in sorted(result["counts_by_severity"].items()):
        lines.append(f"| {severity} | {count} |")
    lines += ["", "| Categoría | Archivo | Ocurrencias | Huella |", "|---|---|---:|---|"]
    for finding in result["exact_value_findings"]:
        lines.append(
            f"| {finding['category']} | `{finding['path']}` | {finding['occurrences']} | `{finding['value_sha256_16']}` |"
        )
    if result["forbidden_artifacts"]:
        lines += ["", "## Artefactos prohibidos", ""]
        for item in result["forbidden_artifacts"]:
            lines.append(f"- `{item['path']}` — {item['reason']}")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--restricted-root", default=".")
    parser.add_argument("--public-root", default="release/public/gminst4ll-public-v2")
    parser.add_argument("--out-json", default="release/security/public-exact-validation.json")
    parser.add_argument("--out-md", default="release/security/PUBLIC-EXACT-VALIDATION.md")
    args = parser.parse_args()
    restricted = Path(args.restricted_root).resolve()
    public = Path(args.public_root)
    if not public.is_absolute():
        public = restricted / public
    result = validate(restricted, public)
    out_json = Path(args.out_json)
    out_md = Path(args.out_md)
    if not out_json.is_absolute():
        out_json = restricted / out_json
    if not out_md.is_absolute():
        out_md = restricted / out_md
    write_report(result, out_json, out_md)
    print(f"exact_findings={len(result['exact_value_findings'])} forbidden={len(result['forbidden_artifacts'])} ok={result['ok']}")
    print(f"json={out_json}")
    print(f"md={out_md}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
