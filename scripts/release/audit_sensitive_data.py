#!/usr/bin/env python3
"""Auditoría reproducible de secretos y datos sensibles para release.

El informe generado nunca copia el valor sensible en claro. Registra tipo,
ubicación, huella SHA-256 truncada y acción recomendada, suficiente para
localizar y corregir el hallazgo sin crear una nueva fuga documental.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Iterable

TEXT_EXTENSIONS = {
    ".aql", ".bat", ".csv", ".ini", ".json", ".kql", ".md", ".ndjson",
    ".ps1", ".py", ".rules", ".sh", ".spl", ".txt", ".vbs", ".yar", ".yaml", ".yml",
}
TEXT_FILENAMES = {"Makefile", "LICENSE", "Vagrantfile", ".gitignore", ".gitattributes"}
BINARY_EXTENSIONS = {
    ".7z", ".bin", ".dll", ".enc", ".evtx", ".exe", ".pcap", ".pyc", ".rar", ".zip",
}
EXCLUDED_DIRS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache"}
MAX_TEXT_BYTES = 12 * 1024 * 1024


@dataclass(frozen=True)
class PatternSpec:
    category: str
    severity: str
    regex: re.Pattern[str]
    action: str
    group: int = 0


PATTERNS = [
    PatternSpec(
        "private_key_material",
        "critical",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "Eliminar del material público; rotar/revocar si corresponde a material real.",
    ),
    PatternSpec(
        "telegram_bot_token",
        "critical",
        re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,60}\b"),
        "Redactar el token completo en público; conservarlo solo como IoC restringido si sigue siendo necesario.",
    ),
    PatternSpec(
        "telegram_chat_id",
        "high",
        re.compile(r"(?i)\b(?:chat[_ -]?id|chatid|id de chat)\b[^\d]{0,30}(\d{5,15})"),
        "Redactar el identificador numérico en público; describirlo como chat ID de exfiltración.",
        1,
    ),
    PatternSpec(
        "telegram_bot_endpoint",
        "high",
        re.compile(r"https?://api\.telegram\.org/bot\d{6,12}(?:/[A-Za-z]+)?"),
        "Sustituir por endpoint redactado en público; el bot ID forma parte del material de autenticación.",
    ),
    PatternSpec(
        "personal_or_operator_handle",
        "medium",
        re.compile(r"(?i)(?:telegram|operador|operator|usuario|user|canal|bot)[^\n]{0,160}?(@[A-Za-z0-9_]{5,32})"),
        "Valorar seudónimo/handle como dato personal o de atribución; redactar salvo necesidad defensiva justificada.",
        1,
    ),
    PatternSpec(
        "email_address",
        "medium",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "Redactar correos salvo que sean IoC necesarios y no identifiquen a terceros.",
    ),
    PatternSpec(
        "windows_user_path",
        "medium",
        re.compile(r"\b[A-Za-z]:[\\/]+Users[\\/]+([^\\\s/]+)"),
        "Normalizar como C:\\Users\\<usuario> en público; conservar valor exacto solo si es evidencia relevante restringida.",
        1,
    ),
    PatternSpec(
        "archive_or_barrier_password",
        "medium",
        re.compile(r"(?i)\b(?:contrase(?:n|ñ)a|password|pwd)\b\s*(?:[:=])\s*[`'\"]?([A-Za-z0-9_.@$!%*?&-]{3,64})"),
        "Revisar si la contraseña es operativa o simple barrera anti-ejecución; no publicarla salvo necesidad de manipulación segura.",
        1,
    ),
    PatternSpec(
        "direct_payload_url",
        "high",
        re.compile(r"https?://(?:www\.)?(?:dropbox\.com|github\.com|raw\.githubusercontent\.com|mediafire\.com)[^\s)\]`\"'<>]*"),
        "Defangar o redactar parámetros en público si el enlace puede descargar material activo; conservar exacto solo en restringido.",
    ),
    PatternSpec(
        "dead_drop_url",
        "medium",
        re.compile(r"https?://(?:www\.)?(?:pastebin\.com|reddit\.com)[^\s)\]`\"'<>]*"),
        "Publicar preferentemente defangado y con caducidad/contexto; no tratar como IoC de bloqueo vigente sin verificación.",
    ),
    PatternSpec(
        "generic_secret_assignment",
        "high",
        re.compile(r"(?i)\b(?:api[_-]?key|auth[_-]?token|access[_-]?token|secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*[`'\"]([A-Za-z0-9_./:+-]{8,})[`'\"]"),
        "Redactar credenciales o tokens genéricos; revisar manualmente falsos positivos.",
        1,
    ),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def fingerprint(value: str) -> str:
    return sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def git_tracked_files(root: Path) -> list[str] | None:
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p.decode("utf-8", errors="replace") for p in proc.stdout.split(b"\0") if p]


def iter_candidate_files(root: Path, tracked_only: bool) -> Iterable[Path]:
    if tracked_only:
        tracked = git_tracked_files(root)
        if tracked is not None:
            for rel in tracked:
                path = root / rel
                if path.is_file() and not any(part in EXCLUDED_DIRS for part in path.parts):
                    yield path
            return
        print("aviso: no se pudo usar git ls-files; fallback a escaneo del árbol", file=sys.stderr)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for filename in filenames:
            yield Path(dirpath) / filename


def is_text_candidate(path: Path) -> bool:
    suffix = path.suffix.lower()
    return suffix in TEXT_EXTENSIONS or path.name in TEXT_FILENAMES or suffix not in BINARY_EXTENSIONS


def read_text_file(path: Path) -> str | None:
    try:
        size = path.stat().st_size
        if size > MAX_TEXT_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data:
        return None
    return data.decode("utf-8", errors="replace")


def scan_text(root: Path, path: Path, text: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, int, str]] = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        for spec in PATTERNS:
            for match in spec.regex.finditer(line):
                try:
                    value = match.group(spec.group)
                except IndexError:
                    value = match.group(0)
                if not value:
                    continue
                if value.startswith("<") and value.endswith(">"):
                    continue
                normalized = value.strip("`'\".,);]|")
                if spec.category == "windows_user_path" and (normalized in {"<usuario>", "...", "usuario"} or normalized.startswith("<usuario>")):
                    continue
                if spec.category == "archive_or_barrier_password":
                    ignored = {"redacted", "password-redacted", "stores", "store", "operativa", "actual", "temporal", "correcta", "correcto", "rar", "zip", "txt", "archivo", "contenedor", "password", "pwd"}
                    if "redacted" in value.lower() or normalized.lower() in ignored:
                        continue
                if spec.category in {"telegram_chat_id", "telegram_bot_id"} and len(set(normalized)) == 1:
                    # Placeholder de redacción: dígitos sustituidos por ceros de igual
                    # longitud (decisión deliberada para no romper tablas/CSV). Ningún
                    # identificador real de Telegram es una repetición de un solo dígito.
                    continue
                fp = fingerprint(value)
                key = (spec.category, line_no, fp)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "type": "content",
                    "category": spec.category,
                    "severity": spec.severity,
                    "path": rel_posix(path, root),
                    "line": line_no,
                    "value_sha256_16": fp,
                    "value_length": len(value),
                    "recommended_action": spec.action,
                })
    return findings


def binary_inventory_record(root: Path, path: Path) -> dict | None:
    suffix = path.suffix.lower()
    rel = rel_posix(path, root)
    if suffix not in BINARY_EXTENSIONS:
        return None
    try:
        size = path.stat().st_size
    except OSError:
        size = None

    if rel.startswith("malware_samples/"):
        category = "live_malware_sample"
        severity = "critical"
        action = "Excluir del release público; conservar solo en evidencia restringida con control de acceso y aviso de manipulación."
    elif rel.startswith("tools/"):
        category = "third_party_binary_tool"
        severity = "medium"
        action = "Excluir binarios de terceros del release público salvo licencia y necesidad explícita; documentar cómo obtenerlos."
    else:
        category = "binary_artifact"
        severity = "low"
        action = "Revisar necesidad antes de incluir en cualquier paquete público."

    return {
        "type": "file",
        "category": category,
        "severity": severity,
        "path": rel,
        "line": None,
        "size_bytes": size,
        "recommended_action": action,
    }


def scan(root: Path, tracked_only: bool) -> dict:
    files_scanned = 0
    text_files_scanned = 0
    skipped_large_or_binary = 0
    findings: list[dict] = []

    for path in sorted(iter_candidate_files(root, tracked_only), key=lambda p: rel_posix(p, root)):
        files_scanned += 1
        rec = binary_inventory_record(root, path)
        if rec:
            findings.append(rec)
        if not is_text_candidate(path):
            skipped_large_or_binary += 1
            continue
        text = read_text_file(path)
        if text is None:
            skipped_large_or_binary += 1
            continue
        text_files_scanned += 1
        findings.extend(scan_text(root, path, text))

    grouped: dict[tuple, dict] = {}
    for finding in findings:
        key = (
            finding["type"],
            finding["category"],
            finding["severity"],
            finding["path"],
            finding.get("value_sha256_16"),
            finding.get("size_bytes"),
            finding["recommended_action"],
        )
        if key not in grouped:
            item = dict(finding)
            item["occurrences"] = 0
            item["lines"] = []
            grouped[key] = item
        item = grouped[key]
        item["occurrences"] += 1
        line = finding.get("line")
        if line and line not in item["lines"] and len(item["lines"]) < 25:
            item["lines"].append(line)

    findings = list(grouped.values())
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["category"], f["path"], f.get("line") or 0))
    counts_by_category = Counter(f["category"] for f in findings)
    counts_by_severity = Counter(f["severity"] for f in findings)
    files_with_findings = defaultdict(int)
    for f in findings:
        files_with_findings[f["path"]] += 1

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": root.name,
        "scope": "git tracked files" if tracked_only else "working tree",
        "files_scanned": files_scanned,
        "text_files_scanned": text_files_scanned,
        "skipped_large_or_binary": skipped_large_or_binary,
        "counts_by_category": dict(sorted(counts_by_category.items())),
        "counts_by_severity": dict(sorted(counts_by_severity.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))),
        "files_with_findings": dict(sorted(files_with_findings.items())),
        "findings": findings,
    }


def md_escape(value: object) -> str:
    return str(value).replace("|", "\\|")


def render_markdown(report: dict) -> str:
    lines = [
        "# Auditoría de datos sensibles para publicación — P3-016",
        "",
        f"Generado UTC: `{report['generated_utc']}`",
        f"Ámbito: `{report['scope']}`",
        "",
        "**Importante:** este informe no copia valores sensibles en claro. `value_sha256_16` es una huella truncada del valor encontrado; usar archivo/línea para revisar el original en la zona restringida.",
        "",
        "## Resumen",
        "",
        f"- Archivos considerados: {report['files_scanned']}",
        f"- Archivos de texto escaneados: {report['text_files_scanned']}",
        f"- Archivos binarios/grandes omitidos del escaneo textual: {report['skipped_large_or_binary']}",
        "",
        "| Severidad | Hallazgos |",
        "|---|---:|",
    ]
    for sev, count in report["counts_by_severity"].items():
        lines.append(f"| {sev} | {count} |")

    lines += ["", "| Categoría | Hallazgos |", "|---|---:|"]
    for cat, count in report["counts_by_category"].items():
        lines.append(f"| {cat} | {count} |")

    lines += ["", "## Hallazgos por archivo", "", "| Archivo | Hallazgos |", "|---|---:|"]
    for path, count in report["files_with_findings"].items():
        lines.append(f"| `{md_escape(path)}` | {count} |")

    lines += [
        "",
        "## Detalle accionable",
        "",
        "| Severidad | Categoría | Archivo | Primera línea | Ocurrencias | Huella | Acción recomendada |",
        "|---|---|---|---:|---:|---|---|",
    ]
    for f in report["findings"]:
        fp = f.get("value_sha256_16", "—")
        line = f.get("line") or "—"
        occurrences = f.get("occurrences", 1)
        lines.append(
            f"| {f['severity']} | {f['category']} | `{md_escape(f['path'])}` | {line} | {occurrences} | `{fp}` | {md_escape(f['recommended_action'])} |"
        )

    lines += [
        "",
        "## Regla de uso",
        "",
        "- `critical` y `high` son bloqueantes para una copia pública hasta que exista redacción, exclusión o justificación documentada.",
        "- `medium` exige decisión explícita: IoC defensivo necesario, dato personal/operativo a redactar o falso positivo.",
        "- Los binarios de `malware_samples/` no deben publicarse en un repositorio público general; su custodia pertenece a la versión restringida.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="raíz del repositorio")
    parser.add_argument("--all-files", action="store_true", help="escanear árbol completo en vez de solo archivos tracked por git")
    parser.add_argument("--out-json", default="release/security/sensitive-data-audit.json")
    parser.add_argument("--out-md", default="release/security/SENSITIVE-DATA-AUDIT.md")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    report = scan(root, tracked_only=not args.all_files)

    out_json = root / args.out_json
    out_md = root / args.out_md
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")

    print(f"hallazgos={len(report['findings'])} critical={report['counts_by_severity'].get('critical', 0)} high={report['counts_by_severity'].get('high', 0)}")
    print(f"json={out_json}")
    print(f"md={out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
