#!/usr/bin/env python3
"""Comprueba consistencia editorial del paquete de publicación P3.

No sustituye la revisión humana P3-017; automatiza errores obvios de referencias,
superseded, nomenclatura y afirmaciones históricas obsoletas.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

PUB_DIR = Path("reports/publication")
ACTIVE_FILES = [Path("README.md"), Path("docs/00_INDICE_GENERAL.md"), Path("docs/01_INFORME_PRINCIPAL_GMINST4LL.md")]
HISTORICAL_FILES = [
    Path("docs/02_BITACORA_FASES_GMINST4LL.md"),
    Path("docs/03_IOCS_Y_DETECCION_GMINST4LL.md"),
    Path("docs/04_OSINT_Y_CAMPANA_GMINST4LL.md"),
    Path("docs/05_PENDIENTES_Y_PLAN_GMINST4LL.md"),
    Path("docs/06_METADATOS_ANALISIS_TXT_GMINST4LL.md"),
    Path("docs/07_ERRATA_Y_CORRECCIONES.md"),
    Path("docs/08_MATRIZ_CAPACIDADES.md"),
]
FORBIDDEN_ACTIVE_PATTERNS = [
    r"análisis dinámico, de memoria y de red no ejecutados",
    r"fase condicional pendiente",
    r"payload interno \*\*no recuperado\*\*",
    r"11/15 fases completadas",
    r"Análisis de tráfico de red\s*\|\s*⏳\s*Pendiente",
]
SENSITIVE_PUBLICATION_URL_RE = re.compile(
    r"https?://[^\s)\]`\"'<>]*(?:pastebin\.com|dropbox\.com|reddit\.com|github\.com|api\.telegram\.org|mediafire\.com)[^\s)\]`\"'<>]*",
    re.I,
)
PATH_RE = re.compile(r"`((?:reports|docs|detection|evidence|scripts|release)/[^`\s]+)`")
PUB_NAME_RE = re.compile(r"^\d{2}-[A-Z0-9-]+\.md$")


def iter_publication(root: Path) -> list[Path]:
    base = root / PUB_DIR
    return sorted(base.glob("*.md")) if base.exists() else []


def check_file_exists(path: Path, label: str, errors: list[str]) -> None:
    if not path.exists():
        errors.append(f"missing-file: {label} no existe: {path}")


def check_references(root: Path, path: Path, text: str, errors: list[str]) -> None:
    for ref in PATH_RE.findall(text):
        clean = ref.split("#", 1)[0].rstrip(".,);")
        if clean.endswith("/") or ".." in clean or "ARCHIVO" in clean:
            continue
        target = root / clean
        if not target.exists():
            errors.append(f"broken-ref: {path}: referencia interna ausente `{clean}`")


def check_markdown_basics(path: Path, text: str, errors: list[str]) -> None:
    if text.count("```") % 2:
        errors.append(f"markdown: {path}: fences ``` desbalanceados")
    for idx, line in enumerate(text.splitlines(), 1):
        if line.startswith("|") and line.endswith("|") and line.count("|") < 3:
            errors.append(f"markdown: {path}:{idx}: fila de tabla posiblemente incompleta")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    errors: list[str] = []
    warnings: list[str] = []

    pub_files = iter_publication(root)
    if len(pub_files) < 10:
        errors.append(f"publication-pack: se esperaban al menos 10 documentos, hay {len(pub_files)}")

    for path in ACTIVE_FILES + HISTORICAL_FILES:
        check_file_exists(root / path, "documento", errors)

    for path in pub_files:
        rel = path.relative_to(root)
        if not PUB_NAME_RE.match(path.name):
            errors.append(f"naming: {rel}: nombre no sigue NN-MAYUSCULAS.md")
        text = path.read_text(encoding="utf-8", errors="replace")
        check_references(root, rel, text, errors)
        check_markdown_basics(rel, text, errors)
        for match in SENSITIVE_PUBLICATION_URL_RE.finditer(text):
            warnings.append(f"publication-sensitive-url: {rel}: URL exacta de plataforma sensible presente: {match.group(0)[:48]}…")
        for line in text.splitlines():
            if re.search(r"postevak[^\n]{0,120}no recuperad", line, re.I) and "ya está recuperado" not in line:
                errors.append(f"stale-claim: {rel}: postevak sigue marcado como no recuperado")
                break
        if "09-LIMITACIONES-Y-PREGUNTAS.md" in text or "10-REFERENCIAS-INTERNAS.md" in text:
            errors.append(f"stale-ref: {rel}: referencia de numeración antigua")

    for rel in ACTIVE_FILES:
        path = root / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in FORBIDDEN_ACTIVE_PATTERNS:
            if re.search(pattern, text, re.I):
                errors.append(f"outdated-active: {rel}: patrón obsoleto `{pattern}`")
        check_references(root, rel, text, errors)
        check_markdown_basics(rel, text, errors)

    for rel in HISTORICAL_FILES:
        path = root / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "ESTADO DEL DOCUMENTO: histórico" not in text[:900]:
            errors.append(f"superseded-banner: {rel}: falta banner histórico/superseded")

    print(f"publication_files={len(pub_files)} errors={len(errors)} warnings={len(warnings)}")
    for item in errors:
        print(f"ERROR {item}")
    for item in warnings:
        print(f"WARN {item}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
