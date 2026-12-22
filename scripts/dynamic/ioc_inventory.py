"""Inventario global de IOCs extraído pasivamente de informes y evidencias.

Cada IOC lleva contexto (informe origen), confianza y artefactos asociados por
mención en el mismo informe. Nada se ejecuta; es extracción de texto forense.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

REPO = Path(__file__).resolve().parents[2]
REPORTS = REPO / "reports"

URL_RE = re.compile(r"https?://[^\s\)\]\"'<>`]+")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WALLET_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,60}|0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|4[0-9AB][a-zA-Z0-9]{93})\b")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|top|xyz|info|me|gg|dev)\b", re.I)

NOISE = ("microsoft.com", "windowsupdate", "digicert", "example.com", "schemas.microsoft",
         "w3.org", "github.com/PEiD", "docs.microsoft", "learn.microsoft", "support.microsoft")


def extract_iocs(repo: Path = REPO) -> dict:
    """Devuelve {ioc: {type, reports, artifacts, confidence}} deduplicado."""
    registry_names = []
    try:
        import json
        reg = json.loads((repo / "derived/lab/console/registry.json").read_text(encoding="utf-8"))
        registry_names = [(a["name"], a["sha256"]) for a in reg.get("artifacts", [])]
    except Exception:
        pass
    iocs: dict[str, dict] = {}

    def add(kind: str, value: str, report: str, artifacts: list[str]) -> None:
        value = value.strip().rstrip(".,;)`")
        low = value.lower()
        if any(n in low for n in NOISE) or len(value) < 5:
            return
        if kind == "ip" and (value.startswith("127.") or value.startswith("0.") or value == "255.255.255.255"):
            return
        entry = iocs.setdefault(value, {"type": kind, "reports": set(), "artifacts": set(), "confidence": "indicio"})
        entry["reports"].add(report)
        entry["artifacts"].update(artifacts)
        if "ZZZZZ-UBSER" in report or "CAPSTONE" in report or "RECOVERY" in report or "X3IMVJLB" in report:
            entry["confidence"] = "hecho"  # extraído de código/documentación primaria

    for md in sorted((repo / "reports").rglob("*.md")):
        try:
            text = md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(md.relative_to(repo)).replace("\\", "/")
        mentioned = [name for name, _sha in registry_names if re.search(r"(?i)\b" + re.escape(name) + r"\b", text)]
        for url in URL_RE.findall(text):
            add("url", url, rel, mentioned)
            host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
            if host and not IP_RE.match(host):
                add("dominio", host, rel, mentioned)
        for ip in IP_RE.findall(text):
            add("ip", ip, rel, mentioned)
        for wallet in WALLET_RE.findall(text):
            add("wallet", wallet, rel, mentioned)
        for email in EMAIL_RE.findall(text):
            if "example" not in email:
                add("email", email, rel, mentioned)
    result = {}
    for value, entry in sorted(iocs.items()):
        result[value] = {
            "type": entry["type"],
            "reports": sorted(entry["reports"]),
            "artifacts": sorted(entry["artifacts"]),
            "confidence": entry["confidence"],
            "first_report": sorted(entry["reports"])[0] if entry["reports"] else "",
        }
    return result


def export_csv(inv: dict) -> str:
    lines = ["ioc,type,confidence,artifacts,first_report"]
    import csv as _csv
    import io as _io
    buf = _io.StringIO()
    w = _csv.writer(buf)
    w.writerow(["ioc", "type", "confidence", "artifacts", "first_report"])
    for value, entry in inv.items():
        w.writerow([value, entry["type"], entry["confidence"], "|".join(entry["artifacts"]), entry["first_report"]])
    return buf.getvalue()


if __name__ == "__main__":
    inv = extract_iocs()
    types = {}
    for entry in inv.values():
        types[entry["type"]] = types.get(entry["type"], 0) + 1
    print(f"{len(inv)} IOCs únicos:", types)
    linked = sum(1 for e in inv.values() if e["artifacts"])
    print(f"{linked} con artefacto asociado")
