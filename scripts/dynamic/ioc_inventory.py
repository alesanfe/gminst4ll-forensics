"""Inventario global de IOCs extraído pasivamente de informes y evidencias.

Cada IOC lleva contexto (informe origen), confianza y artefactos asociados por
mención en el mismo informe. Nada se ejecuta; es extracción de texto forense.
"""
from __future__ import annotations

import re
import sys
import uuid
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
        if "..." in value:
            return  # URLs/dominios truncados editorialmente en informes: no accionables
        if kind == "ip" and (value.startswith("127.") or value.startswith("0.") or value == "255.255.255.255"):
            return
        if kind == "dominio":
            if low in {"localhost", "localdomain"} or not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", low):
                return
        if kind == "url":
            host = re.sub(r"^https?://", "", low).split("/")[0].split(":")[0]
            if host in {"localhost", ""} or host.startswith("127.") or host == "0.0.0.0":
                return  # endpoints loopback = infra simulada del laboratorio o TTP local, no IOC de actor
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


# ------------------------------------------------------------------ STIX 2.1
STIX_NS = uuid.UUID("6f4f40f4-6c21-4c90-9e31-7dbab2f164d5")
STIX_PATTERN_TYPES = {
    "url": "url:value", "dominio": "domain-name:value",
    "ip": "ipv4-addr:value", "email": "email-addr:value",
    "wallet": "x-crypto-wallet:value",
}
STIX_CONFIDENCE = {"hecho": 85, "indicio": 50, "hipotesis": 20}


def _stix_id(kind: str, seed: str) -> str:
    return f"{kind}--{uuid.uuid5(STIX_NS, kind + ':' + seed)}"


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def export_stix(inv: dict, generated: str | None = None) -> dict:
    """Exporta el inventario como bundle STIX 2.1 con ids deterministas.

    Convenciones: un indicator SDO por IOC con pattern STIX, confianza numérica
    (hecho=85/indicio=50), provenance en propiedades custom x_lab_* y un report
    SDO que agrupa todas las referencias. Los wallets usan el tipo observable
    custom x-crypto-wallet (limitación documentada: no hay SCO estándar).
    """
    from datetime import datetime, timezone
    now = generated or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    identity_id = _stix_id("identity", "gminst4ll-forensics-lab")
    objects: list[dict] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": now, "modified": now,
        "name": "gminst4ll-forensics laboratorio de análisis pasivo",
        "identity_class": "organization",
        "description": "Inventario IOC extraído pasivamente de informes forenses del ecosistema wlt56/boycots563.",
    }]
    indicator_ids: list[str] = []
    for value, entry in sorted(inv.items()):
        pattern_prop = STIX_PATTERN_TYPES.get(entry["type"])
        if pattern_prop is None:
            continue
        pattern = f"[{pattern_prop} = '{_stix_escape(value)}']"
        ind_id = _stix_id("indicator", pattern)
        if ind_id in indicator_ids:
            continue
        indicator_ids.append(ind_id)
        provenance = "; ".join(entry["reports"][:3])
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": ind_id,
            "created": now, "modified": now,
            "name": f"{entry['type']} {value[:80]}",
            "description": (f"IOC tipo {entry['type']} con confianza {entry['confidence']} "
                            f"extraído pasivamente de: {provenance}"),
            "pattern": pattern, "pattern_type": "stix", "valid_from": now,
            "confidence": STIX_CONFIDENCE.get(entry["confidence"], 50),
            "labels": ["malicious-activity"],
            "created_by_ref": identity_id,
            "x_lab_confidence": entry["confidence"],
            "x_lab_reports": entry["reports"],
            "x_lab_artifacts": entry["artifacts"],
        })
    report_id = _stix_id("report", "inventario-ioc-global")
    objects.append({
        "type": "report", "spec_version": "2.1", "id": report_id,
        "created": now, "modified": now, "published": now,
        "name": "Inventario global de IOCs — gminst4ll-forensics",
        "description": (f"{len(indicator_ids)} indicadores extraídos pasivamente de informes "
                        "y evidencias; nada fue ejecutado para producirlos."),
        "report_types": ["threat-report"],
        "created_by_ref": identity_id,
        "object_refs": indicator_ids,
    })
    return {
        "type": "bundle", "id": _stix_id("bundle", f"ioc-inventory-{now}"),
        "objects": objects,
    }


def validate_stix_bundle(bundle: dict) -> list[str]:
    """Validación estructural ligera STIX 2.1 (sin dependencia stix2)."""
    errors: list[str] = []
    if bundle.get("type") != "bundle":
        errors.append("type raíz no es bundle")
    if not re.fullmatch(r"bundle--[0-9a-f-]{36}", str(bundle.get("id", ""))):
        errors.append("id de bundle malformado")
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        errors.append("bundle sin objects")
        return errors
    ids: set[str] = set()
    for obj in objects:
        otype = obj.get("type", "")
        oid = str(obj.get("id", ""))
        if not re.fullmatch(re.escape(otype) + r"--[0-9a-f-]{36}", oid):
            errors.append(f"id malformado para {otype}: {oid[:50]}")
        if oid in ids:
            errors.append(f"id duplicado: {oid}")
        ids.add(oid)
        if otype not in {"bundle"} and otype in {"identity", "indicator", "report", "relationship", "malware", "campaign", "threat-actor"}:
            if obj.get("spec_version") != "2.1":
                errors.append(f"{oid}: falta spec_version 2.1")
            for key in ("created", "modified"):
                if not obj.get(key):
                    errors.append(f"{oid}: falta {key}")
        if otype == "indicator":
            for key in ("pattern", "pattern_type", "valid_from"):
                if not obj.get(key):
                    errors.append(f"{oid}: indicator sin {key}")
    for obj in objects:
        if obj.get("type") == "relationship":
            for key in ("source_ref", "target_ref"):
                if obj.get(key) not in ids:
                    errors.append(f"{obj['id']}: {key} no resuelve")
        if obj.get("type") == "report":
            for ref in obj.get("object_refs", []):
                if ref not in ids:
                    errors.append(f"{obj['id']}: object_ref {ref} no resuelve")
    return errors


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
