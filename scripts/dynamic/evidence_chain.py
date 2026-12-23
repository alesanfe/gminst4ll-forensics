"""Cadena de custodia y generación de informes forenses (pasivo).

Ledger append-only con hash-chain (mismo patrón que la auditoría de acciones
dinámicas, pero separado): adquisición, verificación de integridad, accesos,
extracciones, recuperación de cuarentena y exportaciones. Nunca reescribe
entradas; la validación detecta manipulación o borrado.

Uso CLI:
    python evidence_chain.py --seed     # siembra eventos de adquisición desde el registro
    python evidence_chain.py --verify   # re-hashea todo el corpus y registra el resultado
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import old_workspace as oldws  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
REGISTRY = REPO / "derived" / "lab" / "console" / "registry.json"
CUSTODY_DIR = REPO / "derived" / "lab" / "custody"
CUSTODY_LOG = "custody.jsonl"
LOCK = threading.Lock()

EVENT_TYPES = [
    "adquisicion", "verificacion-integridad", "acceso", "extraccion",
    "recuperacion-cuarentena", "exportacion", "operacion",
]


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_json(record: dict) -> bytes:
    return json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8")


def custody_path(state_dir: Path | None = None) -> Path:
    return (state_dir or CUSTODY_DIR) / CUSTODY_LOG


def append_event(event: str, artifact_sha256: str | None, details: dict,
                 state_dir: Path | None = None, actor: str = "lab-console") -> tuple[bool, dict | str]:
    if event not in EVENT_TYPES:
        return False, f"tipo de evento desconocido: {event}"
    state = state_dir or CUSTODY_DIR
    state.mkdir(parents=True, exist_ok=True)
    path = custody_path(state)
    with LOCK:
        prev = "0" * 64
        if path.exists():
            try:
                for line in reversed(path.read_text(encoding="utf-8").splitlines()):
                    if line.strip():
                        prev = str(json.loads(line).get("hash", prev))
                        break
            except (OSError, json.JSONDecodeError) as exc:
                return False, f"no se pudo leer hash previo: {exc}"
        rec = {
            "ts": utcnow(),
            "event": event,
            "actor": actor,
            "artifact": artifact_sha256,
            "details": details,
            "prev_hash": prev,
        }
        rec["hash"] = hashlib.sha256(canonical_json(rec)).hexdigest()
        try:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        except OSError as exc:
            return False, str(exc)
        return True, rec


def load_events(state_dir: Path | None = None) -> list[dict]:
    path = custody_path(state_dir)
    if not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def validate_log(state_dir: Path | None = None) -> dict:
    path = custody_path(state_dir)
    result = {"exists": path.exists(), "valid": True, "count": 0, "errors": [], "last_hash": None}
    if not path.exists():
        return result
    prev = "0" * 64
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        result["valid"] = False
        result["errors"].append(f"lectura: {exc}")
        return result
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            result["valid"] = False
            result["errors"].append(f"línea {lineno}: JSON inválido ({exc})")
            continue
        result["count"] += 1
        if rec.get("prev_hash") != prev:
            result["valid"] = False
            result["errors"].append(f"línea {lineno}: prev_hash no encadena")
        declared = rec.get("hash")
        body = {k: v for k, v in rec.items() if k != "hash"}
        if hashlib.sha256(canonical_json(body)).hexdigest() != declared:
            result["valid"] = False
            result["errors"].append(f"línea {lineno}: hash no coincide con el contenido")
        prev = str(declared or prev)
    result["last_hash"] = prev if result["count"] else None
    return result


def load_registry(registry_path: Path | None = None) -> dict:
    return json.loads((registry_path or REGISTRY).read_text(encoding="utf-8"))


def seed_acquisitions(state_dir: Path | None = None, registry_path: Path | None = None) -> dict:
    """Siembra un evento de adquisición por artefacto del registro, de forma
    idempotente (no duplica si ya existe un evento de adquisición para ese sha256)."""
    registry = load_registry(registry_path)
    existing = {e.get("artifact") for e in load_events(state_dir) if e.get("event") == "adquisicion"}
    seeded, skipped = 0, 0
    for art in registry.get("artifacts", []):
        sha = art.get("sha256")
        if not sha:
            continue
        if sha in existing:
            skipped += 1
            continue
        ok, _rec = append_event("adquisicion", sha, {
            "name": art.get("name"),
            "sha256": sha,
            "md5": art.get("md5"),
            "sha1": art.get("sha1"),
            "size": art.get("size"),
            "acquired": art.get("acquired"),
            "source": art.get("source"),
            "provenance": art.get("provenance"),
            "path": art.get("path"),
            "note": "sembrado desde el registro del laboratorio (reconstrucción retroactiva)",
        }, state_dir=state_dir, actor="custody-seed")
        if ok:
            seeded += 1
    return {"seeded": seeded, "already": skipped}


def artifact_content(art: dict) -> tuple[bytes | None, str]:
    """Devuelve (contenido, origen) para verificación de integridad.
    Origen: 'local', 'cuarentena' o 'no-disponible'. La cuarentena se decodifica
    solo en memoria — nada vuelve a disco en claro."""
    path = Path(str(art.get("path", "")))
    if path.is_file():
        try:
            return path.read_bytes(), "local"
        except OSError:
            pass
    data = oldws.recovered_bytes(art)
    if data is not None:
        return data, "cuarentena"
    return None, "no-disponible"


def verify_integrity(state_dir: Path | None = None, registry_path: Path | None = None,
                     record_events: bool = True) -> dict:
    """Re-hashea todos los artefactos disponibles y compara con el sha256 del
    registro. Devuelve resumen y opcionalmente registra eventos en el ledger."""
    registry = load_registry(registry_path)
    results = []
    counts = {"ok": 0, "mismatch": 0, "no-disponible": 0}
    for art in registry.get("artifacts", []):
        sha = art.get("sha256", "")
        content, origin = artifact_content(art)
        if content is None:
            counts["no-disponible"] += 1
            results.append({"sha256": sha, "name": art.get("name"), "result": "no-disponible", "origin": origin})
            continue
        digest = hashlib.sha256(content).hexdigest()
        ok = digest == sha
        counts["ok" if ok else "mismatch"] += 1
        entry = {"sha256": sha, "name": art.get("name"), "result": "ok" if ok else "mismatch",
                 "origin": origin, "size": len(content)}
        results.append(entry)
        if record_events:
            append_event("verificacion-integridad", sha, {
                "name": art.get("name"), "result": entry["result"], "origin": origin,
                "computed_sha256": digest, "expected_sha256": sha,
                "evidence": "registry.json + contenido re-hasheado en memoria/disco local",
            }, state_dir=state_dir, actor="custody-verify")
    return {"counts": counts, "results": results, "total": len(results), "ts": utcnow()}


def events_for_artifact(sha256: str, state_dir: Path | None = None) -> list[dict]:
    return [e for e in load_events(state_dir) if e.get("artifact") == sha256]


# ---------------------------------------------------------------- informes MD

def build_artifact_report_md(art: dict, static_summary: dict | None,
                             edges: list[dict], custody: list[dict],
                             evidence: list[dict]) -> str:
    lines = [
        f"# Informe forense de artefacto — {art.get('name')}",
        "",
        f"Generado: {utcnow()} · laboratorio gminst4ll-forensics (análisis pasivo)",
        "",
        "## 1. Identificación y hashes",
        "",
        f"- **sha256**: `{art.get('sha256')}`",
        f"- **sha1**: `{art.get('sha1')}`",
        f"- **md5**: `{art.get('md5')}`",
        f"- **tamaño**: {art.get('size')} bytes · **tipo**: {art.get('type')} · **entropía**: {art.get('entropy')}",
        f"- **familia**: {art.get('family_label', art.get('family', 'sin asignar'))}",
        f"- **procedencia**: {art.get('provenance')} ({art.get('source')})",
        f"- **adquisición documentada**: {art.get('acquired')}",
        "",
    ]
    if static_summary:
        lines += ["## 2. Análisis estático (resumen pasivo)", ""]
        for key, value in static_summary.items():
            lines.append(f"- **{key}**: {value}")
        lines.append("")
    lines += ["## 3. Relaciones documentadas", ""]
    if edges:
        lines.append("| origen | tipo | destino | confianza | evidencia |")
        lines.append("|---|---|---|---|---|")
        for edge in edges:
            lines.append(f"| {edge['source_name']} | {edge['type']} | {edge['target_name']} "
                         f"| {edge['confidence']} | `{edge['evidence']}` |")
        lines.append("")
        lines.append("Toda relación listada abre su evidencia en el repositorio; "
                     "las hipótesis nunca se afirman como hechos.")
    else:
        lines.append("Sin relaciones documentadas todavía en el grafo de campaña.")
    lines += ["", "## 4. Evidencias asociadas", ""]
    if evidence:
        for item in evidence[:15]:
            lines.append(f"- `{item.get('report', item.get('path', '?'))}` — {str(item.get('excerpt', ''))[:120]}")
    else:
        lines.append("Sin evidencias enlazadas automáticamente.")
    lines += ["", "## 5. Cadena de custodia", ""]
    if custody:
        lines.append("| ts (UTC) | evento | actor | hash |")
        lines.append("|---|---|---|---|")
        for event in custody:
            lines.append(f"| {event.get('ts')} | {event.get('event')} | {event.get('actor')} "
                         f"| `{str(event.get('hash', ''))[:16]}…` |")
    else:
        lines.append("Sin eventos de custodia registrados.")
    lines += ["", "---", "Informe generado pasivamente; ninguna muestra fue ejecutada "
              "para producir este documento. Los datos de custodia son append-only con hash-chain."]
    return "\n".join(lines) + "\n"


def build_campaign_report_md(reg: dict, graph: dict, inv: dict, generated: str | None = None) -> str:
    """Informe de familia/campaña data-driven: composición del corpus, relaciones
    del grafo con evidencia e infraestructura compartida. Solo afirma hechos con
    evidencia abrible; el resto se etiqueta como indicio."""
    artifacts = reg.get("artifacts", [])
    families: dict[str, list[dict]] = {}
    for art in artifacts:
        families.setdefault(art.get("family") or "sin-clasificar", []).append(art)
    lines = [
        "# Informe de campaña — ecosistema wlt56/boycots563",
        "",
        f"Generado: {generated or utcnow()} · laboratorio gminst4ll-forensics (análisis pasivo)",
        "",
        "## 1. Composición del corpus",
        "",
        f"- artefactos registrados: **{len(artifacts)}**",
        f"- relaciones documentadas en grafo: **{graph['stats']['edges']}** "
        f"({graph['stats']['by_confidence'].get('hecho', 0)} hecho / "
        f"{graph['stats']['by_confidence'].get('indicio', 0)} indicio), "
        f"evidencias rotas: **{graph['stats']['evidence_broken']}**",
        "",
        "| familia | artefactos | nombres |",
        "|---|---:|---|",
    ]
    for family, members in sorted(families.items()):
        names = ", ".join(a["name"] for a in members[:8])
        if len(members) > 8:
            names += f" (+{len(members) - 8})"
        lines.append(f"| {family} | {len(members)} | {names} |")
    lines += ["", "## 2. Relaciones por tipo (con evidencia abrible)", ""]
    edges = sorted(graph["edges"], key=lambda e: (e["type"], e["source_name"]))
    lines += ["| origen | tipo | destino | confianza | evidencia |", "|---|---|---|---|---|"]
    for edge in edges:
        lines.append(f"| {edge['source_name']} | {edge['type']} | {edge['target_name']} "
                     f"| {edge['confidence']} | `{edge['evidence']}` |")
    lines += ["", "## 3. Infraestructura y monetización compartida", ""]
    ranked = sorted(inv.items(), key=lambda kv: (-len(kv[1]["artifacts"]), kv[0]))
    lines += ["| IOC | tipo | confianza | artefactos asociados |", "|---|---|---|---|"]
    for value, entry in ranked[:25]:
        arts = ", ".join(entry["artifacts"][:5]) or "—"
        lines.append(f"| `{value[:70]}` | {entry['type']} | {entry['confidence']} | {arts} |")
    lines += [
        "",
        "---",
        "Informe generado pasivamente desde registro+grafo+inventario IOC. Toda relación "
        "listada abre su evidencia en el repositorio; las de confianza indicio son "
        "correlaciones de infraestructura, no atribución directa.",
    ]
    return "\n".join(lines) + "\n"


def build_ioc_report_md(inv: dict, generated: str | None = None) -> str:
    """Informe IOC completo agrupado por tipo y confianza con procedencia."""
    types: dict[str, list[tuple[str, dict]]] = {}
    for value, entry in sorted(inv.items()):
        types.setdefault(entry["type"], []).append((value, entry))
    lines = [
        "# Informe de indicadores de compromiso (IOC)",
        "",
        f"Generado: {generated or utcnow()} · {len(inv)} IOCs únicos, extracción pasiva de informes",
        "",
        "Confianza **hecho** = extraído de código o documentación primaria; "
        "**indicio** = mención en informe. Ruido de OS/loopback y URLs truncadas filtrados.",
        "",
    ]
    for kind in ("url", "dominio", "ip", "wallet", "email"):
        items = types.get(kind, [])
        if not items:
            continue
        lines += [f"## {kind} ({len(items)})", "", "| IOC | confianza | artefactos | evidencia primaria |", "|---|---|---|---|"]
        for value, entry in items:
            arts = ", ".join(entry["artifacts"][:4]) or "—"
            lines.append(f"| `{value[:80]}` | {entry['confidence']} | {arts} | `{entry['first_report']}` |")
        lines.append("")
    lines += ["---", "Exportación machine-readable disponible en JSON/CSV/STIX 2.1 desde `/ioc/export`. "
              "Nada fue ejecutado para producir este inventario."]
    return "\n".join(lines) + "\n"


def build_timeline_report_md(reg: dict, custody: list[dict], generated: str | None = None) -> str:
    """Informe timeline unificado: adquisición/compilación de artefactos y eventos
    de custodia ordenados. Fechas de compilación PE se etiquetan como no fiables
    cuando el análisis estático documentó timestomping en la familia."""
    rows: list[tuple[str, str, str]] = []
    for art in reg.get("artifacts", []):
        if art.get("acquired"):
            rows.append((str(art["acquired"]), "adquisición documentada", art["name"]))
        if art.get("pe_timestamp"):
            rows.append((str(art["pe_timestamp"])[:19], "compilación PE (no fiable — timestomping documentado en la familia)", art["name"]))
    for event in custody:
        name = ""
        details = event.get("details", {}) or {}
        if details.get("name"):
            name = str(details["name"])
        elif event.get("artifact"):
            name = "`" + str(event["artifact"])[:12] + "…`"
        rows.append((str(event.get("ts", "")), f"custodia: {event.get('event')}", name or "—"))
    rows.sort(key=lambda row: row[0])
    lines = [
        "# Informe timeline — adquisición, compilación y custodia",
        "",
        f"Generado: {generated or utcnow()} · {len(rows)} eventos ordenados",
        "",
        "| fecha/hora (UTC) | evento | artefacto |",
        "|---|---|---|",
    ]
    for ts, kind, name in rows:
        lines.append(f"| {ts} | {kind} | {name} |")
    lines += [
        "",
        "---",
        "Las fechas de adquisición provienen del registro documentado; las de compilación PE "
        "se muestran como dato bruto y no como cronología fiable (timestomping habitual en la "
        "familia). Los eventos de custodia son append-only con hash-chain.",
    ]
    return "\n".join(lines) + "\n"


def build_integrity_report_md(summary: dict, validation: dict) -> str:
    lines = [
        "# Informe de integridad y custodia del corpus",
        "",
        f"Generado: {summary.get('ts', utcnow())}",
        "",
        "## Verificación de hashes",
        "",
        f"- total artefactos: {summary['total']}",
        f"- íntegros: **{summary['counts']['ok']}**",
        f"- con discrepancia: **{summary['counts']['mismatch']}**",
        f"- no disponibles localmente: {summary['counts']['no-disponible']}",
        "",
        "## Estado de la cadena de custodia",
        "",
        f"- ledger existe: {'sí' if validation['exists'] else 'no'}",
        f"- entradas: {validation['count']}",
        f"- hash-chain válido: **{'sí' if validation['valid'] else 'NO — manipulación detectada'}**",
    ]
    if validation["errors"]:
        lines.append("- errores: " + "; ".join(validation["errors"][:5]))
    lines += ["", "## Discrepancias", ""]
    mismatches = [r for r in summary["results"] if r["result"] == "mismatch"]
    if mismatches:
        for row in mismatches:
            lines.append(f"- **{row['name']}** `{row['sha256'][:16]}…` — hash no coincide (investigar)")
    else:
        lines.append("Ninguna — todos los artefactos disponibles verifican contra el registro.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args(argv)
    if args.seed:
        print("seed:", seed_acquisitions())
    if args.verify:
        summary = verify_integrity()
        print("integridad:", summary["counts"], "total", summary["total"])
    if not (args.seed or args.verify):
        validation = validate_log()
        print("custodia:", {k: validation[k] for k in ("exists", "valid", "count")})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
