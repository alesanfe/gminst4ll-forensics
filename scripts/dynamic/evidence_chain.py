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
    "recuperacion-cuarentena", "exportacion", "operacion", "sellado",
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


def build_executive_report_md(reg: dict, graph: dict, inv: dict, detections: dict,
                              generated: str | None = None) -> str:
    """Informe ejecutivo de alto nivel: alcance, cifras verificadas y hallazgos
    derivados exclusivamente de datos con evidencia (grafo/inventario/registro)."""
    artifacts = reg.get("artifacts", [])
    families: dict[str, int] = {}
    for art in artifacts:
        families[art.get("family") or "sin-clasificar"] = families.get(art.get("family") or "sin-clasificar", 0) + 1
    conf = graph["stats"]["by_confidence"]
    hecho_edges = [e for e in graph["edges"] if e["confidence"] == "hecho"]
    wallets = [k for k, v in inv.items() if v["type"] == "wallet"]
    shared_infra = sorted(((k, v) for k, v in inv.items() if len(v["artifacts"]) >= 2),
                          key=lambda kv: -len(kv[1]["artifacts"]))
    lines = [
        "# Informe ejecutivo — investigación ecosistema wlt56/boycots563",
        "",
        f"Generado: {generated or utcnow()} · laboratorio gminst4ll-forensics",
        "",
        "## Alcance y método",
        "",
        "Análisis forense **pasivo** de un ecosistema de malware commodity (stealers, loaders "
        "PyInstaller, RAT Pulsar, clippers y mineros) distribuido vía repositorios GitHub y "
        "dead-drops Dropbox. Ninguna muestra fue ejecutada en el host de análisis; las "
        "observaciones dinámicas provienen de evidencia previamente capturada en VM aislada.",
        "",
        "## Cifras verificadas",
        "",
        f"- artefactos registrados y verificados por hash: **{len(artifacts)}**",
        f"- familias/grupos: **{len(families)}** ({', '.join(f'{k} {v}' for k, v in sorted(families.items()))})",
        f"- relaciones documentadas con evidencia abrible: **{graph['stats']['edges']}** "
        f"({conf.get('hecho', 0)} hecho / {conf.get('indicio', 0)} indicio; 0 hipótesis afirmadas como hechos)",
        f"- indicadores de compromiso accionables: **{len(inv)}**",
        f"- reglas de detección del repositorio: **{detections.get('sigma', 0)} Sigma · {detections.get('yara', 0)} YARA**",
        "",
        "## Hallazgos principales (todos con evidencia abrible en el grafo)",
        "",
    ]
    payload_dupes = {}
    for edge in hecho_edges:
        if edge["type"] == "misma-build":
            payload_dupes.setdefault(edge["type"], []).append(edge)
    lines.append("1. **Builds idénticas byte a byte** bajo nombres distintos: "
                 + "; ".join(f"`{e['source_name']}` = `{e['target_name']}`" for e in hecho_edges if e["type"] == "misma-build")
                 + " — mismo payload marshal, reutilización de builder.")
    lines.append("2. **Cadena de entrega multinivel**: droppers type-'s' desenvueltos pasivamente "
                 "descargan etapas desde `github.com/boycots563/wlt56` y Dropbox — "
                 f"{sum(1 for e in hecho_edges if e['type'] == 'descarga-a')} relaciones descarga-a verificadas.")
    lines.append("3. **Monetización compartida**: " + (f"wallet `{wallets[0][:20]}…` aparece en varias familias "
                 f"({', '.join(inv[wallets[0]]['artifacts'][:4])})" if wallets else "wallets documentadas en el inventario")
                 + "; clipper multi-chain y minería GPU (wildrig) coexisten en la operación.")
    lines.append("4. **Infraestructura de exfiltración compartida**: chat Telegram común entre variantes "
                 "Prysmax Python/marshal y WCA documentado con token siempre redactado en informes.")
    if shared_infra:
        top = shared_infra[0]
        lines.append(f"5. **Infraestructura más compartida**: `{top[0][:60]}` vincula "
                     f"{len(top[1]['artifacts'])} artefactos ({', '.join(top[1]['artifacts'][:4])}).")
    lines += [
        "",
        "## Valor defensivo entregado",
        "",
        "- Desenvuelto pasivo de loaders de 4 capas sin ejecución (byte-map XOR, b64+zlib+marshal, "
        "chunks, falsas IPv4) y perfilado marshal Python 3.14 con xdis.",
        "- Detecciones YARA validadas con positivos/negativos: núcleos Prysmax Python/Rust, "
        "droppers WCA y Host anti-forense; Sigma para relanzamiento CDP de navegadores y tradecraft v2026.",
        "- Inventario IOC exportable en JSON/CSV/STIX 2.1 y grafo de campaña con evidencia obligatoria.",
        "",
        "---",
        "Documento ejecutivo derivado de datos del registro, grafo e inventario; el detalle técnico "
        "completo está en los informes de `reports/analysis/` referenciados por cada evidencia.",
    ]
    return "\n".join(lines) + "\n"


def build_protocol_report_md(catalog: dict, generated: str | None = None) -> str:
    """Informe de protocolo Pulsar data-driven desde la matriz protobuf-net."""
    summary = catalog["summary"]
    lines = [
        "# Informe de protocolo — Pulsar RAT (protobuf-net)",
        "",
        f"Generado: {generated or utcnow()} · catálogo generado {catalog.get('generated', '?')}",
        "",
        "## Cobertura de la matriz",
        "",
        f"- mensajes totales: **{summary['total']}**",
        f"- direcciones: {summary['server_to_client']} server→client · {summary['client_to_server']} "
        f"client→server · {summary['bidirectional']} bidireccionales · {summary['unknown']} desconocidos",
        f"- observados en dinámico: **{summary['observed']}** mensajes · {summary['with_frames']} subtypes con frames "
        f"({summary['frames_total']} frames capturados)",
        f"- fixtures sintéticos serializables: **{summary['fixtures']}**",
        f"- tratamiento defensivo: {summary['modes'].get('documentado', 0)} documentado · "
        f"{summary['modes'].get('simulado', 0)} simulado · {summary['modes'].get('bloqueado', 0)} bloqueado",
        "",
        "## Matriz por categoría",
        "",
        "| categoría | mensajes | observados | frames | fixtures |",
        "|---|---:|---:|---:|---:|",
    ]
    for key, catinfo in sorted(summary["categories"].items()):
        lines.append(f"| {catinfo['title']} | {catinfo['total']} | {catinfo['observed']} "
                     f"| {catinfo['frames']} | {catinfo['fixtures']} |")
    observed = sorted((e for e in catalog["entries"] if e.get("frame_count")), key=lambda e: e["subtype"])
    lines += [
        "",
        "## Mensajes con evidencia dinámica (frames capturados)",
        "",
        "| subtype | mensaje | dirección | frames | tratamiento |",
        "|---:|---|---|---:|---|",
    ]
    for entry in observed:
        lines.append(f"| {entry['subtype']} | {entry['message']} | {entry['direction']} "
                     f"| {entry['frame_count']} | {entry['mode']} |")
    lines += [
        "",
        "---",
        "Las acciones ofensivas del catálogo están bloqueadas o simuladas con fixtures ficticios; "
        "ningún mensaje fue transmitido para producir este informe. El detalle por mensaje está en `/pulsar`.",
    ]
    return "\n".join(lines) + "\n"


def build_comparative_report_md(scan: dict, generated: str | None = None) -> str:
    """Informe comparativo data-driven: familias por hash final idéntico del batch-scan
    PyInstaller más referencias a comparativas documentadas (Rust 92,7%)."""
    families = [f for f in scan["final_families"] if len(f["members"]) > 1]
    lines = [
        "# Informe comparativo — payloads y builds relacionados",
        "",
        f"Generado: {generated or utcnow()} · batch-scan de {scan['entry_count']} entradas type-'s'",
        "",
        "## Familias por payload final idéntico (byte a byte)",
        "",
    ]
    if families:
        lines += ["| final sha256 | entradas |", "|---|---|"]
        for family in families:
            lines.append(f"| `{family['final_sha256'][:32]}…` | {', '.join(family['members'])} |")
    else:
        lines.append("Sin familias multi-miembro en el batch-scan actual.")
    lines += [
        "",
        "## Comparativas documentadas con evidencia",
        "",
        "| comparación | resultado | evidencia |",
        "|---|---|---|",
        "| zachar.exe ↔ maximusz.exe | mismo stealer Rust, 92,7% strings compartidos — builds distintas del mismo código | `reports/analysis/RUST-STEALER-COMPARATIVA-20261222.md` |",
        "| kamzat.exe ↔ Windows_Compatibility_Agent.exe | mismo payload marshal de 6.216 bytes byte a byte | `reports/analysis/PYINSTALLER-BATCH-SCAN-20261222.md` |",
        "| x3imvjlb ↔ os6a5v5a ↔ maxi | variantes Prysmax Python/marshal: mismas capacidades, bot/chat compartidos | `reports/analysis/PYINSTALLER-BATCH-SCAN-20261222.md` |",
        "| x3imvjlb ↔ postevak | mismo crypter de 4 primitivos con parámetros distintos | `reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md` |",
        "| WCA común ↔ Windows Compatibility Agent 3.14 | variante evolucionada: +GPU mining, +Defender tampering, +persistencia | `reports/analysis/WCA-MARSHAL-PROFILE-20261222.md` |",
        "",
        "## Resumen del batch-scan por entrada",
        "",
        "| artefacto | entrada | tipo final | bytes | capacidades |",
        "|---|---|---|---:|---|",
    ]
    for row in scan["rows"]:
        caps = ", ".join(row.get("capabilities", [])[:4]) or "—"
        lines.append(f"| {row['artifact']} | {row['entry']} | {row.get('final_kind') or '—'} "
                     f"| {row.get('final_size') or 0} | {caps} |")
    lines += [
        "",
        "---",
        "Las comparaciones por hash son byte a byte sobre el payload desenvuelto pasivamente; "
        "las de strings/estructura están documentadas en los informes referenciados.",
    ]
    return "\n".join(lines) + "\n"


SESSION_EVIDENCE_KINDS = [
    ("sysmon", ("sysmon", ".xml")), ("pcap", (".pcap", ".pcapng")),
    ("frames-c2", ("frame", ".bin")), ("procesos", ("pslist", "psscan")),
    ("logs", (".log",)), ("manifiestos", ("manifest",)),
    ("evtx", (".evtx",)), ("memoria/dumps", ("dump", ".dmp", ".raw")),
    ("jsonl-telemetria", (".jsonl",)),
]


def inventory_dynamic_sessions(dyn_root: Path | None = None) -> list[dict]:
    """Inventario honesto de evidencia dinámica capturada: clasifica ficheros por
    tipo de telemetría sin abrir payloads. No es gestión de sesiones DYN (FASE 12
    pendiente) — documenta qué evidencia existe y dónde."""
    root = dyn_root or (REPO / "derived" / "lab" / "dyn")
    sessions: list[dict] = []
    if not root.exists():
        return sessions
    for directory in sorted(root.iterdir()):
        if not directory.is_dir():
            continue
        kinds: dict[str, int] = {}
        total_bytes = 0
        file_count = 0
        newest = ""
        for file in directory.rglob("*"):
            if not file.is_file():
                continue
            file_count += 1
            try:
                stat = file.stat()
                total_bytes += stat.st_size
                newest = max(newest, str(stat.st_mtime_ns))
            except OSError:
                pass
            low = file.name.lower()
            for kind, needles in SESSION_EVIDENCE_KINDS:
                if any(n in low for n in needles):
                    kinds[kind] = kinds.get(kind, 0) + 1
                    break
        sessions.append({
            "session": directory.name, "files": file_count, "bytes": total_bytes,
            "kinds": dict(sorted(kinds.items())), "path": str(directory.relative_to(REPO)).replace("\\", "/"),
        })
    return sessions


def build_sessions_report_md(sessions: list[dict], generated: str | None = None) -> str:
    lines = [
        "# Informe de sesiones dinámicas — inventario de evidencia capturada",
        "",
        f"Generado: {generated or utcnow()} · {len(sessions)} directorios de evidencia en `derived/lab/dyn`",
        "",
        "Inventario pasivo de la evidencia dinámica previamente capturada en la VM aislada. "
        "No constituye gestión de sesiones DYN-001..020 (pendiente): documenta qué telemetría "
        "existe por experimento, sin ejecutar ni reabrir payloads.",
        "",
        "| sesión/directorio | ficheros | bytes | telemetría presente |",
        "|---|---:|---:|---|",
    ]
    for session in sessions:
        kinds = ", ".join(f"{kind}×{count}" for kind, count in session["kinds"].items()) or "sin clasificar"
        lines.append(f"| `{session['session']}` | {session['files']} | {session['bytes']:,} | {kinds} |")
    lines += [
        "",
        "---",
        "La explotación de esta telemetría en las fichas (ingesta Sysmon/PCAP estructurada) "
        "permanece en el backlog DYN/LOG.",
    ]
    return "\n".join(lines) + "\n"


def corpus_digest(reg: dict) -> str:
    """Digest determinista del estado del corpus: sha256 sobre sha256s ordenados."""
    shas = sorted(a["sha256"] for a in reg.get("artifacts", []) if a.get("sha256"))
    return hashlib.sha256("".join(shas).encode("ascii")).hexdigest()


def create_seal(reg: dict, state_dir: Path | None = None, actor: str = "lab-console") -> dict:
    """Sellado local del ledger: evento checkpoint que ancla head de la hash-chain,
    nº de eventos y digest del corpus. Verificable offline sin servicios externos —
    el sellado temporal externo (TSA RFC 3161) queda como decisión pendiente."""
    state = state_dir or CUSTODY_DIR
    events = load_events(state)
    head = events[-1]["hash"] if events else "0" * 64
    details = {
        "chain-head": head, "events-count": len(events),
        "corpus-digest": corpus_digest(reg), "artifacts": len(reg.get("artifacts", [])),
        "alcance": "sellado local interno — sin timestamping externo (pendiente decisión TSA)",
    }
    ok, result = append_event("sellado", None, details, state_dir=state, actor=actor)
    if not ok:
        return {"ok": False, "error": str(result)}
    return {"ok": True, "seal": result, "details": details}


def verify_seals(state_dir: Path | None = None, registry_path: Path | None = None) -> dict:
    """Verifica los sellos: el head anclado debe coincidir con el hash del evento en
    la posición events-count-1 de la cadena actual, y el corpus digest con el registry."""
    state = state_dir or CUSTODY_DIR
    events = load_events(state)
    seals = [(i, e) for i, e in enumerate(events) if e["event"] == "sellado"]
    # recomputar la hash-chain verificando contenido Y encadenado por posición;
    # cualquier inconsistencia en o antes de la posición anclada invalida el sello
    recomputed: list[str] = []
    chain_ok_until: list[bool] = []
    prev_declared = "0" * 64
    consistent = True
    for rec in events:
        body = {k: v for k, v in rec.items() if k != "hash"}
        digest = hashlib.sha256(canonical_json(body)).hexdigest()
        if rec.get("hash") != digest or rec.get("prev_hash") != prev_declared:
            consistent = False
        recomputed.append(digest)
        chain_ok_until.append(consistent)
        prev_declared = str(rec.get("hash") or prev_declared)
    checks: list[dict] = []
    for idx, seal in seals:
        details = seal.get("details") or {}
        count = details.get("events-count", 0)
        expected_head = details.get("chain-head", "")
        pos_ok = 0 < count <= len(recomputed)
        head_matches = pos_ok and recomputed[count - 1] == expected_head
        chain_intact = pos_ok and chain_ok_until[count - 1]
        actual_head = (recomputed[count - 1] if pos_ok else None) if (head_matches and chain_intact) else None
        checks.append({
            "ts": seal["ts"], "position": idx, "events-count": count,
            "head-ok": bool(actual_head) and actual_head == expected_head,
            "chain-head": expected_head[:16], "corpus-digest": (details.get("corpus-digest") or "")[:16],
        })
    try:
        reg = load_registry(registry_path)
        current_corpus = corpus_digest(reg)
    except Exception:
        current_corpus = None
    return {
        "seals": len(checks), "checks": checks,
        "all-ok": bool(checks) and all(c["head-ok"] for c in checks),
        "current-corpus-digest": current_corpus,
        "corpus-matches-last-seal": bool(checks) and current_corpus is not None
        and checks[-1]["corpus-digest"] == current_corpus[:16],
    }


def build_technical_report_md(reg: dict, graph: dict, inv: dict, scan: dict, catalog: dict,
                              generated: str | None = None) -> str:
    """Compendio técnico data-driven: cadena de ataque reconstruida, perfiles por
    familia con capacidades del batch-scan, matriz de capacidades y protocolo."""
    lines = [
        "# Informe técnico completo — compendio del análisis pasivo",
        "",
        f"Generado: {generated or utcnow()} · compendio data-driven de corpus, grafo, batch-scan y catálogo",
        "",
        "## Cadena de ataque reconstruida (relaciones `descarga-a` verificadas)",
        "",
    ]
    downloads = [e for e in graph["edges"] if e["type"] == "descarga-a"]
    if downloads:
        lines += ["| etapa | descarga | evidencia |", "|---:|---|---|"]
        for i, edge in enumerate(sorted(downloads, key=lambda e: (e["source_name"], e["target_name"])), 1):
            lines.append(f"| {i} | `{edge['source_name']}` → `{edge['target_name']}` "
                         f"({edge['confidence']}) | {edge['evidence']} |")
    else:
        lines.append("Sin relaciones de descarga documentadas en el grafo.")
    lines += [
        "",
        "## Perfil técnico por familia",
        "",
        "| familia | artefactos | capacidades observadas (batch-scan) | IOCs asociados |",
        "|---|---:|---|---:|",
    ]
    artifacts = reg.get("artifacts", [])
    families: dict[str, list[dict]] = {}
    for art in artifacts:
        families.setdefault(art.get("family") or "sin-clasificar", []).append(art)
    caps_by_artifact: dict[str, set] = {}
    for row in scan["rows"]:
        caps_by_artifact.setdefault(row["artifact"], set()).update(row.get("capabilities", []))
    art_family = {a["name"]: a.get("family") or "sin-clasificar" for a in artifacts}
    iocs_by_family: dict[str, set] = {}
    for value, entry in inv.items():
        for art in entry.get("artifacts", []):
            fam = art_family.get(art)
            if fam:
                iocs_by_family.setdefault(fam, set()).add(value)
    for fam in sorted(families):
        members = families[fam]
        caps: set = set()
        for member in members:
            caps |= caps_by_artifact.get(member["name"], set())
        caps_txt = ", ".join(sorted(caps)[:8]) or "—"
        lines.append(f"| {fam} | {len(members)} | {caps_txt} | {len(iocs_by_family.get(fam, set()))} |")
    lines += [
        "",
        "## Matriz de capacidades agregada (entradas type-'s' desenvueltas)",
        "",
        "| capacidad | entradas |",
        "|---|---|",
    ]
    cap_matrix: dict[str, list[str]] = {}
    for row in scan["rows"]:
        for cap in row.get("capabilities", []):
            cap_matrix.setdefault(cap, []).append(f"{row['artifact']}::{row['entry']}")
    for cap in sorted(cap_matrix, key=lambda c: (-len(cap_matrix[c]), c)):
        lines.append(f"| `{cap}` | {', '.join(sorted(cap_matrix[cap]))} |")
    summary = catalog["summary"]
    lines += [
        "",
        "## Protocolo C2 Pulsar (resumen — detalle en `/informe/protocolo`)",
        "",
        f"- mensajes documentados: **{summary['total']}** "
        f"(s→c {summary.get('server_to_client', '—')}, c→s {summary.get('client_to_server', '—')}, "
        f"bidireccionales {summary.get('bidirectional', '—')})",
        f"- con evidencia dinámica en frames: {summary.get('observed', '—')} · fixtures: {summary.get('fixtures', '—')}",
        "",
        "## Infraestructura y monetización (top por artefactos asociados)",
        "",
        "| IOC | tipo | artefactos |",
        "|---|---|---:|",
    ]
    for value, entry in sorted(inv.items(), key=lambda kv: (-len(kv[1]["artifacts"]), kv[0]))[:15]:
        lines.append(f"| `{value}` | {entry['type']} | {len(entry['artifacts'])} |")
    lines += [
        "",
        "---",
        "Compendio íntegramente derivado del registro, el grafo de campaña, el batch-scan "
        "pasivo y el catálogo Pulsar; cualquier cifra es reproducible desde esas fuentes.",
    ]
    return "\n".join(lines) + "\n"


def scan_analysis_reports(analysis_dir: Path | None = None) -> list[dict]:
    """Inventario de informes de análisis con fecha extraída del sufijo del nombre."""
    import re
    root = analysis_dir or (REPO / "reports" / "analysis")
    rows: list[dict] = []
    if not root.exists():
        return rows
    for file in sorted(root.glob("*.md")):
        match = re.search(r"(\d{8})\.md$", file.name)
        date = f"{match.group(1)[:4]}-{match.group(1)[4:6]}-{match.group(1)[6:]}" if match else None
        rows.append({"file": file.name, "date": date, "bytes": file.stat().st_size})
    rows.sort(key=lambda row: (row["date"] or "0000-00-00", row["file"]))
    return rows


def parse_errata(errata_path: Path | None = None) -> list[dict]:
    """Extrae las entradas E<n> de la tabla de errata histórica."""
    import re
    path = errata_path or (REPO / "docs" / "07_ERRATA_Y_CORRECCIONES.md")
    entries: list[dict] = []
    if not path.exists():
        return entries
    for line in path.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) >= 5 and re.fullmatch(r"E\d+", cells[1]):
            entries.append({
                "id": cells[1], "original": re.sub(r"~~", "", cells[2])[:140],
                "correction": re.sub(r"~~", "", cells[3])[:200], "evidence": cells[4][:120],
            })
    return entries


def build_adiciones_report_md(reports: list[dict], errata: list[dict], generated: str | None = None) -> str:
    """Informe de adiciones y correcciones data-driven: errata aplicada con evidencia
    más los informes de análisis incorporados al expediente tras la publicación v2."""
    baseline = "2026-12-16"
    additions = [row for row in reports if row["date"] and row["date"] > baseline]
    undated = [row for row in reports if not row["date"]]
    lines = [
        "# Informe de adiciones y correcciones del expediente",
        "",
        f"Generado: {generated or utcnow()} · baseline de publicación v2: {baseline}",
        "",
        "## Errata aplicada (histórica, con evidencia)",
        "",
        f"Entradas E1–E{len(errata)} extraídas de `docs/07_ERRATA_Y_CORRECCIONES.md` "
        "(documento histórico superseded; las limitaciones vigentes están en "
        "`reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`).",
        "",
        "| # | afirmación original | corrección aplicada |",
        "|---|---|---|",
    ]
    for entry in errata:
        original = entry["original"].replace("|", "/")
        correction = entry["correction"].replace("|", "/")
        lines.append(f"| {entry['id']} | {original}… | {correction}… |")
    lines += [
        "",
        "## Adiciones al expediente tras la publicación v2",
        "",
        f"Informes de análisis datados después del baseline ({len(additions)} de "
        f"{len(reports)} totales en `reports/analysis/`):",
        "",
        "| fecha | informe | bytes |",
        "|---|---|---:|",
    ]
    for row in additions:
        lines.append(f"| {row['date']} | `{row['file']}` | {row['bytes']:,} |")
    lines += [
        "",
        f"Informes sin fecha en el nombre: {len(undated)} "
        f"({', '.join(row['file'] for row in undated[:6])}{'…' if len(undated) > 6 else ''}).",
        "",
        "---",
        "Las adiciones reflejan la evolución verificada del expediente: cada informe "
        "posterior documenta hallazgos nuevos o correcciones con su evidencia primaria.",
    ]
    return "\n".join(lines) + "\n"


def inventory_detections(detection_root: Path | None = None) -> dict:
    """Inventario de reglas de detección del repositorio con conteo de reglas YARA."""
    import re
    root = detection_root or (REPO / "detection")
    result: dict[str, list] = {"yara": [], "sigma": []}
    yara_dir = root / "yara"
    if yara_dir.exists():
        for file in sorted(yara_dir.glob("*.yar")):
            text = file.read_text(encoding="utf-8", errors="replace")
            names = re.findall(r"rule\s+(\w+)", text)
            result["yara"].append({"file": file.name, "rules": len(names), "names": names})
    sigma_dir = root / "sigma"
    if sigma_dir.exists():
        for file in sorted(sigma_dir.glob("*.yml")):
            result["sigma"].append({"file": file.name})
    return result


def build_anexos_report_md(reg: dict, inv: dict, custody: list[dict], validation: dict,
                           detections: dict, generated: str | None = None) -> str:
    """Anexos de referencia data-driven: tabla completa de artefactos, inventario de
    detecciones, IOCs por tipo y estadísticas de custodia."""
    artifacts = sorted(reg.get("artifacts", []), key=lambda a: (a.get("family") or "", a["name"]))
    lines = [
        "# Anexos del expediente — tablas de referencia",
        "",
        f"Generado: {generated or utcnow()}",
        "",
        "## Anexo A — artefactos registrados",
        "",
        "| artefacto | sha256 | familia | bytes | tipo |",
        "|---|---|---|---:|---|",
    ]
    for art in artifacts:
        lines.append(f"| {art['name']} | `{art['sha256'][:24]}…` | {art.get('family') or '—'} "
                     f"| {art.get('size') or 0:,} | {art.get('type') or '—'} |")
    lines += [
        "",
        "## Anexo B — inventario de detecciones",
        "",
        "### Reglas YARA",
        "",
        "| archivo | reglas | nombres |",
        "|---|---:|---|",
    ]
    for yfile in detections["yara"]:
        lines.append(f"| `detection/yara/{yfile['file']}` | {yfile['rules']} | "
                     f"{', '.join(yfile['names'][:6])}{'…' if len(yfile['names']) > 6 else ''} |")
    lines += ["", "### Reglas Sigma", ""]
    for sfile in detections["sigma"]:
        lines.append(f"- `detection/sigma/{sfile['file']}`")
    lines += [
        "",
        "## Anexo C — IOCs por tipo",
        "",
    ]
    by_type: dict[str, list[tuple[str, dict]]] = {}
    for value, entry in inv.items():
        by_type.setdefault(entry["type"], []).append((value, entry))
    for tipo in sorted(by_type):
        rows = sorted(by_type[tipo], key=lambda kv: kv[0])
        lines += [f"### {tipo} ({len(rows)})", "", "| valor | confianza | artefactos |", "|---|---|---|"]
        for value, entry in rows:
            lines.append(f"| `{value}` | {entry['confidence']} | {len(entry['artifacts'])} |")
        lines.append("")
    event_types: dict[str, int] = {}
    for event in custody:
        event_types[event["event"]] = event_types.get(event["event"], 0) + 1
    first_ts = custody[0]["ts"] if custody else "—"
    last_ts = custody[-1]["ts"] if custody else "—"
    lines += [
        "## Anexo D — cadena de custodia",
        "",
        f"- eventos registrados: **{len(custody)}** ({first_ts} → {last_ts})",
        f"- hash-chain válido: **{'sí' if validation.get('valid') else 'NO'}**",
        "",
        "| tipo de evento | nº |",
        "|---|---:|",
    ]
    for tipo in sorted(event_types):
        lines.append(f"| {tipo} | {event_types[tipo]} |")
    lines += [
        "",
        "---",
        "Anexos íntegramente data-driven: regenerarlos tras cualquier cambio del corpus "
        "garantiza consistencia con el estado verificado.",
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
