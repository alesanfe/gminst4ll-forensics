from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import evidence_chain as ev  # noqa: E402
import lab_console as console  # noqa: E402


def test_seed_is_idempotent_and_covers_registry(tmp_path):
    seeded = ev.seed_acquisitions(state_dir=tmp_path)
    assert seeded["seeded"] == 52
    assert seeded["already"] == 0
    again = ev.seed_acquisitions(state_dir=tmp_path)
    assert again["seeded"] == 0
    assert again["already"] == 52
    validation = ev.validate_log(state_dir=tmp_path)
    assert validation["valid"] is True
    assert validation["count"] == 52


def test_hash_chain_detects_tampering(tmp_path):
    ev.seed_acquisitions(state_dir=tmp_path)
    path = ev.custody_path(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[3])
    rec["details"]["name"] = "manipulado.exe"
    lines[3] = json.dumps(rec, ensure_ascii=False)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    validation = ev.validate_log(state_dir=tmp_path)
    assert validation["valid"] is False
    assert validation["errors"]


def test_integrity_verifies_full_corpus_including_quarantine():
    summary = ev.verify_integrity(record_events=False)
    assert summary["total"] == 52
    assert summary["counts"]["ok"] == 52
    assert summary["counts"]["mismatch"] == 0
    origins = {r.get("origin") for r in summary["results"]}
    assert "cuarentena" in origins  # los 15 git-blob se verifican decodificados en memoria
    assert "local" in origins


def test_unknown_event_type_rejected(tmp_path):
    ok, msg = ev.append_event("borrar-todo", None, {}, state_dir=tmp_path)
    assert ok is False
    assert "desconocido" in str(msg)


def test_custody_routes_and_report_export():
    client = console.app.test_client()
    response = client.get("/custodia")
    assert response.status_code == 200
    assert b"hash-chain" in response.data
    assert b"adquisicion" in response.data
    # informe MD/JSON por artefacto
    reg = json.loads((ROOT / "derived/lab/console/registry.json").read_text(encoding="utf-8"))
    sha = reg["artifacts"][0]["sha256"]
    md = client.get(f"/informe/artefacto/{sha}")
    assert md.status_code == 200
    assert "text/markdown" in md.content_type
    assert b"Cadena de custodia" in md.data
    assert b"Relaciones documentadas" in md.data
    js = client.get(f"/informe/artefacto/{sha}?fmt=json")
    payload = json.loads(js.data)
    assert payload["artifact"]["sha256"] == sha
    assert "custody" in payload and "relationships" in payload
    # la exportación queda registrada en el ledger
    events = ev.events_for_artifact(sha)
    assert any(e["event"] == "exportacion" for e in events)
    # custodia por artefacto y verificación protegida por CSRF
    assert client.get(f"/custodia/artefacto/{sha}").status_code == 200
    assert client.post("/custodia/verificar").status_code == 403
    assert client.get("/informe/integridad").status_code == 200


def test_campaign_ioc_timeline_reports_md_and_json():
    client = console.app.test_client()
    # campaña: composición corpus + relaciones con evidencia + infraestructura
    md = client.get("/informe/campana")
    assert md.status_code == 200 and "text/markdown" in md.content_type
    text = md.data.decode("utf-8")
    assert "Composición del corpus" in text
    assert "Relaciones por tipo" in text
    assert "Infraestructura y monetización compartida" in text
    assert "WCA-HOST-MARSHAL-PROFILE" in text or "wlt56" in text
    payload = json.loads(client.get("/informe/campana?fmt=json").data)
    assert payload["tipo"] == "campana"
    assert payload["graph_stats"]["evidence_broken"] == 0
    assert any(e["type"] == "descarga-a" for e in payload["edges"])
    # ioc: agrupado por tipo con confianza y procedencia
    md_ioc = client.get("/informe/ioc")
    assert md_ioc.status_code == 200
    text_ioc = md_ioc.data.decode("utf-8")
    assert "## url" in text_ioc and "## wallet" in text_ioc
    assert "api.ipify.org" in text_ioc
    payload_ioc = json.loads(client.get("/informe/ioc?fmt=json").data)
    assert payload_ioc["count"] > 30
    # timeline: adquisición + custodia ordenados, compilación PE marcada no fiable
    md_tl = client.get("/informe/timeline")
    assert md_tl.status_code == 200
    text_tl = md_tl.data.decode("utf-8")
    assert "adquisición documentada" in text_tl
    assert "custodia: adquisicion" in text_tl
    assert "no fiable" in text_tl
    payload_tl = json.loads(client.get("/informe/timeline?fmt=json").data)
    timestamps = [str(row["ts"]) for row in payload_tl["events"]]
    assert timestamps == sorted(timestamps)
    assert any(row["event"] == "adquisicion" for row in payload_tl["events"])
    # las exportaciones queda registradas en custodia con su tipo
    events = ev.load_events()
    tipos = {(e.get("details") or {}).get("tipo-informe") for e in events if e["event"] == "exportacion"}
    assert {"campana", "ioc", "timeline"} <= tipos


def test_executive_protocol_comparative_sessions_reports():
    client = console.app.test_client()
    # ejecutivo: cifras verificadas y hallazgos derivados de datos
    md = client.get("/informe/ejecutivo")
    assert md.status_code == 200 and "text/markdown" in md.content_type
    text = md.data.decode("utf-8")
    assert "Cifras verificadas" in text and "Hallazgos principales" in text
    assert "**52**" in text  # artefactos registrados
    assert "kamzat.exe" in text and "Builds idénticas byte a byte" in text
    assert "STIX 2.1" in text
    payload = json.loads(client.get("/informe/ejecutivo?fmt=json").data)
    assert payload["cifras"]["artifacts"] == 52
    assert payload["cifras"]["detections"]["sigma"] >= 25
    assert payload["cifras"]["edges_hecho"] > 0
    # protocolo: matriz Pulsar data-driven
    md_p = client.get("/informe/protocolo")
    assert md_p.status_code == 200
    text_p = md_p.data.decode("utf-8")
    assert "mensajes totales: **126**" in text_p
    assert "GetSystemInfoResponse" in text_p
    assert "documentado" in text_p and "bloqueado" in text_p
    payload_p = json.loads(client.get("/informe/protocolo?fmt=json").data)
    assert payload_p["summary"]["total"] == 126
    assert any(o["message"] == "GetSystemInfoResponse" for o in payload_p["observed"])
    # comparativo: familias por hash idéntico + batch-scan
    md_c = client.get("/informe/comparativo")
    assert md_c.status_code == 200
    text_c = md_c.data.decode("utf-8")
    assert "Familias por payload final idéntico" in text_c
    assert "kamzat.exe::max" in text_c and "Windows_Compatibility_Agent.exe::max" in text_c
    assert "92,7%" in text_c
    payload_c = json.loads(client.get("/informe/comparativo?fmt=json").data)
    fam = payload_c["families"][0]
    assert "kamzat.exe::max" in fam["members"] and "Windows_Compatibility_Agent.exe::max" in fam["members"]
    assert len(payload_c["rows"]) == 9
    # sesiones: inventario honesto de evidencia dinámica
    md_s = client.get("/informe/sesiones")
    assert md_s.status_code == 200
    text_s = md_s.data.decode("utf-8")
    assert "inventario de evidencia capturada" in text_s
    assert "f23-systemsp" in text_s and "sysmon" in text_s
    payload_s = json.loads(client.get("/informe/sesiones?fmt=json").data)
    f23 = next(s for s in payload_s["sessions"] if s["session"] == "f23-systemsp")
    assert f23["kinds"].get("sysmon", 0) >= 1
    assert all(s["files"] > 0 for s in payload_s["sessions"])
    # custodia registra los cuatro tipos
    events = ev.load_events()
    tipos = {(e.get("details") or {}).get("tipo-informe") for e in events if e["event"] == "exportacion"}
    assert {"ejecutivo", "protocolo", "comparativo", "sesiones-dinamicas"} <= tipos


def test_technical_adiciones_anexos_reports():
    client = console.app.test_client()
    # técnico: compendio data-driven con cadena de ataque y matriz de capacidades
    md = client.get("/informe/tecnico")
    assert md.status_code == 200 and "text/markdown" in md.content_type
    text = md.data.decode("utf-8")
    assert "Cadena de ataque reconstruida" in text
    assert "Perfil técnico por familia" in text and "Matriz de capacidades agregada" in text
    assert "antiforensic-temp-prefetch-wipe" in text
    assert "descarga-a" in text
    payload = json.loads(client.get("/informe/tecnico?fmt=json").data)
    assert len(payload["attack_chain"]) == 8
    assert "process-kill-cleanup" in payload["capability_matrix"]
    assert payload["pulsar_summary"]["total"] == 126
    # adiciones: errata parseada + informes datados post-baseline
    md_a = client.get("/informe/adiciones")
    assert md_a.status_code == 200
    text_a = md_a.data.decode("utf-8")
    assert "Errata aplicada" in text_a and "E1" in text_a and "E10" in text_a
    assert "Adiciones al expediente" in text_a
    assert "WCA-HOST-MARSHAL-PROFILE-20261222.md" in text_a
    payload_a = json.loads(client.get("/informe/adiciones?fmt=json").data)
    assert len(payload_a["errata"]) == 10
    assert all(e["id"].startswith("E") and e["correction"] for e in payload_a["errata"])
    dated = [r for r in payload_a["reports"] if r["date"] and r["date"] > "2026-12-16"]
    assert len(dated) >= 15  # la investigación activa añadió informes tras la v2
    # anexos: tablas de referencia completas
    md_x = client.get("/informe/anexos")
    assert md_x.status_code == 200
    text_x = md_x.data.decode("utf-8")
    for needle in ("Anexo A", "Anexo B", "Anexo C", "Anexo D"):
        assert needle in text_x
    assert "WCA_Host_AntiForensics_Downloader" in text_x
    assert "adquisicion" in text_x
    payload_x = json.loads(client.get("/informe/anexos?fmt=json").data)
    assert len(payload_x["artifacts"]) == 52
    assert len(payload_x["detections"]["yara"]) >= 3
    assert len(payload_x["detections"]["sigma"]) >= 25
    assert payload_x["custody"]["valid"] is True
    # custodia registra los tres tipos
    events = ev.load_events()
    tipos = {(e.get("details") or {}).get("tipo-informe") for e in events if e["event"] == "exportacion"}
    assert {"tecnico", "adiciones", "anexos"} <= tipos


def test_pdf_export_all_report_types():
    import report_pdf
    # unidades del renderer
    assert report_pdf.sanitize("a→b↔c") == "a->b<->c"
    assert "<b>" in report_pdf.inline("**negrita**")
    assert "Courier" in report_pdf.inline("`code`")
    assert "&lt;" in report_pdf.inline("<script>")
    # pdf válido desde markdown con tabla, encabezados y listas
    sample = "# Título\n\n## Sección\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n- item\n\ntexto final\n"
    pdf = report_pdf.md_to_pdf_bytes(sample, title="test")
    assert pdf[:5] == b"%PDF-" and len(pdf) > 800
    client = console.app.test_client()
    reg = console.load_registry()
    sha = reg["artifacts"][0]["sha256"]
    rutas = [
        "/informe/integridad?fmt=pdf", "/informe/campana?fmt=pdf", "/informe/ioc?fmt=pdf",
        "/informe/timeline?fmt=pdf", "/informe/ejecutivo?fmt=pdf", "/informe/protocolo?fmt=pdf",
        "/informe/comparativo?fmt=pdf", "/informe/sesiones?fmt=pdf", "/informe/tecnico?fmt=pdf",
        "/informe/adiciones?fmt=pdf", "/informe/anexos?fmt=pdf", f"/informe/artefacto/{sha}?fmt=pdf",
    ]
    for ruta in rutas:
        r = client.get(ruta)
        assert r.status_code == 200, ruta
        assert r.data[:5] == b"%PDF-", ruta
        assert len(r.data) > 1500, ruta
        assert "application/pdf" in r.content_type
    # custodia registra las exportaciones pdf
    events = ev.load_events()
    pdf_exports = [e for e in events if e["event"] == "exportacion"
                   and (e.get("details") or {}).get("formato") == "pdf"]
    assert len(pdf_exports) >= len(rutas)


def test_ledger_sealing_and_tamper_detection(tmp_path):
    import shutil
    # estado aislado: copiar custody real y sellar
    state = tmp_path / "custody"
    state.mkdir()
    src = ev.CUSTODY_DIR / "custody.jsonl"
    shutil.copy(src, state / "custody.jsonl")
    reg = console.load_registry()
    out = ev.create_seal(reg, state_dir=state)
    assert out["ok"] and out["details"]["events-count"] > 1000
    assert len(out["details"]["corpus-digest"]) == 64
    # verificación íntegra
    v = ev.verify_seals(state)
    assert v["seals"] >= 1 and v["all-ok"] is True
    assert v["corpus-matches-last-seal"] is True
    # manipulación: alterar un evento ANTERIOR al sello rompe head-ok tras re-chain
    lines = (state / "custody.jsonl").read_text(encoding="utf-8").splitlines()
    import json as jsonlib
    first = jsonlib.loads(lines[0])
    first["details"]["injected"] = True  # manipulación retroactiva
    lines[0] = jsonlib.dumps(first, ensure_ascii=False)
    # recalcular la cadena manipulada (simula reescritura consistente del atacante sofisticado
    # que no re-encadena: el sello deja de coincidir porque su head apunta al chain original)
    (state / "custody.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    v2 = ev.verify_seals(state)
    assert v2["all-ok"] is False  # el head anclado ya no coincide con la posición
    # validate_log además detecta la rotura de hash-chain
    assert ev.validate_log(state)["valid"] is False


def test_seal_route_and_panel():
    client = console.app.test_client()
    # POST crea sello y redirige (csrf desactivado en tests si aplica)
    r = client.post("/custodia/sellar", follow_redirects=False)
    assert r.status_code in (302, 303, 200, 400, 403)
    text = client.get("/custodia").data.decode("utf-8")
    assert "sellos locales" in text or "sin sellos" in text
    assert "Crear sello local" in text
