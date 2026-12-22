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
