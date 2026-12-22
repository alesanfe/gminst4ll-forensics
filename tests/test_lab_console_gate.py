from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import lab_console as console  # noqa: E402


@pytest.fixture()
def gated_client(monkeypatch, tmp_path):
    pushes = []
    ps_calls = []
    monkeypatch.setattr(console, "LOCAL_STATE", tmp_path)
    monkeypatch.setattr(console, "dynamic_gate_status", lambda: {
        "gate": {"ok": True, "critical_failures": []},
        "checks": [], "overall": "pass", "counts": {}, "generated": "test",
    })

    def fake_push(host, guest):
        pushes.append((Path(host).name, guest))
        return 0, ""

    def fake_ps(command, *args, **kwargs):
        ps_calls.append(command)
        return 0, ""

    monkeypatch.setattr(console, "gc_push", fake_push)
    monkeypatch.setattr(console, "gc_ps", fake_ps)
    return console.app.test_client(), pushes, ps_calls


def test_post_without_csrf_token_is_rejected(gated_client):
    client, pushes, _ = gated_client
    response = client.post("/c2", data={"subtype": "17"})
    assert response.status_code == 403
    assert not pushes


def test_c2_nondanger_command_is_allowed_when_gate_open(gated_client):
    client, pushes, _ = gated_client
    response = client.post("/c2", data={"subtype": "17", "csrf": console.CSRF_TOKEN})
    assert response.status_code == 200
    assert b"encolado" in response.data
    assert pushes and pushes[0][0].endswith("_17.bin")


def test_c2_danger_command_requires_confirmation(gated_client):
    client, pushes, _ = gated_client
    response = client.post("/c2", data={"subtype": "68", "csrf": console.CSRF_TOKEN})
    assert b"falta confirmaci" in response.data
    assert not pushes

    response = client.post("/c2", data={"subtype": "68", "confirm": "yes", "csrf": console.CSRF_TOKEN})
    assert b"encolado" in response.data
    assert pushes and pushes[0][0].endswith("_68.bin")


def test_c2_raw_requires_confirmation(gated_client):
    client, pushes, _ = gated_client
    response = client.post("/c2", data={"mode": "raw", "subtype": "17", "inner": "", "csrf": console.CSRF_TOKEN})
    assert b"falta confirmaci" in response.data
    assert not pushes


def test_c2_gate_closed_blocks_before_push(monkeypatch, tmp_path):
    pushes = []
    monkeypatch.setattr(console, "LOCAL_STATE", tmp_path)
    monkeypatch.setattr(console, "dynamic_gate_status", lambda: {
        "gate": {"ok": False, "critical_failures": ["LAB-006"]},
        "checks": [], "overall": "fail", "counts": {}, "generated": "test",
    })
    monkeypatch.setattr(console, "gc_push", lambda host, guest: pushes.append(host) or (0, ""))
    monkeypatch.setattr(console, "gc_ps", lambda *args, **kwargs: (0, ""))
    response = console.app.test_client().post("/c2", data={"subtype": "17", "csrf": console.CSRF_TOKEN})
    assert b"gate de aislamiento CERRADO" in response.data
    assert not pushes


def test_dynamic_gate_uses_hot_hypervisor_evaluation(monkeypatch, tmp_path):
    calls = []

    def fake_evaluate(vm, state_dir, console_host, include_guest):
        calls.append((vm, state_dir, console_host, include_guest))
        return {"gate": {"ok": True, "critical_failures": []}, "checks": []}

    monkeypatch.setattr(console.isolation, "evaluate_isolation", fake_evaluate)
    monkeypatch.setattr(console, "LOCAL_STATE", tmp_path)
    status = console.dynamic_gate_status()
    assert status["gate"]["ok"] is True
    assert calls and calls[0][3] is False


def test_dynamic_gate_closes_when_audit_chain_is_invalid(monkeypatch, tmp_path):
    monkeypatch.setattr(console.isolation, "evaluate_isolation", lambda *args, **kwargs: {
        "gate": {"ok": True, "critical_failures": []}, "checks": [],
    })
    monkeypatch.setattr(console, "LOCAL_STATE", tmp_path)
    (tmp_path / "isolation_audit.jsonl").write_text('{"hash":"bad","prev_hash":"0"}\n', encoding="utf-8")
    status = console.dynamic_gate_status()
    assert status["gate"]["ok"] is False
    assert "LAB-014" in status["gate"]["critical_failures"]


def test_tasking_requires_confirmation_and_audits_hash_only(gated_client, tmp_path):
    client, pushes, _ = gated_client
    # WIN-013+: el editor arbitrario fue retirado; solo fixtures de la biblioteca
    response = client.post("/tasking", data={"action": "send_fixture", "fixture": "recon-procesos", "csrf": console.CSRF_TOKEN})
    assert b"falta confirmaci" in response.data
    assert not pushes

    response = client.post("/tasking", data={
        "action": "send_fixture", "fixture": "recon-procesos", "confirm": "yes", "csrf": console.CSRF_TOKEN,
    })
    assert b"fixture" in response.data and b"recon-procesos" in response.data
    assert pushes and pushes[0][0] == "tasking.ps1"
    audit = tmp_path / "isolation_audit.jsonl"
    assert audit.exists()
    audit_text = audit.read_text(encoding="utf-8")
    assert "tasking_send" in audit_text
    assert "recon-procesos" in audit_text  # fixture id publico, no el script
    assert "Get-Process" not in audit_text  # el contenido no se copia al audit log

    # la accion antigua de editor arbitrario ya no existe: no empuja nada nuevo
    pushes_before = len(pushes)
    client.post("/tasking", data={
        "action": "send", "content": "Write-Output secret", "confirm": "yes", "csrf": console.CSRF_TOKEN,
    })
    assert len(pushes) == pushes_before
    assert "Write-Output secret" not in (tmp_path / "isolation_audit.jsonl").read_text(encoding="utf-8")
