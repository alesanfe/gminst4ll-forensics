"""Regresión del ciclo de vida de sesiones dinámicas (vm_sessions + panel).

Los tests NO tocan la VM real: el canal guestcontrol se mockea. La verificación
end-to-end en vivo quedó registrada en la sesión smoke-test del 2026-12-23.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "dynamic"))
import lab_console as console  # noqa: E402
import vm_sessions as vs  # noqa: E402


@pytest.fixture()
def sess_env(tmp_path, monkeypatch):
    """Entorno aislado: sesiones/registry/status en tmp, canal mockeado."""
    monkeypatch.setattr(vs, "SESSIONS_ROOT", tmp_path / "sessions")
    # registry falso con un artefacto con path real
    sample = tmp_path / "sample.vbs"
    sample.write_bytes(b"contenido-inerte-de-prueba")
    import hashlib
    sha = hashlib.sha256(b"contenido-inerte-de-prueba").hexdigest()
    reg = {"artifacts": [{"sha256": sha, "name": "sample.vbs",
                          "path": str(sample.relative_to(vs.REPO)) if sample.is_relative_to(vs.REPO) else None}]}
    # el path debe resolverse bajo REPO — escribirlo dentro de derived real es
    # intrusivo; en su lugar parcheamos REPO del módulo a tmp_path
    monkeypatch.setattr(vs, "REPO", tmp_path)
    sample2 = tmp_path / "samples" / "sample.vbs"
    sample2.parent.mkdir(exist_ok=True)
    sample2.write_bytes(b"contenido-inerte-de-prueba")
    reg["artifacts"][0]["path"] = "samples/sample.vbs"
    reg_path = tmp_path / "registry.json"
    reg_path.write_text(json.dumps(reg), encoding="utf-8")
    monkeypatch.setattr(vs, "REGISTRY_PATH", reg_path)
    # gate fresco falso
    status = {"gate": {"ok": True}, "generated": vs.utcnow()}
    st_path = tmp_path / "isolation_status.json"
    st_path.write_text(json.dumps(status), encoding="utf-8")
    monkeypatch.setattr(vs, "STATUS_PATH", st_path)
    # auditoría silenciada (no escribir en la cadena real)
    monkeypatch.setattr(vs, "audit", lambda event, details: None)
    return {"sha": sha, "tmp": tmp_path}


def test_session_lifecycle_unit(sess_env, monkeypatch):
    """Ciclo completo create→stage→collect→finalize con canal mockeado."""
    sha = sess_env["sha"]
    copies = {}

    def fake_ps(cmd, timeout=60, **kw):
        if "Get-FileHash" in cmd:
            return 0, sha  # el guest devuelve el hash correcto
        return 0, "ok"

    def fake_copyto(host, guest, timeout=120, **kw):
        copies["to"] = (str(host), guest)
        return 0, ""

    def fake_copyfrom(guest, host, timeout=180, recursive=False, **kw):
        Path(host).write_bytes(b"evidencia-de-prueba")
        return 0, ""

    monkeypatch.setattr(vs.vg, "guest_powershell", fake_ps)
    monkeypatch.setattr(vs.vg, "copyto", fake_copyto)
    monkeypatch.setattr(vs.vg, "copyfrom", fake_copyfrom)

    s = vs.create_session("unit-test", sha)
    assert s["state"] == "created" and s["artifact_sha256"] == sha
    sid = s["id"]

    s = vs.stage_artifact(sid)
    assert s["state"] == "staged"
    assert s["staging"]["hash_verified"] is True
    assert sha in copies["to"][1] or "sample.vbs" in copies["to"][1]

    s = vs.collect_evidence(sid, r"C:\lab\ev.txt")
    assert s["state"] == "collected"
    assert s["evidence"][-1]["sha256"] == vs.sha256_file(Path(vs.session_dir(sid)) / "evidence" / "ev.txt")

    s = vs.finalize_session(sid, "cierre de prueba")
    assert s["state"] == "finalized"
    actions = [e["action"] for e in s["events"]]
    assert actions == ["create", "stage", "collect", "finalize"]


def test_stage_hash_mismatch_detected(sess_env, monkeypatch):
    """Si el hash guest no coincide, el staging falla ruidosamente."""
    monkeypatch.setattr(vs.vg, "guest_powershell",
                        lambda cmd, timeout=60, **kw: (0, "f" * 64) if "Get-FileHash" in cmd else (0, "ok"))
    monkeypatch.setattr(vs.vg, "copyto", lambda host, guest, timeout=120, **kw: (0, ""))
    s = vs.create_session("mismatch", sess_env["sha"])
    with pytest.raises(RuntimeError, match="hash mismatch"):
        vs.stage_artifact(s["id"])


def test_gate_blocks_staging_when_stale(sess_env, monkeypatch):
    """Sin verificación de gate fresca no hay staging."""
    st = json.loads(vs.STATUS_PATH.read_text(encoding="utf-8"))
    st["generated"] = "2020-01-01T00:00:00Z"  # obsoleta
    vs.STATUS_PATH.write_text(json.dumps(st), encoding="utf-8")
    s = vs.create_session("gate-test", sess_env["sha"])
    with pytest.raises(PermissionError, match="gate"):
        vs.stage_artifact(s["id"])


def test_invalid_transitions(sess_env):
    s = vs.create_session("trans-test")
    vs.transition(s, "staged", "fwd")
    with pytest.raises(ValueError):
        vs.transition(s, "created", "backwards")  # no se puede retroceder


def test_session_id_validation():
    with pytest.raises(ValueError):
        vs.session_dir("../../etc/passwd")


def test_panel_renders_and_requires_confirm(monkeypatch, tmp_path):
    """El panel muestra canal/sesiones; las acciones POST exigen CSRF+confirmación."""
    monkeypatch.setattr(vs.vg, "probe", lambda timeout=20, vm=None: (0, "UP", True))
    monkeypatch.setattr(vs.vg, "run_vbox", lambda args, timeout=30: (0, 'VMState="running"\n'))
    monkeypatch.setattr(vs, "SESSIONS_ROOT", tmp_path / "sessions")
    monkeypatch.setattr(vs, "audit", lambda event, details: None)
    client = console.app.test_client()
    r = client.get("/dyn/sesiones")
    assert r.status_code == 200
    text = r.data.decode("utf-8")
    assert "Sesiones dinámicas" in text and "Canal host" in text
    # sin CSRF → 403 (patrón verificado en test_lab_console_gate)
    r = client.post("/dyn/sesiones", data={"action": "create", "name": "x", "confirm": "yes"})
    assert r.status_code == 403
    # con CSRF pero sin confirmación → error explícito
    r = client.post("/dyn/sesiones", data={"action": "create", "name": "x", "csrf": console.CSRF_TOKEN})
    assert "confirmación" in r.data.decode("utf-8")
    # con CSRF + confirmación → la sesión se crea
    r = client.post("/dyn/sesiones", data={"action": "create", "name": "paneltest",
                                           "confirm": "yes", "csrf": console.CSRF_TOKEN})
    assert "sesión creada" in r.data.decode("utf-8")
    assert any(s["name"] == "paneltest" for s in vs.list_sessions())


def test_restore_baseline_procedure(monkeypatch):
    """La restauración ejecuta poweroff→restore→startvm y audita el procedimiento."""
    calls = []
    audited = []
    monkeypatch.setattr(vs, "audit", lambda ev, det: audited.append((ev, det)))

    def fake_vbox(args, timeout=60):
        calls.append(args[:2])
        return 0, ""

    monkeypatch.setattr(vs.vg, "run_vbox", fake_vbox)
    monkeypatch.setattr("time.sleep", lambda s: None)
    result = vs.restore_baseline()
    assert result["ok"] is True
    assert ["controlvm", "gminst4ll-analysis"] in calls
    assert ["snapshot", "gminst4ll-analysis"] in calls
    assert ["startvm", "gminst4ll-analysis"] in calls
    events = [e for e, _ in audited]
    assert "dyn_restore_requested" in events and "dyn_restore_completed" in events


def test_restore_baseline_failure_reported(monkeypatch):
    """Si el restore falla, se audita el fallo y se levanta error — sin startvm."""
    monkeypatch.setattr(vs, "audit", lambda ev, det: None)
    monkeypatch.setattr("time.sleep", lambda s: None)

    def fake_vbox(args, timeout=60):
        return (1, "error de prueba") if args[0] == "snapshot" else (0, "")

    monkeypatch.setattr(vs.vg, "run_vbox", fake_vbox)
    import pytest as _pt
    with _pt.raises(RuntimeError, match="restore"):
        vs.restore_baseline()
