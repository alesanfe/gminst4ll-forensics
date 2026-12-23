#!/usr/bin/env python3
"""vm_sessions.py — ciclo de vida de sesiones dinámicas (DYN-001..020 primer corte).

Formaliza el patrón de las sesiones ad-hoc históricas (f22/f23/f24) en un ciclo
de vida con manifiesto por sesión, máquina de estados, verificación hash del
staging, evidencia recogida con sha256 y auditoría en la cadena de aislamiento.

Estados: created → staged → executed → collected → finalized
           (cualquiera → aborted)

La ejecución de malware NO se automatiza aquí: queda como acción explícita del
analista en sesión de VM aislada; esta capa gestiona staging, verificación,
recolección y cierre con trazabilidad completa.

Uso CLI:
    python scripts/dynamic/vm_sessions.py list
    python scripts/dynamic/vm_sessions.py status
    python scripts/dynamic/vm_sessions.py create <nombre> [--sha256 <sha>]
    python scripts/dynamic/vm_sessions.py stage <session-id>
    python scripts/dynamic/vm_sessions.py collect <session-id> <guest-path> [--recursive]
    python scripts/dynamic/vm_sessions.py finalize <session-id> [--note "…"]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import lab_isolation as isolation  # noqa: E402
import vbox_guest as vg  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SESSIONS_ROOT = REPO / "derived" / "lab" / "dyn" / "sessions"
REGISTRY_PATH = REPO / "derived" / "lab" / "console" / "registry.json"
STATUS_PATH = isolation.LOCAL_STATE / "isolation_status.json"
GUEST_STAGING = r"C:\lab\staging"
BASELINE_SNAPSHOT = "clean-tooled"
GATE_MAX_AGE_S = 900  # el gate debe haberse verificado en los últimos 15 min

STATES = ("created", "staged", "executed", "collected", "finalized", "aborted")
STATE_ORDER = {"created": 0, "staged": 1, "executed": 2, "collected": 3,
               "finalized": 4, "aborted": 9}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def gate_fresh() -> tuple[bool, str]:
    """True si el gate LAB-017 crítico está ok y verificado recientemente."""
    if not STATUS_PATH.exists():
        return False, "sin isolation_status.json — ejecutar verificación de aislamiento"
    try:
        status = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"isolation_status.json ilegible: {exc}"
    gate = status.get("gate", {})
    if not gate.get("ok"):
        return False, "gate LAB-017 no está en ok"
    ts = status.get("generated") or status.get("ts")
    if ts:
        try:
            age = (datetime.now(timezone.utc) - isolation.parse_ts(ts)).total_seconds()
            if age > GATE_MAX_AGE_S:
                return False, f"verificación del gate obsoleta ({int(age)}s > {GATE_MAX_AGE_S}s) — re-verificar"
        except Exception:
            pass
    return True, "gate ok"


def audit(event: str, details: dict) -> None:
    ok, res = isolation.append_audit_event(isolation.LOCAL_STATE, event, details)
    if not ok:
        raise RuntimeError(f"no se pudo auditar {event}: {res}")


def session_dir(session_id: str) -> Path:
    if not re.fullmatch(r"sess-[A-Za-z0-9_.-]+", session_id):
        raise ValueError("session-id inválido")
    return SESSIONS_ROOT / session_id


def load_session(session_id: str) -> dict:
    path = session_dir(session_id) / "session.json"
    if not path.exists():
        raise FileNotFoundError(f"sesión desconocida: {session_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def save_session(session: dict) -> None:
    path = session_dir(session["id"]) / "session.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(session, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def transition(session: dict, new_state: str, action: str, details: dict | None = None) -> None:
    if new_state not in STATES:
        raise ValueError(f"estado desconocido {new_state}")
    cur = STATE_ORDER[session["state"]]
    nxt = STATE_ORDER[new_state]
    if new_state != "aborted" and nxt < cur:
        raise ValueError(f"transición inválida {session['state']} → {new_state}")
    event = {"ts": utcnow(), "action": action, "from": session["state"], "to": new_state}
    if details:
        event["details"] = details
    session.setdefault("events", []).append(event)
    session["state"] = new_state
    save_session(session)


def list_sessions() -> list[dict]:
    out = []
    if SESSIONS_ROOT.exists():
        for d in sorted(SESSIONS_ROOT.iterdir()):
            manifest = d / "session.json"
            if manifest.exists():
                try:
                    out.append(json.loads(manifest.read_text(encoding="utf-8")))
                except Exception:
                    continue
    return sorted(out, key=lambda s: s.get("created", ""), reverse=True)


def find_artifact(sha256: str) -> dict | None:
    if not REGISTRY_PATH.exists():
        return None
    reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    for art in reg.get("artifacts", []):
        if art.get("sha256", "").startswith(sha256):
            return art
    return None


def create_session(name: str, sha256: str | None = None, vm: str = vg.VM) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", name):
        raise ValueError("nombre de sesión inválido (alfanumérico, 1-40)")
    stamp = utcnow().replace(":", "").replace("-", "")
    session_id = f"sess-{stamp}-{name}"
    artifact = find_artifact(sha256) if sha256 else None
    if sha256 and artifact is None:
        raise ValueError(f"sha256 {sha256[:16]}… no está en el registry")
    session = {
        "id": session_id, "name": name, "vm": vm, "created": utcnow(),
        "state": "created", "baseline_snapshot": BASELINE_SNAPSHOT,
        "artifact_sha256": artifact.get("sha256") if artifact else None,
        "artifact_name": artifact.get("name") if artifact else None,
        "events": [{"ts": utcnow(), "action": "create", "to": "created"}],
        "evidence": [],
    }
    save_session(session)
    audit("dyn_session_created", {"session": session_id, "name": name, "vm": vm,
                                  "artifact": artifact.get("name") if artifact else None})
    return session


def stage_artifact(session_id: str) -> dict:
    """Copia el artefacto al guest y verifica sha256 dentro. Requiere gate fresco."""
    session = load_session(session_id)
    sha = session.get("artifact_sha256")
    if not sha:
        raise ValueError("la sesión no tiene artefacto asociado")
    ok, why = gate_fresh()
    if not ok:
        raise PermissionError(f"gate no permite staging: {why}")
    art = find_artifact(sha)
    host_path = None
    if art and not art["path"].startswith("git-blob:"):
        host_path = REPO / art["path"]
    if host_path is None or not host_path.exists():
        raise ValueError(f"artefacto sin path en disco resoluble ({art['path'] if art else '?'}); "
                         "los git-blob requieren extracción previa — pendiente")
    host_sha = sha256_file(host_path)
    guest_dir = f"{GUEST_STAGING}\\{session_id}"
    guest_path = f"{guest_dir}\\{host_path.name}"
    audit("dyn_stage_requested", {"session": session_id, "artifact": art["name"], "sha256": host_sha})
    rc, out = vg.guest_powershell(
        f"New-Item -ItemType Directory -Force -Path '{guest_dir}' | Out-Null; 'dir-ok'", timeout=30)
    if rc != 0:
        raise RuntimeError(f"no se pudo crear dir guest: {out[-200:]}")
    rc, out = vg.copyto(host_path, guest_path, timeout=300)
    if rc != 0:
        raise RuntimeError(f"copyto falló: {out[-200:]}")
    rc, out = vg.guest_powershell(
        f"(Get-FileHash '{guest_path}' -Algorithm SHA256).Hash.ToLower()", timeout=30)
    m = re.search(r"([0-9a-f]{64})", out)
    guest_sha = m.group(1) if m else ""
    verified = guest_sha == host_sha
    session["staging"] = {"guest_path": guest_path, "host_sha256": host_sha,
                          "guest_sha256": guest_sha, "hash_verified": verified, "ts": utcnow()}
    transition(session, "staged", "stage", {"verified": verified})
    audit("dyn_stage_completed", {"session": session_id, "artifact": art["name"],
                                  "hash_verified": verified, "guest_path": guest_path})
    if not verified:
        raise RuntimeError(f"hash mismatch guest={guest_sha[:16]} host={host_sha[:16]} — copia no íntegra")
    return session


def collect_evidence(session_id: str, guest_path: str, recursive: bool = False,
                     label: str | None = None) -> dict:
    """Trae evidencia del guest a la sesión, con sha256 y manifiesto. Requiere gate fresco."""
    session = load_session(session_id)
    ok, why = gate_fresh()
    if not ok:
        raise PermissionError(f"gate no permite recolección: {why}")
    ev_dir = session_dir(session_id) / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    target_name = label or Path(guest_path.replace("\\", "/")).name or "evidence"
    host_target = ev_dir / target_name
    audit("dyn_collect_requested", {"session": session_id, "guest_path": guest_path})
    rc, out = vg.copyfrom(guest_path, host_target, timeout=300, recursive=recursive)
    if rc != 0:
        raise RuntimeError(f"copyfrom falló: {out[-200:]}")
    entry = {"guest_path": guest_path, "host_path": str(host_target.relative_to(REPO)).replace("\\", "/"),
             "ts": utcnow(), "recursive": recursive}
    if host_target.is_file():
        entry["sha256"] = sha256_file(host_target)
        entry["bytes"] = host_target.stat().st_size
    elif host_target.is_dir():
        files = sorted(p for p in host_target.rglob("*") if p.is_file())
        entry["files"] = len(files)
        entry["bytes"] = sum(p.stat().st_size for p in files)
    session.setdefault("evidence", []).append(entry)
    if STATE_ORDER[session["state"]] < STATE_ORDER["collected"]:
        transition(session, "collected", "collect", {"guest_path": guest_path})
    else:
        save_session(session)
    audit("dyn_collect_completed", {"session": session_id, "guest_path": guest_path,
                                    "sha256": entry.get("sha256"), "bytes": entry.get("bytes")})
    return session


def finalize_session(session_id: str, note: str = "") -> dict:
    session = load_session(session_id)
    transition(session, "finalized", "finalize", {"note": note} if note else None)
    audit("dyn_session_finalized", {"session": session_id, "note": note,
                                    "evidence_items": len(session.get("evidence", []))})
    return session


def restore_baseline(vm: str = vg.VM, snapshot: str = BASELINE_SNAPSHOT,
                     poweroff_timeout: int = 60) -> dict:
    """Restaura la VM al snapshot baseline (procedimiento documentado en LAB-005).

    Secuencia: poweroff (si corriendo) → snapshot restore → arranque. Registra el
    procedimiento completo en la cadena de auditoría. No espera al arranque del
    guest — la disponibilidad del canal se comprueba con channel_status."""
    audit("dyn_restore_requested", {"vm": vm, "snapshot": snapshot})
    steps = []
    rc, out = vg.run_vbox(["controlvm", vm, "poweroff"], timeout=poweroff_timeout)
    steps.append({"step": "poweroff", "rc": rc})
    import time as _time
    _time.sleep(3)
    rc, out = vg.run_vbox(["snapshot", vm, "restore", snapshot], timeout=300)
    steps.append({"step": "restore", "rc": rc, "tail": out[-120:]})
    if rc != 0:
        audit("dyn_restore_completed", {"vm": vm, "snapshot": snapshot, "ok": False, "steps": steps})
        raise RuntimeError(f"snapshot restore falló: {out[-150:]}")
    rc, out = vg.run_vbox(["startvm", vm], timeout=120)
    steps.append({"step": "startvm", "rc": rc})
    ok = all(st["rc"] == 0 for st in steps)
    audit("dyn_restore_completed", {"vm": vm, "snapshot": snapshot, "ok": ok, "steps": steps})
    return {"ok": ok, "steps": steps}


def channel_status(vm: str = vg.VM) -> dict:
    """Estado del canal y la VM sin efectos laterales relevantes (probe benigno echo)."""
    rc, out = vg.run_vbox(["showvminfo", vm, "--machinereadable"], timeout=30)
    info = isolation.parse_machine_readable(out) if rc == 0 else {}
    result = {"vm": vm, "state": info.get("VMState", "desconocido"),
              "additions": info.get("GuestAdditionsVersion", "?"),
              "nic1": info.get("nic1", "?"), "memory": info.get("memory", "?")}
    if result["state"] == "running":
        prc, pout, up = vg.probe(timeout=20, vm=vm)
        result["channel_up"] = up
        result["probe_tail"] = pout[-120:] if not up else ""
    else:
        result["channel_up"] = False
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("list")
    sub.add_parser("status")
    rb = sub.add_parser("restore")
    rb.add_argument("--yes", action="store_true", help="confirmar restauracion (destruye estado actual)")
    c = sub.add_parser("create")
    c.add_argument("name")
    c.add_argument("--sha256")
    st = sub.add_parser("stage")
    st.add_argument("session")
    co = sub.add_parser("collect")
    co.add_argument("session")
    co.add_argument("guest_path")
    co.add_argument("--recursive", action="store_true")
    co.add_argument("--label")
    fi = sub.add_parser("finalize")
    fi.add_argument("session")
    fi.add_argument("--note", default="")
    args = parser.parse_args()
    if args.mode == "list":
        for s in list_sessions():
            print(f"{s['id']}  {s['state']:<10} {s.get('artifact_name') or '-'}  ev={len(s.get('evidence', []))}")
        return 0
    if args.mode == "status":
        print(json.dumps(channel_status(), indent=2))
        return 0
    if args.mode == "restore":
        if not args.yes:
            print("requiere --yes: la restauracion destruye el estado actual de la VM")
            return 2
        print(json.dumps(restore_baseline(), indent=2, default=str))
        return 0
    if args.mode == "create":
        s = create_session(args.name, args.sha256)
        print("creada:", s["id"])
        return 0
    if args.mode == "stage":
        s = stage_artifact(args.session)
        print("staged:", s["staging"]["guest_path"], "verificado:", s["staging"]["hash_verified"])
        return 0
    if args.mode == "collect":
        s = collect_evidence(args.session, args.guest_path, args.recursive, args.label)
        print("evidencia:", len(s["evidence"]), "items; estado:", s["state"])
        return 0
    if args.mode == "finalize":
        finalize_session(args.session, args.note)
        print("finalizada:", args.session)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
