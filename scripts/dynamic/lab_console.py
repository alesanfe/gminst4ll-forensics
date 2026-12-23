#!/usr/bin/env python3
"""lab_console.py — consola web del laboratorio aislado GMinst4ll.

Panel de control para la VM `gminst4ll-analysis` (totalmente aislada, NICs en
"none"): permite enviar tasking al RAT WinDate32 y comandos protobuf al cliente
Pulsar conectado al emulador C2, todo orquestado via VBoxManage guestcontrol.

Uso:
    python scripts/dynamic/lab_console.py [--port 8777] [--vm gminst4ll-analysis]

Abrir http://127.0.0.1:8777

Piezas que orquesta:
  - tasking WinDate32: empuja C:\\infra\\data\\tasking.ps1 y rearma tasking_done.flag
  - cola C2 Pulsar: empuja frames .bin a C:\\infra\\data\\c2_queue\\ (el
    infra-server los manda al cliente conectado al siguiente socket-timeout)
  - evidencia: pull de C:\\infra\\logs\\c2_frames + cola de logs al host
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import html
import io
import json
import re
import secrets
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote

import campaign_graph as camgraph
import evidence_chain as evidence
import ioc_inventory as iocinv
import lab_isolation as isolation
import lab_workspace as workspace
import old_workspace as oldws
import dyn_telemetry as dyntel
import vm_sessions as vmsess
import pulsar_catalog as pulsar
import static_analysis as stan
import windate_analysis as windate

REPO = Path(__file__).resolve().parents[2]
MATRIX_CSV = REPO / "detection" / "protocols" / "pulsar_protobuf_matrix.csv"
LOCAL_STATE = REPO / "derived" / "lab" / "console"
FRAMES_DIR = LOCAL_STATE / "c2_frames"
HITS_LOG = LOCAL_STATE / "infra_hits.log"
DEPLOY_LOG = LOCAL_STATE / "tasking-deploy.log"
POSTS_DIR = LOCAL_STATE / "posts"

VBOX = isolation.VBOX
GUEST_USER, GUEST_PASS = isolation.GUEST_USER, isolation.GUEST_PASS
VM = "gminst4ll-analysis"
CONSOLE_HOST = "127.0.0.1"
ISOLATION_LOCK = threading.Lock()
GUEST_DATA = r"C:\infra\data"
GUEST_LOGS = r"C:\infra\logs"
GUEST_QUEUE = GUEST_DATA + r"\c2_queue"
PS_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD_EXE = r"C:\Windows\System32\cmd.exe"

DANGER = {43, 44, 62, 68, 69, 70, 71, 72, 73, 74, 76, 90, 92, 99, 102,
          106, 107, 115, 116, 117, 118, 126}
SKIP_TYPES = ("StartupItem", "List<", "RegValueData", "RegSeekerMatch",
              "TcpConnection", "ProcessAction", "ShutdownAction", "FileType",
              "RegistryValueKind", "UserStatus", "MouseAction", "Resolution",
              "RemoteDesktopStatus", "RemoteWebcamStatus", "Enum")


# ---------------------------------------------------------------- utilidades
def vbox(args: list[str], timeout: int = 90) -> tuple[int, str]:
    try:
        p = subprocess.run([VBOX] + args, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"
    except Exception as e:  # noqa: BLE001
        return -2, str(e)


def gc_run(exe: str, args: list[str], timeout: int = 90,
           guest_timeout_ms: int = 60000) -> tuple[int, str]:
    base = ["guestcontrol", VM, "run", "--username", GUEST_USER,
            "--password", GUEST_PASS, "--wait-stdout", "--timeout", str(guest_timeout_ms),
            "--exe", exe, "--"] + args
    return vbox(base, timeout)


def gc_ps(command: str, timeout: int = 90, guest_timeout_ms: int = 60000) -> tuple[int, str]:
    enc = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    return gc_run(PS_EXE, ["-NoProfile", "-ExecutionPolicy", "Bypass",
                           "-EncodedCommand", enc], timeout, guest_timeout_ms)


def gc_push(host: Path, guest: str) -> tuple[int, str]:
    return vbox(["guestcontrol", VM, "copyto", "--username", GUEST_USER,
                 "--password", GUEST_PASS, str(host), guest], 300)


def gc_pull(guest: str, host: Path) -> tuple[int, str]:
    host.parent.mkdir(parents=True, exist_ok=True)
    return vbox(["guestcontrol", VM, "copyto", "--username", GUEST_USER,
                 "--password", GUEST_PASS, guest, str(host)], 300)


def probe() -> bool:
    rc, out = gc_run(CMD_EXE, ["/c", "echo", "UP"], 12, 10000)
    return rc == 0 and "UP" in out


def vm_state() -> str:
    rc, out = vbox(["showvminfo", VM, "--machinereadable"], 20)
    m = re.search(r'VMState="([^"]+)"', out)
    return m.group(1) if m else f"unknown rc={rc}"


# ------------------------------------------------------------ aislamiento LAB
def cached_isolation(max_age: int | None = 300) -> dict | None:
    path = LOCAL_STATE / isolation.LATEST_STATUS
    if not path.exists():
        return None
    try:
        if max_age is not None and time.time() - path.stat().st_mtime > max_age:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def get_isolation_status(max_age: int = 300, force: bool = False,
                         trigger: str = "console", allow_stale: bool = False) -> dict:
    effective_age = None if allow_stale else max_age
    if not force:
        cached = cached_isolation(effective_age)
        if cached is not None:
            return cached
    with ISOLATION_LOCK:
        if not force:
            cached = cached_isolation(effective_age)
            if cached is not None:
                return cached
        return isolation.verify_isolation(VM, LOCAL_STATE, CONSOLE_HOST, True, trigger)


def dynamic_gate_status() -> dict:
    """Evalúa el gate crítico en caliente; no usa caché para evitar dinámicos tras un cambio de red."""
    try:
        with ISOLATION_LOCK:
            status = isolation.evaluate_isolation(VM, LOCAL_STATE, CONSOLE_HOST, include_guest=False)
        audit_state = isolation.validate_audit_log(LOCAL_STATE / isolation.AUDIT_LOG)
        if audit_state["exists"] and not audit_state["valid"] and "LAB-014" not in status["gate"]["critical_failures"]:
            status["gate"]["ok"] = False
            status["gate"]["critical_failures"].append("LAB-014")
            for check in status.get("checks", []):
                if check["id"] == "LAB-017":
                    check["status"] = "fail"
                    check["evidence"] += "; audit hash-chain inválido (LAB-014)"
                    break
        return status
    except Exception as exc:  # noqa: BLE001
        return {
            "generated": "error",
            "overall": "fail",
            "checks": [],
            "counts": {},
            "gate": {"ok": False, "critical_failures": ["gate-error"],
                     "critical_total": 0, "critical_passed": 0},
            "errors": [f"no se pudo verificar aislamiento: {exc}"],
        }


def audit_dynamic(event: str, details: dict) -> tuple[bool, dict | str]:
    payload = {"vm": VM, **details}
    return isolation.append_audit_event(LOCAL_STATE, event, payload)


def gate_failure_msg(status: dict) -> str:
    failures = status.get("gate", {}).get("critical_failures", [])
    detail = ", ".join(failures) or "verificación no disponible"
    return (f"<p class='err'>gate de aislamiento CERRADO ({html.escape(detail)}). "
            "La acción dinámica no se ha ejecutado. Revisa <a href='/laboratorio'>laboratorio</a>.</p>")


def status_text(status: str) -> str:
    return {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "manual": "MANUAL"}.get(status, status.upper())


def isolation_age_text(status: dict) -> str:
    try:
        age = max(0, int(time.time() - isolation.parse_ts(status.get("generated", "")).timestamp()))
    except (ValueError, TypeError, AttributeError):
        return "edad desconocida"
    if age < 60:
        return f"hace {age}s"
    if age < 3600:
        return f"hace {age // 60}min"
    return f"hace {age // 3600}h{(age % 3600) // 60:02d}min"


def isolation_summary_block(status: dict | None = None) -> str:
    try:
        status = status or get_isolation_status(max_age=300, allow_stale=True)
    except Exception as exc:  # noqa: BLE001
        return f"<section><h2>Aislamiento LAB-001..018</h2><p class='err'>no se pudo evaluar: {html.escape(str(exc))}</p></section>"
    gate = status.get("gate", {})
    gate_ok = bool(gate.get("ok"))
    counts = status.get("counts", {})
    failures = gate.get("critical_failures", [])
    fail_txt = ", ".join(failures) if failures else "ninguno"
    critical_rows = []
    for check in status.get("checks", []):
        if check.get("blocking"):
            critical_rows.append(
                f"<tr><td>{html.escape(check['id'])}</td><td class='st-{html.escape(check['status'])}'><b>{status_text(check['status'])}</b></td>"
                f"<td class='fld'>{html.escape(check.get('evidence', ''))}</td></tr>")
    issues = [c for c in status.get("checks", []) if c["status"] in {"warn", "fail", "manual"}]
    issue_txt = "; ".join(f"{c['id']} {status_text(c['status'])}" for c in issues) or "sin desviaciones"
    return f"""<section><h2>Aislamiento pre-detonación LAB-001..018</h2>
<p>estado global <b class='st-{html.escape(status.get('overall', 'warn'))}'>{status_text(status.get('overall', 'warn'))}</b> ·
gate dinámico <b class='{'ok' if gate_ok else 'err'}'>{'ABIERTO' if gate_ok else 'CERRADO'}</b> ·
críticos {gate.get('critical_passed', 0)}/{gate.get('critical_total', 0)} ·
PASS {counts.get('pass', 0)} · WARN {counts.get('warn', 0)} · MANUAL {counts.get('manual', 0)} · FAIL {counts.get('fail', 0)}</p>
<table><tr><th>crítico</th><th>estado</th><th>evidencia</th></tr>{''.join(critical_rows)}</table>
<p style='color:#8b949e'>desviaciones/verificaciones manuales: {html.escape(issue_txt)}</p>
<p style='color:#8b949e'>última verificación {html.escape(status.get('generated', '?'))} ({html.escape(isolation_age_text(status))}) · fallos críticos: {html.escape(fail_txt)} ·
<a href='/laboratorio'>matriz completa y evidencias</a></p></section>"""


def audit_tail_block(limit: int = 8) -> str:
    path = LOCAL_STATE / isolation.AUDIT_LOG
    if not path.exists():
        return "<p class='warn'>audit log aún no inicializado</p>"
    rows = []
    try:
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError as exc:
        return f"<p class='err'>no se pudo leer audit log: {html.escape(str(exc))}</p>"
    for line in reversed(lines[-limit:]):
        try:
            rec = json.loads(line)
            details = json.dumps(rec.get("details", {}), ensure_ascii=False)
            rows.append(f"<tr><td>{html.escape(rec.get('ts', ''))}</td><td>{html.escape(rec.get('event', ''))}</td>"
                        f"<td class='fld'>{html.escape(details)}</td><td><small>{html.escape(str(rec.get('hash', ''))[:16])}…</small></td></tr>")
        except json.JSONDecodeError:
            rows.append("<tr><td colspan=4 class='err'>línea JSON inválida</td></tr>")
    return ("<table><tr><th>ts</th><th>evento</th><th>detalles</th><th>hash</th></tr>" +
            "".join(rows) + "</table>")


def isolation_page(status: dict, msg: str = "") -> str:
    rows = []
    for check in status.get("checks", []):
        remediation = check.get("remediation", "")
        rows.append(
            f"<tr><td><b>{html.escape(check['id'])}</b></td>"
            f"<td>{html.escape(check['title'])}<br><small style='color:#8b949e'>{'automático' if check.get('automated') else 'manual/operativo'}"
            f"{' · crítico' if check.get('blocking') else ''}</small></td>"
            f"<td class='st-{html.escape(check['status'])}'><b>{status_text(check['status'])}</b></td>"
            f"<td class='fld'>{html.escape(check.get('evidence', ''))}</td>"
            f"<td class='fld'>{html.escape(remediation)}</td></tr>")
    facts = status.get("facts", {})
    media = facts.get("auxiliary_media", [])
    media_txt = "; ".join(f"{m['controller']}-{m['port']}-{m['device']}:{m['path']}" for m in media) or "sin medios auxiliares"
    nics = ", ".join(f"nic{k}={v}" for k, v in sorted(facts.get("nics", {}).items(), key=lambda kv: int(kv[0])))
    errors = "".join(f"<li>{html.escape(e)}</li>" for e in status.get("errors", []))
    err_block = f"<h3>Errores de recolección</h3><ul>{errors}</ul>" if errors else ""
    raw_json = html.escape(json.dumps(status, indent=1, ensure_ascii=False))
    body = f"""<section><h2>Laboratorio — aislamiento LAB-001..018</h2>{msg}
<p>VM <b>{html.escape(status.get('vm', '?'))}</b> · estado <b>{html.escape(facts.get('vm_state', '?'))}</b> ·
verificación <b>{html.escape(status.get('generated', '?'))}</b> ({html.escape(isolation_age_text(status))}) · gate <b class='{'ok' if status.get('gate', {}).get('ok') else 'err'}'>{'ABIERTO' if status.get('gate', {}).get('ok') else 'CERRADO'}</b></p>
<form method=post action='/laboratorio/verificar' style='margin-bottom:12px'>{csrf_input()}<button>Reverificar ahora</button></form>
<table><tr><th>ID</th><th>control</th><th>estado</th><th>evidencia observada</th><th>acción/remediación</th></tr>{''.join(rows)}</table></section>
<section><h2>Hechos relevantes</h2>
<table>
<tr><td>NICs</td><td>{html.escape(nics)}</td></tr>
<tr><td>Guest Net/Count</td><td>{html.escape(str(facts.get('guest_net_count', 'sin-dato')))}</td></tr>
<tr><td>Snapshots</td><td>{html.escape(', '.join(facts.get('snapshots', [])) or 'sin datos')}</td></tr>
<tr><td>Medios auxiliares</td><td class='fld'>{html.escape(media_txt)}</td></tr>
</table>{err_block}</section>
<section><h2>Modo emergencia</h2>
<p style='color:#8b949e'>Pausa/reanuda la VM desde el hipervisor. No apaga ni descarta estado; cada acción queda en auditoría.</p>
<div style='display:flex;gap:24px;flex-wrap:wrap'>
<form method=post action='/laboratorio/emergencia'>{csrf_input()}<input type=hidden name=action value=pause>
<label>escribe PAUSAR para confirmar</label><input name=confirm autocomplete=off><button class=danger>Pausar VM</button></form>
<form method=post action='/laboratorio/emergencia'>{csrf_input()}<input type=hidden name=action value=resume>
<label>escribe REANUDAR para confirmar</label><input name=confirm autocomplete=off><button>Reanudar VM</button></form>
</div></section>
<section><h2>Auditoría hash-chain reciente</h2>{audit_tail_block()}</section>
<section><h2>Estado JSON</h2><details><summary>ver estado completo</summary><pre>{raw_json}</pre></details></section>"""
    return body


# ------------------------------------------------------------- protobuf utils
def wvarint(v: int) -> bytes:
    out = bytearray()
    v &= (1 << 64) - 1
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def rvarint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
    raise ValueError("truncated varint")


def wrap_subtype(subtype: int, inner: bytes) -> bytes:
    key = wvarint((subtype << 3) | 2)
    return key + wvarint(len(inner)) + inner


def parse_field_spec(spec: str) -> list[tuple[int, str, str]]:
    """'1:string Url; 2:bool Hidden' -> [(1,'string','Url'),(2,'bool','Hidden')]"""
    out = []
    for part in spec.split(";"):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"(\d+):\s*(\S+)\s+(\w+)", part)
        if m:
            out.append((int(m.group(1)), m.group(2), m.group(3)))
    return out


def encode_field(num: int, ftype: str, raw: str):
    """Codifica un ProtoMember a partir de texto de formulario. None => no emitir."""
    raw = raw.strip()
    if raw == "":
        return b""
    t = ftype.lower()
    if t == "string":
        val = raw.encode("utf-8")
        return wvarint((num << 3) | 2) + wvarint(len(val)) + val
    if t in ("int", "uint", "long", "ushort", "byte", "int?") or t.startswith("enum"):
        return wvarint((num << 3) | 0) + wvarint(int(raw, 0))
    if t == "bool":
        return wvarint((num << 3) | 0) + wvarint(1 if raw.lower() in ("1", "true", "si", "yes") else 0)
    if t == "byte[]":
        try:
            val = base64.b64decode(raw, validate=True)
        except Exception:
            val = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", raw))
        return wvarint((num << 3) | 2) + wvarint(len(val)) + val
    raise ValueError(f"tipo no soportado: {ftype}")


def decode_fields(msg: bytes, limit: int = 40) -> list[str]:
    """Decodificador generico de ProtoMembers para visualizacion."""
    out, pos, n = [], 0, 0
    while pos < len(msg) and n < limit:
        try:
            key, pos = rvarint(msg, pos)
        except ValueError:
            break
        field, wire = key >> 3, key & 7
        if wire == 0:
            try:
                val, pos = rvarint(msg, pos)
                out.append(f"{field}:varint={val}")
            except ValueError:
                break
        elif wire == 2:
            try:
                ln, pos = rvarint(msg, pos)
            except ValueError:
                break
            val = msg[pos:pos + ln]
            pos += ln
            try:
                text = val.decode("utf-8")
                if text.isprintable() and len(text) <= 300:
                    out.append(f"{field}:str={text!r}")
                else:
                    raise UnicodeDecodeError("x", b"", 0, 1, "")
            except Exception:
                out.append(f"{field}:len={ln} hex={val[:24].hex()}{'…' if ln > 24 else ''}")
        elif wire == 5:
            out.append(f"{field}:f32={msg[pos:pos+4].hex()}")
            pos += 4
        elif wire == 1:
            out.append(f"{field}:f64={msg[pos:pos+8].hex()}")
            pos += 8
        else:
            break
        n += 1
    return out


# ------------------------------------------------------------------- matriz
def load_matrix() -> dict[int, dict]:
    rows: dict[int, dict] = {}
    with open(MATRIX_CSV, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            r["subtype"] = int(r["subtype"])
            rows[r["subtype"]] = r
    return rows


MATRIX = load_matrix()


def supported_commands() -> list[dict]:
    """Comandos server->client serializables con tipos simples (+ vacios)."""
    cmds = []
    for s, r in sorted(MATRIX.items()):
        if r["direction"] not in {"server_to_client", "bidirectional_data_transfer"}:
            continue
        fields = parse_field_spec(r["fields"])
        ok = True
        for _num, ftype, _name in fields:
            if any(t in ftype for t in SKIP_TYPES):
                ok = False
                break
        cmds.append({"subtype": s, "name": r["message"], "fields": fields,
                     "danger": s in DANGER, "encodable": ok})
    return cmds


# -------------------------------------------------------------- frame decode
def decode_frame(data: bytes) -> dict:
    try:
        key, pos = rvarint(data, 0)
        subtype = key >> 3
        ln, pos = rvarint(data, pos)
        inner = data[pos:pos + ln]
        meta = MATRIX.get(subtype, {})
        return {"subtype": subtype,
                "name": meta.get("message", "?"),
                "direction": meta.get("direction", "?"),
                "fields": decode_fields(inner)}
    except Exception as e:  # noqa: BLE001
        return {"subtype": -1, "name": f"DECODE-ERR {e}", "direction": "",
                "fields": []}


# ------------------------------------------------------------------- flask
from flask import Flask, request, redirect, abort, url_for  # noqa: E402

app = Flask(__name__)
CSRF_TOKEN = secrets.token_urlsafe(32)


@app.before_request
def csrf_protect():
    if request.method == "POST" and request.form.get("csrf") != CSRF_TOKEN:
        abort(403)


def csrf_input() -> str:
    return f"<input type=hidden name=csrf value='{html.escape(CSRF_TOKEN)}'>"


def status_block() -> str:
    state = vm_state()
    if state != "running":
        return f"<p class='warn'>VM estado: <b>{html.escape(state)}</b> — reanúdala con <code>VBoxManage startvm {VM} --type savedstate</code> (o GUI)</p>"
    iso_status = cached_isolation(None)
    facts = iso_status.get("facts", {}) if iso_status else {}
    probe_info = facts.get("guest_probe", {})
    if probe_info.get("attempted"):
        if not probe_info.get("ok"):
            tail = probe_info.get("output", "")[-240:]
            return ("<p class='warn'>VM running pero guestcontrol no responde en la verificación reciente "
                    f"(¿arranque en curso o sesión atascada?)</p><pre>{html.escape(tail)}</pre>")
        service = facts.get("guest_service_output", "")
        if service:
            procs, lsn = service, ""
            if "LISTENERS" in service:
                procs, lsn = service.split("LISTENERS", 1)
                procs = procs.replace("PROCESOS", "", 1)
            return (f"<p class='ok'>guestcontrol OK (datos de verificación {html.escape(iso_status.get('generated', '?'))})</p>"
                    f"<h3>Procesos clave</h3><pre>{html.escape(procs.strip())}</pre>"
                    f"<h3>Listeners infra</h3><pre>{html.escape(lsn.strip() or '(sin listeners observados)')}</pre>")
        return "<p class='ok'>guestcontrol OK</p><p class='warn'>sin inventario de procesos/listeners en la verificación reciente</p>"
    ok = probe()
    if not ok:
        return "<p class='warn'>VM running pero guestcontrol no responde (¿arranque en curso?)</p>"
    rc, procs = gc_ps("Get-Process powershell,pulsar_appy,gminst-infra-server -EA SilentlyContinue | Select-Object Id,ProcessName | Format-Table -AutoSize", 25, 10000)
    rc2, lsn = gc_ps("netstat -an | Select-String ':(80|443|4444|53) ' | Select-String LISTEN", 25, 10000)
    return (f"<p class='ok'>guestcontrol OK</p><h3>Procesos clave</h3><pre>{html.escape(procs)}</pre>"
            f"<h3>Listeners infra</h3><pre>{html.escape(lsn)}</pre>")


def frames_block() -> str:
    """Pull incremental de frames del guest y decodifica."""
    LOCAL_STATE.mkdir(parents=True, exist_ok=True)
    rc, listing = gc_ps(f"Get-ChildItem '{GUEST_LOGS}\\c2_frames' -File -EA SilentlyContinue | Select-Object -ExpandProperty Name")
    if rc != 0:
        return f"<p class='warn'>no se pudo listar frames (rc={rc})</p><pre>{html.escape(listing[-300:])}</pre>"
    guest_files = sorted(set(re.findall(r"[\w.\-]+\.bin", listing)))
    new = []
    FRAMES_DIR.mkdir(exist_ok=True)
    have = {p.name for p in FRAMES_DIR.glob("*.bin")}
    for name in guest_files:
        if name not in have:
            pulled = FRAMES_DIR / name
            rc2, _ = gc_pull(f"{GUEST_LOGS}\\c2_frames\\{name}", pulled)
            if rc2 == 0:
                new.append(name)
    rows = []
    for path in sorted(FRAMES_DIR.glob("*.bin"))[-40:]:
        d = decode_frame(path.read_bytes())
        cls = "tx" if d["direction"] in {"server_to_client", "bidirectional_data_transfer"} else "rx"
        rows.append(f"<tr class='{cls}'><td>{path.name[-30:]}</td><td>{d['subtype']}</td>"
                    f"<td>{html.escape(d['name'])}</td><td class='fld'>{html.escape('; '.join(d['fields']))}</td></tr>")
    note = f"<p>{len(new)} frames nuevos · {len(list(FRAMES_DIR.glob('*.bin')))} en caché local</p>"
    return note + ("<table><tr><th>frame</th><th>sub</th><th>mensaje</th><th>campos</th></tr>"
                   + "".join(reversed(rows)) + "</table>")


def queue_block() -> str:
    """Lista la cola enviada (ficheros .sent recientes)."""
    rc, out = gc_ps(f"Get-ChildItem '{GUEST_QUEUE}' -File -EA SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 12 -ExpandProperty Name", 12, 10000)
    return f"<h3>Cola C2 reciente</h3><pre>{html.escape(out or '(vacía)')}</pre>"


def logs_block() -> str:
    hits = gc_pull(f"{GUEST_LOGS}\\infra_hits.log", HITS_LOG)
    deploy = gc_pull(f"{GUEST_LOGS}\\tasking-deploy.log", DEPLOY_LOG)
    parts = []
    if hits[0] == 0 and HITS_LOG.exists():
        tail = "\n".join(HITS_LOG.read_text(errors="replace").splitlines()[-25:])
        parts.append(f"<h3>infra_hits.log (tail)</h3><pre>{html.escape(tail)}</pre>")
    if deploy[0] == 0 and DEPLOY_LOG.exists():
        parts.append(f"<h3>tasking-deploy.log</h3><pre>{html.escape(DEPLOY_LOG.read_text(errors='replace')[-2000:])}</pre>")
    return "".join(parts) or "<p class='warn'>sin logs accesibles</p>"


PAGE = """<!doctype html><meta charset=utf-8><title>lab console</title>
<style>
body{font:13px/1.45 ui-monospace,Consolas,monospace;background:#0d1117;color:#c9d1d9;margin:0}
nav{background:#161b22;padding:8px 16px;display:flex;gap:14px;position:sticky;top:0}
nav a{color:#58a6ff;text-decoration:none} main{padding:16px;max-width:1400px}
.ok{color:#3fb950}.warn{color:#d29922}.err{color:#f85149}
.st-pass{color:#3fb950}.st-warn{color:#d29922}.st-fail{color:#f85149}.st-manual{color:#bc8cff}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #30363d;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#161b22}tr.tx td{background:#0f1a12}tr.rx td{background:#0d1420}
input,select,textarea{background:#0d1117;color:#c9d1d9;border:1px solid #30363d;padding:6px;font:inherit;width:100%}
textarea{height:220px}button{background:#238636;color:#fff;border:0;padding:8px 18px;font:inherit;cursor:pointer}
button.danger{background:#9e2a2b}label{display:block;margin:8px 0 2px;color:#8b949e;font-size:12px}
.fld{max-width:560px;word-break:break-all}.danger-note{color:#f85149;font-size:12px}
section{border:1px solid #30363d;border-radius:6px;padding:14px;margin:14px 0}
h2{margin:0 0 10px;font-size:15px;color:#58a6ff}h3{font-size:13px;color:#8b949e}
pre{background:#010409;padding:10px;overflow:auto;border-radius:4px}
.tabs{display:flex;gap:4px;flex-wrap:wrap;margin-top:12px}
.tab{border:1px solid #30363d;border-bottom:0;padding:7px 10px;border-radius:5px 5px 0 0;color:#8b949e;text-decoration:none;background:#0d1117}
.tab.active{color:#c9d1d9;background:#161b22;border-color:#58a6ff}
.tab.st-pass{border-top-color:#3fb950}.tab.st-warn{border-top-color:#d29922}.tab.st-fail{border-top-color:#f85149}
.chip{display:inline-block;border:1px solid #30363d;border-radius:10px;padding:2px 7px;margin:2px;font-size:11px}
.evidence-card{border:1px solid #30363d;border-radius:6px;padding:10px;margin:10px 0;background:#010409}
.evidence-card h3{margin-top:0}.evidence-card ul{margin-bottom:0;padding-left:20px}
.empty{border:1px dashed #30363d;border-radius:6px;padding:14px;color:#8b949e;background:#010409}
.report-view span{display:block;white-space:pre-wrap}
.matrix{display:grid;grid-template-columns:repeat(auto-fill,minmax(58px,1fr));gap:4px}
.matrix-cell{display:block;border:1px solid #30363d;border-radius:4px;padding:5px 3px;text-align:center;text-decoration:none;color:#c9d1d9;background:#010409;font-size:12px}
.matrix-cell small{display:block;font-size:9px;color:#8b949e;min-height:10px}
.matrix-cell.st-pass{border-color:#3fb950}.matrix-cell.st-warn{border-color:#d29922}.matrix-cell.st-fail{border-color:#f85149}.matrix-cell.st-manual{border-color:#bc8cff}
</style>
<nav><b>lab console</b>
<a href=/>estado</a><a href=/laboratorio>laboratorio</a><a href=/artefactos>artefactos</a><a href=/grafo>grafo</a><a href=/custodia>custodia</a><a href=/ioc>iocs</a><a href=/windate>windate32</a><a href=/pulsar>pulsar catálogo</a><a href=/pulsar/frames>pulsar frames</a><a href=/old>old/pyinstaller</a><a href=/tasking>tasking fixtures</a><a href=/c2>c2 legacy</a><a href=/frames>frames</a><a href=/logs>logs</a><a href=/buscar>buscar</a><a href=/cmp>comparar</a><a href=/infra>infra</a><a href=/cmp/multi>multi</a><a href=/dyn/sysmon>sysmon</a><a href=/dyn/capturas>capturas</a><a href=/dyn/logs>telemetría</a><a href=/dyn/correlacion>req/resp</a><a href=/dyn/sesiones>sesiones-vm</a></nav>
<main>__BODY__</main>"""


def page(body: str) -> str:
    return PAGE.replace("__BODY__", body)


@app.route("/")
def index():
    return page(isolation_summary_block() + "<section><h2>Estado del laboratorio</h2>" + status_block() + "</section>")


@app.route("/laboratorio")
def laboratorio():
    status = get_isolation_status(max_age=300, allow_stale=True)
    return page(isolation_page(status))


@app.route("/laboratorio/verificar", methods=["POST"])
def laboratorio_verificar():
    get_isolation_status(force=True, trigger="manual-ui")
    return redirect("/laboratorio")


@app.route("/laboratorio/emergencia", methods=["POST"])
def laboratorio_emergencia():
    action = request.form.get("action", "")
    expected = {"pause": "PAUSAR", "resume": "REANUDAR"}.get(action)
    if expected is None:
        msg = "<p class='err'>acción de emergencia no soportada</p>"
    elif request.form.get("confirm", "").strip().upper() != expected:
        msg = f"<p class='err'>confirmación incorrecta: escribe {expected}</p>"
    else:
        ok, audit = audit_dynamic("emergency_action_requested", {"action": action})
        if not ok:
            msg = f"<p class='err'>acción bloqueada: no se pudo auditar ({html.escape(str(audit))})</p>"
        else:
            rc, out = vbox(["controlvm", VM, action], 30)
            audit_dynamic("emergency_action_completed", {"action": action, "rc": rc,
                                                          "output_tail": out[-300:]})
            cls = "ok" if rc == 0 else "err"
            msg = f"<p class='{cls}'>controlvm {action} rc={rc}</p><pre>{html.escape(out[-500:])}</pre>"
    status = cached_isolation(None) or get_isolation_status(force=True, trigger="emergency")
    return page(isolation_page(status, msg))


def render_script_analysis(analysis: dict) -> str:
    sev_class = {"informativo": "st-pass", "medio": "st-manual", "alto": "st-warn", "crítico": "st-fail"}
    rows = []
    for flag in analysis["flags"]:
        evidence = "<br>".join(f"L{m['line']}: <code>{html.escape(m['text'])}</code>" for m in flag["evidence"])
        rows.append(f"<tr><td class='{sev_class.get(flag['severity'], '')}'><b>{html.escape(flag['severity'])}</b></td>"
                    f"<td>{html.escape(flag['name'])}</td><td>{html.escape(flag['note'])}</td>"
                    f"<td>{flag['count']}</td><td class='fld'>{evidence}</td></tr>")
    if not rows:
        return "<div class='empty'>sin flags: el clasificador no detectó capacidades conocidas</div>"
    return ("<table><tr><th>severidad</th><th>flag</th><th>descripción</th><th>n</th><th>evidencia</th></tr>"
            + "".join(rows) + "</table>")


@app.route("/tasking", methods=["GET", "POST"])
def tasking():
    """Panel de tasking controlado: solo fixtures de observación pre-aprobados.

    WIN-013+: el editor arbitrario de PowerShell fue sustituido. El envío queda
    limitado a la biblioteca de fixtures read-only, con gate+CSRF+confirmación+auditoría.
    """
    msg = ""
    if request.method == "POST":
        action = request.form.get("action")
        gate = dynamic_gate_status()
        if not gate.get("gate", {}).get("ok"):
            msg = gate_failure_msg(gate)
        elif action == "send_fixture":
            fid = request.form.get("fixture", "")
            content = windate.fixture_script(fid)
            if content is None:
                msg = "<p class='err'>fixture desconocido — solo se admiten fixtures de la biblioteca</p>"
            elif isolation.INTERACTIVE_CONFIRMATIONS and request.form.get("confirm") != "yes":
                msg = "<p class='err'>acción no ejecutada: falta confirmación explícita</p>"
            else:
                digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                details = {"action": "tasking_send", "fixture": fid, "bytes": len(content.encode("utf-8")),
                           "sha256": digest, "gate_checked_at": gate.get("generated"),
                           "gate_critical_passed": gate.get("gate", {}).get("critical_passed")}
                ok, audit = audit_dynamic("dynamic_action_requested", details)
                if not ok:
                    msg = f"<p class='err'>acción bloqueada: no se pudo auditar ({html.escape(str(audit))})</p>"
                else:
                    tmp = LOCAL_STATE / "tasking.ps1"
                    LOCAL_STATE.mkdir(parents=True, exist_ok=True)
                    tmp.write_text(content, encoding="utf-8")
                    rc, out = gc_push(tmp, GUEST_DATA + r"\tasking.ps1")
                    rc2, out2 = gc_ps(f"Remove-Item '{GUEST_DATA}\\tasking_done.flag' -Force -EA SilentlyContinue; 'flag-reset'")
                    audit_dynamic("dynamic_action_completed", {**details, "rc": rc, "flag_rc": rc2})
                    msg = (f"<p class='{'ok' if rc == 0 else 'err'}'>fixture <b>{html.escape(fid)}</b> → guest rc={rc}; "
                           f"rearmado flag rc={rc2}. Resultado esperado en C:\\infra\\logs\\winrecon-*.log tras el próximo poll.</p>")
        elif action == "clear":
            details = {"action": "tasking_clear", "gate_checked_at": gate.get("generated"),
                       "gate_critical_passed": gate.get("gate", {}).get("critical_passed")}
            ok, audit = audit_dynamic("dynamic_action_requested", details)
            if not ok:
                msg = f"<p class='err'>acción bloqueada: no se pudo auditar ({html.escape(str(audit))})</p>"
            else:
                rc, _ = gc_ps(f"Remove-Item '{GUEST_DATA}\\tasking.ps1','{GUEST_DATA}\\tasking_done.flag' -Force -EA SilentlyContinue; 'cleared'")
                audit_dynamic("dynamic_action_completed", {**details, "rc": rc})
                msg = f"<p class='ok'>tasking limpiado rc={rc}</p>"
    cur = ""
    rc, cur_out = gc_ps(f"Get-Content '{GUEST_DATA}\\tasking.ps1' -Raw -EA SilentlyContinue", 12, 10000)
    if rc == 0 and cur_out.strip():
        cur = cur_out
    cur_block = "<div class='empty'>no hay tasking.ps1 activo en el guest</div>"
    if cur:
        analysis = windate.classify_script(cur)
        cur_block = (f"<p>sha256 <code>{analysis['sha256'][:16]}…</code> · {analysis['lines']} líneas · "
                     f"peor flag: <b>{html.escape(analysis['worst'])}</b></p>"
                     f"<pre>{html.escape(cur[:3000])}</pre>" + render_script_analysis(analysis))
    fixture_rows = []
    for fid in windate.fixture_ids():
        fixture = windate.FIXTURES[fid]
        analysis = windate.classify_script(fixture["script"])
        flags_txt = ", ".join(flag["name"] for flag in analysis["flags"]) or "—"
        fixture_rows.append(
            f"<tr><td><input type=radio name=fixture value='{fid}'></td><td><b>{fid}</b><br>"
            f"<small style='color:#8b949e'>{html.escape(fixture['title'])}</small></td>"
            f"<td class='fld'>{html.escape(fixture['note'])}</td><td class='fld'>{html.escape(flags_txt)}</td>"
            f"<td><a href='/windate/script/fixture-{fid}'>visor</a></td></tr>")
    history = windate.tasking_history()
    hist_rows = "".join(
        f"<tr><td>{html.escape(str(row['ts']))}</td><td>{'clear' if row.get('clear') else 'send'}</td>"
        f"<td class='fld'>{html.escape((row.get('sha256') or '—')[:16])}</td><td>{row.get('bytes')}</td>"
        f"<td>{html.escape(str(row.get('rc')))}</td><td>{html.escape(row.get('hash', ''))}</td></tr>"
        for row in history[:30])
    hist_table = ("<table><tr><th>ts</th><th>acción</th><th>sha256</th><th>bytes</th><th>rc</th><th>audit</th></tr>"
                  + hist_rows + "</table>") if history else "<div class='empty'>sin envíos auditados todavía — el historial se construye desde isolation_audit.jsonl (hash-chain)</div>"
    body = f"""<section><h2>Tasking → WinDate32 — modo controlado por fixtures</h2>{msg}
<p class='warn'><b>WIN-013+:</b> el editor arbitrario de PowerShell fue retirado. La consola ya no canaliza
código libre al implante: solo fixtures de observación de solo lectura, pre-clasificados y auditados por hash.
El análisis completo está en <a href='/windate'>/windate</a>.</p>
<h3>Tasking activo en el guest</h3>{cur_block}</section>
<section><h2>Biblioteca de fixtures de observación</h2>
<form method=post>{csrf_input()}<input type=hidden name=action value=send_fixture>
<table><tr><th></th><th>fixture</th><th>efecto esperado</th><th>flags del clasificador</th><th></th></tr>{''.join(fixture_rows)}</table>
<label style='color:#d29922'><input type=checkbox name=confirm value=yes style='width:auto;margin-right:6px'>confirmo envío del fixture seleccionado tras verificar el gate de aislamiento</label>
<button>Enviar fixture</button></form>
<form method=post style='margin-top:8px'>{csrf_input()}<input type=hidden name=action value=clear>
<button class=danger>Limpiar tasking + flag</button></form>
<p style='color:#8b949e'>El RAT hace poll cada ~15 s; al ejecutar crea tasking_done.flag. Los fixtures escriben
su salida en <code>C:\\infra\\logs\\winrecon-*.log</code> — recuperable vía guestcontrol (pestaña logs / análisis manual).
Cada envío queda registrado por hash en la auditoría; el contenido del fixture es público en el visor.</p></section>
<section><h2>Historial de tasking auditado</h2>{hist_table}</section>"""
    return page(body)


@app.route("/windate")
def windate_panel():
    events = windate.scan_infra_events(REPO)
    summary = windate.workspace_summary(events)
    polling = windate.analyze_polling(events)
    anomalies = windate.polling_anomalies(polling, events)
    chain_events = [e for e in events if e["kind"] == "http" and e["class"] in {"dead-drop", "payload-delivery"}]
    endpoint_rows = []
    for row in polling:
        cls = row["class"]
        cls_style = {"dead-drop": "st-warn", "payload-delivery": "st-warn", "os-noise": "", "unknown": "st-fail"}.get(cls, "")
        intervals = ", ".join(str(i) for i in row["intervals"][:12]) or "—"
        endpoint_rows.append(
            f"<tr><td class='fld'><b>{html.escape(row['endpoint'])}</b><br><small style='color:#8b949e'>{html.escape(row['note'])}</small></td>"
            f"<td class='{cls_style}'>{cls}</td><td>{html.escape(row['attribution'])}</td><td>{row['hits']}</td>"
            f"<td>{html.escape(str(row['median']))}</td><td class='fld'>{html.escape(intervals)}</td></tr>")
    tl_rows = []
    for event in chain_events[-60:]:
        tl_rows.append(f"<tr><td>{html.escape(event['ts'])}</td><td>{html.escape(event['class'])}</td>"
                       f"<td class='fld'>{html.escape(event['method'] + ' ' + event['host'] + event['path'])}</td>"
                       f"<td>{html.escape(str(event.get('status') or '—'))}</td><td>{event.get('bytes', 0)}</td>"
                       f"<td>{html.escape(event.get('label', '-'))}</td><td class='fld'>{html.escape(event['ua'][:80])}</td></tr>")
    anomaly_html = "".join(f"<li>{html.escape(item)}</li>" for item in anomalies) or "<li>sin anomalías detectadas</li>"
    body = f"""<section><h2>WinDate32 — workspace de análisis histórico</h2>
<p><b>{summary['events_total']}</b> eventos de infra ({summary['http_total']} HTTP, {summary['dns_total']} DNS) ·
{summary['chain_hits']} hits de cadena · {summary['noise_hits']} ruido-OS · {summary['unknown_hits']} desconocidos ·
ventana {html.escape(str(summary['first']))} → {html.escape(str(summary['last']))}</p>
<p style='color:#8b949e'>fuentes: {html.escape(', '.join(summary['sources']))}. Identificación del implante documentada en
<a href='{report_url('reports/analysis/APPY-WINDATE32-STATIC-20261217.md')}'>APPY-WINDATE32-STATIC</a> y
<a href='{report_url('reports/analysis/DINAMICO-INFRA-DEADDROP.md')}'>DINAMICO-INFRA-DEADDROP</a>.
Todo lo mostrado aquí es evidencia capturada, no simulación.</p>
<p><a href='/windate/scripts'>scripts: inventario, visor, comparador</a> · <a href='/tasking'>tasking controlado por fixtures</a></p></section>
<section><h2>Anomalías</h2><ul>{anomaly_html}</ul></section>
<section><h2>Polling por endpoint (intervalos en segundos)</h2>
<table><tr><th>endpoint</th><th>clase</th><th>atribución</th><th>hits</th><th>mediana s</th><th>intervalos</th></tr>
{''.join(endpoint_rows)}</table></section>
<section><h2>Timeline de cadena (dead-drops + payload delivery)</h2>
<table><tr><th>ts</th><th>clase</th><th>request</th><th>status</th><th>bytes</th><th>label</th><th>user-agent</th></tr>
{''.join(tl_rows)}</table></section>"""
    return page(body)


@app.route("/windate/scripts")
def windate_scripts():
    items = windate.inventory_scripts(REPO)
    rows = []
    for item in items:
        analysis = item["analysis"]
        flags = ", ".join(flag["name"] for flag in analysis["flags"]) or "—"
        rows.append(f"<tr><td><a href='/windate/script/{item['id']}'>{html.escape(item['id'])}</a></td>"
                    f"<td class='fld'>{html.escape(item['title'])}</td><td class='fld'>{html.escape(item['path'])}</td>"
                    f"<td><code>{analysis['sha256'][:12]}</code></td><td>{analysis['lines']}</td>"
                    f"<td>{html.escape(analysis['worst'])}</td><td class='fld'>{html.escape(flags)}</td></tr>")
    options = "".join(f"<option value='{item['id']}'>{html.escape(item['id'])}</option>" for item in items)
    body = f"""<section><h2>Scripts WinDate32 — inventario y análisis estático pasivo</h2>
<p><a href='/windate'>volver al workspace</a> · clasificación regex pasiva; ningún script se ejecuta aquí.</p>
<table><tr><th>id</th><th>título</th><th>origen</th><th>sha256</th><th>líneas</th><th>peor flag</th><th>flags</th></tr>
{''.join(rows)}</table></section>
<section><h2>Comparador</h2>
<form method=get action='/windate/diff' style='display:flex;gap:8px'>
<select name=a>{options}</select><select name=b>{options}</select><button>comparar</button></form></section>"""
    return page(body)


def find_script_item(script_id: str) -> dict | None:
    for item in windate.inventory_scripts(REPO):
        if item["id"] == script_id:
            return item
    return None


@app.route("/windate/script/<script_id>")
def windate_script_view(script_id: str):
    item = find_script_item(script_id)
    if item is None:
        return page("<p class='err'>script no encontrado en el inventario</p>"), 404
    analysis = item["analysis"]
    numbered = "\n".join(f"{i:4d}  {line}" for i, line in enumerate(item["text"].splitlines(), 1))
    body = f"""<section><h2>{html.escape(item['id'])} — visor pasivo</h2>
<p><a href='/windate/scripts'>inventario</a> · sha256 <code>{analysis['sha256']}</code> · {analysis['lines']} líneas ·
peor flag <b>{html.escape(analysis['worst'])}</b></p>
<h3>Clasificación</h3>{render_script_analysis(analysis)}
<h3>Contenido</h3><pre>{html.escape(numbered)}</pre></section>"""
    return page(body)


@app.route("/windate/diff")
def windate_diff():
    import difflib
    ida, idb = request.args.get("a", ""), request.args.get("b", "")
    item_a, item_b = find_script_item(ida), find_script_item(idb)
    if item_a is None or item_b is None:
        return page("<p class='err'>selecciona dos scripts válidos del inventario</p>"), 404
    diff = list(difflib.unified_diff(item_a["text"].splitlines(), item_b["text"].splitlines(),
                                     fromfile=ida, tofile=idb, lineterm=""))
    if diff:
        rows = []
        for line in diff[:400]:
            cls = ""
            if line.startswith("+") and not line.startswith("+++"):
                cls = " style='color:#3fb950'"
            elif line.startswith("-") and not line.startswith("---"):
                cls = " style='color:#f85149'"
            rows.append(f"<span{cls}>{html.escape(line)}</span>")
        diff_html = "<pre>" + "\n".join(rows) + "</pre>"
    else:
        diff_html = "<div class='empty'>scripts idénticos</div>"
    body = f"""<section><h2>Comparador: {html.escape(ida)} ↔ {html.escape(idb)}</h2>
<p><a href='/windate/scripts'>inventario</a></p>{diff_html}</section>"""
    return page(body)


@app.route("/c2", methods=["GET", "POST"])
def c2():
    msg = ""
    if request.method == "POST":
        gate = dynamic_gate_status()
        if not gate.get("gate", {}).get("ok"):
            msg = gate_failure_msg(gate)
        else:
            try:
                mode = request.form.get("mode", "structured")
                if mode == "raw":
                    subtype = int(request.form["subtype"], 0)
                    inner = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", request.form["inner"]))
                else:
                    subtype = int(request.form["subtype"])
                    fields = parse_field_spec(MATRIX[subtype]["fields"])
                    inner = b""
                    for num, ftype, name in fields:
                        inner += encode_field(num, ftype, request.form.get(f"f_{num}", ""))
                confirm_required = mode == "raw" or subtype in DANGER
                if isolation.INTERACTIVE_CONFIRMATIONS and confirm_required and request.form.get("confirm") != "yes":
                    raise ValueError("falta confirmación explícita para comando raw o potencialmente disruptivo")
                frame = wrap_subtype(subtype, inner)
                details = {"action": "c2_enqueue", "mode": mode, "subtype": subtype,
                           "danger": subtype in DANGER, "frame_bytes": len(frame),
                           "frame_sha256": hashlib.sha256(frame).hexdigest(),
                           "gate_checked_at": gate.get("generated"),
                           "gate_critical_passed": gate.get("gate", {}).get("critical_passed")}
                ok, audit = audit_dynamic("dynamic_action_requested", details)
                if not ok:
                    raise RuntimeError(f"acción bloqueada: no se pudo auditar ({audit})")
                LOCAL_STATE.mkdir(parents=True, exist_ok=True)
                fname = LOCAL_STATE / f"cmd_{int(time.time()*1000)}_{subtype}.bin"
                fname.write_bytes(frame)
                rc, out = gc_push(fname, GUEST_QUEUE + "\\" + fname.name)
                audit_dynamic("dynamic_action_completed", {**details, "rc": rc, "file": fname.name})
                msg = (f"<p class='{'ok' if rc == 0 else 'err'}'>encolado {fname.name} "
                       f"({len(frame)}B) → c2_queue rc={rc} — el infra lo envía al "
                       f"siguiente ciclo de socket (≤2 s)</p>")
            except Exception as e:  # noqa: BLE001
                msg = f"<p class='err'>error: {html.escape(str(e))}</p>"
    opts = []
    for c in supported_commands():
        if not c["encodable"]:
            continue
        label = f"{c['subtype']} — {c['name']}"
        opts.append((c, f"<option value={c['subtype']} {'data-danger' if c['danger'] else ''}>{html.escape(label)}{' ⚠' if c['danger'] else ''}</option>"))
    sel = "".join(o for _c, o in opts)
    meta_js = json.dumps({c["subtype"]: {"name": c["name"], "fields": c["fields"], "danger": c["danger"]} for c, _o in opts})
    body = f"""<section><h2>Pulsar C2 — comando al cliente</h2>{msg}
<p class='warn'>Panel legacy protegido. Solo muestra mensajes realmente salientes (`server_to_client`/bidireccionales)
serializables de forma simple; las respuestas `client_to_server` ya no se cuentan como comandos activables.
Catálogo documental completo: <a href='/pulsar'>/pulsar</a>.</p>
<form method=post>{csrf_input()}
<label>Comando (server→client, serializable)</label>
<select name=subtype id=csel onchange=render()>{sel}</select>
<div id=finputs></div>
<button id=sendbtn>Enviar comando</button>
</form></section>
<section><h2>Modo raw (frame manual)</h2>
<form method=post>{csrf_input()}<input type=hidden name=mode value=raw>
<label>Subtype (dec o 0x..)</label><input name=subtype>
<label>Inner payload (hex)</label><input name=inner placeholder='0a05746f6b656e'>
<label style='color:#d29922'><input type=checkbox name=confirm value=yes style='width:auto;margin-right:6px'>confirmo envío raw tras verificar el gate de aislamiento</label>
<button>Enviar raw</button></form></section>
{queue_block()}
<script>
var META={meta_js};
function render(){{
  var s=document.getElementById('csel');var m=META[s.value];
  var h='<p class="'+(m.danger?'danger-note':'')+'">'+(m.danger?'⚠ comando potencialmente destructivo/disruptivo':'')+'</p>';
  if(m.danger)h+='<label style="color:#d29922"><input type=checkbox name=confirm value=yes style="width:auto;margin-right:6px">confirmo comando potencialmente disruptivo</label>';
  (m.fields||[]).forEach(function(f){{h+='<label>f'+f[0]+' '+f[2]+' ('+f[1]+')</label><input name=f_'+f[0]+'>';}});
  if(!(m.fields||[]).length)h+='<label>(sin campos — comando vacío)</label>';
  document.getElementById('finputs').innerHTML=h;
  document.getElementById('sendbtn').className=m.danger?'danger':'';
}}
render();
</script>"""
    return page(body)


@app.route("/frames")
def frames():
    return page("<section><h2>Frames C2 capturados</h2>" + frames_block() + "</section>")


@app.route("/logs")
def logs():
    return page("<section><h2>Logs del lab</h2>" + logs_block() + "</section>")


# ------------------------------------------------------------- catálogo Pulsar
PULSAR_CACHE = {"ts": 0.0, "data": None}


def get_pulsar_catalog(max_age: int = 60) -> dict:
    now = time.time()
    if PULSAR_CACHE["data"] is None or now - PULSAR_CACHE["ts"] > max_age:
        PULSAR_CACHE["data"] = pulsar.build_catalog(REPO)
        PULSAR_CACHE["ts"] = now
    return PULSAR_CACHE["data"]


def pulsar_mode_class(mode: str) -> str:
    return {
        "documentado": "st-pass",
        "aislado": "st-pass",
        "simulado": "st-warn",
        "bloqueado": "st-fail",
    }.get(mode, "st-manual")


def pulsar_entry_url(subtype: int) -> str:
    return f"/pulsar/comando/{subtype}"


def pulsar_field_rows(entry: dict) -> str:
    rows = []
    for num, ftype, name in entry.get("parsed_fields", []):
        rows.append(f"<tr><td>{num}</td><td>{html.escape(name)}</td><td>{html.escape(ftype)}</td>"
                    f"<td>{'simple' if pulsar.encodable_field_type(ftype) else 'complejo/anidado'}</td></tr>")
    if not rows:
        return "<div class='empty'>Mensaje vacío (sin ProtoMembers en la matriz).</div>"
    return "<table><tr><th>#</th><th>campo</th><th>tipo protobuf-net</th><th>serialización fixture</th></tr>" + "".join(rows) + "</table>"


def render_decoded_tree(decoded: dict, entry: dict | None = None) -> str:
    expected = {}
    if entry:
        expected = {num: (ftype, name) for num, ftype, name in entry.get("parsed_fields", [])}
    rows = []
    for item in decoded.get("fields", []):
        field = item.get("field")
        fname, ftype = "-", "-"
        if field in expected:
            ftype, fname = expected[field]
        value = ""
        if "error" in item:
            value = "ERROR: " + item["error"]
        elif item.get("type") == "varint":
            value = str(item.get("value"))
        elif item.get("type") == "bytes":
            value = f"len={item.get('length')} hex={item.get('hex', '')}{'…' if item.get('truncated') else ''}"
            if item.get("text"):
                value += " text=" + repr(item["text"])
        else:
            value = f"{item.get('type', '?')} {item.get('hex', '')}"
        rows.append(f"<tr><td>{html.escape(str(field))}</td><td>{html.escape(fname)}</td><td>{html.escape(ftype)}</td>"
                    f"<td>{html.escape(str(item.get('wire', '')))}</td><td class='fld'>{html.escape(value)}</td></tr>")
    if not rows:
        return "<div class='empty'>Sin campos decodificados.</div>"
    return "<table><tr><th>campo</th><th>nombre esperado</th><th>tipo esperado</th><th>wire</th><th>valor decodificado</th></tr>" + "".join(rows) + "</table>"


def hex_dump(data: bytes, width: int = 16, limit: int = 4096) -> str:
    rows = []
    clipped = data[:limit]
    for offset in range(0, len(clipped), width):
        chunk = clipped[offset:offset + width]
        hexpart = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        rows.append(f"{offset:04x}  {hexpart:<{width * 3}} {ascii_part}")
    if len(data) > limit:
        rows.append(f"… truncado en {limit} bytes de {len(data)}")
    return "\n".join(rows)


def render_fixture(fixture: dict | None) -> str:
    if not fixture:
        return "<div class='empty'>Sin fixture automático: campos complejos/anidados o no serializables de forma segura.</div>"
    values = "".join(
        f"<tr><td>{html.escape(num)}</td><td>{html.escape(item['name'])}</td><td>{html.escape(item['type'])}</td>"
        f"<td class='fld'>{html.escape(item['value'])}</td></tr>"
        for num, item in fixture.get("values", {}).items())
    values_table = ("<table><tr><th>#</th><th>campo</th><th>tipo</th><th>valor ficticio</th></tr>" + values + "</table>") if values else "<p>(mensaje vacío)</p>"
    return (f"<p class='warn'>{html.escape(fixture['note'])}</p>{values_table}"
            f"<h3>Frame fixture ({fixture['bytes']} bytes)</h3><pre>{html.escape(fixture['hex'])}</pre>")


def render_frame_refs(frames: list[dict], limit: int = 8) -> str:
    if not frames:
        return "<div class='empty'>Sin frames capturados de este subtype en las evidencias indexadas.</div>"
    rows = []
    for frame in frames[:limit]:
        src = quote(frame["path"], safe="")
        rows.append(f"<tr><td>{html.escape(frame['ts'])}</td><td><a href='/pulsar/frame?src={src}'>{html.escape(frame['name'])}</a></td>"
                    f"<td>{frame['size']}</td><td class='fld'>{html.escape(frame['source'])}</td></tr>")
    more = f"<p style='color:#8b949e'>+{len(frames) - limit} frames más en el inspector.</p>" if len(frames) > limit else ""
    return "<table><tr><th>timestamp</th><th>frame</th><th>bytes</th><th>fuente</th></tr>" + "".join(rows) + "</table>" + more


def safe_frame_path(relpath: str) -> Path | None:
    if "\\" in relpath or ".." in Path(relpath).parts:
        return None
    candidate = (REPO / relpath).resolve()
    try:
        if not candidate.is_relative_to(REPO.resolve()) or candidate.suffix.lower() != ".bin":
            return None
        for allowed in pulsar.FRAME_DIRS:
            if candidate.is_relative_to((REPO / allowed).resolve()):
                return candidate
    except (OSError, ValueError):
        return None
    return None


@app.route("/pulsar")
def pulsar_index():
    catalog = get_pulsar_catalog()
    entries = catalog["entries"]
    q = request.args.get("q", "").lower()
    category = request.args.get("categoria", "")
    mode = request.args.get("modo", "")
    direction = request.args.get("direccion", "")
    filtered = []
    for entry in entries:
        if q and q not in (entry["message"] + entry["namespace"] + str(entry["subtype"])).lower():
            continue
        if category and entry["category"] != category:
            continue
        if mode and entry["mode"] != mode:
            continue
        if direction and entry["direction"] != direction:
            continue
        filtered.append(entry)
    summary = catalog["summary"]
    cells = []
    for entry in entries:
        marks = []
        if entry["confidence"] == "observed_dynamic":
            marks.append("obs")
        if entry.get("frame_count"):
            marks.append(f"{entry['frame_count']}f")
        label = f"{entry['subtype']}:{entry['message']} · {entry['mode']} · {entry['category_title']}"
        cells.append(f"<a class='matrix-cell {pulsar_mode_class(entry['mode'])}' title='{html.escape(label)}' "
                     f"href='{pulsar_entry_url(entry['subtype'])}'>{entry['subtype']}<small>{' '.join(marks)}</small></a>")
    cat_rows = []
    for cat_key, cat in sorted(summary["categories"].items()):
        modes = ", ".join(f"{k}={v}" for k, v in sorted(cat["modes"].items()))
        cat_rows.append(f"<tr><td>{html.escape(cat['title'])}</td><td>{cat['total']}</td><td>{cat['observed']}</td>"
                        f"<td>{cat['frames']}</td><td>{cat['fixtures']}</td><td class='fld'>{html.escape(modes)}</td></tr>")
    rows = []
    for entry in filtered:
        evidence = entry.get("dynamic_evidence") or entry.get("coverage_note", "")
        rows.append(
            f"<tr><td><a href='{pulsar_entry_url(entry['subtype'])}'>{entry['subtype']}</a></td>"
            f"<td>{html.escape(entry['message'])}<br><small style='color:#8b949e'>{html.escape(entry['namespace'])}</small></td>"
            f"<td>{html.escape(entry['direction'])}</td><td>{html.escape(entry['category_title'])}</td>"
            f"<td class='{pulsar_mode_class(entry['mode'])}'><b>{html.escape(entry['mode'])}</b></td>"
            f"<td>{'✓' if entry['confidence'] == 'observed_dynamic' else '—'}</td><td>{entry.get('frame_count', 0)}</td>"
            f"<td>{'✓' if entry['fixture_available'] else '—'}</td><td class='fld'>{html.escape(evidence)}</td></tr>")
    categories = sorted({entry["category"] for entry in entries})
    cat_options = "".join(f"<option value='{html.escape(cat)}' {'selected' if cat == category else ''}>{html.escape(pulsar.CATEGORY_TITLES.get(cat, cat))}</option>" for cat in categories)
    mode_options = "".join(f"<option {'selected' if item == mode else ''}>{item}</option>" for item in ["", "documentado", "aislado", "simulado", "bloqueado"])
    direction_options = "".join(f"<option {'selected' if item == direction else ''}>{item}</option>" for item in ["", "server_to_client", "client_to_server", "bidirectional_data_transfer", "unknown"])
    validation = "✓" if summary.get("all_observed_ids_present_in_matrix") else "?"
    body = f"""<section><h2>Pulsar — catálogo documentado del protocolo</h2>
<p><b>{summary['total']}</b> mensajes · server→client {summary['server_to_client']} · client→server {summary['client_to_server']} ·
bidireccionales {summary['bidirectional']} · desconocidos {summary['unknown']} · validación observados {validation}
(<a href='{report_url(catalog['matrix_report'])}'>matriz y método</a>)</p>
<p>observados dinámicamente {summary['observed']} · subtypes con frames {summary['with_frames']} · frames indexados {summary['frames_total']} ·
fixtures sintéticos {summary['fixtures']} · modos: {html.escape(', '.join(f'{k}={v}' for k, v in sorted(summary['modes'].items())))}</p>
<p class='warn'>Corrección de cobertura: el antiguo panel operativo inflaba el recuento a 94 al tratar <code>client_to_server</code>
como si contuviera la subcadena “server”. El catálogo separa direcciones exactas; los mensajes de respuesta no son comandos activables.</p>
<p><a href='/pulsar/frames'>inspector de frames/timeline</a> · <a href='/c2'>panel operativo legacy protegido por gate</a></p>
</section>
<section><h2>Matriz visual de cobertura</h2>
<p><span class='chip st-pass'>documentado/aislado</span><span class='chip st-warn'>simulado</span><span class='chip st-fail'>bloqueado</span>
<span class='chip st-manual'>obs = observado · Nf = frames capturados</span></p>
<div class='matrix'>{''.join(cells)}</div></section>
<section><h2>Cobertura por categoría</h2>
<table><tr><th>categoría</th><th>total</th><th>observados</th><th>con frames</th><th>fixtures</th><th>modos</th></tr>{''.join(cat_rows)}</table></section>
<section><h2>Comandos y mensajes ({len(filtered)})</h2>
<form method=get style='display:flex;gap:8px;margin-bottom:10px'>
<input name=q value='{html.escape(q)}' placeholder='buscar subtype/mensaje/namespace' style='flex:2'>
<select name=categoria><option value=''>categoría…</option>{cat_options}</select>
<select name=modo><option value=''>modo…</option>{mode_options}</select>
<select name=direccion><option value=''>dirección…</option>{direction_options}</select><button>filtrar</button></form>
<table><tr><th>sub</th><th>mensaje</th><th>dirección</th><th>categoría</th><th>modo</th><th>obs</th><th>frames</th><th>fixture</th><th>evidencia/nota</th></tr>
{''.join(rows)}</table></section>"""
    return page(body)


@app.route("/pulsar/comando/<int:subtype>")
def pulsar_command(subtype: int):
    catalog = get_pulsar_catalog()
    entry = next((item for item in catalog["entries"] if item["subtype"] == subtype), None)
    if entry is None:
        return page("<p class='err'>subtype fuera de la matriz Pulsar</p>"), 404
    pair = entry.get("pair")
    pair_html = "sin par semántico identificado"
    if pair:
        pair_entry = next(item for item in catalog["entries"] if item["subtype"] == pair)
        pair_html = f"<a href='{pulsar_entry_url(pair)}'>{pair} — {html.escape(pair_entry['message'])}</a>"
    meta_values = [
        ("subtype", html.escape(str(entry["subtype"]))), ("mensaje", html.escape(entry["message"])),
        ("namespace", html.escape(entry["namespace"])), ("dirección", html.escape(entry["direction"])),
        ("categoría", html.escape(entry["category_title"])), ("confianza", html.escape(entry["confidence"])),
        ("evidencia dinámica", html.escape(entry.get("dynamic_evidence") or "—")),
        ("par req/resp", pair_html), ("frames capturados", html.escape(str(entry.get("frame_count", 0)))),
    ]
    meta = "".join(f"<tr><td style='color:#8b949e'>{k}</td><td>{v}</td></tr>" for k, v in meta_values)
    fixture_decoded = ""
    if entry.get("fixture"):
        decoded = pulsar.decode_frame(bytes.fromhex(entry["fixture"]["hex"]), pulsar.load_matrix())
        fixture_decoded = "<h3>Decodificación del fixture</h3>" + render_decoded_tree(decoded, entry)
    body = f"""<section><h2>{subtype} — {html.escape(entry['message'])}</h2>
<p><a href='/pulsar'>volver al catálogo</a> · modo <b class='{pulsar_mode_class(entry['mode'])}'>{html.escape(entry['mode'])}</b></p>
<p class='{pulsar_mode_class(entry['mode'])}'>{html.escape(entry['treatment'])}</p>
<table>{meta}</table></section>
<section><h2>Campos</h2>{pulsar_field_rows(entry)}</section>
<section><h2>Fixture sintético</h2>{render_fixture(entry.get('fixture'))}{fixture_decoded}</section>
<section><h2>Frames observados</h2>{render_frame_refs(entry.get('frames', []))}</section>
<section><h2>Uso defensivo</h2>
<p class='fld'>Usar el subtype y la dirección para clasificar sesiones, correlacionar respuestas y priorizar detecciones.
La presencia de un tipo en la matriz prueba capacidad implementada; no implica que se haya ejercitado operativamente.
Las capacidades simuladas/bloqueadas no deben transmitirse desde esta consola documental.</p>
<p>Fuente metodológica: <a href='{report_url(catalog['matrix_report'])}'>{catalog['matrix_report']}</a></p></section>"""
    return page(body)


@app.route("/pulsar/frames")
def pulsar_frames():
    catalog = get_pulsar_catalog()
    matrix = pulsar.load_matrix()
    frames = catalog["frames"]
    subtype_filter = request.args.get("subtype", "")
    q = request.args.get("q", "").lower()
    if subtype_filter.isdigit():
        frames = [frame for frame in frames if frame["subtype"] == int(subtype_filter)]
    if q:
        frames = [frame for frame in frames if q in (frame["message"] + frame["name"] + frame["source"]).lower()]
    correlations = pulsar.correlate_frames(catalog["frames"], matrix)
    anomalies = pulsar.frame_anomalies(catalog["frames"], matrix)
    rows = []
    for frame in frames[-160:]:
        src = quote(frame["path"], safe="")
        rows.append(f"<tr><td>{html.escape(frame['ts'])}</td><td>{frame['subtype']}</td>"
                    f"<td><a href='/pulsar/comando/{frame['subtype']}'>{html.escape(frame['message'])}</a></td>"
                    f"<td>{html.escape(frame['direction'])}</td><td>{frame['size']}</td>"
                    f"<td><a href='/pulsar/frame?src={src}'>{html.escape(frame['name'])}</a><br><small>{html.escape(frame['source'])}</small></td></tr>")
    corr_rows = "".join(
        f"<tr><td>{html.escape(str(item['subtype_pair']))}</td><td>{html.escape(item['request']['name'])}</td>"
        f"<td>{html.escape(item['response']['name'])}</td><td>{item['delta_ms']} ms</td></tr>" for item in correlations)
    anomaly_html = "".join(f"<li>{html.escape(item)}</li>" for item in anomalies) or "<li>sin anomalías estructurales en frames indexados</li>"
    raw_hex = request.args.get("hex", "")
    raw_result = ""
    if raw_hex.strip():
        try:
            raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", raw_hex))
            decoded = pulsar.decode_frame(raw, matrix)
            entry = next((item for item in catalog["entries"] if item["subtype"] == decoded.get("subtype")), None)
            raw_result = (f"<h3>Resultado inspector raw</h3><p>subtype {decoded.get('subtype')} — {html.escape(str(decoded.get('message')))} · "
                          f"longitud declarada {decoded.get('declared_length', '?')} · inner {decoded.get('inner_length', '?')}</p>" +
                          render_decoded_tree(decoded, entry) + f"<pre>{html.escape(hex_dump(raw))}</pre>")
        except Exception as exc:  # noqa: BLE001
            raw_result = f"<p class='err'>hex inválido: {html.escape(str(exc))}</p>"
    body = f"""<section><h2>Inspector de frames Pulsar</h2>
<p>{len(frames)} frames visibles de {len(catalog['frames'])} indexados. Modo raw: solo inspección local, sin transmisión.</p>
<form method=get style='display:flex;gap:8px;margin-bottom:10px'><input name=subtype value='{html.escape(subtype_filter)}' placeholder='subtype'>
<input name=q value='{html.escape(q)}' placeholder='buscar mensaje/archivo' style='flex:1'><button>filtrar</button></form>
<table><tr><th>timestamp</th><th>sub</th><th>mensaje</th><th>dirección</th><th>bytes</th><th>frame/fuente</th></tr>{''.join(rows)}</table></section>
<section><h2>Correlación request/response</h2><table><tr><th>par</th><th>request</th><th>response</th><th>delta</th></tr>{corr_rows}</table>
<h3>Anomalías</h3><ul>{anomaly_html}</ul></section>
<section><h2>Decodificador raw pasivo</h2>
<form method=get><label>frame hex</label><input name=hex value='{html.escape(raw_hex)}' placeholder='8a0100…'><button>decodificar</button></form>
{raw_result}</section>"""
    return page(body)


@app.route("/pulsar/frame")
def pulsar_frame_detail():
    relpath = request.args.get("src", "")
    path = safe_frame_path(relpath)
    if path is None or not path.exists():
        return page("<p class='err'>frame no encontrado o fuera de las rutas de evidencia permitidas</p>"), 404
    data = path.read_bytes()
    matrix = pulsar.load_matrix()
    decoded = pulsar.decode_frame(data, matrix)
    catalog = get_pulsar_catalog()
    entry = next((item for item in catalog["entries"] if item["subtype"] == decoded.get("subtype")), None)
    body = f"""<section><h2>Frame {html.escape(path.name)}</h2>
<p><a href='/pulsar/frames'>volver al inspector</a> · subtype {decoded.get('subtype')} — {html.escape(str(decoded.get('message')))} ·
dirección {html.escape(str(decoded.get('direction')))} · {len(data)} bytes</p>
<p class='fld'>{html.escape(path.relative_to(REPO).as_posix())}</p>
<h3>Árbol protobuf genérico</h3>{render_decoded_tree(decoded, entry)}
<h3>Hex</h3><pre>{html.escape(hex_dump(data))}</pre></section>"""
    return page(body)


# ------------------------------------------------------------- grafo de campaña
GRAPH_CACHE: dict = {"ts": 0.0, "data": None}


def get_graph(max_age: int = 120) -> dict:
    now = time.time()
    if GRAPH_CACHE["data"] is None or now - GRAPH_CACHE["ts"] > max_age:
        GRAPH_CACHE["data"] = camgraph.build_graph(REPO)
        GRAPH_CACHE["ts"] = now
    return GRAPH_CACHE["data"]


def render_graph_svg(nodes: list[dict], edges: list[dict], width: int = 1180, height: int = 640) -> str:
    import math
    cx, cy = width / 2, height / 2
    radius = min(width, height) / 2 - 90
    positions = {}
    count = max(len(nodes), 1)
    for index, node in enumerate(sorted(nodes, key=lambda n: (n["family"], n["name"]))):
        angle = 2 * math.pi * index / count - math.pi / 2
        positions[node["id"]] = (cx + radius * math.cos(angle), cy + radius * math.sin(angle))
    conf_style = {
        "hecho": ("#3fb950", "none", "1.8"),
        "indicio": ("#d29922", "6,4", "1.4"),
        "hipotesis": ("#8b949e", "2,5", "1.0"),
    }
    class_letter = {"contenedor": "C", "distribución": "D", "misma-familia": "F", "infraestructura": "I", "variante": "V", "otro": "?"}
    parts = [f"<svg width='{width}' height='{height}' style='background:#010409;border:1px solid #30363d;border-radius:6px'>"]
    for edge in edges:
        if edge["source"] not in positions or edge["target"] not in positions:
            continue
        x1, y1 = positions[edge["source"]]
        x2, y2 = positions[edge["target"]]
        color, dash, sw = conf_style.get(edge["confidence"], conf_style["hipotesis"])
        if not edge["evidence_ok"]:
            color, dash = "#f85149", "3,3"
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        bendx, bendy = mx + (my - cy) * 0.15, my - (mx - cx) * 0.15
        title = html.escape(f"{edge['source_name']} —[{edge['type']}]→ {edge['target_name']} ({edge['confidence']})")
        parts.append(f"<path d='M{x1:.0f},{y1:.0f} Q{bendx:.0f},{bendy:.0f} {x2:.0f},{y2:.0f}' fill='none' "
                     f"stroke='{color}' stroke-width='{sw}' stroke-dasharray='{dash}' opacity='0.75'>"
                     f"<title>{title}</title></path>")
        lx, ly = (x1 + x2) / 2 + (bendx - mx) * 0.6, (y1 + y2) / 2 + (bendy - my) * 0.6
        parts.append(f"<text x='{lx:.0f}' y='{ly:.0f}' fill='#8b949e' font-size='9' text-anchor='middle'>"
                     f"{class_letter.get(edge['class'], '?')}<title>{title}</title></text>")
    for node in sorted(nodes, key=lambda n: n["name"]):
        x, y = positions[node["id"]]
        label = node["name"] if len(node["name"]) <= 22 else node["name"][:20] + "…"
        parts.append(f"<a href='/artefacto/{node['id']}'>"
                     f"<circle cx='{x:.0f}' cy='{y:.0f}' r='7' fill='#1f6feb' stroke='#58a6ff' stroke-width='1.5'>"
                     f"<title>{html.escape(node['name'])} · {html.escape(node['family'])} · {node['type']}</title></circle>"
                     f"<text x='{x:.0f}' y='{y + 20:.0f}' fill='#c9d1d9' font-size='10' text-anchor='middle'>{html.escape(label)}</text></a>")
    parts.append("</svg>")
    return "".join(parts)


@app.route("/grafo")
def grafo():
    graph = get_graph()
    edges = graph["edges"]
    nodes = graph["nodes"]
    confidence = request.args.get("confianza", "")
    edge_type = request.args.get("tipo", "")
    family = request.args.get("familia", "").lower()
    filtered = []
    for edge in edges:
        if confidence and edge["confidence"] != confidence:
            continue
        if edge_type and edge["class"] != edge_type:
            continue
        if family:
            node_ids = {edge["source"], edge["target"]}
            node_fams = {n["family"].lower() for n in nodes if n["id"] in node_ids}
            if not any(family in fam for fam in node_fams):
                continue
        filtered.append(edge)
    used = {e["source"] for e in filtered} | {e["target"] for e in filtered}
    vis_nodes = [n for n in nodes if n["id"] in used]
    stats = graph["stats"]
    type_rows = "".join(f"<tr><td>{html.escape(t)}</td><td>{c}</td></tr>" for t, c in sorted(stats["by_type"].items()))
    edge_rows = []
    for edge in filtered:
        conf_class = {"hecho": "st-pass", "indicio": "st-warn", "hipotesis": "st-manual"}.get(edge["confidence"], "")
        if edge["evidence_ok"] and edge["evidence_path"].endswith(".md"):
            ev_html = f"<a href='{report_url(edge['evidence_path'])}'>abrir evidencia</a>"
        elif edge["evidence_ok"]:
            ev_html = f"<span class='st-pass'>{html.escape(edge['evidence_path'][:60])}</span>"
        else:
            ev_html = f"<span class='st-fail'>sin evidencia abrible</span>"
        edge_rows.append(
            f"<tr><td><a href='/artefacto/{edge['source']}'>{html.escape(edge['source_name'])}</a></td>"
            f"<td>{html.escape(edge['type'])}</td>"
            f"<td><a href='/artefacto/{edge['target']}'>{html.escape(edge['target_name'])}</a></td>"
            f"<td class='{conf_class}'><b>{html.escape(edge['confidence'])}</b></td>"
            f"<td>{ev_html}</td><td class='fld'>{html.escape(edge['note'])}</td></tr>")
    conf_opts = "".join(f"<option {'selected' if c == confidence else ''}>{c}</option>" for c in ["", "hecho", "indicio", "hipotesis"])
    type_opts = "".join(f"<option {'selected' if t == edge_type else ''}>{t}</option>" for t in ["", "contenedor", "distribución", "misma-familia", "infraestructura", "variante", "otro"])
    body = f"""<section><h2>Grafo de relaciones de la campaña</h2>
<p><b>{stats['nodes']}</b> nodos conectados · <b>{stats['edges']}</b> aristas · {stats['orphans']} artefactos aún aislados ·
evidencia rota: <b class='{'st-fail' if stats['evidence_broken'] else 'st-pass'}'>{stats['evidence_broken']}</b></p>
<p><span class='chip st-pass'>— hecho</span><span class='chip st-warn'>- - indicio</span><span class='chip st-manual'>·· hipótesis</span>
<span class='chip st-fail'>evidencia no abrible</span> · letras de arista: C contenedor · D distribución · F familia · I infraestructura · V variante</p>
<p style='color:#8b949e'>Regla de aceptación: toda arista abre su evidencia — las que no, se dibujan degradadas y nunca como hechos.
Hipótesis no se dibujan como hechos (trazo punteado tenue). <a href='/grafo/export?fmt=json'>export json</a> ·
<a href='/grafo/export?fmt=csv'>csv</a></p>
<form method=get style='display:flex;gap:8px;margin-bottom:8px'>
<select name=confianza><option value=''>confianza…</option>{conf_opts}</select>
<select name=tipo><option value=''>tipo…</option>{type_opts}</select>
<input name=familia value='{html.escape(family)}' placeholder='familia contiene…'><button>filtrar</button></form>
{render_graph_svg(vis_nodes, filtered)}</section>
<section><h2>Aristas ({len(filtered)})</h2>
<table><tr><th>origen</th><th>tipo</th><th>destino</th><th>confianza</th><th>evidencia</th><th>nota</th></tr>
{''.join(edge_rows)}</table>
<h3>Por tipo</h3><table><tr><th>tipo</th><th>n</th></tr>{type_rows}</table></section>"""
    return page(body)


@app.route("/grafo/export")
def grafo_export():
    fmt = request.args.get("fmt", "json")
    graph = get_graph()
    content = camgraph.export_edges(graph, fmt)
    mime = "text/csv" if fmt == "csv" else "application/json"
    from flask import Response
    return Response(content, mimetype=mime, headers={
        "Content-Disposition": f"attachment; filename=campaign_edges.{fmt}"})


# ------------------------------------------------------------- custodia e informes
@app.route("/custodia")
def custodia():
    validation = evidence.validate_log()
    events = evidence.load_events()
    events.reverse()
    event_filter = request.args.get("evento", "")
    q = request.args.get("q", "").lower()
    if event_filter:
        events = [e for e in events if e.get("event") == event_filter]
    if q:
        events = [e for e in events if q in str(e.get("artifact", "")).lower()
                  or q in json.dumps(e.get("details", {}), ensure_ascii=False).lower()]
    shown = events[:300]
    counts: dict[str, int] = {}
    names: dict[str, str] = {}
    for event in evidence.load_events():
        counts[event["event"]] = counts.get(event["event"], 0) + 1
        name = event.get("details", {}).get("name")
        if name and event.get("artifact"):
            names[event["artifact"]] = name
    by_type = " · ".join(f"<b>{t}</b> {c}" for t, c in sorted(counts.items()))
    state_class = "st-pass" if validation["valid"] else "st-fail"
    state_text = "válida" if validation["valid"] else "MANIPULADA — errores: " + "; ".join(validation["errors"][:4])
    rows = []
    reg_lookup = {}
    try:
        for art in load_registry().get("artifacts", []):
            reg_lookup[art["sha256"]] = art["name"]
    except Exception:
        pass
    for event in shown:
        artifact = event.get("artifact") or ""
        label = reg_lookup.get(artifact) or names.get(artifact) or artifact[:16]
        link = (f"<a href='/custodia/artefacto/{artifact}'>{html.escape(label)}</a>"
                if artifact else "<span class='fld'>—</span>")
        details = json.dumps(event.get("details", {}), ensure_ascii=False)
        rows.append(f"<tr><td class='fld'>{event.get('ts', '')}</td><td><b>{html.escape(event.get('event', ''))}</b></td>"
                    f"<td>{link}</td><td class='fld'>{html.escape(event.get('actor', ''))}</td>"
                    f"<td class='fld'>{html.escape(details[:160])}</td>"
                    f"<td><small>{str(event.get('hash', ''))[:16]}…</small></td></tr>")
    opts = "".join(f"<option {'selected' if t == event_filter else ''}>{t}</option>"
                   for t in [""] + evidence.EVENT_TYPES)
    seals = evidence.verify_seals()
    if seals["seals"]:
        last = seals["checks"][-1]
        estado = "válidos" if seals["all-ok"] else "¡MANIPULACIÓN DETECTADA!"
        corpus_txt = "corpus coincide con el último sello" if seals["corpus-matches-last-seal"] else "corpus modificado desde el último sello"
        seal_html = (f"<p class='fld'>sellos locales: <strong>{seals['seals']}</strong> ({estado}) · último {html.escape(last['ts'][:19])} "
                     f"anclando {last['events-count']} eventos · {corpus_txt} · sin timestamping externo (TSA pendiente)</p>")
    else:
        seal_html = "<p class='fld'>sin sellos todavía — el botón crea un checkpoint verificable del ledger+corpus</p>"
    body = f"""<section><h2>Cadena de custodia</h2>
<p>Ledger append-only con hash-chain — {validation['count']} entradas · estado:
<b class='{state_class}'>{state_text}</b> · último hash <small>{str(validation.get('last_hash') or '—')[:24]}…</small></p>
<p>{by_type}</p>
<p style='color:#8b949e'>Cubre adquisición, verificación de integridad, accesos, extracciones, recuperación de
cuarentena y exportaciones. Las acciones dinámicas viven en la auditoría separada (<a href='/laboratorio'>laboratorio</a>).</p>
<p>Informes exportables: <a href='/informe/ejecutivo'>ejecutivo</a> ·
<a href='/informe/integridad'>integridad</a> · <a href='/informe/campana'>campaña</a> ·
<a href='/informe/ioc'>ioc</a> · <a href='/informe/timeline'>timeline</a> ·
<a href='/informe/protocolo'>protocolo</a> · <a href='/informe/comparativo'>comparativo</a> ·
<a href='/informe/sesiones'>sesiones</a> · <a href='/informe/tecnico'>técnico</a> ·
<a href='/informe/adiciones'>adiciones</a> · <a href='/informe/anexos'>anexos</a> — cada uno en MD, JSON (`?fmt=json`) y PDF (`?fmt=pdf`), auditados en custodia.
Reverificar re-hashea el corpus y registra el resultado.</p>
<form method=post action='/custodia/verificar' style='margin-bottom:10px'>{csrf_input()}<button>Reverificar integridad del corpus</button></form>
<form method=post action='/custodia/sellar' style='margin-bottom:10px'>{csrf_input()}<button>Crear sello local del ledger</button></form>
{seal_html}
<form method=get style='display:flex;gap:8px;margin-bottom:8px'>
<select name=evento><option value=''>evento…</option>{opts}</select>
<input name=q value='{html.escape(q)}' placeholder='buscar sha/nombre/detalle' style='flex:2'><button>filtrar</button></form>
<table><tr><th>ts UTC</th><th>evento</th><th>artefacto</th><th>actor</th><th>detalles</th><th>hash</th></tr>
{''.join(rows) or "<tr><td colspan=6 class='empty'>sin eventos</td></tr>"}</table>
{f"<p class='fld'>mostrando {len(shown)} de {len(events)} eventos filtrados</p>" if len(events) > len(shown) else ""}</section>"""
    return page(body)


@app.route("/custodia/sellar", methods=["POST"])
def custodia_sellar():
    from flask import redirect
    reg = load_registry()
    result = evidence.create_seal(reg)
    return redirect("/custodia")


@app.route("/custodia/verificar", methods=["POST"])
def custodia_verificar():
    summary = evidence.verify_integrity()
    return redirect(url_for("custodia"))


@app.route("/custodia/artefacto/<sha256>")
def custodia_artefacto(sha256: str):
    reg = load_registry()
    art = next((a for a in reg["artifacts"] if a["sha256"] == sha256), None)
    if not art:
        return page("<p class='err'>artefacto no encontrado</p>"), 404
    events = evidence.events_for_artifact(sha256)
    rows = "".join(
        f"<tr><td class='fld'>{e.get('ts')}</td><td><b>{html.escape(e.get('event', ''))}</b></td>"
        f"<td class='fld'>{html.escape(e.get('actor', ''))}</td>"
        f"<td class='fld'>{html.escape(json.dumps(e.get('details', {}), ensure_ascii=False)[:220])}</td>"
        f"<td><small>{str(e.get('hash', ''))[:16]}…</small></td></tr>" for e in reversed(events))
    body = f"""<section><h2>Custodia — {html.escape(art['name'])}</h2>
<p><a href='/artefacto/{sha256}'>ficha del artefacto</a> · <a href='/custodia'>ledger completo</a> ·
<a href='/informe/artefacto/{sha256}'>descargar informe MD</a> · <a href='/informe/artefacto/{sha256}?fmt=json'>JSON</a> · <a href='/informe/artefacto/{sha256}?fmt=pdf'>PDF</a></p>
<p>{len(events)} eventos registrados · sha256 <code>{sha256}</code></p>
<table><tr><th>ts UTC</th><th>evento</th><th>actor</th><th>detalles</th><th>hash</th></tr>
{rows or "<tr><td colspan=5 class='empty'>sin eventos todavía</td></tr>"}</table></section>"""
    return page(body)


def artifact_static_summary(art: dict) -> dict:
    """Resumen estático para informes usando la misma resolución que la ficha
    (local o cuarentena XOR decodificada en memoria)."""
    summary: dict[str, str] = {}
    try:
        analysis = None
        if str(art.get("path", "")).startswith("git-blob:"):
            blob = oldws.recovered_bytes(art)
            if blob is not None:
                analysis = stan.analyze_file(data=blob, name=art["name"])
        else:
            apath = artifact_repo_path(art)
            if apath and apath.exists() and int(art.get("size") or 0) < 30 * 1024 * 1024:
                analysis = stan.analyze_file(apath)
        if not analysis or not analysis.get("available"):
            summary["nota"] = "contenido no disponible para análisis estático"
            return summary
        summary["formato"] = str(analysis.get("format"))
        header = analysis.get("header")
        if header:
            summary["arquitectura"] = str(header.get("machine"))
            summary["imphash"] = str(header.get("imphash"))
            summary["imports totales"] = str(analysis.get("imports_count"))
            if analysis.get("overlay_size"):
                summary["overlay"] = f"{analysis['overlay_size']} bytes"
        warnings = analysis.get("warnings") or []
        if warnings:
            summary["avisos"] = "; ".join(str(w) for w in warnings[:5])
        script = analysis.get("script") or {}
        caps = script.get("capabilities") or {}
        if caps:
            summary["capacidades-script"] = ", ".join(sorted(caps)[:8])
        yara_hits = analysis.get("yara") or []
        if yara_hits:
            summary["yara"] = ", ".join(str(h.get("rule", h)) for h in yara_hits[:6])
    except Exception as exc:
        summary["nota"] = f"análisis estático no disponible en exportación ({exc})"
    return summary


@app.route("/informe/artefacto/<sha256>")
def informe_artefacto(sha256: str):
    reg = load_registry()
    art = next((a for a in reg["artifacts"] if a["sha256"] == sha256), None)
    if not art:
        return page("<p class='err'>artefacto no encontrado</p>"), 404
    ws = workspace.build_workspace(art, reg, REPO)
    graph = get_graph()
    edges = [e for e in graph["edges"] if e["source"] == sha256 or e["target"] == sha256]
    custody = evidence.events_for_artifact(sha256)
    evid = ws.get("evidence", []) or []
    static_summary = artifact_static_summary(art)
    fmt = request.args.get("fmt", "md")
    evidence.append_event("exportacion", sha256, {
        "name": art["name"], "tipo-informe": "ficha-artefacto", "formato": fmt,
        "evidence": "informe generado desde registro+grafo+custodia (pasivo)",
    })
    if fmt == "json":
        payload = {
            "generated": evidence.utcnow(), "tipo": "ficha-artefacto",
            "artifact": {k: art.get(k) for k in ("name", "sha256", "sha1", "md5", "size", "type",
                                                 "family", "family_label", "provenance", "source", "acquired")},
            "static_summary": static_summary,
            "relationships": edges,
            "evidence": evid[:15],
            "custody": custody,
        }
        return _report_response(payload, fmt, f"informe-{art['name'][:30]}")
    md = evidence.build_artifact_report_md(art, static_summary, edges, custody, evid)
    return _report_response(md, fmt, f"informe-{art['name'][:30]}")


INTEGRITY_CACHE: dict = {"ts": 0.0, "summary": None}


def get_integrity_summary(max_age: int = 300) -> dict:
    now = time.time()
    if INTEGRITY_CACHE["summary"] is None or now - INTEGRITY_CACHE["ts"] > max_age:
        INTEGRITY_CACHE["summary"] = evidence.verify_integrity(record_events=False)
        INTEGRITY_CACHE["ts"] = now
    return INTEGRITY_CACHE["summary"]


@app.route("/informe/integridad")
def informe_integridad():
    fmt = request.args.get("fmt", "md")
    summary = get_integrity_summary()
    validation = evidence.validate_log()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "integridad-corpus", "formato": fmt,
        "ok": summary["counts"]["ok"], "mismatch": summary["counts"]["mismatch"],
    })
    if fmt == "json":
        payload = {"generated": evidence.utcnow(), "tipo": "integridad-corpus",
                   "summary": {k: v for k, v in summary.items() if k != "results"},
                   "validation": validation}
        return _report_response(payload, fmt, "informe-integridad")
    md = evidence.build_integrity_report_md(summary, validation)
    return _report_response(md, fmt, "informe-integridad")


def _report_response(md_or_payload, fmt: str, filename: str):
    from flask import Response
    if fmt == "json":
        return Response(json.dumps(md_or_payload, ensure_ascii=False, indent=2), mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename={filename}.json"})
    if fmt == "pdf":
        import report_pdf
        pdf = report_pdf.md_to_pdf_bytes(md_or_payload, title=filename)
        return Response(pdf, mimetype="application/pdf",
                        headers={"Content-Disposition": f"attachment; filename={filename}.pdf"})
    return Response(md_or_payload, mimetype="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={filename}.md"})


@app.route("/informe/campana")
def informe_campana():
    fmt = request.args.get("fmt", "md")
    reg = load_registry()
    graph = get_graph()
    inv = get_iocs()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "campana", "formato": fmt,
        "artefactos": len(reg.get("artifacts", [])), "aristas": graph["stats"]["edges"],
    })
    if fmt == "json":
        payload = {
            "generated": now, "tipo": "campana",
            "corpus": {"artifacts": len(reg.get("artifacts", [])),
                       "families": sorted({a.get("family") or "sin-clasificar" for a in reg.get("artifacts", [])})},
            "graph_stats": graph["stats"],
            "edges": [{"source": e["source_name"], "target": e["target_name"], "type": e["type"],
                       "confidence": e["confidence"], "evidence": e["evidence"]} for e in graph["edges"]],
            "top_iocs": {k: v for k, v in list(sorted(inv.items(), key=lambda kv: (-len(kv[1]["artifacts"]), kv[0])))[:25]},
        }
        return _report_response(payload, fmt, "informe-campana")
    return _report_response(evidence.build_campaign_report_md(reg, graph, inv, now), fmt, "informe-campana")


@app.route("/informe/ioc")
def informe_ioc():
    fmt = request.args.get("fmt", "md")
    inv = get_iocs()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {"tipo-informe": "ioc", "formato": fmt, "iocs": len(inv)})
    if fmt == "json":
        return _report_response({"generated": now, "tipo": "ioc", "count": len(inv), "iocs": inv}, fmt, "informe-ioc")
    return _report_response(evidence.build_ioc_report_md(inv, now), fmt, "informe-ioc")


@app.route("/informe/timeline")
def informe_timeline():
    fmt = request.args.get("fmt", "md")
    reg = load_registry()
    custody = evidence.load_events()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "timeline", "formato": fmt, "eventos-custodia": len(custody),
    })
    if fmt == "json":
        rows = []
        for art in reg.get("artifacts", []):
            if art.get("acquired"):
                rows.append({"ts": str(art["acquired"]), "event": "adquisicion", "artifact": art["name"]})
            if art.get("pe_timestamp"):
                rows.append({"ts": str(art["pe_timestamp"])[:19], "event": "compilacion-pe-no-fiable", "artifact": art["name"]})
        for event in custody:
            rows.append({"ts": event.get("ts"), "event": f"custodia:{event.get('event')}",
                         "artifact": (event.get("details") or {}).get("name") or event.get("artifact")})
        rows.sort(key=lambda row: str(row["ts"]))
        return _report_response({"generated": now, "tipo": "timeline", "events": rows}, fmt, "informe-timeline")
    return _report_response(evidence.build_timeline_report_md(reg, custody, now), fmt, "informe-timeline")


def get_pyi_batch(max_age: int = 600) -> dict:
    now = time.time()
    if "scan" not in PYI_BATCH_CACHE or now - PYI_BATCH_CACHE.get("ts", 0) > max_age:
        PYI_BATCH_CACHE["scan"] = oldws.scan_pyinstaller_batch()
        PYI_BATCH_CACHE["ts"] = now
    return PYI_BATCH_CACHE["scan"]


@app.route("/informe/ejecutivo")
def informe_ejecutivo():
    fmt = request.args.get("fmt", "md")
    reg = load_registry()
    graph = get_graph()
    inv = get_iocs()
    detections = {
        "sigma": len(list((REPO / "detection" / "sigma").glob("*.yml"))),
        "yara": len(list((REPO / "detection" / "yara").glob("*.yar"))),
    }
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {"tipo-informe": "ejecutivo", "formato": fmt})
    if fmt == "json":
        conf = graph["stats"]["by_confidence"]
        payload = {
            "generated": now, "tipo": "ejecutivo",
            "cifras": {
                "artifacts": len(reg.get("artifacts", [])), "graph_edges": graph["stats"]["edges"],
                "edges_hecho": conf.get("hecho", 0), "edges_indicio": conf.get("indicio", 0),
                "iocs": len(inv), "detections": detections,
            },
            "families": sorted({a.get("family") or "sin-clasificar" for a in reg.get("artifacts", [])}),
            "wallets": [k for k, v in inv.items() if v["type"] == "wallet"],
        }
        return _report_response(payload, fmt, "informe-ejecutivo")
    return _report_response(evidence.build_executive_report_md(reg, graph, inv, detections, now), fmt, "informe-ejecutivo")


@app.route("/informe/protocolo")
def informe_protocolo():
    fmt = request.args.get("fmt", "md")
    catalog = get_pulsar_catalog()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "protocolo", "formato": fmt, "mensajes": catalog["summary"]["total"],
    })
    if fmt == "json":
        payload = {
            "generated": now, "tipo": "protocolo", "summary": catalog["summary"],
            "observed": [{"subtype": e["subtype"], "message": e["message"], "direction": e["direction"],
                          "frames": e["frame_count"], "mode": e["mode"]}
                         for e in catalog["entries"] if e.get("frame_count")],
        }
        return _report_response(payload, fmt, "informe-protocolo")
    return _report_response(evidence.build_protocol_report_md(catalog, now), fmt, "informe-protocolo")


@app.route("/informe/comparativo")
def informe_comparativo():
    fmt = request.args.get("fmt", "md")
    scan = get_pyi_batch()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "comparativo", "formato": fmt, "entradas": scan["entry_count"],
    })
    if fmt == "json":
        payload = {
            "generated": now, "tipo": "comparativo",
            "families": [f for f in scan["final_families"] if len(f["members"]) > 1],
            "rows": [{"artifact": r["artifact"], "entry": r["entry"], "final_kind": r.get("final_kind"),
                      "final_sha256": r.get("final_sha256"), "final_size": r.get("final_size"),
                      "capabilities": r.get("capabilities", [])} for r in scan["rows"]],
        }
        return _report_response(payload, fmt, "informe-comparativo")
    return _report_response(evidence.build_comparative_report_md(scan, now), fmt, "informe-comparativo")


@app.route("/informe/sesiones")
def informe_sesiones():
    fmt = request.args.get("fmt", "md")
    sessions = evidence.inventory_dynamic_sessions()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "sesiones-dinamicas", "formato": fmt, "sesiones": len(sessions),
    })
    if fmt == "json":
        return _report_response({"generated": now, "tipo": "sesiones-dinamicas", "sessions": sessions},
                                fmt, "informe-sesiones")
    return _report_response(evidence.build_sessions_report_md(sessions, now), fmt, "informe-sesiones")

@app.route("/dyn/sesiones", methods=["GET", "POST"])
def dyn_sesiones_panel():
    """DYN-001.. primer corte: ciclo de vida de sesiones dinámicas contra la VM real.

    El staging/recolección ejecutan vm_sessions (que audita en la cadena de
    aislamiento y exige gate fresco). La ejecución de malware NO se ofrece aquí:
    sigue reservada a sesión explícita de VM aislada."""
    msg = ""
    if request.method == "POST":
        action = request.form.get("action", "")
        sid = request.form.get("session", "")
        try:
            if action == "create":
                name = request.form.get("name", "").strip()
                sha = request.form.get("sha256", "").strip() or None
                if isolation.INTERACTIVE_CONFIRMATIONS and request.form.get("confirm") != "yes":
                    msg = "<p class='err'>falta confirmación explícita</p>"
                else:
                    s = vmsess.create_session(name, sha)
                    msg = f"<p class='ok'>sesión creada: <code>{html.escape(s['id'])}</code></p>"
            elif action == "stage":
                s = vmsess.stage_artifact(sid)
                msg = (f"<p class='ok'>staging verificado por hash en guest: "
                       f"<code>{html.escape(s['staging']['guest_path'])}</code></p>")
            elif action == "collect":
                gp = request.form.get("guest_path", "").strip()
                if not gp:
                    msg = "<p class='err'>indica ruta guest a recolectar</p>"
                elif isolation.INTERACTIVE_CONFIRMATIONS and request.form.get("confirm") != "yes":
                    msg = "<p class='err'>falta confirmación explícita</p>"
                else:
                    s = vmsess.collect_evidence(sid, gp, recursive=bool(request.form.get("recursive")))
                    ev = s["evidence"][-1]
                    msg = (f"<p class='ok'>evidencia recolectada: sha256 <code>{ev.get('sha256', '-')[:16]}…</code> "
                           f"({ev.get('bytes', '?')} bytes)</p>")
            elif action == "finalize":
                s = vmsess.finalize_session(sid, request.form.get("note", ""))
                msg = f"<p class='ok'>sesión finalizada: <code>{html.escape(sid)}</code></p>"
            else:
                msg = "<p class='err'>acción desconocida</p>"
        except PermissionError as exc:
            msg = f"<p class='err'>gate: {html.escape(str(exc))}</p>"
        except Exception as exc:
            msg = f"<p class='err'>{html.escape(str(exc))}</p>"
    ch = vmsess.channel_status()
    gate_ok, gate_why = vmsess.gate_fresh()
    ch_cls = "ok" if ch.get("channel_up") else "err"
    ch_rows = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
                      for k, v in ch.items() if k != "probe_tail")
    chan = (f"<table><tr><th>propiedad</th><th>valor</th></tr>{ch_rows}"
            f"<tr><td>gate fresco</td><td class='{'ok' if gate_ok else 'err'}'>{html.escape(gate_why)}</td></tr></table>")
    rows = []
    for s in vmsess.list_sessions():
        sid = html.escape(s["id"])
        ev_n = len(s.get("evidence", []))
        staged = s.get("staging", {}).get("hash_verified")
        staged_txt = {True: "<span class='ok'>hash✓</span>", False: "<span class='err'>hash✗</span>", None: "—"}[staged]
        actions = ""
        if s["state"] in ("created", "staged", "executed", "collected") and s.get("artifact_sha256") and not s.get("staging"):
            actions += (f"<form method=post style='display:inline'><input type=hidden name=session value='{sid}'>"
                        f"<input type=hidden name=action value='stage'><button>stage</button></form> ")
        if s["state"] in ("staged", "executed", "collected"):
            actions += (f"<form method=post style='display:inline'><input type=hidden name=session value='{sid}'>"
                        f"<input type=hidden name=action value='collect'>"
                        f"<input name=guest_path placeholder='C:\\ruta\\guest' style='width:150px'>"
                        f"<label style='font-size:11px'><input type=checkbox name=confirm value=yes style='width:auto'>confirmo</label>"
                        f"<button>recolectar</button></form> "
                        f"<form method=post style='display:inline'><input type=hidden name=session value='{sid}'>"
                        f"<input type=hidden name=action value='finalize'>"
                        f"<input name=note placeholder='nota cierre' style='width:110px'><button>finalizar</button></form>")
        rows.append(f"<tr><td><code>{sid}</code></td><td>{html.escape(s['state'])}</td>"
                    f"<td>{html.escape(s.get('artifact_name') or '—')}</td><td>{staged_txt}</td>"
                    f"<td>{ev_n}</td><td>{html.escape(s.get('created', '')[:19])}</td><td>{actions}</td></tr>")
    table = ("<table><tr><th>sesión</th><th>estado</th><th>artefacto</th><th>staging</th><th>ev</th><th>creada</th><th>acciones</th></tr>"
             + ("".join(rows) if rows else "<tr><td colspan=7 class='empty'>sin sesiones gestionadas todavía</td></tr>") + "</table>")
    body = f"""<section><h2>Sesiones dinámicas — ciclo de vida DYN</h2>
<p>Ciclo formal create → stage → execute → collect → finalize sobre la VM real.
El staging verifica sha256 <b>dentro del guest</b>; la recolección trae evidencia con hash y manifiesto;
todo queda auditado en la cadena de aislamiento. <b>La ejecución de malware no se automatiza</b> —
sigue reservada a sesión explícita de VM aislada (el staging deja el artefacto listo y verificado).
Inventario histórico de evidencia: <a href='/informe/sesiones'>/informe/sesiones</a>.</p>
{msg}
<h3>Canal host↔VM (probe en vivo)</h3>
<p class='{ch_cls}'>canal {'<b>operativo</b>' if ch.get('channel_up') else 'caído'}</p>
{chan}
<h3>Nueva sesión</h3>
<form method=post><input type=hidden name=action value='create'>
<input name=name placeholder='nombre-sesion' required> <input name=sha256 placeholder='sha256 artefacto (opcional)' style='width:340px'>
<label style='color:#d29922'><input type=checkbox name=confirm value=yes style='width:auto;margin-right:4px'>confirmo</label>
<button>crear sesión</button></form>
<h3>Sesiones gestionadas</h3>
{table}
</section>"""
    return page(body)


CORR_CACHE: dict = {"ts": 0.0, "data": None}


def get_correlation_data() -> dict:
    """Correlación req/resp global cacheada (600 s): todos los infra-hits + sysmon."""
    now = time.time()
    if CORR_CACHE["data"] is not None and now - CORR_CACHE["ts"] < 600:
        return CORR_CACHE["data"]
    files = []
    all_events = []
    for xml in sorted((REPO / "derived" / "lab" / "dyn").rglob("*sysmon*.xml")):
        try:
            all_events.extend(dyntel.parse_sysmon_events(xml))
        except Exception:
            continue
    for log in sorted((REPO / "derived" / "lab" / "dyn").rglob("*hits*.log")):
        entries = dyntel.parse_infra_hits(log)
        if not entries:
            continue
        rr = dyntel.correlate_reqresp(entries)
        attr = dyntel.attribute_processes(entries, all_events)
        files.append({
            "file": str(log.relative_to(REPO)).replace("\\", "/"),
            "session": log.parent.name,
            "entries": len(entries),
            "pairs": len(rr["pairs"]),
            "orphan_req": len(rr["orphan_requests"]),
            "orphan_resp": len(rr["orphan_responses"]),
            "attributed": len(attr["attributed"]),
            "hits": attr["hits"],
            "latencies": [p["latency_ms"] for p in rr["pairs"]],
            "sample_pairs": [
                {"target": p["key"][3], "status": p["resp"].get("status", "?"),
                 "latency_ms": p["latency_ms"], "label": p["resp"].get("label", "-"),
                 "ua": p["req"].get("ua", "-")[:60]}
                for p in rr["pairs"][:12]
            ],
            "sample_attr": [
                {"target": r["hit"].get("target") or r["hit"].get("qname", "?"),
                 "image": r["process"]["image"].split("\\")[-1] if r["process"] else None,
                 "ts": r["hit"]["ts"][:19]}
                for r in attr["attributed"][:15]
            ],
        })
    data = {"generated": evidence.utcnow(), "files": files,
            "total_pairs": sum(f["pairs"] for f in files),
            "total_attributed": sum(f["attributed"] for f in files),
            "total_hits": sum(f["hits"] for f in files)}
    CORR_CACHE.update(ts=now, data=data)
    return data


@app.route("/dyn/correlacion")
def dyn_correlacion():
    """LOG — correlación req/resp: peticiones infra-server emparejadas con sus
    respuestas (clave exacta proto+puerto+método+target) y atribución a procesos
    vía SourcePort Sysmon. Documenta honestamente los huecos de cobertura."""
    fmt = request.args.get("fmt", "html")
    data = get_correlation_data()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "correlacion-reqresp", "formato": fmt, "ficheros": len(data["files"]),
    })
    if fmt == "json":
        return _report_response(data, fmt, "correlacion-reqresp")
    rows = []
    for f in data["files"]:
        cov = f"{f['attributed']}/{f['hits']}" if f["hits"] else "—"
        lat = f" · latencia mediana {sorted(f['latencies'])[len(f['latencies']) // 2]} ms" if f["latencies"] else ""
        rows.append(f"<tr><td><code>{html.escape(f['file'][-58:])}</code></td><td>{f['entries']}</td>"
                    f"<td>{f['pairs']}</td><td>{f['orphan_req']}/{f['orphan_resp']}</td>"
                    f"<td>{html.escape(cov)}{lat}</td></tr>")
    main_file = max(data["files"], key=lambda f: f["pairs"], default=None)
    pairs_rows = ""
    if main_file:
        for sp in main_file["sample_pairs"]:
            pairs_rows += (f"<tr><td>{html.escape(sp['target'][:70])}</td><td>{html.escape(str(sp['status']))}</td>"
                           f"<td>{sp['latency_ms']} ms</td><td>{html.escape(sp['label'])}</td>"
                           f"<td><small>{html.escape(sp['ua'])}</small></td></tr>")
    attr_rows = ""
    for f in data["files"]:
        for a in f["sample_attr"]:
            if a["image"]:
                attr_rows += (f"<tr><td>{html.escape(a['ts'])}</td><td>{html.escape(a['target'][:60])}</td>"
                              f"<td><b>{html.escape(a['image'])}</b></td><td><code>{html.escape(f['session'][:30])}</code></td></tr>")
    body = f"""<section><h2>Correlación req/resp — infra simulada ↔ Sysmon</h2>
<p>Emparejamiento de peticiones HTTP al infra-server simulado con sus respuestas por clave exacta
(proto+puerto origen+método+target) y atribución a procesos vía <code>SourcePort</code> de Sysmon EID 3
(el divert loopback preserva el socket cliente, así que el puerto efímero coincide).
<b>Limitación honesta</b>: la atribución solo cubre ventanas donde coexistan hits y export Sysmon —
varias ventanas de hits caen en huecos entre exports (las capturas pcap tampoco solapan con los exports
con red: terminan antes; la telemetría de red de esas detonaciones no existe).
Export: <a href='/dyn/correlacion?fmt=json'>JSON</a>.</p>
<p>{len(data['files'])} logs de hits · <b>{data['total_pairs']} pares req/resp</b> emparejados ·
<b>{data['total_attributed']}/{data['total_hits']}</b> hits atribuidos a proceso</p>
<h3>Por fichero</h3>
<table><tr><th>log</th><th>entradas</th><th>pares</th><th>huérfanos req/resp</th><th>atribución</th></tr>
{''.join(rows)}</table>
{f"<h3>Pares req/resp — {html.escape(main_file['file'][-50:])}</h3><table><tr><th>target</th><th>status</th><th>latencia</th><th>label</th><th>user-agent</th></tr>{pairs_rows}</table>" if main_file else ""}
{f"<h3>Atribución a procesos (SourcePort exacto)</h3><table><tr><th>ts</th><th>target</th><th>proceso</th><th>sesión</th></tr>{attr_rows}</table>" if attr_rows else "<p class='empty'>sin atribuciones en las ventanas cubiertas</p>"}
</section>"""
    return page(body)


@app.route("/dyn/sysmon")
def dyn_sysmon():
    fmt = request.args.get("fmt", "html")
    reg = load_registry()
    artifact_names = dyntel.registry_executable_names(reg)
    sessions = dyntel.ingest_sysmon(artifact_names=artifact_names)
    evidence.append_event("exportacion", None, {
        "tipo-informe": "telemetria-sysmon", "formato": fmt, "ficheros": len(sessions),
    })
    if fmt == "json":
        return _report_response({"generated": evidence.utcnow(), "tipo": "telemetria-sysmon",
                                 "sessions": sessions}, "json", "telemetria-sysmon")
    if fmt in ("md", "pdf"):
        lines = ["# Telemetría Sysmon — ingesta pasiva de evidencia capturada", "",
                 f"Generado: {evidence.utcnow()} · {len(sessions)} exports Sysmon", ""]
        for sess in sessions:
            lines += [f"## `{sess['file']}`", "",
                      f"- eventos: **{sess['total']}** ({(sess['ts_first'] or '?')[:19]} → {(sess['ts_last'] or '?')[:19]})",
                      "- por tipo: " + ", ".join(f"{k}×{v}" for k, v in list(sess["by_type"].items())[:8]),
                      ""]
            if sess["top_processes"]:
                lines.append("- procesos: " + ", ".join(f"{n}×{c}" for n, c in sess["top_processes"][:6]))
            if sess["top_dns"]:
                lines.append("- DNS: " + ", ".join(f"{n}×{c}" for n, c in sess["top_dns"][:6]))
            if sess["top_dest_ips"]:
                lines.append("- destinos: " + ", ".join(f"{n}×{c}" for n, c in sess["top_dest_ips"][:6]))
            corr = sess.get("correlation") or {}
            if corr:
                lines.append("- **artefactos del corpus observados**: " + ", ".join(
                    f"`{name}` ({h['events']} ev, tipos {h['types']})" for name, h in corr.items()))
            lines.append("")
        return _report_response(chr(10).join(lines) + chr(10), fmt, "telemetria-sysmon")
    rows = "".join(
        f"<tr><td><code>{sess['file']}</code></td><td>{sess['total']}</td>"
        f"<td>{(sess['ts_first'] or '?')[:19]} → {(sess['ts_last'] or '?')[:19]}</td>"
        f"<td>{', '.join(f'{k}×{v}' for k, v in list(sess['by_type'].items())[:5])}</td>"
        f"<td>{', '.join(n for n, _ in sess['top_processes'][:4])}</td>"
        f"<td>{', '.join(f'<code>{n}</code>×{h['events']}' for n, h in (sess.get('correlation') or {}).items()) or '—'}</td></tr>"
        for sess in sessions)
    total_corr = sum(len(s.get("correlation") or {}) for s in sessions)
    body = f"""<section><h2>Telemetría Sysmon — ingesta pasiva</h2>
<p>{len(sessions)} exports XML ingeridos · export: <a href='/dyn/sysmon?fmt=md'>MD</a> ·
<a href='/dyn/sysmon?fmt=json'>JSON</a> · <a href='/dyn/sysmon?fmt=pdf'>PDF</a> ·
correlación con corpus: <strong>{total_corr}</strong> artefacto(s) observado(s)</p>
<table><tr><th>archivo</th><th>eventos</th><th>rango UTC</th><th>tipos principales</th><th>procesos top</th><th>corpus</th></tr>
{rows or "<tr><td colspan=6 class='empty'>sin exports sysmon</td></tr>"}</table></section>"""
    return page(body)


@app.route("/dyn/logs")
def dyn_logs():
    q = request.args.get("q", "").strip()
    fmt = request.args.get("fmt", "html")
    out = dyntel.search_dyn_logs(q) if q else {"query": q, "results": [], "scanned": 0, "skipped": 0}
    if q:
        evidence.append_event("exportacion", None, {
            "tipo-informe": "busqueda-logs-dinamicos", "formato": fmt,
            "hits": len(out["results"]), "ficheros": out["scanned"],
        })
    if fmt == "json":
        return _report_response({"generated": evidence.utcnow(), "tipo": "busqueda-logs-dinamicos", **out},
                                "json", "busqueda-logs")
    rows = "".join(
        f"<tr><td><code>{html.escape(r['session'])}</code></td><td><code>{html.escape(r['file'].split('/')[-1])}</code></td>"
        f"<td>{r['line']}</td><td><code>{html.escape(r['text'])}</code></td></tr>"
        for r in out["results"])
    err_section = ""
    if not q:
        repeated = dyntel.find_repeated_errors()
        err_section = ("<h3>Errores repetidos en la telemetría (patrones normalizados)</h3>"
                       "<table><tr><th>nº</th><th>patrón</th><th>sesiones</th></tr>" + "".join(
                           f"<tr><td>{r['count']}</td><td><code>{html.escape(r['pattern'][:120])}</code></td>"
                           f"<td><small>{html.escape(', '.join(r['sessions']))}</small></td></tr>"
                           for r in repeated[:15]) + "</table>")
    body = f"""<section><h2>Búsqueda en telemetría textual dinámica</h2>
<p>Búsqueda pasiva línea a línea sobre los logs/exports capturados en la VM aislada
(txt/log/jsonl/csv/md/json; XML excluido —Sysmon tiene vista propia en <a href='/dyn/sysmon'>/dyn/sysmon</a>).</p>
<form method=get style='display:flex;gap:8px;margin-bottom:10px'>
<input name=q value='{html.escape(q)}' placeholder='término a buscar (ej. schtasks, 8.8.8.8, patchupdate411)' style='flex:3'>
<button>buscar</button></form>
{f"<p><strong>{len(out['results'])}</strong> coincidencias en {out['scanned']} ficheros escaneados ({out['skipped']} omitidos por tamaño) · <a href='/dyn/logs?q={html.escape(q)}&fmt=json'>JSON</a></p>" if q else ""}
{f"<table><tr><th>sesión</th><th>fichero</th><th>línea</th><th>contenido</th></tr>{rows}</table>" if out["results"] else ""}
{err_section}
</section>"""
    return page(body)


@app.route("/dyn/capturas")
def dyn_capturas():
    fmt = request.args.get("fmt", "html")
    inv = dyntel.inventory_captures()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "inventario-capturas", "formato": fmt,
        "pcaps": len(inv["pcaps"]), "frame-dirs": len(inv["frames"]),
    })
    if fmt == "json":
        return _report_response({"generated": evidence.utcnow(), "tipo": "inventario-capturas", **inv},
                                "json", "inventario-capturas")
    rows = ""
    for pc in inv["pcaps"]:
        conv_html = ""
        if pc.get("packets", 0) > 0:
            decoded = dyntel.decode_pcap_conversations(REPO / pc["file"])
            if not decoded.get("error"):
                conv_html = "<br>".join(
                    f"<small><code>{html.escape(c['src'])}:{c['sport']} → {html.escape(c['dst'])}:{c['dport']}</code> {c['proto']}×{c['packets']}</small>"
                    for c in decoded["conversations"][:5])
                protos = ", ".join(f"{k}×{v}" for k, v in decoded["protocols"].items())
                conv_html = f"<small>{html.escape(protos)} · {decoded['unique_conversations']} conversaciones</small><br>" + conv_html
        rows += (f"<tr><td><code>{html.escape(pc['file'])}</code></td><td>{pc.get('packets', 0)}</td>"
                 f"<td>{pc.get('size', 0):,}</td><td>{html.escape((pc.get('ts_first') or '—')[:19])} → {html.escape((pc.get('ts_last') or '—')[:19])}</td>"
                 f"<td>{html.escape(pc.get('error') or '')}</td><td>{conv_html}</td></tr>")
    frame_rows = "".join(
        f"<tr><td><code>{html.escape(d)}</code></td><td>{n}</td></tr>"
        for d, n in sorted(inv["frames"].items()))
    total_packets = sum(pc.get("packets", 0) for pc in inv["pcaps"])
    body = f"""<section><h2>Capturas de red y frames C2 — inventario pasivo</h2>
<p>{len(inv['pcaps'])} pcaps ({total_packets:,} paquetes totales) · {sum(inv['frames'].values())} frames C2 en {len(inv['frames'])} directorios ·
parseo de cabeceras sin contenido de paquetes · <a href='/dyn/capturas?fmt=json'>JSON</a></p>
<h3>pcap</h3>
<table><tr><th>archivo</th><th>paquetes</th><th>bytes fichero</th><th>rango UTC</th><th>nota</th><th>protocolos/conversaciones top</th></tr>
{rows or "<tr><td colspan=6 class='empty'>sin capturas pcap</td></tr>"}</table>
<h3>frames C2 (cubiertos además por el catálogo Pulsar)</h3>
<table><tr><th>directorio</th><th>frames</th></tr>
{frame_rows or "<tr><td colspan=2 class='empty'>sin frames</td></tr>"}</table></section>"""
    return page(body)


def compute_comparison(art_a: dict, art_b: dict, scan: dict, inv: dict, graph: dict) -> dict:
    sha_a, sha_b = art_a["sha256"], art_b["sha256"]
    caps_a = sorted({c for r in scan["rows"] if r["artifact"] == art_a["name"] for c in r.get("capabilities", [])})
    caps_b = sorted({c for r in scan["rows"] if r["artifact"] == art_b["name"] for c in r.get("capabilities", [])})
    iocs_a = {v for v, e in inv.items() if art_a["name"] in e.get("artifacts", [])}
    iocs_b = {v for v, e in inv.items() if art_b["name"] in e.get("artifacts", [])}
    direct = [e for e in graph["edges"] if {e["source"], e["target"]} == {sha_a, sha_b}]
    same_final = any(r["artifact"] == art_a["name"] and r2["artifact"] == art_b["name"]
                     and r.get("final_sha256") and r.get("final_sha256") == r2.get("final_sha256")
                     for r in scan["rows"] for r2 in scan["rows"])
    shared_caps = sorted(set(caps_a) & set(caps_b))
    shared_iocs = sorted(iocs_a & iocs_b)
    if sha_a == sha_b:
        verdict = "mismo artefacto"
    elif same_final:
        verdict = "mismo payload final byte a byte (builds/empaquetados distintos del mismo código)"
    elif direct:
        verdict = f"relacionados en grafo: {direct[0]['type']} ({direct[0]['confidence']})"
    elif shared_caps or shared_iocs:
        verdict = "relacionados por capacidades/infraestructura compartida"
    else:
        verdict = "sin relación directa conocida"
    return {
        "a": {"name": art_a["name"], "sha256": sha_a, "family": art_a.get("family"),
                "type": art_a.get("type"), "size": art_a.get("size"), "capabilities": caps_a},
        "b": {"name": art_b["name"], "sha256": sha_b, "family": art_b.get("family"),
                "type": art_b.get("type"), "size": art_b.get("size"), "capabilities": caps_b},
        "shared_capabilities": shared_caps, "shared_iocs": shared_iocs,
        "verdict": verdict, "same_final_payload": same_final,
        "edges": [{"type": e["type"], "confidence": e["confidence"], "evidence": e["evidence"]} for e in direct],
        "strings": _batch_field_diff(scan, art_a["name"], art_b["name"], "interesting_strings"),
        "functions": _batch_field_diff(scan, art_a["name"], art_b["name"], "function_names"),
    }


def _batch_field_diff(scan: dict, name_a: str, name_b: str, field: str) -> dict:
    """Diff de campos lista del batch-scan (interesting_strings/function_names)
    agregados por artefacto sobre todas sus entradas desenvueltas."""
    vals_a: set = set()
    vals_b: set = set()
    for row in scan["rows"]:
        if row["artifact"] == name_a:
            vals_a.update(row.get(field) or [])
        if row["artifact"] == name_b:
            vals_b.update(row.get(field) or [])
    return {
        "shared": sorted(vals_a & vals_b),
        "only_a": sorted(vals_a - vals_b), "only_b": sorted(vals_b - vals_a),
        "in_batch": bool(vals_a or vals_b),
    }


def build_comparison_md(cmp: dict, generated: str) -> str:
    lines = [
        f"# Comparación {cmp['a']['name']} ↔ {cmp['b']['name']}", "",
        f"Generado: {generated} · comparador pasivo data-driven", "",
        f"## Veredicto: {cmp['verdict']}", "",
        "| campo | A | B |", "|---|---|---|",
        f"| artefacto | {cmp['a']['name']} | {cmp['b']['name']} |",
        f"| sha256 | `{cmp['a']['sha256'][:32]}…` | `{cmp['b']['sha256'][:32]}…` |",
        f"| familia | {cmp['a']['family'] or '—'} | {cmp['b']['family'] or '—'} |",
        f"| tipo | {cmp['a']['type'] or '—'} | {cmp['b']['type'] or '—'} |",
        f"| bytes | {cmp['a']['size'] or 0:,} | {cmp['b']['size'] or 0:,} |",
        "", f"## Capacidades compartidas ({len(cmp['shared_capabilities'])})", "",
    ]
    for cap in cmp["shared_capabilities"]:
        lines.append(f"- `{cap}`")
    if not cmp["shared_capabilities"]:
        lines.append("Ninguna.")
    lines += ["", f"## IOCs compartidos ({len(cmp['shared_iocs'])})", ""]
    for ioc in cmp["shared_iocs"][:30]:
        lines.append(f"- `{ioc}`")
    if not cmp["shared_iocs"]:
        lines.append("Ninguno.")
    lines += ["", f"## Aristas directas del grafo ({len(cmp['edges'])})", "",
              "| tipo | confianza | evidencia |", "|---|---|---|"]
    for edge in cmp["edges"]:
        lines.append(f"| {edge['type']} | {edge['confidence']} | {str(edge['evidence'])[:100]} |")
    if not cmp["edges"]:
        lines.append("| — | — | sin aristas directas |")
    lines += ["", "## Capacidades por artefacto", "",
              "| A | B |", "|---|---|"]
    maxlen = max(len(cmp["a"]["capabilities"]), len(cmp["b"]["capabilities"]), 1)
    ca = cmp["a"]["capabilities"] + [""] * maxlen
    cb = cmp["b"]["capabilities"] + [""] * maxlen
    for i in range(maxlen):
        lines.append(f"| {ca[i]} | {cb[i]} |")
    for title, key in (("strings de interés", "strings"), ("funciones", "functions")):
        diff = cmp.get(key) or {}
        if diff.get("in_batch"):
            lines += ["", f"## Diff de {title} (batch-scan)", "",
                      f"- compartidos: {len(diff['shared'])} · solo A: {len(diff['only_a'])} · solo B: {len(diff['only_b'])}", ""]
            for v in diff["shared"][:20]:
                lines.append(f"  - compartido: `{v}`")
            for v in diff["only_a"][:10]:
                lines.append(f"  - solo A: `{v}`")
            for v in diff["only_b"][:10]:
                lines.append(f"  - solo B: `{v}`")
    return chr(10).join(lines) + chr(10)


@app.route("/cmp")
def cmp_artifacts():
    reg = load_registry()
    arts = sorted(reg.get("artifacts", []), key=lambda a: a["name"])
    sha_a = request.args.get("a", "")
    sha_b = request.args.get("b", "")
    options = "".join(f"<option value='{a['sha256']}'>{html.escape(a['name'])} ({a['sha256'][:10]})</option>" for a in arts)
    form = f"""<form method=get style='display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap'>
<select name=a><option value=''>artefacto A…</option>{options}</select>
<select name=b><option value=''>artefacto B…</option>{options}</select>
<button>comparar</button></form>"""
    art_a = next((a for a in arts if a["sha256"] == sha_a), None)
    art_b = next((a for a in arts if a["sha256"] == sha_b), None)
    if not art_a or not art_b or sha_a == sha_b:
        hint = "<p>Selecciona dos artefactos distintos para comparar lado a lado.</p>" if not (art_a and art_b) else "<p class='warn'>A y B son el mismo artefacto.</p>"
        return page(f"<section><h2>Comparador de artefactos</h2>{form}{hint}</section>")
    scan = get_pyi_batch()
    inv = get_iocs()
    graph = get_graph()
    cmp = compute_comparison(art_a, art_b, scan, inv, graph)
    caps_a, caps_b = cmp["a"]["capabilities"], cmp["b"]["capabilities"]
    shared_caps, shared_iocs = cmp["shared_capabilities"], cmp["shared_iocs"]
    verdict = cmp["verdict"]
    direct = [e for e in graph["edges"] if {e["source"], e["target"]} == {sha_a, sha_b}]
    fmt = request.args.get("fmt", "html")
    if fmt in ("md", "json", "pdf"):
        evidence.append_event("exportacion", None, {
            "tipo-informe": "comparacion-artefactos", "formato": fmt,
            "a": art_a["name"], "b": art_b["name"],
        })
        if fmt == "json":
            return _report_response({"generated": evidence.utcnow(), "tipo": "comparacion-artefactos", **cmp},
                                    "json", f"cmp-{art_a['name'][:20]}-vs-{art_b['name'][:20]}")
        return _report_response(build_comparison_md(cmp, evidence.utcnow()), fmt,
                                f"cmp-{art_a['name'][:20]}-vs-{art_b['name'][:20]}")
    def meta_rows(art):
        return (f"<tr><td>{html.escape(art['name'])}</td></tr>"
                f"<tr><td><small>{art['sha256'][:32]}…</small></td></tr>"
                f"<tr><td>{html.escape(art.get('family') or '—')} · {html.escape(art.get('type') or '—')} · {art.get('size') or 0:,} bytes</td></tr>")
    caps_html_a = "".join(f"<li>{html.escape(c)}{' <strong>compartida</strong>' if c in shared_caps else ''}</li>" for c in caps_a) or "<li>—</li>"
    caps_html_b = "".join(f"<li>{html.escape(c)}{' <strong>compartida</strong>' if c in shared_caps else ''}</li>" for c in caps_b) or "<li>—</li>"
    ioc_rows = "".join(f"<tr><td><code>{html.escape(v)}</code></td></tr>" for v in shared_iocs[:20])
    edge_rows = "".join(f"<tr><td>{html.escape(e['type'])}</td><td>{html.escape(e['confidence'])}</td><td><small>{html.escape(str(e['evidence'])[:120])}</small></td></tr>" for e in direct)
    def diff_rows(diff):
        if not diff["in_batch"]:
            return "<tr><td colspan=3 class='empty'>artefactos no cubiertos por el batch-scan</td></tr>"
        rows = "".join(f"<tr><td><code>{html.escape(v)}</code></td><td></td><td></td></tr>" for v in diff["shared"][:15])
        rows += "".join(f"<tr><td></td><td><code>{html.escape(v)}</code></td><td></td></tr>" for v in diff["only_a"][:10])
        rows += "".join(f"<tr><td></td><td></td><td><code>{html.escape(v)}</code></td></tr>" for v in diff["only_b"][:10])
        return rows
    str_diff_rows = diff_rows(cmp["strings"])
    fn_diff_rows = diff_rows(cmp["functions"])
    evidence.append_event("exportacion", None, {"tipo-informe": "comparacion-artefactos", "formato": "html"})
    body = f"""<section><h2>Comparador de artefactos</h2>{form}
<h3>Veredicto: {html.escape(verdict)}</h3>
<table><tr><th>A</th><th>B</th></tr><tr><td><table>{meta_rows(art_a)}</table></td><td><table>{meta_rows(art_b)}</table></td></tr></table>
<h3>Capacidades batch-scan ({len(shared_caps)} compartidas)</h3>
<table><tr><th>A — {html.escape(art_a['name'])}</th><th>B — {html.escape(art_b['name'])}</th></tr>
<tr><td><ul>{caps_html_a}</ul></td><td><ul>{caps_html_b}</ul></td></tr></table>
<h3>IOCs compartidos ({len(shared_iocs)})</h3>
<table>{ioc_rows or "<tr><td class='empty'>ninguno compartido</td></tr>"}</table>
<h3>Aristas directas en el grafo ({len(direct)})</h3>
<table><tr><th>tipo</th><th>confianza</th><th>evidencia</th></tr>{edge_rows or "<tr><td colspan=3 class='empty'>sin aristas directas</td></tr>"}</table>
<h3>Diff de strings de interés (batch-scan)</h3>
<table><tr><th>compartidos</th><th>solo A</th><th>solo B</th></tr>{str_diff_rows}</table>
<h3>Diff de funciones (batch-scan)</h3>
<table><tr><th>compartidas</th><th>solo A</th><th>solo B</th></tr>{fn_diff_rows}</table>
</section>"""
    return page(body)


@app.route("/buscar")
def buscar_global():
    q = request.args.get("q", "").strip()
    results = {"artefactos": [], "informes": [], "iocs": [], "telemetria": 0}
    if q:
        needle = q.lower()
        reg = load_registry()
        for art in reg.get("artifacts", []):
            if (needle in art["name"].lower() or needle in art["sha256"].lower()
                    or needle in (art.get("family") or "").lower()):
                results["artefactos"].append(art)
        analysis_dir = REPO / "reports" / "analysis"
        if analysis_dir.exists():
            for file in sorted(analysis_dir.glob("*.md")):
                if needle in file.name.lower():
                    results["informes"].append(file.name)
        inv = get_iocs()
        for value, entry in inv.items():
            if needle in value.lower():
                results["iocs"].append((value, entry["type"], len(entry["artifacts"])))
    art_rows = "".join(
        f"<tr><td><a href='/artefacto/{a['sha256']}'>{html.escape(a['name'])}</a></td>"
        f"<td>{html.escape(a.get('family') or '—')}</td><td><small>{a['sha256'][:20]}…</small></td></tr>"
        for a in results["artefactos"][:25])
    rep_rows = "".join(
        f"<tr><td><a href='/reporte/reports/analysis/{html.escape(name)}'>{html.escape(name)}</a></td></tr>"
        for name in results["informes"][:25])
    ioc_rows = "".join(
        f"<tr><td><code>{html.escape(v)}</code></td><td>{html.escape(t)}</td><td>{n}</td></tr>"
        for v, t, n in results["iocs"][:25])
    telemetry_note = ""
    if q:
        telemetry_note = (f"<p>¿En telemetría dinámica? <a href='/dyn/logs?q={html.escape(q)}'>buscar «{html.escape(q)}» en logs capturados</a> · "
                          f"<a href='/dyn/sysmon'>vista Sysmon</a></p>")
    body = f"""<section><h2>Búsqueda global</h2>
<form method=get style='display:flex;gap:8px;margin-bottom:12px'>
<input name=q value='{html.escape(q)}' placeholder='artefacto, sha256, familia, informe o IOC…' style='flex:3' autofocus>
<button>buscar</button></form>
{telemetry_note}
<h3>Artefactos ({len(results['artefactos'])})</h3>
<table><tr><th>nombre</th><th>familia</th><th>sha256</th></tr>{art_rows or '<tr><td colspan=3 class=empty>sin coincidencias</td></tr>'}</table>
<h3>Informes de análisis ({len(results['informes'])})</h3>
<table>{rep_rows or '<tr><td class=empty>sin coincidencias</td></tr>'}</table>
<h3>IOCs ({len(results['iocs'])})</h3>
<table><tr><th>valor</th><th>tipo</th><th>artefactos</th></tr>{ioc_rows or '<tr><td colspan=3 class=empty>sin coincidencias</td></tr>'}</table>
</section>"""
    return page(body)


@app.route("/cmp/multi")
def cmp_multi():
    reg = load_registry()
    arts = sorted(reg.get("artifacts", []), key=lambda a: a["name"])
    selected = request.args.getlist("s")
    options = "".join(f"<option value='{a['sha256']}'{' selected' if a['sha256'] in selected else ''}>"
                      f"{html.escape(a['name'])}</option>" for a in arts)
    form = (f"<form method=get action='/cmp/multi' style='margin-bottom:12px'>"
            f"<select name=s multiple size=10 style='min-width:340px'>{options}</select>"
            f"<button style='vertical-align:top'>comparar selección</button></form>")
    chosen = [a for a in arts if a["sha256"] in selected]
    if len(chosen) < 2:
        return page(f"<section><h2>Comparación múltiple</h2><p>Selecciona 2+ artefactos (ctrl+clic) — matrices de capacidades, strings y funciones del batch-scan.</p>{form}</section>")
    scan = get_pyi_batch()
    inv = get_iocs()
    caps_by_art = {a["name"]: sorted({c for r in scan["rows"] if r["artifact"] == a["name"] for c in r.get("capabilities", [])}) for a in chosen}
    all_caps = sorted({c for caps in caps_by_art.values() for c in caps})
    freq = {c: sum(1 for caps in caps_by_art.values() if c in caps) for c in all_caps}
    matrix_cols = sorted(all_caps, key=lambda c: (-freq[c], c))[:18]
    head = "".join(f"<th><small>{html.escape(c)}</small></th>" for c in matrix_cols)
    rows = ""
    for a in chosen:
        cells = "".join(f"<td>{'✓' if c in caps_by_art[a['name']] else ''}</td>" for c in matrix_cols)
        rows += f"<tr><td><a href='/artefacto/{a['sha256']}'>{html.escape(a['name'])}</a></td>{cells}</tr>"
    str_sets = {}
    fn_sets = {}
    for a in chosen:
        str_sets[a["name"]] = {v for r in scan["rows"] if r["artifact"] == a["name"] for v in (r.get("interesting_strings") or [])}
        fn_sets[a["name"]] = {v for r in scan["rows"] if r["artifact"] == a["name"] for v in (r.get("function_names") or [])}
    def intersections(sets):
        vals = list(sets.values())
        if not vals or not any(vals):
            return set(), False
        return set.intersection(*vals) if all(vals) else set(), any(vals)
    shared_str, in_batch_str = intersections(str_sets)
    shared_fn, in_batch_fn = intersections(fn_sets)
    ioc_sets = {a["name"]: {v for v, e in inv.items() if a["name"] in e.get("artifacts", [])} for a in chosen}
    shared_iocs = set.intersection(*ioc_sets.values()) if all(ioc_sets.values()) else set()
    str_html = "".join(f"<li><code>{html.escape(v)}</code></li>" for v in sorted(shared_str)[:20]) or "<li>—</li>"
    fn_html = "".join(f"<li><code>{html.escape(v)}</code></li>" for v in sorted(shared_fn)[:20]) or "<li>—</li>"
    ioc_html = "".join(f"<li><code>{html.escape(v)}</code></li>" for v in sorted(shared_iocs)[:20]) or "<li>—</li>"
    batch_note = "" if (in_batch_str or in_batch_fn) else "<p class='warn'>Ninguno de los seleccionados está cubierto por el batch-scan PyInstaller — strings/funciones no disponibles.</p>"
    evidence.append_event("exportacion", None, {"tipo-informe": "comparacion-multiple", "formato": "html", "artefactos": len(chosen)})
    body = f"""<section><h2>Comparación múltiple — {len(chosen)} artefactos</h2>{form}{batch_note}
<h3>Matriz de capacidades batch-scan</h3>
<table><tr><th>artefacto</th>{head}</tr>{rows}</table>
<h3>Strings de interés comunes a todos ({len(shared_str)})</h3><ul>{str_html}</ul>
<h3>Funciones comunes a todos ({len(shared_fn)})</h3><ul>{fn_html}</ul>
<h3>IOCs comunes a todos ({len(shared_iocs)})</h3><ul>{ioc_html}</ul>
</section>"""
    return page(body)


@app.route("/infra")
def infra_panel():
    """INF primer corte: inventario de la superficie del laboratorio.

    La única infraestructura del lab es esta consola (loopback) más los ficheros
    de estado derivados — se documenta honestamente ese alcance."""
    routes: dict[str, list[str]] = {}
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        prefix = "/" + str(rule.rule).strip("/").split("/")[0] if str(rule.rule) != "/" else "/"
        routes.setdefault(prefix, []).append(str(rule.rule))
    rows = "".join(
        f"<tr><td><code>{html.escape(prefix)}</code></td><td>{len(group)}</td>"
        f"<td><small>{html.escape(', '.join(sorted(group)[:6]))}{'…' if len(group) > 6 else ''}</small></td></tr>"
        for prefix, group in sorted(routes.items()))
    state_files = []
    for candidate in [LOCAL_STATE / "isolation_status.json", LOCAL_STATE / "isolation_audit.jsonl",
                      REPO / "derived" / "lab" / "custody" / "custody.jsonl",
                      REPO / "derived" / "lab" / "console" / "registry.json"]:
        state_files.append({
            "path": str(candidate.relative_to(REPO)).replace("\\", "/") if candidate.is_relative_to(REPO) else str(candidate),
            "exists": candidate.exists(),
            "bytes": candidate.stat().st_size if candidate.exists() else 0,
        })
    state_rows = "".join(
        f"<tr><td><code>{html.escape(f['path'])}</code></td><td>{'sí' if f['exists'] else 'no'}</td><td>{f['bytes']:,}</td></tr>"
        for f in state_files)
    try:
        status = isolation.load_status() if hasattr(isolation, "load_status") else {}
    except Exception:
        status = {}
    gate = html.escape(str(status.get("status", "desconocido")))
    body = f"""<section><h2>Infraestructura del laboratorio — inventario</h2>
<p>Alcance honesto: la única infraestructura de análisis es esta consola (bind
<code>{html.escape(CONSOLE_HOST)}</code>) más los ficheros de estado derivados y la VM aislada
(gestionada externamente). No hay servicios de red adicionales que inventariar.</p>
<h3>Servicio consola</h3>
<table><tr><th>propiedad</th><th>valor</th></tr>
<tr><td>bind</td><td><code>{html.escape(CONSOLE_HOST)}</code> (loopback obligatorio salvo --allow-remote)</td></tr>
<tr><td>gate aislamiento LAB-017</td><td>{gate}</td></tr>
<tr><td>rutas registradas</td><td>{sum(len(g) for g in routes.values())}</td></tr></table>
<h3>Superficie de rutas por prefijo</h3>
<table><tr><th>prefijo</th><th>nº</th><th>rutas</th></tr>{rows}</table>
<h3>Ficheros de estado</h3>
<table><tr><th>ruta</th><th>existe</th><th>bytes</th></tr>{state_rows}</table>
</section>"""
    return page(body)


@app.route("/informe/tecnico")
def informe_tecnico():
    fmt = request.args.get("fmt", "md")
    reg = load_registry()
    graph = get_graph()
    inv = get_iocs()
    scan = get_pyi_batch()
    catalog = get_pulsar_catalog()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {"tipo-informe": "tecnico", "formato": fmt})
    if fmt == "json":
        payload = {
            "generated": now, "tipo": "tecnico",
            "attack_chain": [{"source": e["source_name"], "target": e["target_name"],
                              "confidence": e["confidence"], "evidence": e["evidence"]}
                             for e in graph["edges"] if e["type"] == "descarga-a"],
            "capability_matrix": {cap: sorted({f"{r['artifact']}::{r['entry']}" for r in scan["rows"]
                                               if cap in r.get("capabilities", [])})
                                  for cap in sorted({c for r in scan["rows"] for c in r.get("capabilities", [])})},
            "pulsar_summary": catalog["summary"],
        }
        return _report_response(payload, fmt, "informe-tecnico")
    return _report_response(evidence.build_technical_report_md(reg, graph, inv, scan, catalog, now),
                            fmt, "informe-tecnico")


@app.route("/informe/adiciones")
def informe_adiciones():
    fmt = request.args.get("fmt", "md")
    reports = evidence.scan_analysis_reports()
    errata = evidence.parse_errata()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "adiciones", "formato": fmt, "errata": len(errata), "informes": len(reports),
    })
    if fmt == "json":
        return _report_response({"generated": now, "tipo": "adiciones", "errata": errata, "reports": reports},
                                fmt, "informe-adiciones")
    return _report_response(evidence.build_adiciones_report_md(reports, errata, now), fmt, "informe-adiciones")


@app.route("/informe/anexos")
def informe_anexos():
    fmt = request.args.get("fmt", "md")
    reg = load_registry()
    inv = get_iocs()
    custody = evidence.load_events()
    validation = evidence.validate_log()
    detections = evidence.inventory_detections()
    now = evidence.utcnow()
    evidence.append_event("exportacion", None, {
        "tipo-informe": "anexos", "formato": fmt, "artefactos": len(reg.get("artifacts", [])),
    })
    if fmt == "json":
        payload = {
            "generated": now, "tipo": "anexos",
            "artifacts": [{"name": a["name"], "sha256": a["sha256"], "family": a.get("family"),
                           "size": a.get("size"), "type": a.get("type")} for a in reg.get("artifacts", [])],
            "detections": detections,
            "custody": {"events": len(custody), "valid": validation.get("valid"),
                        "by_type": {t: sum(1 for e in custody if e["event"] == t)
                                    for t in sorted({e["event"] for e in custody})}},
        }
        return _report_response(payload, fmt, "informe-anexos")
    return _report_response(evidence.build_anexos_report_md(reg, inv, custody, validation, detections, now),
                            fmt, "informe-anexos")


# ------------------------------------------------------------- IOC inventory
IOC_CACHE: dict = {"ts": 0.0, "data": None}


def get_iocs(max_age: int = 300) -> dict:
    now = time.time()
    if IOC_CACHE["data"] is None or now - IOC_CACHE["ts"] > max_age:
        IOC_CACHE["data"] = iocinv.extract_iocs(REPO)
        IOC_CACHE["ts"] = now
    return IOC_CACHE["data"]


@app.route("/ioc")
def ioc_panel():
    inv = get_iocs()
    tipo = request.args.get("tipo", "")
    q = request.args.get("q", "").lower()
    items = sorted(inv.items(), key=lambda kv: (kv[1]["type"], kv[0]))
    if tipo:
        items = [(k, v) for k, v in items if v["type"] == tipo]
    if q:
        items = [(k, v) for k, v in items if q in k.lower() or q in "|".join(v["artifacts"]).lower()]
    types: dict[str, int] = {}
    for entry in inv.values():
        types[entry["type"]] = types.get(entry["type"], 0) + 1
    rows = []
    for value, entry in items[:400]:
        conf = "st-pass" if entry["confidence"] == "hecho" else "st-warn"
        arts = ", ".join(html.escape(a) for a in entry["artifacts"][:4]) or "<span class=fld>—</span>"
        rep = entry["first_report"]
        rep_html = f"<a href='{report_url(rep)}'>abrir</a>" if rep.endswith(".md") else html.escape(rep[:40])
        rows.append(f"<tr><td class=fld><b>{html.escape(value[:90])}</b></td><td>{html.escape(entry['type'])}</td>"
                    f"<td class='{conf}'>{entry['confidence']}</td><td class=fld>{arts}</td><td>{rep_html}</td></tr>")
    opts = "".join(f"<option {'selected' if tp == tipo else ''}>{tp}</option>" for tp in ["", "url", "dominio", "ip", "wallet", "email"])
    by_type = " · ".join(f"<b>{tp}</b> {n}" for tp, n in sorted(types.items()))
    body = f"""<section><h2>Inventario global de IOCs</h2>
<p><b>{len(inv)}</b> IOCs únicos extraídos pasivamente de informes y evidencias · {by_type}</p>
<p style='color:#8b949e'>Confianza hecho = extraído de código o documentación primaria; indicio = mención en informe.
Cada IOC abre el informe de origen. <a href='/ioc/export?fmt=json'>export json</a> · <a href='/ioc/export?fmt=csv'>csv</a> ·
<a href='/ioc/export?fmt=stix'>stix 2.1</a> — la exportación queda en custodia. Ruido de OS/loopback y URLs truncadas
filtrados; la extracción de IPs privadas se omite.</p>
<form method=get style='display:flex;gap:8px;margin-bottom:8px'>
<select name=tipo><option value=''>tipo…</option>{opts}</select>
<input name=q value='{html.escape(q)}' placeholder='buscar ioc/artefacto' style='flex:2'><button>filtrar</button></form>
<table><tr><th>IOC</th><th>tipo</th><th>confianza</th><th>artefactos mencionados</th><th>evidencia</th></tr>
{''.join(rows) or "<tr><td colspan=5 class=empty>sin resultados</td></tr>"}</table></section>"""
    return page(body)


@app.route("/ioc/export")
def ioc_export():
    fmt = request.args.get("fmt", "json")
    inv = get_iocs()
    evidence.append_event("exportacion", None, {"tipo-informe": "inventario-ioc", "formato": fmt, "iocs": len(inv)})
    from flask import Response
    if fmt == "csv":
        return Response(iocinv.export_csv(inv), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=iocs.csv"})
    if fmt == "stix":
        bundle = iocinv.export_stix(inv, generated=evidence.utcnow())
        errors = iocinv.validate_stix_bundle(bundle)
        if errors:
            return page("<p class='err'>validación STIX falló: " + html.escape("; ".join(errors[:5])) + "</p>"), 500
        return Response(json.dumps(bundle, ensure_ascii=False, indent=2), mimetype="application/stix+json",
                        headers={"Content-Disposition": "attachment; filename=iocs-stix21.json"})
    payload = {"generated": evidence.utcnow(), "count": len(inv), "iocs": {k: v for k, v in inv.items()}}
    return Response(json.dumps(payload, ensure_ascii=False, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=iocs.json"})


# ------------------------------------------------------------- extracción PyInstaller
def pyi_data_for(sha256: str):
    reg = load_registry()
    art = next((a for a in reg["artifacts"] if a["sha256"] == sha256), None)
    if not art:
        return None, None, None
    if str(art.get("path", "")).startswith("git-blob:"):
        data = oldws.recovered_bytes(art)
    else:
        apath = artifact_repo_path(art)
        try:
            data = apath.read_bytes() if apath and apath.exists() else None
        except OSError:
            data = None
    if data is None:
        return art, None, None
    return art, data, oldws.pyinstaller_info(data=data)


@app.route("/old/pyi/<sha256>/entry/<path:entry_name>")
def old_pyi_entry(sha256: str, entry_name: str):
    art, data, info = pyi_data_for(sha256)
    if not art or not info:
        return page("<p class='err'>artefacto o PyInstaller no encontrado</p>"), 404
    entry = next((e for e in info["entries"] if e["name"] == entry_name), None)
    if not entry:
        return page(f"<p class='err'>entrada {html.escape(entry_name)} no existe en el archivo</p>"), 404
    blob = oldws.extract_entry(data, info, entry)
    if blob is None:
        return page("<p class='err'>no se pudo descomprimir la entrada</p>"), 500
    evidence.append_event("extraccion", sha256, {
        "name": art["name"], "entrada": entry_name, "tipo": entry["type"],
        "size": len(blob), "evidence": "extracción pasiva zlib+marshal en memoria (PYI)",
    })
    analysis = oldws.analyze_marshalled(blob) if entry["type"] in {"s", "m", "M"} else {"strings": [], "names": [], "marshal_ok": False, "note": "tipo binario — solo hex"}
    string_pool = list(analysis.get("strings", []))
    final_profile = analysis.get("nested", {}).get("final_profile", {})
    string_pool.extend(final_profile.get("interesting_strings", []))
    string_pool = list(dict.fromkeys(string_pool))
    interesting = [st for st in string_pool if re.search(
        r"(?i)(https?://|webhook|schtasks|powershell|\.exe|/create|startup|remov|usb|wallet|discord|github|telegram|cookie|password|metamask|remote-debugging|taskkill|ipify|senddocument)", st)]
    other = [st for st in string_pool if st not in interesting]
    hex_lines = []
    for off in range(0, min(len(blob), 512), 16):
        chunk = blob[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        hex_lines.append(f"{off:08x}  {hexpart:<48s}  {asci}")
    body = f"""<section><h2>Extracción pasiva — {html.escape(art['name'])} :: {html.escape(entry_name)}</h2>
<p><a href='/old/pyi/{sha256}'>tabla PyInstaller</a> · <a href='/artefacto/{sha256}'>ficha</a> ·
tipo <b>{entry['type']}</b> ({html.escape(str(oldws.PYI_TYPES.get(entry['type'], '?')))} ·
{entry['compressed_size']:,} → <b>{len(blob):,}</b> bytes descomprimidos ·
marshal: {'<b class=st-pass>compatible</b>' if analysis.get('marshal_ok') else '<span class=st-warn>no compatible — strings crudos</span>'}</p>
<p style='color:#8b949e'>Extracción zlib en memoria, sin escribir ni ejecutar nada. marshal solo construye objetos
primitivos (no es pickle); los code objects se inspeccionan recursivamente sin instanciar ejecución.
La extracción queda registrada en la <a href='/custodia/artefacto/{sha256}'>cadena de custodia</a>.</p>
{f"<h3>Capacidades/IOCs destacados ({len(interesting)})</h3><pre style='border-color:#d29922'>" + html.escape(chr(10).join(interesting[:60])) + "</pre>" if interesting else ""}
{f"<h3>Loader detectado — capa desenvuelta pasivamente</h3><pre style='border-color:#3fb950'>" + html.escape(json.dumps(analysis["nested"], ensure_ascii=False, indent=1)) + "</pre>" if analysis.get("nested") else ""}
<h3>Strings extraídos ({len(other)})</h3><pre>{html.escape(chr(10).join(other[:80]))}</pre>
<h3>Nombre/imports del code object ({len(analysis.get('names', []))})</h3><pre>{html.escape(", ".join(analysis.get("names", [])[:60])) or "—"}</pre>
<h3>Hex (primeros 512 bytes)</h3><pre>{html.escape(chr(10).join(hex_lines))}</pre></section>"""
    return page(body)


# ------------------------------------------------------------- PYZ browsing
@app.route("/old/pyi/<sha256>/pyz")
def old_pyz_listing(sha256: str):
    art, data, info = pyi_data_for(sha256)
    if not art or not info:
        return page("<p class='err'>artefacto o PyInstaller no encontrado</p>"), 404
    mods = oldws.pyz_list(data, info)
    if mods is None:
        return page("<p class='err'>sin archivo PYZ interno parseable</p>"), 404
    q = request.args.get("q", "").lower()
    shown = [m for m in mods if q in m["name"].lower()] if q else mods
    rows = "".join(
        f"<tr><td><a href='/old/pyi/{sha256}/pyz/{html.escape(m['name'])}'>{html.escape(m['name'])}</a></td>"
        f"<td>{m['length']:,}</td></tr>" for m in shown[:500])
    body = f"""<section><h2>PYZ interno — {html.escape(art['name'])}</h2>
<p><a href='/old/pyi/{sha256}'>TOC PyInstaller</a> · <a href='/artefacto/{sha256}'>ficha</a> ·
<b>{len(mods)}</b> módulos empaquetados en el ZlibArchive. Las dependencias revelan capacidades:
librerías de red, cripto, o enumeración de procesos son fingerprint pasivo.</p>
<form method=get style='display:flex;gap:8px;margin-bottom:8px'>
<input name=q value='{html.escape(q)}' placeholder='filtrar módulo' style='flex:2'><button>filtrar</button></form>
<table><tr><th>módulo (pulsa para extraer pasivamente)</th><th>bytes zlib</th></tr>
{rows or "<tr><td colspan=2 class=empty>sin resultados</td></tr>"}</table></section>"""
    return page(body)


@app.route("/old/pyi/<sha256>/pyz/<path:modname>")
def old_pyz_module(sha256: str, modname: str):
    art, data, info = pyi_data_for(sha256)
    if not art or not info:
        return page("<p class='err'>artefacto o PyInstaller no encontrado</p>"), 404
    blob = oldws.pyz_extract(data, info, modname)
    if blob is None:
        return page(f"<p class='err'>módulo {html.escape(modname)} no extraíble del PYZ</p>"), 404
    evidence.append_event("extraccion", sha256, {
        "name": art["name"], "entrada": f"PYZ::{modname}", "tipo": "pyz-module",
        "size": len(blob), "evidence": "extracción pasiva PYZ zlib+marshal en memoria",
    })
    analysis = oldws.analyze_marshalled(blob)
    interesting = [st for st in analysis.get("strings", []) if re.search(
        r"(?i)(https?://|webhook|schtasks|powershell|\.exe|startup|remov|usb|wallet|discord|github|aes|encrypt|decrypt|password|cookie|token)", st)]
    other = [st for st in analysis.get("strings", []) if st not in interesting]
    body = f"""<section><h2>PYZ::{html.escape(modname)} — {html.escape(art['name'])}</h2>
<p><a href='/old/pyi/{sha256}/pyz'>listado PYZ</a> · {len(blob):,} bytes descomprimidos ·
marshal: {'<b class=st-pass>compatible</b>' if analysis.get('marshal_ok') else '<span class=st-warn>strings crudos</span>'} ·
extracción registrada en <a href='/custodia/artefacto/{sha256}'>custodia</a></p>
{f"<h3>IOCs/capacidades ({len(interesting)})</h3><pre style='border-color:#d29922'>" + html.escape(chr(10).join(interesting[:50])) + "</pre>" if interesting else ""}
<h3>Strings ({len(other)})</h3><pre>{html.escape(chr(10).join(other[:60]))}</pre>
<h3>Nombres ({len(analysis.get('names', []))})</h3><pre>{html.escape(", ".join(analysis.get("names", [])[:50])) or "—"}</pre></section>"""
    return page(body)


# ------------------------------------------------------------- workspace OLD
@app.route("/old")
def old_panel():
    groups = oldws.inventory()
    reg = load_registry()
    recovered_count = 0
    blob_total = 0
    for art in reg["artifacts"]:
        if str(art.get("path", "")).startswith("git-blob:"):
            blob_total += 1
            if oldws.recovered_for(art):
                recovered_count += 1
    rows = []
    for key, hits in sorted(groups.items()):
        if not hits:
            rows.append(f"<tr><td><b>{html.escape(key)}</b></td><td colspan=5 class='st-fail'>ausente del registro</td></tr>")
            continue
        for hit in hits:
            state_class = {"local": "st-pass", "recuperado": "st-pass", "solo-git-blob": "st-fail"}.get(hit["state"], "")
            rows.append(
                f"<tr><td><a href='/artefacto/{hit['sha256']}'>{html.escape(hit['name'])}</a><br>"
                f"<small style='color:#8b949e'>{html.escape(key)}</small></td>"
                f"<td>{hit['type']}</td><td>{hit['size']:,}</td>"
                f"<td class='{state_class}'><b>{hit['state']}</b></td>"
                f"<td>{hit['panel']}</td><td class='fld'>{html.escape(hit['note'])}</td></tr>")
    # panel PYI: binarios locales/recuperados con cookie
    pyi_rows = []
    for art in reg["artifacts"]:
        if art["type"] != "PE" or art["size"] > 25 * 1024 * 1024:
            continue
        cache_key = art["sha256"]
        info = PYI_CACHE.get(cache_key)
        if info is None:
            blob_data = oldws.recovered_bytes(art) if str(art.get("path", "")).startswith("git-blob:") else None
            apath = artifact_repo_path(art)
            if blob_data is not None:
                info = oldws.pyinstaller_info(data=blob_data) or False
            elif apath and apath.exists():
                info = oldws.pyinstaller_info(apath) or False
            else:
                info = False
            PYI_CACHE[cache_key] = info
        if info:
            pyi_rows.append(
                f"<tr><td><a href='/old/pyi/{art['sha256']}'>{html.escape(art['name'])}</a></td>"
                f"<td>{html.escape(info['python_version'])}</td><td>{html.escape(info.get('python_lib') or '—')}</td>"
                f"<td>{info['toc_entries']}</td><td>{info['package_len']:,}</td></tr>")
    pyi_table = ("<table><tr><th>binario</th><th>python</th><th>lib</th><th>entradas TOC</th><th>pkg bytes</th></tr>"
                 + "".join(pyi_rows) + "</table>") if pyi_rows else "<div class='empty'>sin PyInstaller detectados en ficheros accesibles</div>"
    mims_rar_path = REPO / "derived" / "osint-git-20261221" / "triage-wave1" / "mims.rar"
    mims_rar_html = "<div class='empty'>mims.rar no está disponible en derived/osint-git-20261221/triage-wave1</div>"
    if mims_rar_path.exists():
        rar = stan.analyze_rar(mims_rar_path)
        rar_rows = "".join(
            f"<tr><td class='fld'>{html.escape(entry['name'])}</td><td>{entry['size']:,}</td>"
            f"<td>{entry['compressed']:,}</td><td>{entry.get('compression_method', '?')}</td>"
            f"<td>{'sí' if entry.get('encrypted') else 'no'}</td><td>{html.escape(str(entry.get('crc32') or '—'))}</td></tr>"
            for entry in rar.get("entries", []))
        mims_rar_html = (
            f"<p>contenedor cuarentenado parseado pasivamente: <b>{rar.get('count', 0)} entrada(s)</b>, "
            f"{rar.get('encrypted_entries', 0)} cifrada(s); cabeceras cifradas: <b>{'sí' if rar.get('archive_encrypted') else 'no'}</b>. "
            "Solo inventario de metadata — no se descifra ni extrae en host.</p>"
            "<table><tr><th>entrada</th><th>bytes originales</th><th>empaquetados</th><th>método</th><th>cifrada</th><th>crc32</th></tr>"
            + rar_rows + "</table>")
    body = f"""<section><h2>OLD — artefactos olvidados, recuperación y paneles día-0</h2>
<p>blobs solo-git: <b>{recovered_count}/{blob_total} recuperados</b> verificados por sha256 en
<code>derived/recovered/</code> · regenerar con <code>python scripts/dynamic/old_workspace.py --recover</code>.
Las copias recuperadas alimentan automáticamente el análisis estático, strings y YARA de sus fichas.</p>
<table><tr><th>artefacto</th><th>tipo</th><th>bytes</th><th>estado</th><th>panel</th><th>nota</th></tr>
{''.join(rows)}</table></section>
<section><h2>PYI — estructura PyInstaller parseada pasivamente</h2>
<p style='color:#8b949e'>cookie MEI + tabla de contenidos sin ejecutar ni extraer; el detalle abre la lista de módulos embebidos.
<a href='/old/pyi-batch'>batch-scan type-'s'</a>.</p>
{pyi_table}</section>
<section><h2>MIMS / RUST — estado</h2>
<p class='warn'>mims.exe ya es analizable estáticamente tras la recuperación (ver su ficha). Su dinámico controlado
día-0 (MIMS-001..008) sigue pendiente y requiere sesión aislada con gate. Los stubs Rust (bazuken/baguvix/bathman/PAROHY.exe,
270KB uniformes) comparten tamaño — compararlos con el diff de <a href='/windate/scripts'>scripts</a> o CMP futuro.</p>
<h3>mims.rar — inventario RAR5 pasivo</h3>{mims_rar_html}</section>"""
    return page(body)


PYI_CACHE: dict = {}
PYI_BATCH_CACHE: dict = {}


@app.route("/old/pyi-batch")
def old_pyi_batch():
    if request.args.get("refresh") == "1":
        PYI_BATCH_CACHE.pop("scan", None)
        PYI_BATCH_CACHE.pop("ts", None)
    scan = get_pyi_batch()
    rows = []
    for row in scan["rows"]:
        caps = " ".join(f"<span class='chip st-pass'>{html.escape(cap)}</span>" for cap in row.get("capabilities", []))
        if not caps:
            caps = "<span style='color:#8b949e'>—</span>"
        transforms = " → ".join(row.get("transforms", [])) or "sin desenvolver"
        iocs = row.get("iocs", {})
        ioc_bits = []
        if iocs.get("telegram_bot_ids"):
            ioc_bits.append("bots " + ",".join(iocs["telegram_bot_ids"]))
        if iocs.get("telegram_chat_ids"):
            ioc_bits.append("chats " + ",".join(iocs["telegram_chat_ids"]))
        if iocs.get("extension_ids"):
            ioc_bits.append(f"{len(iocs['extension_ids'])} ext")
        if iocs.get("domains"):
            ioc_bits.append(f"{len(iocs['domains'])} dominios")
        state = f"<span class='st-fail'>{html.escape(row['error'])}</span>" if row.get("error") else caps
        rows.append(
            f"<tr><td><a href='/artefacto/{row['artifact_sha256']}'>{html.escape(row['artifact'])}</a><br>"
            f"<small style='color:#8b949e'>{html.escape(row['entry'])} · {row['entry_size']:,} bytes</small></td>"
            f"<td>{row.get('layers_unwrapped', 0)}</td><td class='fld'>{html.escape(transforms)}</td>"
            f"<td>{html.escape(str(row.get('final_kind') or '—'))}<br><small>{str(row.get('final_sha256') or '—')[:16]}"
            f"{' · ' + html.escape(str(row.get('marshal_format'))) if row.get('marshal_format') else ''}</small></td>"
            f"<td>{state}</td><td class='fld'>{html.escape(' · '.join(ioc_bits) or '—')}</td>"
            f"<td>{row['pyz_modules']}<br><small style='color:#8b949e'>{row['pyz_third_party_count']} raíces 3rd-party</small></td></tr>")
    family_rows = "".join(
        f"<tr><td><code>{html.escape(family['final_sha256'][:16])}</code></td><td>{len(family['members'])}</td>"
        f"<td class='fld'>{html.escape(', '.join(family['members']))}</td></tr>"
        for family in scan["final_families"] if family["final_sha256"] != "sin-final")
    body = f"""<section><h2>PYI batch — type-'s' desenvueltos pasivamente</h2>
<p><a href='/old'>volver a OLD</a> · <a href='/old/pyi-batch?refresh=1'>recalcular</a> ·
<b>{scan['entry_count']}</b> entradas type-'s' en <b>{scan['artifacts_with_type_s']}</b> artefactos ·
<b>{scan['unwrapped_count']}</b> con cadena invertida · <b>{scan['prysmax_count']}</b> perfiles stealer.
Todo se procesa en memoria; los tokens se redactan y no se escriben payloads.</p>
<table><tr><th>artefacto/entrada</th><th>capas</th><th>transformaciones</th><th>final</th><th>capacidades</th><th>IOCs seguros</th><th>PYZ</th></tr>
{''.join(rows)}</table></section>
<section><h2>Familias por hash final</h2>
<table><tr><th>final sha256</th><th>miembros</th><th>entradas</th></tr>{family_rows}</table></section>"""
    return page(body)


@app.route("/old/pyi/<sha256>")
def old_pyi_detail(sha256: str):
    reg = load_registry()
    art = next((a for a in reg["artifacts"] if a["sha256"] == sha256), None)
    if art is None:
        return page("<p class='err'>artefacto no encontrado</p>"), 404
    blob_data = oldws.recovered_bytes(art) if str(art.get("path", "")).startswith("git-blob:") else None
    if blob_data is not None:
        info = oldws.pyinstaller_info(data=blob_data)
    else:
        apath = artifact_repo_path(art)
        if not apath or not apath.exists():
            return page("<p class='err'>fichero no accesible</p>"), 404
        info = oldws.pyinstaller_info(apath)
    if not info:
        return page("<p class='err'>sin cookie PyInstaller en este binario</p>"), 404
    rows = []
    for entry in info["entries"][:600]:
        type_label = oldws.PYI_TYPES.get(entry["type"], entry["type"])
        highlight = " style='color:#d29922'" if entry["type"] == "s" and not entry["name"].startswith("pyi") else ""
        name_html = html.escape(entry["name"])
        if entry["type"] in {"s", "m", "M"}:
            name_html = f"<a href='/old/pyi/{sha256}/entry/{name_html}'>{name_html}</a>"
        rows.append(f"<tr><td{highlight}>{name_html}</td><td>{html.escape(type_label)}</td>"
                    f"<td>{entry['size']:,}</td><td>{entry['compressed_size']:,}</td>"
                    f"<td>{'sí' if entry['compressed'] else ''}</td></tr>")
    body = f"""<section><h2>PyInstaller TOC — {html.escape(art['name'])}</h2>
<p><a href='/old'>panel OLD</a> · <a href='/artefacto/{sha256}'>ficha</a> ·
python <b>{html.escape(info['python_version'])}</b> ({html.escape(info.get('python_lib') or '?')}) ·
{info['toc_entries']} entradas · paquete {info['package_len']:,} bytes · parseo pasivo, nada ejecutado ni extraído · <a href='/old/pyi/{sha256}/pyz'><b>explorar PYZ interno</b></a>.</p>
<p style='color:#8b949e'>entradas tipo <i>s/m/M</i> son <b>extraíbles pasivamente</b> — pulsa el nombre para zlib+marshal en memoria, con registro en custodia.</p>
<table><tr><th>nombre</th><th>tipo</th><th>bytes</th><th>comprimido</th><th>zlib</th></tr>
{''.join(rows)}</table></section>"""
    return page(body)


# ------------------------------------------------------------- artefactos
REGISTRY_JSON = LOCAL_STATE / "registry.json"


def load_registry() -> dict:
    if REGISTRY_JSON.exists():
        return json.loads(REGISTRY_JSON.read_text(encoding="utf-8"))
    return {"artifacts": [], "artifact_count": 0, "errors": []}


# ------------------------------------------------------------- workspace WS
def ws_state_class(state: str) -> str:
    if state in {"disponible", "documentado"}:
        return "st-pass"
    if state == "pendiente":
        return "st-fail"
    return "st-warn"


def ws_chip(label: str, state: str) -> str:
    return f"<span class='chip {ws_state_class(state)}'>{html.escape(label)}: {html.escape(state)}</span>"


def report_url(relpath: str, line: int = 0) -> str:
    url = "/reporte/" + quote(relpath, safe="/")
    return f"{url}#L{line}" if line else url


def evidence_ref(ref: str) -> str:
    if ref.startswith("reports/") or ref == "BACKLOG.md":
        return f"<a href='{report_url(ref)}'>{html.escape(ref)}</a>"
    return html.escape(ref)


def render_evidence_items(matches: list[dict], empty: str, limit: int = 8) -> str:
    if not matches:
        return f"<div class='empty'>{html.escape(empty)}</div>"
    cards = []
    for match in matches[:limit]:
        cats = " ".join(ws_chip(workspace.CATEGORY_LABELS.get(cat, cat), "documentado")
                        for cat in match.get("categories", []))
        excerpts = []
        for item in match.get("excerpts", [])[:3]:
            line = int(item.get("line", 0))
            excerpts.append(
                f"<li><a href='{report_url(match['path'], line)}'>L{line}</a> "
                f"<span class='fld'>{html.escape(item.get('text', ''))}</span></li>")
        terms = ", ".join(html.escape(term) for term in match.get("terms", [])[:4])
        cards.append(
            f"<div class='evidence-card'><h3><a href='{report_url(match['path'])}'>{html.escape(match['title'])}</a></h3>"
            f"<p><small>{html.escape(match['path'])} · fecha {html.escape(match.get('date', 'sin-fecha'))} · match: {terms}</small></p>"
            f"<p>{cats}</p><ul>{''.join(excerpts)}</ul></div>")
    more = ""
    if len(matches) > limit:
        more = f"<p style='color:#8b949e'>+{len(matches) - limit} evidencias adicionales en la pestaña Evidencias.</p>"
    return "".join(cards) + more


def render_relationships(relations: list[dict]) -> str:
    if not relations:
        return "<div class='empty'>Sin relaciones documentadas todavía. Las aristas futuras CAM exigirán evidencia por relación.</div>"
    rows = []
    for edge in relations:
        other = edge.get("other", {})
        sha = str(other.get("sha256", ""))
        label = html.escape(str(other.get("name", "?")))
        if re.fullmatch(r"[0-9a-f]{64}", sha):
            label = f"<a href='/artefacto/{sha}'>{label}</a>"
        conf = html.escape(str(edge.get("confidence", "indicio")))
        conf_cls = "st-pass" if conf == "hecho" else ("st-manual" if conf == "hipotesis" else "st-warn")
        rows.append(
            f"<tr><td>{label}<br><small style='color:#8b949e'>{html.escape(str(other.get('path', '')))}</small></td>"
            f"<td>{html.escape(str(edge.get('type', '')))}</td><td class='{conf_cls}'>{conf}</td>"
            f"<td class='fld'>{html.escape(str(edge.get('note', '')))}</td><td>{evidence_ref(str(edge.get('evidence', '')))}</td></tr>")
    return ("<table><tr><th>artefacto relacionado</th><th>tipo arista</th><th>confianza</th><th>nota</th><th>evidencia</th></tr>"
            + "".join(rows) + "</table>")


def render_profile(rows: list[dict]) -> str:
    rendered = []
    for row in rows:
        state = row.get("state", "pendiente")
        if str(state).startswith("disponible"):
            cls = "st-pass"
        elif state == "pendiente":
            cls = "st-fail"
        else:
            cls = "st-warn"
        rendered.append(f"<tr><td>{html.escape(row.get('analysis', ''))}</td><td class='{cls}'><b>{html.escape(state)}</b></td>"
                        f"<td class='fld'>{html.escape(row.get('note', ''))}</td></tr>")
    return "<table><tr><th>análisis</th><th>estado/aplicabilidad</th><th>nota</th></tr>" + "".join(rendered) + "</table>"


def artifact_repo_path(art: dict) -> Path | None:
    raw_str = str(art.get("path", ""))
    if raw_str.startswith("git-blob:"):
        return oldws.recovered_for(art)  # copia verificada por sha256, si existe
    raw = Path(raw_str)
    if raw.is_absolute() or ".." in raw.parts:
        return None
    try:
        candidate = (REPO / raw).resolve()
        if candidate.is_relative_to(REPO.resolve()):
            return candidate
    except (OSError, ValueError):
        return None
    return None


STATIC_CACHE: dict[str, tuple] = {}


def render_deep_static(analysis: dict) -> str:
    """Render STA: análisis estático profundo (PE/script/contenedor/YARA)."""
    if not analysis.get("available"):
        return f"<p class='warn'>análisis profundo no disponible: {html.escape(str(analysis.get('reason', '?')))}</p>"
    parts = [f"<p>formato detectado: <b>{html.escape(str(analysis.get('format')))}</b> · "
             f"entropía 256KB: {analysis.get('entropy')}</p>"]
    header = analysis.get("header")
    if header:
        rows = "".join(f"<tr><td style='color:#8b949e'>{k}</td><td>{html.escape(str(v))}</td></tr>" for k, v in [
            ("arquitectura", header["machine"]), ("compilación (puede estar manipulada)", header["timestamp"]),
            ("subsystem", header["subsystem"]), ("DLL", header["dll"]), ("entrypoint", header["entrypoint"]),
            ("imphash", header["imphash"]), ("secciones", header["sections_count"]), (".NET CLR", header["is dotnet"]),
            ("firmado (presencia)", analysis.get("signed")), ("overlay bytes", analysis.get("overlay_size", 0)),
            ("imports totales", analysis.get("imports_count"))])
        parts.append(f"<h3>Cabecera PE</h3><table>{rows}</table>")
        warnings = analysis.get("warnings", [])
        if warnings:
            parts.append("<h3>Heurísticas</h3><ul>" + "".join(
                f"<li class='warn'>{html.escape(w)}</li>" for w in warnings) + "</ul>")
        sections = analysis.get("sections", [])
        if sections:
            srows = "".join(
                f"<tr><td>{html.escape(s['name'])}</td><td>{s['vsize']:,}</td><td>{s['raw']:,}</td>"
                f"<td class='{'st-warn' if s['entropy'] > 7.0 else ''}'>{s['entropy']}</td></tr>" for s in sections)
            parts.append("<h3>Secciones</h3><table><tr><th>nombre</th><th>vsize</th><th>raw</th><th>entropía</th></tr>"
                         + srows + "</table>")
        suspicious = analysis.get("suspicious_imports", [])
        if suspicious:
            parts.append("<h3>Imports de interés defensivo</h3><pre>" + html.escape("\n".join(suspicious[:40])) + "</pre>")
        dlls = analysis.get("dlls", [])
        if dlls:
            parts.append(f"<h3>DLLs importadas ({len(dlls)})</h3><pre>{html.escape(', '.join(dlls[:40]))}</pre>")
    script = analysis.get("script")
    if script:
        rows = []
        for flag in script["flags"]:
            evidence = "<br>".join(f"L{m['line']}: <code>{html.escape(m['text'])}</code>" for m in flag["evidence"])
            rows.append(f"<tr><td><b>{html.escape(flag['name'])}</b></td><td>{html.escape(flag['note'])}</td>"
                        f"<td>{flag['count']}</td><td class='fld'>{evidence}</td></tr>")
        table = ("<table><tr><th>flag</th><th>descripción</th><th>n</th><th>evidencia</th></tr>" + "".join(rows) + "</table>") \
            if rows else "<div class='empty'>sin flags de script detectados</div>"
        parts.append(f"<h3>Clasificación de script ({script['lines']} líneas{', truncado' if script.get('truncated') else ''})</h3>{table}")
    entries = analysis.get("entries")
    if entries is not None:
        container_fmt = str(analysis.get("format", "contenedor"))
        if analysis.get("parse_note"):
            parts.append(f"<p class='warn'>{html.escape(analysis['parse_note'])}</p>")
        if container_fmt == "RAR":
            meta = (f"RAR{analysis.get('rar_version', '?')} · servicio interno: {analysis.get('service_count', 0)} · "
                    f"fin de archivo visto: {'sí' if analysis.get('end_seen') else 'no'}")
            erows = "".join(
                f"<tr><td class='fld'>{html.escape(e['name'])}</td><td>{e['size']:,}</td><td>{e['compressed']:,}</td>"
                f"<td>{e.get('compression_method', '?')}</td><td>{html.escape(e.get('mtime') or '—')}</td>"
                f"<td>{'⚠ cifrado' if e['encrypted'] else ''}</td></tr>" for e in entries[:80])
            parts.append(f"<h3>Contenido RAR ({analysis.get('count')} entradas, {analysis.get('encrypted_entries')} cifradas)</h3>"
                         f"<p style='color:#8b949e'>{meta}</p>"
                         "<table><tr><th>entrada</th><th>bytes</th><th>empaquetado</th><th>método</th><th>mtime</th><th></th></tr>" + erows + "</table>")
        else:
            erows = "".join(
                f"<tr><td class='fld'>{html.escape(e['name'])}</td><td>{e['size']:,}</td><td>{e['compressed']:,}</td>"
                f"<td>{'⚠ cifrado' if e['encrypted'] else ''}</td></tr>" for e in entries[:80])
            parts.append(f"<h3>Contenido {html.escape(container_fmt)} ({analysis.get('count')} entradas, {analysis.get('encrypted_entries')} cifradas)</h3>"
                         "<table><tr><th>entrada</th><th>bytes</th><th>comprimido</th><th></th></tr>" + erows + "</table>")
    yara_matches = analysis.get("yara", [])
    if yara_matches:
        yrows = "".join(f"<tr><td><b>{html.escape(m['rule'])}</b></td><td>{html.escape(m['namespace'])}</td>"
                        f"<td>{html.escape(', '.join(m['tags']))}</td></tr>" for m in yara_matches)
        parts.append("<h3 class='st-fail'>YARA — coincidencias con reglas del repositorio</h3>"
                     "<table><tr><th>regla</th><th>namespace</th><th>tags</th></tr>" + yrows + "</table>")
    else:
        parts.append("<h3>YARA</h3><div class='empty'>sin coincidencias con las reglas del repositorio</div>")
    if analysis.get("error"):
        parts.append(f"<p class='err'>error de parseo: {html.escape(analysis['error'])}</p>")
    return "".join(parts)


def artifact_static_block(art: dict) -> str:
    static_block = ""
    apath = artifact_repo_path(art)
    if apath and apath.exists() and art["size"] < 20 * 1024 * 1024:
        is_quarantined = str(art.get("path", "")).startswith("git-blob:")
        if is_quarantined:
            blob_data = oldws.recovered_bytes(art)
            cache_key = "quarantine-" + art["sha256"]
            if cache_key not in STATIC_CACHE and blob_data is not None:
                STATIC_CACHE[cache_key] = (0, stan.analyze_file(data=blob_data, name=art["name"]))
            if blob_data is None:
                static_block = "<p class='warn'>cuarentena presente pero no decodificable/verificable</p>"
                return static_block
            analysis = STATIC_CACHE[cache_key][1]
            static_block = ("<h3>Análisis estático profundo (STA, pasivo — en memoria desde cuarentena XOR)</h3>"
                            + render_deep_static(analysis))
            data = blob_data
        else:
            cache_key = str(apath)
            try:
                mtime = apath.stat().st_mtime
            except OSError:
                mtime = 0
            if STATIC_CACHE.get(cache_key, (None, None))[0] != mtime:
                STATIC_CACHE[cache_key] = (mtime, stan.analyze_file(apath))
            static_block = "<h3>Análisis estático profundo (STA, pasivo)</h3>" + render_deep_static(STATIC_CACHE[cache_key][1])
            data = None
        try:
            if data is None:
                data = apath.read_bytes()
            data = apath.read_bytes()
            strs = re.findall(rb"[\x20-\x7e]{8,}", data)
            hits = sorted({s.decode() for s in strs if re.search(
                rb"(?i)(http|\.exe|\.bat|powershell|rustc|wallet|bc1|0x[a-f0-9]{30,})", s)} )[:25]
            if hits:
                static_block += ("<h3>Strings destacados (pasivo)</h3><pre>" +
                                 html.escape("\n".join(hits)) + "</pre>")
            if art.get("type") in {"BAT", "PS1", "VBS", "Lua", "Python", "script/texto"}:
                preview = data[:8192].decode("utf-8", "replace")
                numbered = "\n".join(f"{idx:04d}  {line}" for idx, line in enumerate(preview.splitlines(), 1))
                static_block += ("<h3>Contenido script/texto (pasivo, primeros 8KB)</h3><pre>" +
                                 html.escape(numbered) + "</pre>")
            hexv = data[:256].hex()
            hexrows = " ".join(hexv[i:i + 32] for i in range(0, len(hexv), 32))
            static_block += f"<h3>Cabecera (hex, 256B)</h3><pre style='letter-spacing:1px'>{hexrows}</pre>"
        except (PermissionError, OSError):
            static_block = "<p class='warn'>lectura bloqueada (Defender) — usar cuarentena RAR</p>"
    elif art["source"] == "wlt56-git-blob":
        static_block = "<p class='warn'>blob solo-git: sin copia en checkout. Recuperar con <code>git cat-file</code></p>"
    return static_block or "<div class='empty'>Sin vista estática local disponible para esta fuente.</div>"


def render_iocs(iocs: dict) -> str:
    parts = []
    labels = {"urls": "URLs", "domains": "dominios", "ips": "IPs", "wallets": "wallets"}
    for key, label in labels.items():
        values = iocs.get(key, [])
        if values:
            parts.append(f"<h3>{label}</h3><pre>{html.escape(chr(10).join(values))}</pre>")
    return "".join(parts) or "<div class='empty'>No se han extraído IOCs de las evidencias enlazadas.</div>"


def render_history(events: list[dict]) -> str:
    rows = "".join(f"<tr><td>{html.escape(item.get('date', ''))}</td><td>{html.escape(item.get('event', ''))}</td>"
                   f"<td class='fld'>{html.escape(item.get('detail', ''))}</td></tr>" for item in events)
    return "<table><tr><th>fecha</th><th>evento</th><th>detalle</th></tr>" + rows + "</table>"


@app.route("/artefactos")
def artefactos():
    reg = load_registry()
    fam = request.args.get("familia", "")
    q = request.args.get("q", "").lower()
    tipo = request.args.get("tipo", "")
    rows = []
    fams = sorted({a["family"] for a in reg["artifacts"]})
    for a in reg["artifacts"]:
        if fam and a["family"] != fam:
            continue
        if tipo and a["type"] != tipo:
            continue
        if q and q not in (a["name"] + a["sha256"] + a["path"]).lower():
            continue
        tags = " ".join(f"<span style='color:#d29922'>{t}</span>" for t in a.get("tags", []))
        rows.append(
            f"<tr><td><a href='/artefacto/{a['sha256']}'>{html.escape(a['name'])}</a><br>"
            f"<small style='color:#8b949e'>{html.escape(a['path'])}</small></td>"
            f"<td>{a['type']}</td><td>{a['size']:,}</td><td>{a['entropy']}</td>"
            f"<td><small>{a['sha256'][:16]}…</small></td><td>{a['family_label']}</td>"
            f"<td>{tags}</td></tr>")
    famsel = "".join(f"<option {'selected' if f == fam else ''}>{f}</option>" for f in [""] + fams)
    body = f"""<section><h2>Registro universal de artefactos — {len(rows)} / {reg['artifact_count']}</h2>
<form method=get style='display:flex;gap:8px;margin-bottom:10px'>
<input name=q placeholder='buscar nombre/hash/ruta' value='{html.escape(q)}' style='flex:2'>
<select name=familia style='flex:1'><option value=''>familia…</option>{famsel}</select>
<button>filtrar</button></form>
<table><tr><th>artefacto</th><th>tipo</th><th>bytes</th><th>entropía</th><th>sha256</th><th>familia</th><th>tags</th></tr>
{''.join(rows)}</table>
<p style='color:#8b949e'>regenerar: <code>python scripts/dynamic/lab_registry.py</code> ·
fuente: {html.escape(reg.get('generated', '?'))}</p></section>"""
    return page(body)


def artifact_meta_table(art: dict) -> str:
    meta_rows = "".join(f"<tr><td style='color:#8b949e'>{k}</td><td>{html.escape(str(v))}</td></tr>"
                        for k, v in [
        ("nombre original", art["name"]), ("sha256", art["sha256"]), ("sha1", art["sha1"]),
        ("md5", art["md5"]), ("tamaño", f"{art['size']:,} bytes"), ("tipo", art["type"]),
        ("arquitectura", art.get("arch", "-")), ("entropía (primeros 256KB)", art["entropy"]),
        ("compilación PE", art.get("pe_timestamp", "-")), ("familia", art["family_label"]),
        ("procedencia", art["provenance"]), ("ruta", art["path"]),
        ("adquisición", art["acquired"]), ("estado análisis", art["analysis_state"]),
        ("etiquetas", ", ".join(art.get("tags", [])) or "-"),
        ("aliases", ", ".join(art.get("aliases", [])) or "-")])
    return f"<table>{meta_rows}</table>"


SYSMON_CACHE: dict = {"ts": 0.0, "data": None}


def get_sysmon_sessions(max_age: int = 600) -> list[dict]:
    now = time.time()
    reg = load_registry()
    arts = reg.get("artifacts", [])
    fingerprint = (len(arts), arts[0]["sha256"] if arts else "")
    if (SYSMON_CACHE["data"] is None or now - SYSMON_CACHE["ts"] > max_age
            or SYSMON_CACHE.get("fingerprint") != fingerprint):
        SYSMON_CACHE["data"] = dyntel.ingest_sysmon(
            artifact_names=dyntel.registry_executable_names(reg))
        SYSMON_CACHE["ts"] = now
        SYSMON_CACHE["fingerprint"] = fingerprint
    return SYSMON_CACHE["data"]


def render_sysmon_observations(artifact_name: str) -> str:
    name = artifact_name.lower()
    rows = []
    for sess in get_sysmon_sessions():
        corr = sess.get("correlation") or {}
        if name in corr:
            hit = corr[name]
            rows.append(f"<tr><td><code>{html.escape(sess['file'])}</code></td><td>{hit['events']}</td>"
                        f"<td>{html.escape(str(hit['types']))}</td><td>{html.escape((hit['first_ts'] or '?')[:19])}</td></tr>")
    if not rows:
        return ""
    return ("<h3>Telemetría Sysmon — observado en ejecución</h3><p style='color:#8b949e'>Correlación pasiva por nombre exacto en exports capturados en la VM aislada.</p>"
            "<table><tr><th>export</th><th>eventos</th><th>tipos EID</th><th>primera aparición UTC</th></tr>" +
            "".join(rows) + "</table>")


def render_workspace_tab(tab: str, art: dict, ws: dict) -> str:
    evidence_by_category = ws.get("evidence_by_category", {})
    if tab == "metadatos":
        return f"<section><h2>Metadatos</h2>{artifact_meta_table(art)}</section>"
    if tab == "estatico":
        return ("<section><h2>Estático — perfil y análisis aplicables</h2>" + render_profile(ws["profile"]) +
                "<h3>Vista pasiva local</h3>" + artifact_static_block(art) + "</section>")
    if tab == "comportamiento":
        return ("<section><h2>Comportamiento</h2><p style='color:#8b949e'>Solo evidencia documentada; no se ejecuta la muestra desde esta ficha.</p>" +
                render_sysmon_observations(art["name"]) +
                render_evidence_items(evidence_by_category.get("comportamiento", []),
                                      "Sin comportamiento documentado para este artefacto. Falta dinámico aislado o replay controlado.") +
                "</section>")
    if tab == "red":
        return ("<section><h2>Red/C2</h2>" +
                render_evidence_items(evidence_by_category.get("red", []),
                                      "Sin evidencias de red/C2 enlazadas todavía.") +
                "<h3>IOCs extraídos de evidencias</h3>" + render_iocs(ws["iocs"]) + "</section>")
    if tab == "persistencia":
        return ("<section><h2>Persistencia</h2>" +
                render_evidence_items(evidence_by_category.get("persistencia", []),
                                      "Sin persistencia documentada específicamente. Revisar dinámico/Sysmon pendiente.") +
                "</section>")
    if tab == "archivos":
        family_rows = "".join(
            f"<tr><td><a href='/artefacto/{other['sha256']}'>{html.escape(other['name'])}</a><br>"
            f"<small style='color:#8b949e'>{html.escape(other['path'])}</small></td><td>{html.escape(other['type'])}</td>"
            f"<td><small>{other['sha256'][:16]}…</small></td></tr>" for other in ws.get("same_family", []))
        family_table = ("<h3>Misma familia (clasificación registry)</h3><table><tr><th>artefacto</th><th>tipo</th><th>sha256</th></tr>" +
                        family_rows + "</table>") if family_rows else ""
        return ("<section><h2>Archivos asociados y relaciones</h2>" + render_relationships(ws["relationships"]) +
                family_table + "</section>")
    if tab == "evidencias":
        return ("<section><h2>Evidencias vinculadas</h2><p style='color:#8b949e'>Correlación pasiva por hashes y nombres. Las líneas abren el informe fuente con número de línea.</p>" +
                render_evidence_items(ws["evidence"], "No hay informes enlazados automáticamente para este artefacto.", limit=30) +
                "</section>")
    if tab == "historial":
        return "<section><h2>Historial</h2>" + render_history(ws["history"]) + "</section>"

    coverage = " ".join(ws_chip(label, ws["coverage"].get(key, "pendiente")) for key, label in ws["tabs"])
    key_matches = ws.get("evidence", [])[:3]
    return f"""<section><h2>Resumen de cobertura</h2>
<p>{coverage}</p>
<p style='color:#8b949e'>Modalidades: <b>estático</b> pasivo disponible · <b>dinámico aislado</b> condicionado al gate LAB ·
<b>simulación/replay</b> pendiente según workspace específico.</p>
<h3>Análisis que corresponden</h3>{render_profile(ws['profile'])}
<h3>Evidencias principales</h3>{render_evidence_items(key_matches, 'Sin evidencias principales automáticas; revisar pestañas de cobertura pendiente.', limit=3)}
</section>"""


@app.route("/artefacto/<sha256>")
def artefacto(sha256: str):
    reg = load_registry()
    art = next((a for a in reg["artifacts"] if a["sha256"] == sha256), None)
    if not art:
        return page("<p class='err'>artefacto no encontrado en el registro</p>"), 404
    ws = workspace.build_workspace(art, reg, REPO)
    tab = request.args.get("tab", "resumen")
    valid_tabs = {key for key, _label in ws["tabs"]}
    if tab not in valid_tabs:
        tab = "resumen"
    links = []
    for key, label in ws["tabs"]:
        cls = "tab active" if key == tab else "tab"
        coverage_state = ws["coverage"].get(key, "pendiente")
        links.append(f"<a class='{cls} {ws_state_class(coverage_state)}' href='/artefacto/{sha256}?tab={key}'>{html.escape(label)}</a>")
    variants = [other for other in reg["artifacts"] if other["name"] == art["name"] and other["sha256"] != sha256]
    ambiguity = ""
    if variants:
        ambiguity = ("<p class='warn'>Aviso de identidad: hay otro artefacto con el mismo nombre y distinto hash; "
                     "la correlación por nombre puede mezclar variantes. Contrastar siempre SHA-256.</p>")
    body = f"""<section><h2>{html.escape(art['name'])} <small style='color:#8b949e'>{html.escape(art['family_label'])}</small></h2>
<p><small>{html.escape(art['path'])} · <a href='/artefactos'>volver al registro</a></small></p>{ambiguity}
<div class='tabs'>{''.join(links)}</div></section>
{render_workspace_tab(tab, art, ws)}"""
    return page(body)


def safe_report_path(relpath: str) -> Path | None:
    if "\\" in relpath or ".." in Path(relpath).parts:
        return None
    candidate = (REPO / relpath).resolve()
    try:
        if relpath == "BACKLOG.md" and candidate == (REPO / "BACKLOG.md").resolve():
            return candidate
        reports_root = (REPO / "reports").resolve()
        if relpath.startswith("reports/") and candidate.is_relative_to(reports_root) and candidate.suffix.lower() == ".md":
            return candidate
    except (OSError, ValueError):
        return None
    return None


@app.route("/reporte/<path:relpath>")
def reporte(relpath: str):
    path = safe_report_path(relpath)
    if path is None or not path.exists():
        return page("<p class='err'>informe no encontrado o fuera de la raíz permitida</p>"), 404
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return page(f"<p class='err'>no se pudo leer informe: {html.escape(str(exc))}</p>"), 500
    rendered = "".join(f"<span id='L{idx}'>{idx:04d}  {html.escape(line)}</span>"
                       for idx, line in enumerate(lines, 1))
    title = next((line.lstrip("# ") for line in lines if line.startswith("#")), path.name)
    body = f"""<section><h2>{html.escape(title)}</h2>
<p><small>{html.escape(path.relative_to(REPO).as_posix())} · visor pasivo de evidencia · <a href='/artefactos'>volver a artefactos</a></small></p>
<pre class='report-view'>{rendered}</pre></section>"""
    return page(body)


def main() -> int:
    global VM, CONSOLE_HOST
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8777)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--allow-remote", action="store_true", help="permite bind no-loopback bajo responsabilidad del operador")
    ap.add_argument("--vm", default="gminst4ll-analysis")
    args = ap.parse_args()
    VM = args.vm
    CONSOLE_HOST = args.host
    if not isolation.is_loopback_host(CONSOLE_HOST) and not args.allow_remote:
        print(f"error: host {CONSOLE_HOST} no es loopback; usa --host 127.0.0.1 o --allow-remote", file=sys.stderr)
        return 2
    LOCAL_STATE.mkdir(parents=True, exist_ok=True)
    print(f"lab console -> http://{CONSOLE_HOST}:{args.port}  (vm={VM})")
    app.run(host=CONSOLE_HOST, port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
