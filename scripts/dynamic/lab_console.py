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
import html
import io
import json
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MATRIX_CSV = REPO / "detection" / "protocols" / "pulsar_protobuf_matrix.csv"
LOCAL_STATE = REPO / "derived" / "lab" / "console"
FRAMES_DIR = LOCAL_STATE / "c2_frames"
HITS_LOG = LOCAL_STATE / "infra_hits.log"
DEPLOY_LOG = LOCAL_STATE / "tasking-deploy.log"
POSTS_DIR = LOCAL_STATE / "posts"

VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
GUEST_USER, GUEST_PASS = "analyst", "Malware2026!"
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


def gc_run(exe: str, args: list[str], timeout: int = 90) -> tuple[int, str]:
    base = ["guestcontrol", VM, "run", "--username", GUEST_USER,
            "--password", GUEST_PASS, "--wait-stdout", "--timeout", "60000",
            "--exe", exe, "--"] + args
    return vbox(base, timeout)


def gc_ps(command: str, timeout: int = 90) -> tuple[int, str]:
    enc = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    return gc_run(PS_EXE, ["-NoProfile", "-ExecutionPolicy", "Bypass",
                           "-EncodedCommand", enc], timeout)


def gc_push(host: Path, guest: str) -> tuple[int, str]:
    return vbox(["guestcontrol", VM, "copyto", "--username", GUEST_USER,
                 "--password", GUEST_PASS, str(host), guest], 300)


def gc_pull(guest: str, host: Path) -> tuple[int, str]:
    host.parent.mkdir(parents=True, exist_ok=True)
    return vbox(["guestcontrol", VM, "copyto", "--username", GUEST_USER,
                 "--password", GUEST_PASS, guest, str(host)], 300)


def probe() -> bool:
    rc, out = gc_run(CMD_EXE, ["/c", "echo", "UP"], 60)
    return "UP" in out


def vm_state() -> str:
    rc, out = vbox(["showvminfo", VM, "--machinereadable"], 20)
    m = re.search(r'VMState="([^"]+)"', out)
    return m.group(1) if m else f"unknown rc={rc}"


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
        if "server" not in r["direction"]:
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
from flask import Flask, request, redirect  # noqa: E402

app = Flask(__name__)


def status_block() -> str:
    state = vm_state()
    if state != "running":
        return f"<p class='warn'>VM estado: <b>{html.escape(state)}</b> — reanúdala con <code>VBoxManage startvm {VM} --type savedstate</code> (o GUI)</p>"
    ok = probe()
    if not ok:
        return "<p class='warn'>VM running pero guestcontrol no responde (¿arranque en curso?)</p>"
    rc, procs = gc_ps("Get-Process powershell,pulsar_appy,gminst-infra-server -EA SilentlyContinue | Select-Object Id,ProcessName | Format-Table -AutoSize")
    rc2, lsn = gc_ps("netstat -an | Select-String ':(80|443|4444|53) ' | Select-String LISTEN")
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
        cls = "tx" if "server" in d["direction"] else "rx"
        rows.append(f"<tr class='{cls}'><td>{path.name[-30:]}</td><td>{d['subtype']}</td>"
                    f"<td>{html.escape(d['name'])}</td><td class='fld'>{html.escape('; '.join(d['fields']))}</td></tr>")
    note = f"<p>{len(new)} frames nuevos · {len(list(FRAMES_DIR.glob('*.bin')))} en caché local</p>"
    return note + ("<table><tr><th>frame</th><th>sub</th><th>mensaje</th><th>campos</th></tr>"
                   + "".join(reversed(rows)) + "</table>")


def queue_block() -> str:
    """Lista la cola enviada (ficheros .sent recientes)."""
    rc, out = gc_ps(f"Get-ChildItem '{GUEST_QUEUE}' -File -EA SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 12 -ExpandProperty Name")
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
table{border-collapse:collapse;width:100%}td,th{border:1px solid #30363d;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#161b22}tr.tx td{background:#0f1a12}tr.rx td{background:#0d1420}
input,select,textarea{background:#0d1117;color:#c9d1d9;border:1px solid #30363d;padding:6px;font:inherit;width:100%}
textarea{height:220px}button{background:#238636;color:#fff;border:0;padding:8px 18px;font:inherit;cursor:pointer}
button.danger{background:#9e2a2b}label{display:block;margin:8px 0 2px;color:#8b949e;font-size:12px}
.fld{max-width:560px;word-break:break-all}.danger-note{color:#f85149;font-size:12px}
section{border:1px solid #30363d;border-radius:6px;padding:14px;margin:14px 0}
h2{margin:0 0 10px;font-size:15px;color:#58a6ff}h3{font-size:13px;color:#8b949e}
pre{background:#010409;padding:10px;overflow:auto;border-radius:4px}
</style>
<nav><b>lab console</b>
<a href=/>estado</a><a href=/artefactos>artefactos</a><a href=/tasking>tasking windate32</a><a href=/c2>pulsar c2</a><a href=/frames>frames</a><a href=/logs>logs</a></nav>
<main>__BODY__</main>"""


def page(body: str) -> str:
    return PAGE.replace("__BODY__", body)


@app.route("/")
def index():
    return page("<section><h2>Estado del laboratorio</h2>" + status_block() + "</section>")


@app.route("/tasking", methods=["GET", "POST"])
def tasking():
    msg = ""
    if request.method == "POST":
        action = request.form.get("action")
        if action == "send":
            content = request.form.get("content", "")
            tmp = LOCAL_STATE / "tasking.ps1"
            LOCAL_STATE.mkdir(parents=True, exist_ok=True)
            tmp.write_text(content, encoding="utf-8")
            rc, out = gc_push(tmp, GUEST_DATA + r"\tasking.ps1")
            rc2, out2 = gc_ps(f"Remove-Item '{GUEST_DATA}\\tasking_done.flag' -Force -EA SilentlyContinue; 'flag-reset'")
            msg = (f"<p class='{'ok' if rc == 0 else 'err'}'>tasking.ps1 → guest rc={rc}; rearmado flag rc={rc2}</p>")
        elif action == "clear":
            rc, _ = gc_ps(f"Remove-Item '{GUEST_DATA}\\tasking.ps1','{GUEST_DATA}\\tasking_done.flag' -Force -EA SilentlyContinue; 'cleared'")
            msg = f"<p class='ok'>tasking limpiado rc={rc}</p>"
    cur = ""
    rc, cur_out = gc_ps(f"Get-Content '{GUEST_DATA}\\tasking.ps1' -Raw -EA SilentlyContinue")
    if rc == 0:
        cur = cur_out
    body = f"""<section><h2>Tasking → WinDate32 (polling ~15 s)</h2>{msg}
<form method=post><input type=hidden name=action value=send>
<label>PowerShell que el RAT ejecutará en el próximo poll</label>
<textarea name=content spellcheck=false>{html.escape(cur)}</textarea>
<button>Enviar tasking</button></form>
<form method=post style='margin-top:8px'><input type=hidden name=action value=clear>
<button class=danger>Limpiar tasking + flag</button></form>
<p>El RAT hace poll cada ~15 s; al recibir scripts ejecuta y crea tasking_done.flag.
Resultados: pestaña <a href=/logs>logs</a> (tasking-deploy.log) y salida del script.</p></section>"""
    return page(body)


@app.route("/c2", methods=["GET", "POST"])
def c2():
    msg = ""
    if request.method == "POST":
        try:
            if request.form.get("mode") == "raw":
                subtype = int(request.form["subtype"], 0)
                inner = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", request.form["inner"]))
            else:
                subtype = int(request.form["subtype"])
                fields = parse_field_spec(MATRIX[subtype]["fields"])
                inner = b""
                for num, ftype, name in fields:
                    inner += encode_field(num, ftype, request.form.get(f"f_{num}", ""))
            frame = wrap_subtype(subtype, inner)
            LOCAL_STATE.mkdir(parents=True, exist_ok=True)
            fname = LOCAL_STATE / f"cmd_{int(time.time()*1000)}_{subtype}.bin"
            fname.write_bytes(frame)
            rc, out = gc_push(fname, GUEST_QUEUE + "\\" + fname.name)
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
<form method=post>
<label>Comando (server→client, serializable)</label>
<select name=subtype id=csel onchange=render()>{sel}</select>
<div id=finputs></div>
<button id=sendbtn>Enviar comando</button>
</form></section>
<section><h2>Modo raw (frame manual)</h2>
<form method=post><input type=hidden name=mode value=raw>
<label>Subtype (dec o 0x..)</label><input name=subtype>
<label>Inner payload (hex)</label><input name=inner placeholder='0a05746f6b656e'>
<button>Enviar raw</button></form></section>
{queue_block()}
<script>
var META={meta_js};
function render(){{
  var s=document.getElementById('csel');var m=META[s.value];
  var h='<p class="'+(m.danger?'danger-note':'')+'">'+(m.danger?'⚠ comando potencialmente destructivo/disruptivo':'')+'</p>';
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


# ------------------------------------------------------------- artefactos
REGISTRY_JSON = LOCAL_STATE / "registry.json"


def load_registry() -> dict:
    if REGISTRY_JSON.exists():
        return json.loads(REGISTRY_JSON.read_text(encoding="utf-8"))
    return {"artifacts": [], "artifact_count": 0, "errors": []}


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


@app.route("/artefacto/<sha256>")
def artefacto(sha256: str):
    reg = load_registry()
    art = next((a for a in reg["artifacts"] if a["sha256"] == sha256), None)
    if not art:
        return page("<p class='err'>artefacto no encontrado en el registro</p>"), 404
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
    # analisis estatico on-demand: strings destacados (pasivo, solo lectura)
    static_block = ""
    apath = REPO / art["path"]
    if apath.exists() and art["size"] < 20 * 1024 * 1024:
        try:
            data = apath.read_bytes()
            strs = re.findall(rb"[\x20-\x7e]{8,}", data)
            hits = sorted({s.decode() for s in strs if re.search(
                rb"(?i)(http|\.exe|\.bat|powershell|rustc|wallet|bc1|0x[a-f0-9]{30,})", s)} )[:25]
            if hits:
                static_block = ("<h3>Strings destacados (pasivo)</h3><pre>" +
                                html.escape("\n".join(hits)) + "</pre>")
            hexv = data[:256].hex()
            hexrows = " ".join(hexv[i:i + 32] for i in range(0, len(hexv), 32))
            static_block += f"<h3>Cabecera (hex, 256B)</h3><pre style='letter-spacing:1px'>{hexrows}</pre>"
        except (PermissionError, OSError):
            static_block = "<p class='warn'>lectura bloqueada (Defender) — usar cuarentena RAR</p>"
    elif art["source"] == "wlt56-git-blob":
        static_block = "<p class='warn'>blob solo-git: sin copia en checkout. Recuperar con <code>git cat-file</code></p>"
    body = f"""<section><h2>{html.escape(art['name'])} <small style='color:#8b949e'>{art['family_label']}</small></h2>
<table>{meta_rows}</table></section>
<section><h2>Análisis estático</h2>{static_block}</section>
<section><h2>Relaciones y evidencias</h2>
<p style='color:#8b949e'>grafo de campañas (CAM) y evidencias vinculadas — pendiente v0.2+.
Ver informes existentes en <code>reports/analysis/</code>.</p></section>"""
    return page(body)


def main() -> int:
    global VM
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8777)
    ap.add_argument("--vm", default="gminst4ll-analysis")
    args = ap.parse_args()
    VM = args.vm
    LOCAL_STATE.mkdir(parents=True, exist_ok=True)
    print(f"lab console -> http://127.0.0.1:{args.port}  (vm={VM})")
    app.run(host="127.0.0.1", port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
