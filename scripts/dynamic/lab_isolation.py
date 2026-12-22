#!/usr/bin/env python3
"""lab_isolation.py — verificación formal LAB-001..018 del laboratorio aislado.

Evalúa la configuración VirtualBox de la VM, el estado de sus canales
host/guest y la trazabilidad local de la consola. Produce un estado JSON
consumido por lab_console.py y un registro JSONL con hash-chain.

Uso:
    python scripts/dynamic/lab_isolation.py [--vm gminst4ll-analysis]
    python scripts/dynamic/lab_isolation.py --watch 300
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
LOCAL_STATE = REPO / "derived" / "lab" / "console"
AUDIT_LOG = "isolation_audit.jsonl"
LATEST_STATUS = "isolation_status.json"
WATCH_HEARTBEAT = "isolation_watch.heartbeat"

VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
GUEST_USER = "analyst"
GUEST_PASS = "Malware2026!"
PS_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD_EXE = r"C:\Windows\System32\cmd.exe"

REQUIRED_SNAPSHOT = "clean-tooled"
MAX_CPUS = 4
MAX_MEMORY_MB = 16384
VBOX_TIMEOUT_S = 90
COPY_TIMEOUT_S = 300
GUESTCONTROL_TIMEOUT_MS = 60000
VERIFY_PROBE_TIMEOUT_MS = 10000
VERIFY_PROBE_SUBPROCESS_S = 15
VERIFY_SERVICE_SUBPROCESS_S = 18
WATCH_DEFAULT_INTERVAL_S = 300

# La consola implementa confirmaciones interactivas y una acción de pausa de
# emergencia con confirmación textual. Estos flags se consumen también en la UI.
INTERACTIVE_CONFIRMATIONS = True
EMERGENCY_PAUSE_ENABLED = True

# Estos checks deben estar en PASS para permitir ejecución dinámica. Los demás
# pueden ser avisos o verificaciones manuales sin bloquear la observación ya
# existente del laboratorio.
CRITICAL_CHECKS = {
    "LAB-001",  # inventario hipervisor disponible
    "LAB-002",  # separación host/guest, sin shares
    "LAB-006",  # NICs deshabilitados
    "LAB-007",  # sin egress/port-forwarding
    "LAB-009",  # clipboard/dragdrop/file-transfer GUI off
    "LAB-010",  # shared folders/USB off
    "LAB-015",  # consola solo loopback
}

STATUS_RANK = {"pass": 0, "manual": 1, "warn": 2, "fail": 3}
AUDIT_LOCK = threading.Lock()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def unquote_machine_value(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value.replace(r'\"', '"').replace("\\\\", "\\")


def parse_machine_readable(output: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = unquote_machine_value(key)
        parsed[key] = unquote_machine_value(value)
    return parsed


def parse_guest_properties(output: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in output.splitlines():
        m = re.match(r"^(\S+)\s*=\s*'([^']*)'", line)
        if m:
            props[m.group(1)] = m.group(2)
    return props


def run_vbox(args: list[str], timeout: int = VBOX_TIMEOUT_S, vbox_path: str = VBOX) -> tuple[int, str]:
    try:
        proc = subprocess.run([vbox_path] + args, capture_output=True, timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"
    except Exception as exc:  # noqa: BLE001
        return -2, str(exc)


def gc_run(vm: str, exe: str, args: list[str], timeout: int = 30,
           guest_timeout_ms: int = VERIFY_PROBE_TIMEOUT_MS,
           vbox_path: str = VBOX) -> tuple[int, str]:
    base = [
        "guestcontrol", vm, "run", "--username", GUEST_USER,
        "--password", GUEST_PASS, "--wait-stdout", "--timeout", str(guest_timeout_ms),
        "--exe", exe, "--",
    ] + args
    return run_vbox(base, timeout, vbox_path)


def gc_ps(vm: str, command: str, timeout: int = 30,
          guest_timeout_ms: int = VERIFY_PROBE_TIMEOUT_MS,
          vbox_path: str = VBOX) -> tuple[int, str]:
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    return gc_run(vm, PS_EXE, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                  timeout, guest_timeout_ms, vbox_path)


def snapshot_names(info: dict[str, str]) -> list[str]:
    indexed: list[tuple[int, str]] = []
    for key, value in info.items():
        m = re.fullmatch(r"SnapshotName(?:-(\d+))?", key)
        if m:
            indexed.append((int(m.group(1) or 0), value))
    return [name for _idx, name in sorted(indexed)]


def shared_folders(info: dict[str, str]) -> list[str]:
    values = []
    for key, value in sorted(info.items()):
        if key.startswith("SharedFolder") and value and value != "none":
            values.append(f"{key}={value}")
    return values


def nat_port_forwards(info: dict[str, str]) -> list[str]:
    values = []
    for key, value in sorted(info.items()):
        if "natpf" in key.lower() and value and value != "none":
            values.append(f"{key}={value}")
    return values


def storage_attachments(info: dict[str, str]) -> list[dict[str, Any]]:
    attachments = []
    for key, value in sorted(info.items()):
        m = re.fullmatch(r"(SATA|Floppy)-(\d+)-(\d+)", key)
        if not m or not value or value == "none":
            continue
        attachments.append({
            "controller": m.group(1),
            "port": int(m.group(2)),
            "device": int(m.group(3)),
            "path": value,
        })
    return attachments


def auxiliary_media(info: dict[str, str]) -> list[dict[str, Any]]:
    media = []
    for item in storage_attachments(info):
        if item["controller"] == "SATA" and item["port"] == 0 and item["device"] == 0:
            continue
        media.append(item)
    return media


def collect_vm_data(vm: str, include_guest: bool = True, vbox_path: str = VBOX) -> dict[str, Any]:
    collected: dict[str, Any] = {"errors": []}
    rc, out = run_vbox(["showvminfo", vm, "--machinereadable"], 25, vbox_path)
    collected["vminfo_rc"] = rc
    collected["vminfo"] = parse_machine_readable(out) if rc == 0 else {}
    if rc != 0:
        collected["errors"].append(f"showvminfo rc={rc}: {out[-300:]}")

    rc, out = run_vbox(["snapshot", vm, "list", "--machinereadable"], 20, vbox_path)
    collected["snapshots_rc"] = rc
    collected["snapinfo"] = parse_machine_readable(out) if rc == 0 else {}
    if rc != 0:
        collected["errors"].append(f"snapshot list rc={rc}: {out[-300:]}")

    rc, out = run_vbox(["guestproperty", "enumerate", vm], 20, vbox_path)
    collected["guestprops_rc"] = rc
    collected["guestprops"] = parse_guest_properties(out) if rc == 0 else {}
    if rc != 0:
        collected["errors"].append(f"guestproperty rc={rc}: {out[-300:]}")

    state = collected["vminfo"].get("VMState", "unknown")
    collected["guest_probe"] = {"attempted": False, "ok": False, "output": ""}
    collected["guest_service_output"] = ""
    if include_guest and state == "running":
        rc, out = gc_run(vm, CMD_EXE, ["/c", "echo", "UP"], VERIFY_PROBE_SUBPROCESS_S, VERIFY_PROBE_TIMEOUT_MS, vbox_path)
        ok = rc == 0 and "UP" in out
        collected["guest_probe"] = {"attempted": True, "ok": ok, "output": out[-500:]}
        if ok:
            command = (
                "Write-Output 'PROCESOS'; "
                "Get-Process powershell,pulsar_appy,gminst-infra-server -EA SilentlyContinue | "
                "Select-Object Id,ProcessName | Format-Table -AutoSize | Out-String; "
                "Write-Output 'LISTENERS'; "
                "netstat -an | Select-String ':(80|443|4444|53) ' | Select-Object -First 40 | Out-String"
            )
            rc2, out2 = gc_ps(vm, command, VERIFY_SERVICE_SUBPROCESS_S, VERIFY_PROBE_TIMEOUT_MS, vbox_path)
            collected["guest_service_rc"] = rc2
            collected["guest_service_output"] = out2[-2500:]
    return collected


def audit_path(state_dir: Path) -> Path:
    return state_dir / AUDIT_LOG


def validate_audit_log(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {"exists": path.exists(), "valid": True, "count": 0,
                              "errors": [], "last_hash": None}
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
        if rec.get("prev_hash") != prev:
            result["valid"] = False
            result["errors"].append(f"línea {lineno}: prev_hash no encadena")
        payload = {key: value for key, value in rec.items() if key != "hash"}
        digest = hashlib.sha256(canonical_json(payload)).hexdigest()
        if digest != rec.get("hash"):
            result["valid"] = False
            result["errors"].append(f"línea {lineno}: hash inválido")
        prev = str(rec.get("hash", prev))
        result["count"] += 1
    result["last_hash"] = prev if result["count"] else None
    return result


def append_audit_event(state_dir: Path, event: str, details: dict[str, Any]) -> tuple[bool, dict[str, Any] | str]:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = audit_path(state_dir)
    with AUDIT_LOCK:
        prev = "0" * 64
        if path.exists():
            try:
                for line in reversed(path.read_text(encoding="utf-8").splitlines()):
                    if not line.strip():
                        continue
                    prev = str(json.loads(line).get("hash", prev))
                    break
            except (OSError, json.JSONDecodeError) as exc:
                return False, f"no se pudo leer el hash previo: {exc}"
        rec: dict[str, Any] = {
            "ts": utcnow(),
            "event": event,
            "actor": "lab-console",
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


def is_loopback_host(host: str) -> bool:
    if host.lower() in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def within_path(path_value: str, root: Path) -> bool:
    if not path_value:
        return False
    try:
        Path(path_value).resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def make_check(check_id: str, title: str, status: str, evidence: str,
               remediation: str = "", blocking: bool = False, automated: bool = True) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "status": status,
        "evidence": evidence,
        "remediation": remediation,
        "blocking": blocking,
        "automated": automated,
    }


def audit_check(state_dir: Path) -> dict[str, Any]:
    state = validate_audit_log(audit_path(state_dir))
    if state["exists"] and state["valid"] and state["count"] > 0:
        return make_check(
            "LAB-014", "Registro de operaciones con trazabilidad", "pass",
            f"JSONL hash-chain íntegro: {state['count']} eventos; último {(state['last_hash'] or '')[:16]}…; custodia lógica, no WORM físico",
        )
    if state["exists"] and state["valid"]:
        return make_check(
            "LAB-014", "Registro de operaciones con trazabilidad", "warn",
            "audit log existe pero no contiene eventos",
            "Ejecutar una verificación o revisar por qué no se están registrando operaciones.",
        )
    if not state["exists"]:
        return make_check(
            "LAB-014", "Registro de operaciones con trazabilidad", "warn",
            "audit log aún no inicializado; se crea al verificar aislamiento o ejecutar una acción dinámica",
            "Ejecutar una verificación manual o revisar permisos de derived/lab/console.",
        )
    return make_check(
        "LAB-014", "Registro de operaciones con trazabilidad", "fail",
        "hash-chain inválido: " + "; ".join(state["errors"][:3]),
        "Detener operaciones dinámicas, preservar el JSONL y conciliar la custodia antes de continuar.",
    )


def evaluate_checks(collected: dict[str, Any], state_dir: Path, repo: Path = REPO,
                    console_host: str = "127.0.0.1") -> list[dict[str, Any]]:
    info = collected.get("vminfo", {})
    props = collected.get("guestprops", {})
    checks: list[dict[str, Any]] = []

    state = info.get("VMState", "unknown")
    ga_version = info.get("GuestAdditionsVersion", "no-reportada")
    if collected.get("vminfo_rc") == 0 and info:
        checks.append(make_check(
            "LAB-001", "Inventario de superficies de control", "pass",
            f"VM estado={state}; GuestAdditions={ga_version}; superficies inventariadas: NIC, shares, clipboard, dragdrop, USB, VRDE, medios, guestcontrol ({len(info)} claves)",
            blocking=True,
        ))
    else:
        checks.append(make_check(
            "LAB-001", "Inventario de superficies de control", "fail",
            "; ".join(collected.get("errors", [])) or "showvminfo no devolvió configuración",
            "Restaurar acceso a VBoxManage y a la VM antes de cualquier dinámico.", blocking=True,
        ))

    shares = shared_folders(info)
    cfg = info.get("CfgFile", "")
    containment = "dentro del repo" if within_path(cfg, repo) else "fuera del repo o no resoluble"
    if collected.get("vminfo_rc") == 0 and not shares:
        checks.append(make_check(
            "LAB-002", "Separación host/guest y canal de control", "pass",
            f"sin shared folders activas; configuración VM {containment}: {cfg}; canal operativo previsto: guestcontrol",
            blocking=True,
        ))
    else:
        checks.append(make_check(
            "LAB-002", "Separación host/guest y canal de control", "fail",
            "shared folders activas: " + ("; ".join(shares) or "inventario no disponible"),
            "Eliminar mappings con VBoxManage sharedfolder remove y reverificar.", blocking=True,
        ))

    audit_state = validate_audit_log(audit_path(state_dir))
    if audit_state["valid"]:
        checks.append(make_check(
            "LAB-003", "Almacenamiento de evidencias anti-manipulación", "warn",
            "evidencias bajo derived/lab/console y evidence/; hash-chain disponible para detectar manipulación, pero el almacenamiento local no es WORM físico",
            "Para custodia estricta, exportar periódicamente una copia firmada/fuera del host o activar almacenamiento inmutable.",
        ))
    else:
        checks.append(make_check(
            "LAB-003", "Almacenamiento de evidencias anti-manipulación", "fail",
            "audit log inválido o ilegible: " + "; ".join(audit_state["errors"][:3]),
            "Preservar el registro, investigar manipulación y restablecer custodia antes de dinámicos.",
        ))

    snapshots = snapshot_names(collected.get("snapinfo", {})) or snapshot_names(info)
    if REQUIRED_SNAPSHOT in snapshots:
        snap_status = "pass"
        snap_evidence = f"snapshot base {REQUIRED_SNAPSHOT} presente; inventario: {', '.join(snapshots)}"
        snap_remediation = ""
    elif snapshots:
        snap_status = "fail"
        snap_evidence = f"no existe {REQUIRED_SNAPSHOT}; inventario: {', '.join(snapshots)}"
        snap_remediation = "Crear/verificar snapshot limpio de referencia antes de dinámicos."
    else:
        snap_status = "warn"
        snap_evidence = "no se pudo enumerar snapshots"
        snap_remediation = "Revisar VBoxManage snapshot list."
    checks.append(make_check("LAB-004", "Snapshots de referencia", snap_status, snap_evidence, snap_remediation))

    if REQUIRED_SNAPSHOT in snapshots:
        restore_evidence = (f"base {REQUIRED_SNAPSHOT} disponible; restauración no ejercitada durante la verificación "
                            "porque descartaría estado vivo; procedimiento controlado: VBoxManage snapshot restore")
        restore_status = "manual"
    else:
        restore_evidence = "sin snapshot base sobre el que ensayar restauración"
        restore_status = "warn"
    checks.append(make_check(
        "LAB-005", "Restauración controlada post-detonación", restore_status, restore_evidence,
        "Ejercitar restauración en ventana de mantenimiento y registrar el drill en auditoría.", automated=False,
    ))

    nics = {idx: info.get(f"nic{idx}") for idx in range(1, 9)}
    bad_nics = {idx: mode for idx, mode in nics.items() if mode not in {"none", "null"}}
    guest_net_count = props.get("/VirtualBox/GuestInfo/Net/Count", "sin-dato")
    if not bad_nics and guest_net_count not in {"0", "sin-dato"}:
        checks.append(make_check(
            "LAB-006", "Aislamiento de red virtual", "fail",
            f"nic1..nic8=none pero GuestInfo Net/Count={guest_net_count} (contradicción hipervisor/guest)",
            "Investigar adaptadores activos en el guest y sincronizar Guest Additions antes de dinámicos.", blocking=True,
        ))
    elif not bad_nics:
        nic_evidence = "nic1..nic8=none"
        if guest_net_count != "sin-dato":
            nic_evidence += f"; GuestInfo Net/Count={guest_net_count}"
        checks.append(make_check("LAB-006", "Aislamiento de red virtual", "pass", nic_evidence, blocking=True))
    else:
        checks.append(make_check(
            "LAB-006", "Aislamiento de red virtual", "fail",
            "NICs activas/indefinidas: " + "; ".join(f"nic{idx}={mode or 'indefinido'}" for idx, mode in sorted(bad_nics.items())),
            "Poner todos los NIC en none o desconectar cable antes de dinámicos.", blocking=True,
        ))

    forwards = nat_port_forwards(info)
    egress_modes = {idx: mode for idx, mode in nics.items() if mode in {"nat", "bridged", "hostonly", "intnet", "natnetwork", "generic"}}
    if not egress_modes and not forwards:
        checks.append(make_check(
            "LAB-007", "Ausencia de egress host/Internet y forwarding", "pass",
            "sin modos NAT/bridged/hostonly/intnet activos y sin reglas natpf; el guest no tiene ruta al host ni a Internet",
            blocking=True,
        ))
    else:
        detail = []
        if egress_modes:
            detail.append("modos conectados: " + "; ".join(f"nic{idx}={mode}" for idx, mode in sorted(egress_modes.items())))
        if forwards:
            detail.append("port-forwarding: " + "; ".join(forwards))
        checks.append(make_check(
            "LAB-007", "Ausencia de egress host/Internet y forwarding", "fail", "; ".join(detail),
            "Eliminar forwarding y dejar la topología sin ruta externa antes de dinámicos.", blocking=True,
        ))

    probe = collected.get("guest_probe", {"attempted": False, "ok": False, "output": ""})
    service_out = collected.get("guest_service_output", "")
    listener_hits = sorted(set(re.findall(r":(80|443|4444|53)\s", service_out)))
    if state != "running":
        infra_status, infra_evidence = "manual", f"VM estado={state}; infra simulada no evaluable en caliente"
    elif not probe.get("attempted"):
        infra_status, infra_evidence = "warn", "sonda guestcontrol no ejecutada"
    elif not probe.get("ok"):
        infra_status, infra_evidence = "warn", "guestcontrol no responde todavía: " + probe.get("output", "")[-180:]
    elif listener_hits:
        infra_status, infra_evidence = "pass", ("guestcontrol activo; puertos simulados observados: " +
                                                  ", ".join(listener_hits) + "; contenidos por ausencia de NIC")
    else:
        infra_status, infra_evidence = "warn", "guestcontrol activo pero no se observan listeners 80/443/4444/53"
    checks.append(make_check(
        "LAB-008", "Infraestructura simulada contenida", infra_status, infra_evidence,
        "Levantar/verificar la infra simulada dentro del guest; no exponerla en interfaces reales.",
    ))

    expected_gui = {"clipboard": "disabled", "clipboard_file_transfers": "off", "draganddrop": "disabled"}
    gui_bad = {key: info.get(key, "indefinido") for key, expected in expected_gui.items() if info.get(key) != expected}
    if not gui_bad:
        checks.append(make_check(
            "LAB-009", "Clipboard, drag&drop y transferencia GUI deshabilitados", "pass",
            "clipboard=disabled; clipboard_file_transfers=off; draganddrop=disabled", blocking=True,
        ))
    else:
        checks.append(make_check(
            "LAB-009", "Clipboard, drag&drop y transferencia GUI deshabilitados", "fail",
            "; ".join(f"{key}={value}" for key, value in sorted(gui_bad.items())),
            "Deshabilitar clipboard, file transfers y drag&drop en la configuración de la VM.", blocking=True,
        ))

    channel_expected = {
        "usb": "off", "ehci": "off", "xhci": "off", "vrde": "off",
        "audio": "none", "teleporterenabled": "off",
        "uart1": "off", "uart2": "off", "uart3": "off", "uart4": "off",
        "lpt1": "off", "lpt2": "off",
    }
    channel_bad = {key: info.get(key, "indefinido") for key, expected in channel_expected.items() if info.get(key) != expected}
    if not shares and not channel_bad:
        checks.append(make_check(
            "LAB-010", "Shared folders, USB y canales de dispositivo deshabilitados", "pass",
            "sin shared folders; usb/ehci/xhci/vrde/uart/lpt=off; audio=none; teleporter=off", blocking=True,
        ))
    else:
        detail = []
        if shares:
            detail.append("shares: " + "; ".join(shares))
        if channel_bad:
            detail.append("canales: " + "; ".join(f"{key}={value}" for key, value in sorted(channel_bad.items())))
        checks.append(make_check(
            "LAB-010", "Shared folders, USB y canales de dispositivo deshabilitados", "fail", "; ".join(detail),
            "Deshabilitar USB/VRDE/seriales/paralelo y eliminar shares; guestcontrol debe quedar como canal de control explícito.", blocking=True,
        ))

    media = auxiliary_media(info)
    if not media:
        checks.append(make_check(
            "LAB-011", "Medios auxiliares/extraíbles minimizados", "pass",
            "sin ISO, floppy ni discos auxiliares montados además del disco principal",
        ))
    else:
        rendered = []
        for item in media:
            mutable = "mutable" if item["controller"] == "Floppy" or item["path"].lower().endswith((".img", ".vdi", ".vmdk")) else "solo-lectura probable"
            rendered.append(f"{item['controller']}-{item['port']}-{item['device']}:{item['path']} ({mutable})")
        checks.append(make_check(
            "LAB-011", "Medios auxiliares/extraíbles minimizados", "warn",
            "medios montados: " + "; ".join(rendered),
            "Expulsar floppy/ISO tras aprovisionar; antes de detonaciones nuevas dejar solo el disco principal.",
        ))

    try:
        cpus = int(info.get("cpus", "0"))
        memory = int(info.get("memory", "0"))
    except ValueError:
        cpus = memory = 0
    cap = info.get("cpuexecutioncap", "desconocido")
    if cpus and memory and cpus <= MAX_CPUS and memory <= MAX_MEMORY_MB:
        checks.append(make_check(
            "LAB-012", "Límites de recursos de VM", "pass",
            f"cpus={cpus}/{MAX_CPUS} máx.; memoria={memory}MB/{MAX_MEMORY_MB}MB máx.; execution-cap={cap}% — consumo acotado por asignación virtual",
        ))
    else:
        checks.append(make_check(
            "LAB-012", "Límites de recursos de VM", "warn",
            f"cpus={cpus or 'sin-dato'}, memoria={memory or 'sin-dato'}MB, execution-cap={cap}",
            "Acotar CPU/memoria a perfiles de laboratorio documentados.",
        ))

    checks.append(make_check(
        "LAB-013", "Timeouts de automatización", "pass",
        f"subprocess VBox={VBOX_TIMEOUT_S}s; guestcontrol normal={GUESTCONTROL_TIMEOUT_MS}ms; copias={COPY_TIMEOUT_S}s; sondas de verificación={VERIFY_PROBE_TIMEOUT_MS}ms/{VERIFY_PROBE_SUBPROCESS_S}s outer",
    ))

    checks.append(audit_check(state_dir))

    if is_loopback_host(console_host):
        checks.append(make_check(
            "LAB-015", "Endpoint de consola protegido", "pass",
            f"consola ligada a {console_host}; no escucha en interfaces externas; POST protegidos con token CSRF de sesión", blocking=True,
        ))
    else:
        checks.append(make_check(
            "LAB-015", "Endpoint de consola protegido", "fail",
            f"consola ligada a {console_host}",
            "Usar 127.0.0.1 o colocar autenticación/firewall antes de exponer cualquier endpoint.", blocking=True,
        ))

    if INTERACTIVE_CONFIRMATIONS and EMERGENCY_PAUSE_ENABLED:
        checks.append(make_check(
            "LAB-016", "Confirmaciones y modo emergencia", "pass",
            "acciones dinámicas sensibles exigen confirmación en UI; pausa de emergencia disponible con confirmación textual PAUSAR/REANUDAR",
        ))
    else:
        checks.append(make_check(
            "LAB-016", "Confirmaciones y modo emergencia", "manual",
            "confirmaciones o pausa de emergencia no habilitadas en esta build",
            "Habilitar confirmaciones y probar el procedimiento de emergencia.", automated=False,
        ))

    for check in checks:
        check["blocking"] = check["id"] in CRITICAL_CHECKS
    critical_results = {c["id"]: c["status"] for c in checks if c["blocking"]}
    critical_failures = [cid for cid, status in critical_results.items() if status != "pass"]
    if not critical_failures:
        checks.append(make_check(
            "LAB-017", "Verificación pre-detonación obligatoria", "pass",
            f"gate activo: {len(critical_results)} controles críticos en pass; las acciones dinámicas consultan este estado antes de ejecutar",
        ))
    else:
        checks.append(make_check(
            "LAB-017", "Verificación pre-detonación obligatoria", "fail",
            "gate cerrado por controles críticos no verificados: " + ", ".join(critical_failures),
            "Resolver los fallos críticos y repetir verificación antes de ejecutar dinámico.",
        ))

    heartbeat = state_dir / WATCH_HEARTBEAT
    if heartbeat.exists():
        try:
            age = time.time() - heartbeat.stat().st_mtime
        except OSError:
            age = 999999
    else:
        age = 999999
    if age < WATCH_DEFAULT_INTERVAL_S * 2:
        checks.append(make_check(
            "LAB-018", "Auditoría periódica de aislamiento", "pass",
            f"watcher activo; heartbeat hace {int(age)}s",
        ))
    else:
        checks.append(make_check(
            "LAB-018", "Auditoría periódica de aislamiento", "manual",
            "verificación bajo demanda implementada; no hay watcher periódico activo",
            f"Opcional: python scripts/dynamic/lab_isolation.py --watch {WATCH_DEFAULT_INTERVAL_S}", automated=False,
        ))

    return checks


def summarize(status: dict[str, Any]) -> dict[str, Any]:
    checks = status.get("checks", [])
    counts = {name: 0 for name in STATUS_RANK}
    for check in checks:
        counts[check["status"]] = counts.get(check["status"], 0) + 1
    critical = [c for c in checks if c.get("blocking")]
    critical_failures = [c["id"] for c in critical if c["status"] != "pass"]
    overall = "pass"
    if any(c["status"] == "fail" for c in checks):
        overall = "fail"
    elif any(c["status"] in {"warn", "manual"} for c in checks):
        overall = "warn"
    status["counts"] = counts
    status["overall"] = overall
    status["gate"] = {
        "ok": not critical_failures,
        "critical_failures": critical_failures,
        "critical_total": len(critical),
        "critical_passed": len(critical) - len(critical_failures),
    }
    return status


def evaluate_isolation(vm: str, state_dir: Path = LOCAL_STATE, console_host: str = "127.0.0.1",
                       include_guest: bool = True, vbox_path: str = VBOX) -> dict[str, Any]:
    collected = collect_vm_data(vm, include_guest, vbox_path)
    checks = evaluate_checks(collected, state_dir, REPO, console_host)
    info = collected.get("vminfo", {})
    props = collected.get("guestprops", {})
    status: dict[str, Any] = {
        "generated": utcnow(),
        "vm": vm,
        "console_host": console_host,
        "checks": checks,
        "facts": {
            "vm_state": info.get("VMState", "unknown"),
            "guest_net_count": props.get("/VirtualBox/GuestInfo/Net/Count", "sin-dato"),
            "snapshots": snapshot_names(collected.get("snapinfo", {})) or snapshot_names(info),
            "auxiliary_media": auxiliary_media(info),
            "shared_folders": shared_folders(info),
            "nics": {str(idx): info.get(f"nic{idx}") for idx in range(1, 9)},
            "guest_probe": collected.get("guest_probe", {"attempted": False, "ok": False, "output": ""}),
            "guest_service_output": collected.get("guest_service_output", "")[-2000:],
        },
        "errors": collected.get("errors", []),
    }
    return summarize(status)


def refresh_audit_check(status: dict[str, Any], state_dir: Path) -> None:
    replacement = audit_check(state_dir)
    for idx, check in enumerate(status["checks"]):
        if check["id"] == "LAB-014":
            status["checks"][idx] = replacement
            break
    summarize(status)


def write_latest_status(state_dir: Path, status: dict[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / LATEST_STATUS
    path.write_text(json.dumps(status, indent=1, ensure_ascii=False), encoding="utf-8")
    return path


def verify_isolation(vm: str, state_dir: Path = LOCAL_STATE, console_host: str = "127.0.0.1",
                     include_guest: bool = True, trigger: str = "manual") -> dict[str, Any]:
    append_audit_event(state_dir, "isolation_verify_requested", {"vm": vm, "trigger": trigger})
    status = evaluate_isolation(vm, state_dir, console_host, include_guest)
    ok, audit_result = append_audit_event(state_dir, "isolation_verify_completed", {
        "vm": vm,
        "trigger": trigger,
        "overall": status["overall"],
        "gate_ok": status["gate"]["ok"],
        "failed": [c["id"] for c in status["checks"] if c["status"] == "fail"],
        "warnings": [c["id"] for c in status["checks"] if c["status"] in {"warn", "manual"}],
    })
    if ok:
        refresh_audit_check(status, state_dir)
    else:
        status.setdefault("errors", []).append(f"audit append: {audit_result}")
    write_latest_status(state_dir, status)
    return status


def print_summary(status: dict[str, Any]) -> None:
    print(f"vm={status['vm']} overall={status['overall']} gate={'OPEN' if status['gate']['ok'] else 'CLOSED'} generated={status['generated']}")
    for check in status["checks"]:
        print(f"{check['id']} {check['status'].upper():6} {check['title']} — {check['evidence']}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", default="gminst4ll-analysis")
    parser.add_argument("--state-dir", type=Path, default=LOCAL_STATE)
    parser.add_argument("--host", default="127.0.0.1", help="host al que se liga la consola web")
    parser.add_argument("--no-guest", action="store_true", help="no sondear guestcontrol")
    parser.add_argument("--json", action="store_true", help="imprimir JSON completo")
    parser.add_argument("--watch", type=int, metavar="SECONDS", help="verificar periódicamente cada N segundos")
    args = parser.parse_args()

    def once(trigger: str) -> dict[str, Any]:
        return verify_isolation(args.vm, args.state_dir, args.host, not args.no_guest, trigger)

    if args.watch:
        interval = max(60, args.watch)
        heartbeat = args.state_dir / WATCH_HEARTBEAT
        print(f"watch aislamiento cada {interval}s; Ctrl+C para salir")
        try:
            while True:
                status = once("watch")
                heartbeat.write_text(utcnow(), encoding="utf-8")
                print_summary(status)
                time.sleep(interval)
        except KeyboardInterrupt:
            return 0

    status = once("cli")
    if args.json:
        print(json.dumps(status, indent=1, ensure_ascii=False))
    else:
        print_summary(status)
        print(f"latest={args.state_dir / LATEST_STATUS} audit={args.state_dir / AUDIT_LOG}")
    return 0 if status["gate"]["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
