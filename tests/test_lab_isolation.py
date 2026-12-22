from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import lab_isolation as isolation  # noqa: E402


def base_collected() -> dict:
    info = {
        "VMState": "running",
        "GuestAdditionsVersion": "7.1.4 r165100",
        "CfgFile": str(ROOT / "derived" / "lab" / "vbox" / "gminst4ll-analysis" / "gminst4ll-analysis.vbox"),
        "memory": "8192",
        "cpus": "2",
        "cpuexecutioncap": "100",
        "clipboard": "disabled",
        "clipboard_file_transfers": "off",
        "draganddrop": "disabled",
        "usb": "off",
        "ehci": "off",
        "xhci": "off",
        "vrde": "off",
        "audio": "none",
        "teleporterenabled": "off",
        "uart1": "off",
        "uart2": "off",
        "uart3": "off",
        "uart4": "off",
        "lpt1": "off",
        "lpt2": "off",
        "SATA-0-0": str(ROOT / "derived" / "lab" / "vbox" / "gminst4ll-analysis" / "disk.vdi"),
    }
    for idx in range(1, 9):
        info[f"nic{idx}"] = "none"
    return {
        "vminfo_rc": 0,
        "vminfo": info,
        "snapshots_rc": 0,
        "snapinfo": {"SnapshotName": "clean-tooled"},
        "guestprops_rc": 0,
        "guestprops": {"/VirtualBox/GuestInfo/Net/Count": "0"},
        "guest_probe": {"attempted": True, "ok": True, "output": "UP"},
        "guest_service_output": "  TCP    127.0.0.1:4444     0.0.0.0:0     LISTENING\n",
        "errors": [],
    }


def by_id(checks: list[dict]) -> dict[str, dict]:
    return {check["id"]: check for check in checks}


def test_machine_readable_parser_normalizes_quotes_and_paths():
    machine_output = 'name="gminst4ll-analysis"\n"SATA-1-0"="C:\\\\lab\\\\tools.iso"'
    parsed = isolation.parse_machine_readable(machine_output)
    assert parsed["name"] == "gminst4ll-analysis"
    assert parsed["SATA-1-0"] == "C:\\lab\\tools.iso"


def test_evaluate_isolated_vm_has_18_checks_and_open_gate(tmp_path):
    checks = isolation.evaluate_checks(base_collected(), tmp_path, ROOT, "127.0.0.1")
    assert len(checks) == 18
    assert [check["id"] for check in checks] == [f"LAB-{idx:03d}" for idx in range(1, 19)]
    items = by_id(checks)
    assert items["LAB-006"]["status"] == "pass"
    assert items["LAB-007"]["status"] == "pass"
    assert items["LAB-009"]["status"] == "pass"
    assert items["LAB-010"]["status"] == "pass"
    assert items["LAB-017"]["status"] == "pass"


def test_nat_nic_closes_predation_gate(tmp_path):
    collected = base_collected()
    collected["vminfo"]["nic1"] = "nat"
    checks = isolation.evaluate_checks(collected, tmp_path, ROOT, "127.0.0.1")
    items = by_id(checks)
    assert items["LAB-006"]["status"] == "fail"
    assert items["LAB-007"]["status"] == "fail"
    assert items["LAB-017"]["status"] == "fail"
    assert "LAB-006" in items["LAB-017"]["evidence"]


def test_guest_reported_adapter_contradicts_none_nics(tmp_path):
    collected = base_collected()
    collected["guestprops"]["/VirtualBox/GuestInfo/Net/Count"] = "1"
    checks = isolation.evaluate_checks(collected, tmp_path, ROOT, "127.0.0.1")
    items = by_id(checks)
    assert items["LAB-006"]["status"] == "fail"
    assert items["LAB-017"]["status"] == "fail"


def test_auxiliary_media_is_warning_not_critical_block(tmp_path):
    collected = base_collected()
    collected["vminfo"]["SATA-1-0"] = r"C:\lab\tools.iso"
    collected["vminfo"]["Floppy-0-0"] = r"C:\lab\floppy.img"
    checks = isolation.evaluate_checks(collected, tmp_path, ROOT, "127.0.0.1")
    items = by_id(checks)
    assert items["LAB-011"]["status"] == "warn"
    assert "floppy.img" in items["LAB-011"]["evidence"]
    assert items["LAB-017"]["status"] == "pass"


def test_non_loopback_console_is_critical_failure(tmp_path):
    checks = isolation.evaluate_checks(base_collected(), tmp_path, ROOT, "0.0.0.0")
    items = by_id(checks)
    assert items["LAB-015"]["status"] == "fail"
    assert items["LAB-017"]["status"] == "fail"


def test_audit_hash_chain_appends_and_validates(tmp_path):
    ok1, rec1 = isolation.append_audit_event(tmp_path, "test_event", {"n": 1})
    ok2, rec2 = isolation.append_audit_event(tmp_path, "test_event", {"n": 2})
    assert ok1 and ok2
    assert isinstance(rec1, dict) and isinstance(rec2, dict)
    assert rec2["prev_hash"] == rec1["hash"]
    state = isolation.validate_audit_log(isolation.audit_path(tmp_path))
    assert state["valid"] is True
    assert state["count"] == 2


def test_audit_hash_chain_detects_tampering(tmp_path):
    isolation.append_audit_event(tmp_path, "test_event", {"n": 1})
    path = isolation.audit_path(tmp_path)
    rec = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    rec["details"]["n"] = 99
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    state = isolation.validate_audit_log(path)
    assert state["valid"] is False
    assert state["errors"]
