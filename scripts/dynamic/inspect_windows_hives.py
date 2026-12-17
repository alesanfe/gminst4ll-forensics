#!/usr/bin/env python3
"""Inspecciona claves forenses habituales en hives SOFTWARE/SYSTEM/NTUSER extraídos offline."""
import argparse
import json
from pathlib import Path

from Registry import Registry


def render_value(value):
    try:
        data = value.value()
    except Exception as exc:
        return {"error": str(exc)}
    if isinstance(data, bytes):
        rendered = data.hex()
    elif isinstance(data, (list, tuple)):
        rendered = [str(x) for x in data]
    else:
        rendered = data
    return {
        "type": value.value_type_str(),
        "value": rendered,
    }


def key_values(reg, path):
    try:
        key = reg.open(path)
    except Exception as exc:
        return {"error": str(exc)}
    result = {}
    for value in key.values():
        name = value.name() or "(Default)"
        result[name] = render_value(value)
    return result


def subkey_names(reg, path):
    try:
        key = reg.open(path)
    except Exception:
        return []
    return [subkey.name() for subkey in key.subkeys()]


def inspect_system(path):
    reg = Registry.Registry(str(path))
    select = key_values(reg, "Select")
    current = 1
    try:
        current = int(select.get("Current", {}).get("value", 1))
    except Exception:
        pass
    controlset = f"ControlSet{current:03d}"
    safeboot_path = controlset + r"\Control\SafeBoot\Minimal"
    safeboot = {}
    for name in subkey_names(reg, safeboot_path):
        safeboot[name] = key_values(reg, safeboot_path + "\\" + name)
    services = {}
    for service in ["sysmon64", "Sysmon", "wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "WinDefend", "VBoxService"]:
        service_path = controlset + "\\Services\\" + service
        values = key_values(reg, service_path)
        services[service] = {"present": "error" not in values, "values": values}
    return {
        "select": select,
        "current_controlset": controlset,
        "safeboot_minimal_count": len(safeboot),
        "safeboot_minimal": safeboot,
        "bootexecute": key_values(reg, controlset + r"\Control\Session Manager"),
        "services": services,
    }


def inspect_software(path):
    reg = Registry.Registry(str(path))
    paths = {
        "winlogon": r"Microsoft\Windows NT\CurrentVersion\Winlogon",
        "run": r"Microsoft\Windows\CurrentVersion\Run",
        "runonce": r"Microsoft\Windows\CurrentVersion\RunOnce",
        "runonceex": r"Microsoft\Windows\CurrentVersion\RunOnceEx",
        "policies_system": r"Microsoft\Windows\CurrentVersion\Policies\System",
        "defender_exclusions_paths": r"Microsoft\Windows Defender\Exclusions\Paths",
        "defender_exclusions_processes": r"Microsoft\Windows Defender\Exclusions\Processes",
    }
    return {name: key_values(reg, path) for name, path in paths.items()}


def inspect_ntuser(path):
    reg = Registry.Registry(str(path))
    paths = {
        "run": r"Software\Microsoft\Windows\CurrentVersion\Run",
        "runonce": r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    }
    return {name: key_values(reg, path) for name, path in paths.items()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("extracted_root")
    parser.add_argument("out_json")
    args = parser.parse_args()
    root = Path(args.extracted_root)
    result = {"extracted_root": str(root), "hives": {}}
    candidates = {
        "SYSTEM": root / "Windows" / "System32" / "config" / "SYSTEM",
        "SOFTWARE": root / "Windows" / "System32" / "config" / "SOFTWARE",
        "NTUSER": root / "Users" / "analyst" / "NTUSER.DAT",
    }
    for name, path in candidates.items():
        if not path.exists():
            result["hives"][name] = {"error": "missing", "path": str(path)}
            continue
        try:
            if name == "SYSTEM":
                result["hives"][name] = inspect_system(path)
            elif name == "SOFTWARE":
                result["hives"][name] = inspect_software(path)
            else:
                result["hives"][name] = inspect_ntuser(path)
        except Exception as exc:
            result["hives"][name] = {"error": str(exc), "path": str(path)}
    with open(args.out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2, sort_keys=True)
    print(json.dumps({name: ("error" not in data) for name, data in result["hives"].items()}, sort_keys=True))


if __name__ == "__main__":
    main()
