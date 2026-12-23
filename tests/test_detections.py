from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yara
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import old_workspace as ow  # noqa: E402


def registry() -> dict:
    return json.loads((ROOT / "derived" / "lab" / "console" / "registry.json").read_text(encoding="utf-8"))


def artifact_bytes(name: str) -> bytes | None:
    art = next((a for a in registry()["artifacts"] if a["name"] == name), None)
    if art is None:
        return None
    if str(art.get("path", "")).startswith("git-blob:"):
        return ow.recovered_bytes(art)
    path = ROOT / art["path"]
    return path.read_bytes() if path.exists() else None


def final_payload(artifact_name: str, entry_name: str) -> bytes:
    data = artifact_bytes(artifact_name)
    if data is None:
        pytest.skip(f"{artifact_name} no disponible")
    info = ow.pyinstaller_info(data=data)
    entry = next(x for x in info["entries"] if x["type"] == "s" and x["name"] == entry_name)
    return ow.unwrap_python_loader(ow.extract_entry(data, info, entry))["_final_bytes"]


def test_all_yara_rules_compile_together():
    files = {p.stem: str(p) for p in (ROOT / "detection" / "yara").glob("*.yar")}
    assert len(files) >= 8
    yara.compile(filepaths=files)


def test_prysmax_python_rule_matches_unwrapped_payload_not_container():
    rule = yara.compile(filepath=str(ROOT / "detection" / "yara" / "prysmax_python_stealer.yar"))
    variants = [
        ("x3imvjlb.exe", "x3imvjlb"), ("os6a5v5a.exe", "ase2hq2a"), ("maxi.exe", "ozklkli2"),
    ]
    for artifact_name, entry_name in variants:
        payload = final_payload(artifact_name, entry_name)
        assert any(m.rule == "PRYSMAX_Python_Stealer_Core" for m in rule.match(data=payload))
        container = artifact_bytes(artifact_name)
        assert container is not None
        assert rule.match(data=container) == []  # limitación documentada: el payload va comprimido/crypter


def test_wca_python_loader_rules_match_unwrapped_variants_not_containers():
    rule = yara.compile(filepath=str(ROOT / "detection" / "yara" / "wca_python_loader.yar"))
    for artifact_name in ("kamzat.exe", "Windows_Compatibility_Agent.exe"):
        matches = {m.rule for m in rule.match(data=final_payload(artifact_name, "max"))}
        assert matches == {"WCA_Python_Dropper_Common"}
    wca314 = {m.rule for m in rule.match(data=final_payload("Windows Compatibility Agent.exe", "max"))}
    assert wca314 == {"WCA_Python_Dropper_Common", "WCA_Python_Loader_GPU_Persistence"}
    host = {m.rule for m in rule.match(data=final_payload("Windows_Compatibility_Agent_Host.exe", "max"))}
    assert host == {"WCA_Host_AntiForensics_Downloader"}
    for artifact_name in ("kamzat.exe", "Windows_Compatibility_Agent.exe", "Windows Compatibility Agent.exe", "Windows_Compatibility_Agent_Host.exe"):
        container = artifact_bytes(artifact_name)
        assert container is not None
        assert rule.match(data=container) == []
    for artifact_name, entry_name in (("zzzzz.exe", "UBSER"), ("maxi.exe", "ozklkli2")):
        assert rule.match(data=final_payload(artifact_name, entry_name)) == []


def test_prysmax_rust_rule_matches_both_builds_and_rejects_stubs():
    rule = yara.compile(filepath=str(ROOT / "detection" / "yara" / "prysmax_rust_stealer.yar"))
    for name in ("zachar.exe", "maximusz.exe"):
        data = artifact_bytes(name)
        if data is None:
            pytest.skip(f"{name} no recuperado en derived/recovered")
        assert any(m.rule == "PRYSMAX_Rust_Stealer_Build" for m in rule.match(data=data))
    for name in ("bathman.exe", "mims.exe"):
        data = artifact_bytes(name)
        if data is not None:
            assert rule.match(data=data) == []


def test_sigma_rules_are_structurally_valid_and_unique():
    rules = []
    for path in sorted((ROOT / "detection" / "sigma").glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for key in ("title", "id", "status", "description", "logsource", "detection", "level"):
            assert key in data, f"{path.name}: falta {key}"
        assert "condition" in data["detection"], f"{path.name}: sin condition"
        rules.append(data)
    ids = [rule["id"] for rule in rules]
    assert len(ids) == len(set(ids))
    assert len(rules) >= 25


def test_sigma_cdp_rule_requires_browser_debug_port_and_profile():
    rule = yaml.safe_load((ROOT / "detection" / "sigma" / "prysmax_cdp_browser_relaunch.yml").read_text(encoding="utf-8"))
    detection = rule["detection"]
    assert detection["condition"] == "selection_browser and selection_debug_port and selection_profile"
    images = detection["selection_browser"]["Image|endswith"]
    assert "\\chrome.exe" in images and "\\msedge.exe" in images
    assert detection["selection_debug_port"]["CommandLine|contains"] == "--remote-debugging-port="
    assert detection["selection_profile"]["CommandLine|contains"] == "--user-data-dir="
    assert "attack.t1555.003" in rule["tags"]
