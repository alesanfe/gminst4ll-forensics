from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import lab_console as console  # noqa: E402
import old_workspace as ow  # noqa: E402
import static_analysis as stan  # noqa: E402


def registry():
    return json.loads((ROOT / "derived" / "lab" / "console" / "registry.json").read_text(encoding="utf-8"))


def test_all_git_blobs_recovered_and_verified():
    reg = registry()
    blobs = [a for a in reg["artifacts"] if str(a["path"]).startswith("git-blob:")]
    assert len(blobs) == 15
    for art in blobs:
        data = ow.recovered_bytes(art)
        assert data is not None, f"{art['name']} no recuperado"
        assert len(data) == art["size"]
    # la cuarentena en disco NO contiene el binario en claro
    z = next(a for a in blobs if a["name"] == "zuwax.exe")
    raw = ow.recovered_path(z["sha256"]).read_bytes()
    assert raw[:2] != b"MZ"  # codificado, no ejecutable en reposo
    assert ow.xor_codec(raw)[:2] == b"MZ"  # reversible


def test_recovered_zuwax_static_analysis_in_memory():
    reg = registry()
    z = next(a for a in reg["artifacts"] if a["name"] == "zuwax.exe")
    data = ow.recovered_bytes(z)
    result = stan.analyze_file(data=data, name="zuwax.exe")
    assert result["available"] and result["format"] == "PE"
    assert result["header"]["machine"] == "x86"
    assert any("packing" in w or "imports" in w for w in result["warnings"])


def test_pyinstaller_toc_real_binaries():
    base = ROOT / "derived" / "osint-git-20261221" / "triage-wave1"
    info = ow.pyinstaller_info(base / "x3imvjlb.exe")
    assert info and info["toc_entries"] > 50
    names = {e["name"] for e in info["entries"]}
    assert "pyimod02_importers" in names
    assert info["python_version"].startswith("3.")
    zzz = ow.pyinstaller_info(base / "zzzzz.exe")
    assert zzz and "UBSER" in {e["name"] for e in zzz["entries"]}
    # los que no son PyInstaller no deben falsear
    assert ow.pyinstaller_info(base / "bazuken.exe") is None


def test_old_inventory_covers_targets():
    groups = ow.inventory()
    for key in ["mims", "zuwax", "bazuken", "x3imvjlb"]:
        assert groups.get(key), f"{key} ausente del inventario OLD"


def test_old_panel_and_ficha_routes():
    client = console.app.test_client()
    panel = client.get("/old")
    assert panel.status_code == 200
    assert b"recuperado" in panel.data
    if (ROOT / "derived" / "osint-git-20261221" / "triage-wave1" / "mims.rar").exists():
        assert b"mims.bin" in panel.data
        assert b"1b220c4f" in panel.data
    reg = registry()
    z = next(a for a in reg["artifacts"] if a["name"] == "zuwax.exe")
    ficha = client.get(f"/artefacto/{z['sha256']}?tab=estatico")
    assert ficha.status_code == 200
    assert "Análisis estático profundo".encode("utf-8") in ficha.data
    x = next(a for a in reg["artifacts"] if a["name"] == "x3imvjlb.exe")
    pyi = client.get(f"/old/pyi/{x['sha256']}")
    assert pyi.status_code == 200
    assert b"pyimod02_importers" in pyi.data


def test_extract_ubser_passive_marshal():
    import json as _json
    reg = _json.loads((ROOT / "derived" / "lab" / "console" / "registry.json").read_text(encoding="utf-8"))
    art = next((a for a in reg["artifacts"] if a["name"] == "zzzzz.exe"), None)
    if art is None:
        return  # muestra no presente en este entorno
    from pathlib import Path as _P
    data = _P(ow.REPO / art["path"]).read_bytes()
    info = ow.pyinstaller_info(data=data)
    entry = next(e for e in info["entries"] if e["name"] == "UBSER")
    blob = ow.extract_entry(data, info, entry)
    assert blob is not None and len(blob) == entry["size"]
    analysis = ow.analyze_marshalled(blob)
    assert analysis["marshal_ok"] is True
    joined = chr(10).join(analysis["strings"])
    assert "schtasks" in joined
    assert "Photos_2024.exe" in joined
    assert "discord.com/api/webhooks" in joined


def test_extract_route_and_custody():
    import json as _json
    import lab_console as console
    reg = _json.loads((ROOT / "derived" / "lab" / "console" / "registry.json").read_text(encoding="utf-8"))
    art = next((a for a in reg["artifacts"] if a["name"] == "zzzzz.exe"), None)
    if art is None:
        return
    client = console.app.test_client()
    response = client.get(f"/old/pyi/{art['sha256']}/entry/UBSER")
    assert response.status_code == 200
    assert b"webhook" in response.data or b"schtasks" in response.data
    assert client.get(f"/old/pyi/{art['sha256']}/entry/INEXISTENTE").status_code == 404
    import evidence_chain as ev
    assert any(e["event"] == "extraccion" for e in ev.events_for_artifact(art["sha256"]))


def test_pyz_listing_and_extraction():
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "zzzzz.exe"), None)
    if art is None:
        return
    data = (ROOT / art["path"]).read_bytes()
    info = ow.pyinstaller_info(data=data)
    mods = ow.pyz_list(data, info)
    assert mods is not None and len(mods) > 150
    names = {m["name"] for m in mods}
    assert "psutil" in names  # dependencia que explica la enumeracion de procesos
    blob = ow.pyz_extract(data, info, "psutil")
    assert blob is not None and len(blob) > 100
    analysis = ow.analyze_marshalled(blob)
    assert analysis["marshal_ok"] is True
    assert ow.pyz_extract(data, info, "modulo_inexistente") is None


def test_pyz_routes():
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "x3imvjlb.exe"), None)
    if art is None:
        return
    client = console.app.test_client()
    sha = art["sha256"]
    assert client.get(f"/old/pyi/{sha}/pyz").status_code == 200
    response = client.get(f"/old/pyi/{sha}/pyz/Crypto.Cipher.AES")
    assert response.status_code == 200
    assert client.get(f"/old/pyi/{sha}/pyz/no.existe").status_code == 404


def test_loader_unwrap_nested():
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "x3imvjlb.exe"), None)
    if art is None:
        return
    data = (ROOT / art["path"]).read_bytes()
    info = ow.pyinstaller_info(data=data)
    entry = next(x for x in info["entries"] if x["type"] == "s" and not x["name"].startswith("pyi"))
    blob = ow.extract_entry(data, info, entry)
    analysis = ow.analyze_marshalled(blob)
    # loader de capas: el desenvuelto pasivo automatico debe revelar la cadena completa
    assert analysis.get("nested") is not None
    assert analysis["nested"]["layers_unwrapped"] == 4
    assert "encrypted" in analysis["nested"]["inner_names"] or "exec" in analysis["nested"]["inner_names"]


def test_loader_unwrap_x3imvjlb_full_chain():
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "x3imvjlb.exe"), None)
    if art is None:
        return
    data = (ROOT / art["path"]).read_bytes()
    info = ow.pyinstaller_info(data=data)
    entry = next(x for x in info["entries"] if x["type"] == "s" and x["name"] == "x3imvjlb")
    blob = ow.extract_entry(data, info, entry)
    unwrapped = ow.unwrap_python_loader(blob)
    assert [layer["transform"] for layer in unwrapped["layers"]] == [
        "marshal-b64-zlib", "xor-bytemap-zlib", "python-chunked-b64-zlib", "python-ip-table-b64-zlib",
    ]
    bytemap = unwrapped["layers"][1]
    assert bytemap["xor_key"] == 94
    assert bytemap["sentinel_positions"] == [2192, 3271]
    assert unwrapped["final_sha256"] == "eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8"
    assert unwrapped["final_kind"] == "python-source"
    profile = unwrapped["final_profile"]
    capabilities = {cap["id"] for cap in profile["capabilities"]}
    assert {"cdp-cookie-theft", "chromium-password-theft", "telegram-exfiltration"} <= capabilities
    assert "6820575341" in profile["iocs"]["telegram_chat_ids"]
    assert "7567673437" in profile["iocs"]["telegram_bot_ids"]
    assert "nkbihfbeogaeaoehlefnkodbefgpgknn" in profile["iocs"]["extension_ids"]
    assert all("<redactado>" in fp["redacted"] for fp in profile["telegram_token_fingerprints"])

    analysis = ow.analyze_marshalled(blob)
    nested = analysis["nested"]
    assert nested["layers_unwrapped"] == 4
    assert nested["final_sha256"] == unwrapped["final_sha256"]
    assert nested["final_profile"]["ast_ok"] is True
    import json as _json
    _json.dumps(nested)  # la vista necesita metadatos serializables, sin bytes internos

    response = console.app.test_client().get(f"/old/pyi/{art['sha256']}/entry/x3imvjlb")
    assert response.status_code == 200
    assert b"eff4ff8bd116" in response.data
    assert b"cdp-cookie-theft" in response.data
    import re as _re
    assert not _re.search(rb"7567673437:[A-Za-z0-9_-]{20,}", response.data)


def test_loader_unwrap_postevak_generic_family():
    matches = list((ROOT / "derived" / "pyinstaller" / "postevak").rglob("osy9i65b.pyc"))
    if not matches:
        return
    unwrapped = ow.unwrap_python_loader(matches[0].read_bytes())
    assert [layer["transform"] for layer in unwrapped["layers"]] == [
        "xor-bytemap-zlib", "python-b64-zlib", "marshal-chunked-b64-zlib", "python-ip-table-b64-zlib",
    ]
    assert unwrapped["layers"][0]["xor_key"] == 72
    assert unwrapped["layers"][0]["sentinel_positions"] == [24027, 27165]
    assert unwrapped["final_sha256"] == "1aa4a1760dcc0ece91061475a3f1f86c14cea181b6194f3bd6386e78efbc6c93"


def test_pyinstaller_batch_scan_finds_prysmax_variants_safely():
    scan = ow.scan_pyinstaller_batch()
    assert scan["entry_count"] >= 9
    assert scan["unwrapped_count"] >= 4
    rows = {(row["artifact"], row["entry"]): row for row in scan["rows"]}

    x3 = rows[("x3imvjlb.exe", "x3imvjlb")]
    assert x3["final_sha256"] == "eff4ff8bd116eb7afa77e5f49bd599d735e23c7173d471856939b70d1a28b5f8"
    assert "telegram-exfiltration" in x3["capabilities"]

    os6 = rows[("os6a5v5a.exe", "ase2hq2a")]
    assert os6["transforms"] == [
        "marshal-chunked-b64-zlib", "xor-bytemap-zlib", "python-b64-zlib", "python-ip-table-b64-zlib",
    ]
    assert os6["final_sha256"] == "8efd26727ae6d6bd3e46d10eaf1559232940cbc3f7b03cc1553b23096761b8be"
    assert os6["iocs"]["telegram_chat_ids"] == ["6820575341"]

    maxi = rows[("maxi.exe", "ozklkli2")]
    assert maxi["final_kind"] == "marshal-code"
    assert "gaming-platform-theft" in maxi["capabilities"]
    assert maxi["iocs"]["telegram_chat_ids"] == ["6820575341"]
    assert maxi["telegram_token_fingerprints"][0]["redacted"].endswith(":<redactado>")

    kamzat = rows[("kamzat.exe", "max")]
    wca = rows[("Windows_Compatibility_Agent.exe", "max")]
    assert kamzat["final_sha256"] == wca["final_sha256"]
    assert "dropper-download-execute" in kamzat["capabilities"]
    assert "password-protected-archive-stage" in kamzat["capabilities"]
    assert "single-run-flag" in kamzat["capabilities"]

    wca314 = rows[("Windows Compatibility Agent.exe", "max")]
    assert "defender-exclusion-tampering" in wca314["capabilities"]
    assert "gpu-aware-miner-staging" in wca314["capabilities"]
    assert "scheduled-task-persistence" in wca314["capabilities"]
    assert "uac-elevation" in wca314["capabilities"]

    host = rows[("Windows_Compatibility_Agent_Host.exe", "max")]
    assert host["final_kind"] == "marshal-code"
    assert host["final_sha256"] == "093fce0851be5e1806ec6d83196c92b01ee9e4525c9d5a469d461384c00b4328"
    assert host["marshal_format"] == "xdis-python314-marshal-3627"
    assert {
        "hidden-command-execution", "process-kill-cleanup", "antiforensic-temp-prefetch-wipe",
        "dns-hijack-google-dns", "edge-task-cleanup", "dropper-download-execute", "uac-elevation",
    } <= set(host["capabilities"])
    assert host["iocs"]["urls"] == ["https://github.com/boycots563/wlt56/raw/main/Windows%20Compatibility%20Agent.exe"]

    import re as _re
    serialized = json.dumps(scan)
    assert not _re.search(r"\d{8,12}:[A-Za-z0-9_-]{20,}", serialized)

    response = console.app.test_client().get("/old/pyi-batch")
    assert response.status_code == 200
    assert b"os6a5v5a.exe" in response.data
    assert b"gaming-platform-theft" in response.data
    assert not _re.search(rb"\d{8,12}:[A-Za-z0-9_-]{20,}", response.data)


def test_xdis_python314_reconstructs_wca_main_control_flow():
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "Windows Compatibility Agent.exe"), None)
    if art is None:
        return
    data = (ROOT / art["path"]).read_bytes()
    info = ow.pyinstaller_info(data=data)
    entry = next(x for x in info["entries"] if x["type"] == "s" and x["name"] == "max")
    blob = ow.unwrap_python_loader(ow.extract_entry(data, info, entry))["_final_bytes"]
    rows = ow.xdis_function_instructions(blob, "main")
    if rows is None:
        import pytest
        pytest.skip("xdis/opcode_314 no disponible en este entorno")
    json.dumps(rows)
    first_globals = [row["argval"] for row in rows if row["opname"] == "LOAD_GLOBAL"][:3]
    assert first_globals == ["run_as_admin", "set_low_priority", "add_defender_exclusions"]
    assert any(row["opname"] == "LOAD_SMALL_INT" and row["argval"] == 45 for row in rows)
    constants = [row["argval"] for row in rows if row["opname"] == "LOAD_CONST" and isinstance(row["argval"], str)]
    assert any("powercfg -setacvalueindex" in value for value in constants)
    assert "lulilo.rar" in constants
    assert any("start.zip?rlkey=" in value for value in constants)
    assert "WinCompUpdateTask" in constants
    assert "zoro" in constants and "roro" in constants


def test_xdis_python314_reconstructs_host_antiforensic_flow():
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "Windows_Compatibility_Agent_Host.exe"), None)
    if art is None:
        return
    data = (ROOT / art["path"]).read_bytes()
    info = ow.pyinstaller_info(data=data)
    entry = next(x for x in info["entries"] if x["type"] == "s" and x["name"] == "max")
    blob = ow.extract_entry(data, info, entry)
    rows = ow.xdis_function_instructions(blob, "run_all_operations")
    if rows is None:
        import pytest
        pytest.skip("xdis/opcode_314 no disponible en este entorno")
    json.dumps(rows)
    globals_seen = [row["argval"] for row in rows if row["opname"] == "LOAD_GLOBAL"]
    assert globals_seen[:2] == ["check_flag_file", "kill_processes"]
    for expected in ("clear_temp_completely", "remove_schtask", "set_google_dns", "download_and_run_exe"):
        assert expected in globals_seen

    download = ow.xdis_function_instructions(blob, "download_and_run_exe")
    constants = [row["argval"] for row in download if row["opname"] == "LOAD_CONST" and isinstance(row["argval"], str)]
    assert "Windows Compatibility Agent.exe" in constants
    assert any("github.com/boycots563/wlt56" in value for value in constants)

    cleanup = ow.xdis_function_instructions(blob, "clear_temp_completely")
    cleanup_constants = [row["argval"] for row in cleanup if row["opname"] == "LOAD_CONST" and isinstance(row["argval"], str)]
    assert any("C:\\Windows\\Prefetch" in value for value in cleanup_constants)
    assert any("patchupdate411.flag" in value for value in cleanup_constants)


def test_yara_layered_loader_rule():
    import yara
    rules = yara.compile(filepath=str(ROOT / "detection/yara/python_layered_loader.yar"))
    reg = registry()
    art = next((a for a in reg["artifacts"] if a["name"] == "maximusz.exe"), None)
    if art is None:
        return
    data = ow.recovered_bytes(art)
    assert data is not None
    matches = rules.match(data=data)
    assert any(m.rule == "PYLOADER_MarshalB64Zlib_Loader" for m in matches)
