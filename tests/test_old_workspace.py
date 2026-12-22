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
    # loader de capas: el desenvuelto pasivo automatico debe revelar la capa 2
    assert analysis.get("nested") is not None
    assert analysis["nested"]["layers_unwrapped"] == 1
    assert "encrypted" in analysis["nested"]["inner_names"] or "exec" in analysis["nested"]["inner_names"]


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
