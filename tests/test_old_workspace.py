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
