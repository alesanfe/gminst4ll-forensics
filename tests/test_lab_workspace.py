from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import lab_console as console  # noqa: E402
import lab_workspace as workspace  # noqa: E402


def artifact(name: str, sha: str, **overrides) -> dict:
    art = {
        "name": name,
        "path": f"malware_samples/{name}",
        "source": "test",
        "provenance": "test",
        "size": 100,
        "sha256": sha,
        "sha1": "0" * 40,
        "md5": "0" * 32,
        "type": "PE",
        "entropy": 5.0,
        "family": "testfam",
        "family_label": "Familia test",
        "acquired": "2026-01-01",
        "analysis_state": "pendiente",
        "tags": [],
    }
    art.update(overrides)
    return art


def test_workspace_has_universal_tabs_and_analysis_profile():
    art = artifact("sample.exe", "a" * 64)
    ws = workspace.build_workspace(art, {"artifacts": [art], "generated": "2026-12-22"}, ROOT)
    assert [key for key, _label in ws["tabs"]] == [
        "resumen", "metadatos", "estatico", "comportamiento", "red",
        "persistencia", "archivos", "evidencias", "historial",
    ]
    assert ws["coverage"]["metadatos"] == "disponible"
    assert ws["coverage"]["comportamiento"] == "pendiente"
    profile = {row["analysis"]: row["state"] for row in ws["profile"]}
    assert profile["identificación, hashes y procedencia"] == "disponible"
    assert "análisis dinámico aislado" in profile


def test_zachar2_report_matching_prefers_recent_conclusive_reports():
    art = artifact(
        "zachar2.exe",
        "4b35f4b7f01653ecaec8118fc7b4e2351d6250a20d21ca4cdbde097a11c175d2",
        path="git-blob:2786062adc2c",
    )
    matches = workspace.match_reports(art, ROOT)
    assert matches
    assert matches[0]["path"].startswith("reports/analysis/ZACHAR2-INNO-SCRIPT")
    assert any("comportamiento" in match["categories"] for match in matches)
    assert any(match["excerpts"] for match in matches)


def test_curated_container_relationship_has_evidence():
    beket = artifact("beket.rar", "b" * 64, type="RAR")
    pulsar = artifact("appy.exe", "c" * 64)
    relations = workspace.relationships_for(beket, [beket, pulsar])
    assert relations
    edge = relations[0]
    assert edge["other"]["name"] == "appy.exe"
    assert edge["confidence"] == "hecho"
    assert edge["evidence"].startswith("reports/analysis/")


def test_curated_container_inverse_is_extracted_from_child_perspective():
    container = artifact("SystemSP.rar", "1" * 64, type="RAR")
    child = artifact("max.vbs", "2" * 64, type="VBS")
    relations = workspace.relationships_for(child, [container, child])
    assert any(edge["type"] == "extraído-de" and edge["other"]["name"] == "SystemSP.rar" for edge in relations)


def test_same_name_variants_are_explicit_not_merged():
    one = artifact("appy.exe", "d" * 64)
    two = artifact("appy.exe", "e" * 64, path="otra/ruta/appy.exe")
    relations = workspace.relationships_for(one, [one, two])
    assert any(edge["type"] == "mismo-nombre/variante" for edge in relations)


def test_script_static_preview_is_passive_and_numbered(monkeypatch, tmp_path):
    sample = tmp_path / "sample.bat"
    sample.write_text("@echo off\necho test\n", encoding="utf-8")
    monkeypatch.setattr(console, "REPO", tmp_path)
    art = artifact("sample.bat", "f" * 64, path="sample.bat", type="BAT")
    rendered = console.artifact_static_block(art)
    assert "Contenido script/texto (pasivo" in rendered
    assert "0001  @echo off" in rendered
    outside = artifact("outside.bat", "0" * 64, path="../outside.bat", type="BAT")
    assert console.artifact_repo_path(outside) is None


def test_console_artifact_page_renders_tabs_and_report_viewer(monkeypatch):
    art = artifact(
        "zachar2.exe",
        "4b35f4b7f01653ecaec8118fc7b4e2351d6250a20d21ca4cdbde097a11c175d2",
        path="git-blob:2786062adc2c",
    )
    monkeypatch.setattr(console, "load_registry", lambda: {
        "artifacts": [art], "artifact_count": 1, "generated": "2026-12-22T00:00:00Z",
    })
    client = console.app.test_client()
    response = client.get(f"/artefacto/{art['sha256']}?tab=comportamiento")
    assert response.status_code == 200
    assert b"Comportamiento" in response.data
    assert b"Evidencias" in response.data
    assert b"ZACHAR2-INNO-SCRIPT-ANALYSIS" in response.data

    report = client.get("/reporte/reports/analysis/ZACHAR2-INNO-SCRIPT-ANALYSIS-20261221.md")
    assert report.status_code == 200
    assert b"id='L1'" in report.data
    traversal = client.get("/reporte/../BACKLOG.md")
    assert traversal.status_code == 404
