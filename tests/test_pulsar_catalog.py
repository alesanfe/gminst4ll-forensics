from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import lab_console as console  # noqa: E402
import pulsar_catalog as pulsar  # noqa: E402


def test_matrix_catalog_has_exact_directions_and_validation():
    catalog = pulsar.build_catalog(include_frames=False)
    summary = catalog["summary"]
    assert summary["total"] == 126
    assert summary["server_to_client"] == 82
    assert summary["client_to_server"] == 40
    assert summary["bidirectional"] == 3
    assert summary["unknown"] == 1
    assert summary["all_observed_ids_present_in_matrix"] is True
    assert len(summary["expected_observed_ids"]) == 11


def test_fixture_ping_is_wire_type_two_and_roundtrips():
    matrix = pulsar.load_matrix()
    entry = matrix[17]
    fixture = pulsar.fixture_for(entry)
    assert fixture is not None
    assert fixture["hex"] == "8a0100"
    decoded = pulsar.decode_frame(bytes.fromhex(fixture["hex"]), matrix)
    assert decoded["ok"] is True
    assert decoded["outer_wire"] == 2
    assert decoded["subtype"] == 17
    wrong_wire = pulsar.decode_frame(bytes.fromhex("880100"), matrix)
    assert wrong_wire["ok"] is False
    assert wrong_wire["outer_wire"] == 0


def test_clipper_fixture_is_synthetic_and_paired():
    matrix = pulsar.load_matrix()
    send = matrix[60]
    fixture = pulsar.fixture_for(send)
    assert fixture is not None
    assert "fixture-btc-address-not-real" in fixture["values"]["1"]["value"]
    pairs = pulsar.build_pair_map(matrix)
    assert pairs[59] == 60
    assert pairs[60] == 59


def test_frame_scan_covers_observed_captures():
    catalog = pulsar.build_catalog()
    assert catalog["summary"]["frames_total"] >= 40
    assert catalog["summary"]["frame_subtypes"] >= 7
    by_subtype = {entry["subtype"]: entry for entry in catalog["entries"]}
    assert by_subtype[36]["frame_count"] > 0
    assert by_subtype[59]["frame_count"] > 0
    assert not pulsar.frame_anomalies(catalog["frames"], pulsar.load_matrix())


def test_legacy_panel_no_longer_counts_responses_as_commands():
    commands = console.supported_commands()
    subtypes = {cmd["subtype"] for cmd in commands}
    assert 94 in subtypes
    assert 95 not in subtypes  # response client_to_server, no comando activable
    assert len(commands) == 85
    assert sum(1 for cmd in commands if cmd["encodable"]) == 74


def test_pulsar_routes_render_catalog_command_frames_and_raw_inspector():
    client = console.app.test_client()
    index = client.get("/pulsar")
    assert index.status_code == 200
    assert b"126" in index.data
    assert "Corrección de cobertura".encode("utf-8") in index.data

    command = client.get("/pulsar/comando/60")
    assert command.status_code == 200
    assert b"DoSendAddress" in command.data
    assert b"fixture-btc-address-not-real" in command.data

    frames = client.get("/pulsar/frames?hex=8a0100")
    assert frames.status_code == 200
    assert b"Resultado inspector raw" in frames.data
    assert b"PingRequest" in frames.data

    catalog = console.get_pulsar_catalog()
    first = catalog["frames"][0]
    detail = client.get("/pulsar/frame?src=" + quote(first["path"], safe=""))
    assert detail.status_code == 200
    assert b"Hex" in detail.data
    assert str(first["subtype"]).encode() in detail.data


def test_frame_path_rejects_outside_or_non_bin():
    assert console.safe_frame_path("../x.bin") is None
    assert console.safe_frame_path("scripts/dynamic/lab_console.py") is None
