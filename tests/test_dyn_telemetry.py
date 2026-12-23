"""Regresión de la ingesta pasiva de telemetría Sysmon (LOG primer corte)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "dynamic"))

import dyn_telemetry as dyntel  # noqa: E402
import lab_console as console  # noqa: E402


def test_sysmon_ingest_parses_real_exports():
    sessions = dyntel.ingest_sysmon()
    assert len(sessions) >= 10  # exports f22/f23/systemsp presentes
    big = max(sessions, key=lambda s: s["total"])
    assert big["total"] > 1000
    assert big["ts_first"] and big["ts_last"] and big["ts_first"] <= big["ts_last"]
    assert any("process-create" in k for k in big["by_type"])
    # estructura de counters
    for key in ("top_processes", "top_dns", "top_registry", "top_dest_ips"):
        assert key in big and isinstance(big[key], list)


def test_sysmon_route_html_json_md_pdf():
    client = console.app.test_client()
    html = client.get("/dyn/sysmon")
    assert html.status_code == 200
    assert "sysmon" in html.data.decode("utf-8").lower()
    import json
    payload = json.loads(client.get("/dyn/sysmon?fmt=json").data)
    assert payload["tipo"] == "telemetria-sysmon"
    assert len(payload["sessions"]) >= 10
    md = client.get("/dyn/sysmon?fmt=md")
    assert md.status_code == 200 and "Telemetría Sysmon" in md.data.decode("utf-8")
    pdf = client.get("/dyn/sysmon?fmt=pdf")
    assert pdf.status_code == 200 and pdf.data[:5] == b"%PDF-"


def test_sysmon_event_normalization():
    events = [
        {"id": 1, "ts": "2026-12-17T12:00:00Z", "data": {"Image": "C:\\x\\proc.exe"}},
        {"id": 3, "ts": "2026-12-17T12:00:01Z",
         "data": {"DestinationHostname": "example.com", "DestinationIp": "1.2.3.4"}},
        {"id": 22, "ts": "2026-12-17T12:00:02Z", "data": {"QueryName": "example.com"}},
    ]
    summary = dyntel.summarize_events(events)
    assert summary["total"] == 3
    assert summary["top_processes"] == [("proc.exe", 1)]
    assert summary["top_dns"] == [("example.com", 1)]
    assert summary["top_dest_ips"] == [("1.2.3.4", 1)]
    assert "1 process-create" in summary["by_type"]
