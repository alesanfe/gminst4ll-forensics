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


def test_correlate_artifacts_real_and_unit():
    # real: el export systemsp-v2 ejecuta artefactos del corpus
    import json
    reg = json.loads((Path('derived/lab/console/registry.json')).read_text(encoding='utf-8'))
    names = dyntel.registry_executable_names(reg)
    assert 'appy.exe' in names and len(names) >= 30
    sessions = dyntel.ingest_sysmon(artifact_names=names)
    corr = {s['file']: s.get('correlation', {}) for s in sessions if s.get('correlation')}
    assert corr, 'sin correlación en telemetría real'
    merged = {n for c in corr.values() for n in c}
    assert 'babuchen.bat' in merged and 'max.vbs' in merged
    # unidad: conteo, tipos y primera aparición
    events = [
        {'id': 1, 'ts': '2026-12-17T12:00:00Z', 'data': {'Image': 'C:\T\max.vbs'}},
        {'id': 11, 'ts': '2026-12-17T11:59:00Z', 'data': {'TargetFilename': 'C:\T\max.vbs'}},
        {'id': 1, 'ts': '2026-12-17T12:00:01Z', 'data': {'Image': 'C:\Windows\svchost.exe'}},
    ]
    out = dyntel.correlate_artifacts(events, {'max.vbs'})
    assert out['max.vbs']['events'] == 2
    assert sorted(out['max.vbs']['types']) == [1, 11]
    assert out['max.vbs']['first_ts'] == '2026-12-17T11:59:00Z'
    # ruta expone la correlación en los tres formatos
    client = console.app.test_client()
    payload = json.loads(client.get('/dyn/sysmon?fmt=json').data)
    assert any(s.get('correlation') for s in payload['sessions'])
    md = client.get('/dyn/sysmon?fmt=md').data.decode('utf-8')
    assert 'artefactos del corpus observados' in md
    html = client.get('/dyn/sysmon').data.decode('utf-8')
    assert 'babuchen.bat' in html


def test_sysmon_observations_in_artifact_comportamiento():
    client = console.app.test_client()
    reg = console.load_registry()
    art = next(a for a in reg['artifacts'] if a['name'] == 'babuchen.bat')
    r = client.get(f"/artefacto/{art['sha256']}?tab=comportamiento")
    assert r.status_code == 200
    text = r.data.decode('utf-8')
    assert 'Telemetría Sysmon' in text and 'systemsp-v2' in text
    # control negativo: artefacto no observado no muestra la sección
    other = next(a for a in reg['artifacts'] if a['name'] == 'appy.exe')
    text2 = client.get(f"/artefacto/{other['sha256']}?tab=comportamiento").data.decode('utf-8')
    assert 'Telemetría Sysmon' not in text2
    # caché poblado tras las vistas
    assert console.SYSMON_CACHE['data'] is not None


def test_search_dyn_logs_unit_and_route():
    # unidad contra telemetría real
    out = dyntel.search_dyn_logs('schtasks')
    assert out['scanned'] > 100
    assert len(out['results']) > 0
    hit = out['results'][0]
    assert hit['line'] > 0 and hit['file'] and hit['session'] and hit['text']
    assert all('schtasks' in r['text'].lower() for r in out['results'][:10])
    # consulta sin resultados y consulta vacía
    assert len(dyntel.search_dyn_logs('término-inexistente-zzz')['results']) == 0
    assert dyntel.search_dyn_logs('')['results'] == []
    # hallazgo real: el flag WCA patchupdate411 aparece en telemetría capturada
    flag = dyntel.search_dyn_logs('patchupdate411')
    assert len(flag['results']) >= 10
    # rutas
    client = console.app.test_client()
    html = client.get('/dyn/logs?q=schtasks')
    assert html.status_code == 200 and 'coincidencias' in html.data.decode('utf-8')
    import json as jsonlib
    payload = jsonlib.loads(client.get('/dyn/logs?q=patchupdate411&fmt=json').data)
    assert payload['tipo'] == 'busqueda-logs-dinamicos' and len(payload['results']) >= 10
    blank = client.get('/dyn/logs')
    assert blank.status_code == 200


def test_inventory_captures_unit_and_route():
    inv = dyntel.inventory_captures()
    assert len(inv['pcaps']) >= 5
    big = max(inv['pcaps'], key=lambda pc: pc.get('packets', 0))
    assert big['packets'] > 1000  # captura nocturna fakenet
    assert big['ts_first'] and big['ts_last'] and big['ts_first'] < big['ts_last']
    # truncados documentados sin error de parseo
    truncated = [pc for pc in inv['pcaps'] if pc.get('error')]
    assert truncated and all(pc['packets'] == 0 for pc in truncated)
    # frames C2 inventariados
    assert inv['frames'].get('pulsar-c2-run', 0) >= 30
    # magic endianness unitario
    import struct, tempfile, os
    with tempfile.TemporaryDirectory() as tmp:
        fake = Path(tmp) / 't.pcap'
        hdr = struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        pkt = struct.pack('<IIII', 1700000000, 0, 4, 4) + b'abcd'
        fake.write_bytes(hdr + pkt + pkt)
        parsed = dyntel.parse_pcap_header(fake)
        assert parsed['packets'] == 2 and parsed['bytes'] == 8
    # ruta
    client = console.app.test_client()
    html = client.get('/dyn/capturas')
    assert html.status_code == 200 and 'paquetes totales' in html.data.decode('utf-8')
    import json as jsonlib
    payload = jsonlib.loads(client.get('/dyn/capturas?fmt=json').data)
    assert payload['tipo'] == 'inventario-capturas' and len(payload['pcaps']) >= 5


def test_decode_pcap_conversations_real_and_route():
    # captura nocturna real: TCP dominante, loopback por intercepción fakenet
    big = Path('derived/lab/dyn/pcap/packets_20261215_003136.pcap')
    out = dyntel.decode_pcap_conversations(big)
    assert out['parsed'] > 4000
    assert out['protocols'].get('TCP', 0) > 1000
    assert out['unique_conversations'] > 100
    hosts = dict(out['top_hosts'])
    assert '127.0.0.1' in hosts  # fakenet intercepta en loopback — documentado
    conv = out['conversations'][0]
    assert {'src', 'sport', 'dst', 'dport', 'proto', 'packets'} <= set(conv)
    # pcap vacío no rompe
    empty = dyntel.decode_pcap_conversations(Path('derived/lab/dyn/pcap/packets_20261215_002419.pcap'))
    assert empty.get('error') or empty.get('parsed', 0) == 0
    # ruta muestra las conversaciones
    client = console.app.test_client()
    html = client.get('/dyn/capturas').data.decode('utf-8')
    assert 'conversaciones' in html and 'TCP' in html


def test_find_repeated_errors_unit_and_view():
    rows = dyntel.find_repeated_errors()
    assert len(rows) > 10  # patrones reales en la telemetría
    top = rows[0]
    assert top['count'] >= 5 and top['sessions'] and top['example']
    # normalización: dígitos colapsados en los patrones
    assert not any('2026' in r['pattern'] for r in rows)
    # diverter fakenet documentado como error recurrente real
    assert any('diverter' in r['pattern'] for r in rows)
    # vista: visible sin query, oculta con query
    client = console.app.test_client()
    blank = client.get('/dyn/logs').data.decode('utf-8')
    assert 'Errores repetidos' in blank and 'diverter' in blank
    searched = client.get('/dyn/logs?q=schtasks').data.decode('utf-8')
    assert 'Errores repetidos' not in searched


def test_reqresp_correlation():
    """Correlación req/resp: parseo de hits, emparejamiento y atribución."""
    entries = dyntel.parse_infra_hits()
    assert len(entries) > 50
    kinds = {e["kind"] for e in entries}
    assert "HTTP" in kinds and "HTTP-RESP" in kinds and "DNS" in kinds
    # campos clave parseados
    http = [e for e in entries if e["kind"] == "HTTP"]
    assert all("src_port" in e and "target" in e for e in http)
    # emparejamiento: el log real empareja todo sin huérfanos
    rr = dyntel.correlate_reqresp(entries)
    assert rr["pairs"], "debe haber pares req/resp"
    for pair in rr["pairs"]:
        assert pair["latency_ms"] >= 0
        assert pair["resp"].get("status")
    # petición y respuesta comparten clave exacta
    p0 = rr["pairs"][0]
    assert p0["req"]["src_port"] == p0["resp"]["src_port"]
    assert p0["req"]["target"] == p0["resp"]["target"]


def test_reqresp_attribution_logic():
    """La atribución une por SourcePort exacto dentro de tolerancia temporal."""
    entries = [
        {"ts": "2026-12-15T12:00:10.000+00:00", "kind": "HTTP", "src": "127.0.0.1:50001",
         "src_port": "50001", "method": "GET", "target": "c2.example/x"},
        {"ts": "2026-12-15T12:00:11.000+00:00", "kind": "HTTP", "src": "127.0.0.1:50002",
         "src_port": "50002", "method": "GET", "target": "c2.example/y"},
    ]
    sysmon = [
        {"id": 3, "ts": "2026-12-15T12:00:10.1000000Z",
         "data": {"SourcePort": "50001", "Image": "C:\evil\mims.exe", "ProcessId": "1",
                  "DestinationIp": "1.2.3.4", "DestinationPort": "443", "UtcTime": "2026-12-15 12:00:10.100"}},
        {"id": 3, "ts": "2026-12-15T12:30:00.0000000Z",  # mismo puerto, fuera de ventana
         "data": {"SourcePort": "50002", "Image": "C:\evil\late.exe", "ProcessId": "2",
                  "DestinationIp": "1.2.3.4", "DestinationPort": "443", "UtcTime": "2026-12-15 12:30:00.000"}},
    ]
    attr = dyntel.attribute_processes(entries, sysmon)
    assert len(attr["attributed"]) == 1  # solo el primero: puerto+ventana correctos
    assert attr["attributed"][0]["process"]["image"].endswith("mims.exe")
    assert len(attr["unattributed"]) == 1  # el de las 12:30 queda fuera de tolerancia


def test_correlacion_view():
    client = console.app.test_client()
    r = client.get("/dyn/correlacion")
    assert r.status_code == 200
    text = r.data.decode("utf-8")
    assert "Correlación req/resp" in text and "pares req/resp" in text
    assert "SourcePort" in text  # documentación del método
    r = client.get("/dyn/correlacion?fmt=json")
    assert r.status_code == 200
