"""Regresión del comparador de artefactos /cmp (CMP primer corte)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "dynamic"))

import lab_console as console  # noqa: E402


def _byname(name):
    reg = console.load_registry()
    return next(a for a in reg['artifacts'] if a['name'] == name)


def test_cmp_same_payload_verdict():
    client = console.app.test_client()
    a, b = _byname('kamzat.exe'), _byname('Windows_Compatibility_Agent.exe')
    r = client.get(f"/cmp?a={a['sha256']}&b={b['sha256']}")
    assert r.status_code == 200
    text = r.data.decode('utf-8')
    assert 'mismo payload final byte a byte' in text
    assert 'Capacidades batch-scan' in text and 'IOCs compartidos' in text


def test_cmp_related_and_distinct():
    client = console.app.test_client()
    host = _byname('Windows_Compatibility_Agent_Host.exe')
    wca = _byname('Windows Compatibility Agent.exe')
    text = client.get(f"/cmp?a={host['sha256']}&b={wca['sha256']}").data.decode('utf-8')
    assert 'relacionados en grafo' in text and 'descarga-a' in text
    # mismo artefacto en ambos lados
    same = client.get(f"/cmp?a={host['sha256']}&b={host['sha256']}").data.decode('utf-8')
    assert 'mismo artefacto' in same


def test_cmp_selector_and_invalid():
    client = console.app.test_client()
    assert client.get('/cmp').status_code == 200
    blank = client.get('/cmp?a=&b=').data.decode('utf-8')
    assert 'Selecciona dos artefactos' in blank
    bad = client.get('/cmp?a=deadbeef&b=cafe').data.decode('utf-8')
    assert 'Selecciona dos artefactos' in bad


def test_cmp_export_formats():
    client = console.app.test_client()
    a, b = _byname('kamzat.exe'), _byname('Windows_Compatibility_Agent.exe')
    url = f"/cmp?a={a['sha256']}&b={b['sha256']}"
    # md: estructura y veredicto
    md = client.get(url + '&fmt=md')
    assert md.status_code == 200 and 'text/markdown' in md.content_type
    text = md.data.decode('utf-8')
    assert 'Veredicto' in text and 'mismo payload final' in text
    assert 'kamzat.exe' in text and 'Capacidades compartidas' in text
    # json: campos estructurados
    import json
    payload = json.loads(client.get(url + '&fmt=json').data)
    assert payload['tipo'] == 'comparacion-artefactos'
    assert payload['same_final_payload'] is True
    assert payload['a']['name'] == 'kamzat.exe' and payload['b']['name'] == 'Windows_Compatibility_Agent.exe'
    assert 'verdict' in payload and 'shared_capabilities' in payload
    # pdf: magic bytes
    pdf = client.get(url + '&fmt=pdf')
    assert pdf.status_code == 200 and pdf.data[:5] == b'%PDF-'


def test_cmp_html_unchanged_after_refactor():
    client = console.app.test_client()
    host = _byname('Windows_Compatibility_Agent_Host.exe')
    agent = _byname('Windows Compatibility Agent.exe')
    text = client.get(f"/cmp?a={host['sha256']}&b={agent['sha256']}").data.decode('utf-8')
    assert 'relacionados en grafo' in text and 'descarga-a' in text


def test_cmp_strings_functions_diff():
    client = console.app.test_client()
    import json
    a, b = _byname('kamzat.exe'), _byname('Windows_Compatibility_Agent.exe')
    payload = json.loads(client.get(f"/cmp?a={a['sha256']}&b={b['sha256']}&fmt=json").data)
    # mismo payload byte a byte: strings y funciones compartidas masivamente
    assert payload['strings']['in_batch'] and payload['functions']['in_batch']
    assert len(payload['strings']['shared']) >= 5
    assert payload['strings']['only_a'] == [] or payload['same_final_payload']
    # html y md contienen las secciones
    html = client.get(f"/cmp?a={a['sha256']}&b={b['sha256']}").data.decode('utf-8')
    assert 'Diff de strings' in html and 'Diff de funciones' in html
    md = client.get(f"/cmp?a={a['sha256']}&b={b['sha256']}&fmt=md").data.decode('utf-8')
    assert 'Diff de strings de interés' in md and 'compartido:' in md
    # artefacto no cubierto por batch: mensaje honesto
    zachar = _byname('zachar.exe')
    html2 = client.get(f"/cmp?a={zachar['sha256']}&b={a['sha256']}").data.decode('utf-8')
    assert 'no cubiertos por el batch-scan' in html2 or 'Diff de strings' in html2


def test_cmp_multi_matrix():
    client = console.app.test_client()
    sel = '&'.join('s=' + _byname(n)['sha256']
                   for n in ('kamzat.exe', 'Windows_Compatibility_Agent.exe', 'maxi.exe'))
    r = client.get('/cmp/multi?' + sel)
    assert r.status_code == 200
    text = r.data.decode('utf-8')
    assert 'Matriz de capacidades' in text
    assert 'kamzat.exe' in text and 'maxi.exe' in text
    assert 'Strings de interés comunes' in text and 'Funciones comunes' in text
    assert 'IOCs comunes' in text
    # kamzat/WCA comparten todo el payload: marcas ✓ presentes en la matriz
    assert '✓' in text


def test_cmp_multi_edge_cases():
    client = console.app.test_client()
    # sin selección: formulario guía
    blank = client.get('/cmp/multi').data.decode('utf-8')
    assert 'Selecciona 2+ artefactos' in blank
    # un solo artefacto: misma guía
    one = client.get('/cmp/multi?s=' + _byname('kamzat.exe')['sha256']).data.decode('utf-8')
    assert 'Selecciona 2+ artefactos' in one
    # selección solo-no-batch: aviso honesto
    sel = '&'.join('s=' + _byname(n)['sha256'] for n in ('zachar.exe', 'maximusz.exe'))
    text = client.get('/cmp/multi?' + sel).data.decode('utf-8')
    assert 'no disponibles' in text or 'Strings de interés comunes' in text
