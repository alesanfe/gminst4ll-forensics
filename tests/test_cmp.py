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
    wca = _byname('Windows_Compatibility_Agent.exe')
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
