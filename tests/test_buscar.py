"""Regresión de la búsqueda global /buscar (UX primer corte)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "dynamic"))

import lab_console as console  # noqa: E402


def test_buscar_finds_artifacts_reports_iocs():
    client = console.app.test_client()
    text = client.get('/buscar?q=kamzat').data.decode('utf-8')
    assert 'kamzat.exe' in text  # artefacto
    assert f"/artefacto/" in text  # enlace a ficha
    # informe de análisis por nombre
    text2 = client.get('/buscar?q=WCA-HOST').data.decode('utf-8')
    assert 'WCA-HOST-MARSHAL-PROFILE-20261222.md' in text2
    # IOC: el DNS de Google caracterizado
    text3 = client.get('/buscar?q=8.8.8.8').data.decode('utf-8')
    assert '8.8.8.8' in text3 and 'dominio' in text3 or 'ip' in text3
    # búsqueda por hash parcial
    reg = console.load_registry()
    sha = reg['artifacts'][0]['sha256']
    text4 = client.get(f'/buscar?q={sha[:16]}').data.decode('utf-8')
    assert reg['artifacts'][0]['name'] in text4


def test_buscar_empty_and_no_results():
    client = console.app.test_client()
    assert client.get('/buscar').status_code == 200
    text = client.get('/buscar?q=término-inexistente-zzz').data.decode('utf-8')
    assert 'sin coincidencias' in text
    # enlace cruzado a telemetría presente cuando hay query
    assert '/dyn/logs?q=' in client.get('/buscar?q=schtasks').data.decode('utf-8')


def test_nav_has_new_sections():
    client = console.app.test_client()
    text = client.get('/').data.decode('utf-8')
    for link in ('/buscar', '/cmp', '/dyn/sysmon', '/dyn/capturas', '/dyn/logs'):
        assert link in text


def test_infra_panel_inventory():
    client = console.app.test_client()
    r = client.get('/infra')
    assert r.status_code == 200
    text = r.data.decode('utf-8')
    assert 'Infraestructura del laboratorio' in text
    assert 'Superficie de rutas' in text and 'Ficheros de estado' in text
    assert 'loopback' in text  # documentación del bind obligatorio
    # rutas propias inventariadas
    assert '/cmp' in text and '/dyn' in text
    # ficheros de custodia/registry presentes en el inventario
    assert 'custody.jsonl' in text and 'registry.json' in text
    # enlazada en navegación
    assert '/infra' in client.get('/').data.decode('utf-8')
