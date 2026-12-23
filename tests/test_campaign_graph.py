from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dynamic"))

import campaign_graph as cg  # noqa: E402
import lab_console as console  # noqa: E402


def test_graph_builds_with_evidence_verified():
    graph = cg.build_graph()
    assert graph["stats"]["edges"] >= 10
    assert graph["stats"]["nodes"] >= 15
    # regla de aceptacion: ninguna arista con evidencia rota en el corpus actual
    assert graph["stats"]["evidence_broken"] == 0
    confidences = {e["confidence"] for e in graph["edges"]}
    assert confidences <= {"hecho", "indicio", "hipotesis"}
    # toda arista lleva evidencia declarada
    assert all(e["evidence"] for e in graph["edges"])


def test_curated_edges_resolve_to_real_artifacts():
    graph = cg.build_graph()
    pairs = {(e["source_name"], e["target_name"]) for e in graph["edges"]}
    assert ("SystemSP.rar", "max.vbs") in pairs
    assert ("Photos_2024.exe", "PAROHY.bat") in pairs
    assert ("os6a5v5a.exe", "x3imvjlb.exe") in pairs
    assert ("maxi.exe", "x3imvjlb.exe") in pairs
    assert ("kamzat.exe", "Windows_Compatibility_Agent.exe") in pairs
    assert ("kamzat.exe", "appy.exe") in pairs
    assert ("Windows Compatibility Agent.exe", "appy.exe") in pairs
    assert ("Windows Compatibility Agent.exe", "Windows_Compatibility_Agent.exe") in pairs
    assert ("Windows_Compatibility_Agent_Host.exe", "Windows Compatibility Agent.exe") in pairs
    # las aristas curadas son hechos con informe abrible
    systemsp = next(e for e in graph["edges"] if e["source_name"] == "SystemSP.rar")
    assert systemsp["confidence"] == "hecho"
    assert systemsp["evidence_ok"] is True
    assert systemsp["evidence_path"].endswith(".md")


def test_edges_deduplicated_and_no_self_loops():
    graph = cg.build_graph()
    keys = [tuple(sorted([e["source"], e["target"]])) + (e["type"],) for e in graph["edges"]]
    assert len(keys) == len(set(keys))
    assert all(e["source"] != e["target"] for e in graph["edges"])


def test_export_formats():
    graph = cg.build_graph()
    import json
    data = json.loads(cg.export_edges(graph, "json"))
    assert data and {"source", "target", "type", "confidence", "evidence", "note"} <= set(data[0])
    csv_text = cg.export_edges(graph, "csv")
    assert csv_text.startswith("source,target,type,confidence,evidence,note")
    assert "SystemSP.rar" in csv_text


def test_grafo_route_renders_svg_and_filters():
    client = console.app.test_client()
    response = client.get("/grafo")
    assert response.status_code == 200
    assert b"<svg" in response.data
    assert b"abrir evidencia" in response.data
    # filtro por confianza reduce aristas visibles
    filtered = client.get("/grafo?confianza=hecho")
    assert filtered.status_code == 200
    assert len(filtered.data) < len(response.data)
    # exportaciones
    assert client.get("/grafo/export?fmt=json").status_code == 200
    assert client.get("/grafo/export?fmt=csv").status_code == 200


def test_infra_edges_are_specific_and_evidenced():
    graph = cg.build_graph()
    infra = [e for e in graph["edges"] if e["type"] == "misma-infraestructura"]
    # control anti-ruido: aristas específicas y con evidencia abrible; las inferidas
    # por IOC siguen siendo indicio, pero una arista curada puede ser hecho.
    assert 0 < len(infra) < 30
    assert all(e["confidence"] in {"hecho", "indicio"} for e in infra)
    assert all(e["evidence_ok"] for e in infra)
    inferred = [e for e in infra if "IOC" in e["note"]]
    assert all(e["confidence"] == "indicio" for e in inferred)


def test_ioc_inventory_and_exports():
    import ioc_inventory as iocinv
    import lab_console as console
    inv = iocinv.extract_iocs()
    assert len(inv) > 30
    assert any("discord" in k for k in inv)  # webhook UBSER
    assert not any(k.endswith("`") for k in inv)
    assert inv["api.ipify.org"]["artifacts"] == ["x3imvjlb.exe"]
    types = {e["type"] for e in inv.values()}
    assert {"url", "dominio", "ip", "wallet"} & types
    client = console.app.test_client()
    assert client.get("/ioc").status_code == 200
    assert client.get("/ioc/export?fmt=json").status_code == 200
    assert client.get("/ioc/export?fmt=csv").status_code == 200


def test_ioc_inventory_filters_noise():
    import ioc_inventory as iocinv
    inv = iocinv.extract_iocs()
    # URLs truncadas editorialmente en informes no son IOCs accionables
    assert not any("..." in k for k in inv)
    # loopback/localhost = infra simulada del laboratorio o TTP local, no infra de actor
    assert not any(k.startswith(("http://localhost", "https://localhost", "http://127", "https://127")) for k in inv)
    assert "localhost" not in inv
    # dominios exigen estructura con TLD
    import re as _re
    assert all(_re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", k, _re.I)
               for k, v in inv.items() if v["type"] == "dominio")


def test_ioc_stix_export_validates_and_is_deterministic():
    import ioc_inventory as iocinv
    import json
    inv = iocinv.extract_iocs()
    bundle = iocinv.export_stix(inv, generated="2026-12-22T12:00:00Z")
    assert iocinv.validate_stix_bundle(bundle) == []
    assert bundle["type"] == "bundle"
    types = {}
    for obj in bundle["objects"]:
        types[obj["type"]] = types.get(obj["type"], 0) + 1
    assert types["indicator"] == len(inv)
    assert types["identity"] == 1 and types["report"] == 1
    # confianza mapeada a escala numérica STIX y provenance custom
    by_pattern = {o["pattern"]: o for o in bundle["objects"] if o["type"] == "indicator"}
    ipify = by_pattern["[domain-name:value = 'api.ipify.org']"]
    assert ipify["x_lab_artifacts"] == ["x3imvjlb.exe"]
    assert ipify["confidence"] in (50, 85)
    # wallets como observable custom documentado
    wallets = [o for o in bundle["objects"] if o.get("pattern", "").startswith("[x-crypto-wallet:")]
    assert len(wallets) == sum(1 for e in inv.values() if e["type"] == "wallet")
    # report SDO referencia todos los indicators
    report = next(o for o in bundle["objects"] if o["type"] == "report")
    assert len(report["object_refs"]) == types["indicator"]
    # ids deterministas: misma entrada + timestamp => mismo bundle
    bundle2 = iocinv.export_stix(inv, generated="2026-12-22T12:00:00Z")
    assert json.dumps(bundle, sort_keys=True) == json.dumps(bundle2, sort_keys=True)
    # ruta con custodia
    import lab_console as console
    response = console.app.test_client().get("/ioc/export?fmt=stix")
    assert response.status_code == 200
    served = json.loads(response.data)
    assert iocinv.validate_stix_bundle(served) == []
