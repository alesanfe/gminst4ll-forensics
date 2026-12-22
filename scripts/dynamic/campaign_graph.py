#!/usr/bin/env python3
"""campaign_graph.py — grafo de relaciones de la campaña (CAM-001..012).

Construye el grafo completo de artefactos a partir de las aristas curadas de
lab_workspace (con evidencia documentada) mas las inferidas (contenedores, aliases,
variantes) y las de infraestructura compartida por solape de IOCs.

Regla de aceptacion: toda arista debe abrir su evidencia. Las aristas cuya evidencia
no resuelve a un informe/artefacto existente quedan marcadas evidence_ok=False y la
UI las degrada visualmente — nunca se dibujan como hechos.
"""
from __future__ import annotations

import json
from pathlib import Path

import lab_workspace as workspace

REPO = Path(__file__).resolve().parents[2]
REGISTRY = REPO / "derived" / "lab" / "console" / "registry.json"

EDGE_CLASSES = {
    "contenido-en": "contenedor",
    "extraído-de": "contenedor",
    "descargado-por": "distribución",
    "descarga-a": "distribución",
    "distribución-asociada": "distribución",
    "mismo-payload/lógica": "misma-familia",
    "misma-familia-empaquetado": "misma-familia",
    "versión-compilada": "misma-familia",
    "origen-script-de": "misma-familia",
    "misma-infraestructura": "infraestructura",
    "mismo-nombre/variante": "variante",
    "mismo-hash/alias": "variante",
}


def evidence_target(evidence: str, repo: Path = REPO) -> tuple[str, bool]:
    """Resuelve la evidencia a URL abrible; devuelve (ruta-relativa, existe)."""
    evidence = (evidence or "").strip()
    if not evidence:
        return ("", False)
    candidate = repo / evidence
    if candidate.exists():
        return (evidence, True)
    return (evidence, False)


def build_graph(repo: Path = REPO, registry_path: Path = REGISTRY) -> dict:
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    artifacts = registry["artifacts"]
    by_sha = {a["sha256"]: a for a in artifacts}
    names = workspace.names_index(artifacts)

    nodes = {}
    edges: list[dict] = []
    seen_edges = set()
    seen_pairs = set()

    def add_node(art: dict) -> None:
        nodes[art["sha256"]] = {
            "id": art["sha256"], "name": art["name"], "family": art["family_label"],
            "type": art["type"], "size": art["size"],
        }

    def add_edge(source: dict, target: dict, etype: str, confidence: str, evidence: str, note: str) -> None:
        if source["sha256"] == target["sha256"]:
            return
        key = tuple(sorted([source["sha256"], target["sha256"]])) + (etype,)
        if key in seen_edges:
            return
        seen_edges.add(key)
        seen_pairs.add(tuple(sorted([source["sha256"], target["sha256"]])))
        ev_path, ev_ok = evidence_target(evidence, repo)
        edges.append({
            "source": source["sha256"], "target": target["sha256"],
            "source_name": source["name"], "target_name": target["name"],
            "type": etype, "class": EDGE_CLASSES.get(etype, "otro"),
            "confidence": confidence, "evidence": evidence, "evidence_path": ev_path,
            "evidence_ok": ev_ok, "note": note,
        })
        add_node(source)
        add_node(target)

    # 1. aristas curadas (evidencia documentada en informes)
    for edge in workspace.CURATED_EDGES:
        sources = names.get(edge["source"].lower(), [])
        targets = names.get(edge["target"].lower(), [])
        for source in sources:
            for target in targets:
                add_edge(source, target, edge["type"], edge["confidence"], edge["evidence"], edge["note"])

    # 2. inferidas estructurales (contenedores, aliases, variantes)
    for art in artifacts:
        for rel in workspace.infer_container_edges(art, artifacts):
            add_edge(art, rel["other"], rel["type"], rel["confidence"], rel["evidence"], rel["note"])
        artifact_name = art["name"].lower()
        for other in names.get(artifact_name, []):
            if other["sha256"] != art["sha256"]:
                add_edge(art, other, "mismo-nombre/variante", "hecho", "derived/lab/console/registry.json",
                         "Mismo nombre con hash distinto; no implica mismo contenido.")

        # 3. misma-infraestructura por solape de IOCs del inventario (FASE 14):
    # si dos artefactos comparten un IOC no trivial en el inventario extraído de
    # informes, se crea arista indicio con evidencia = informe origen del IOC.
    try:
        import ioc_inventory as iocinv
        inv = iocinv.extract_iocs(repo)
        by_name: dict[str, dict] = {}
        for art in artifacts:
            by_name[art["name"]] = art
        shared: dict[tuple[str, str], list] = {}
        for value, entry in inv.items():
            arts = [by_name[n] for n in entry["artifacts"] if n in by_name]
            # control de especificidad: un IOC compartido por >4 artefactos es un
            # hub genérico (p.ej. github.com) y no aporta relación; igualmente se
            # exigen >=2 IOCs compartidos para crear la arista (evita ruido).
            if len(arts) < 2 or len(arts) > 4 or len(value) < 8:
                continue
            for i, a in enumerate(arts):
                for b in arts[i + 1:]:
                    key = (a["sha256"], b["sha256"])
                    shared.setdefault(key, []).append((value, entry))
        for (sa, sb), hits in shared.items():
            if len(hits) < 2:
                continue
            if tuple(sorted((sa, sb))) in seen_pairs:
                continue  # ya existe una arista curada/estructural más informativa
            top = hits[0]
            add_edge(by_sha[sa], by_sha[sb], "misma-infraestructura", "indicio",
                     top[1]["first_report"],
                     f"Comparten {len(hits)} IOC(s), p.ej.: {top[0][:80]}")
    except Exception:
        pass

# NOTA (limitación documentada): la inferencia de aristas "misma-infraestructura"
    # por solape de IOCs no se activa porque los excerpts de evidencia no contienen
    # URLs/dominios — son líneas que mencionan al artefacto, no líneas de infraestructura.
    # Activarla requiere extraer IOCs del texto completo de informes con ventana de
    # contexto y confianza "hipotesis", pendiente para una iteración de CAM/IOC.
    connected = {e["source"] for e in edges} | {e["target"] for e in edges}
    for art in artifacts:
        if art["sha256"] in connected:
            nodes[art["sha256"]] = nodes.get(art["sha256"]) or {
                "id": art["sha256"], "name": art["name"], "family": art["family_label"],
                "type": art["type"], "size": art["size"],
            }
    orphan_count = len(artifacts) - len(nodes)
    type_counts: dict[str, int] = {}
    conf_counts: dict[str, int] = {}
    for edge in edges:
        type_counts[edge["type"]] = type_counts.get(edge["type"], 0) + 1
        conf_counts[edge["confidence"]] = conf_counts.get(edge["confidence"], 0) + 1
    return {
        "nodes": list(nodes.values()), "edges": edges,
        "stats": {
            "nodes": len(nodes), "edges": len(edges), "orphans": orphan_count,
            "by_type": type_counts, "by_confidence": conf_counts,
            "evidence_broken": sum(1 for e in edges if not e["evidence_ok"]),
            "hipotesis": conf_counts.get("hipotesis", 0),
        },
    }


def export_edges(graph: dict, fmt: str = "json") -> str:
    rows = [{
        "source": e["source_name"], "target": e["target_name"], "type": e["type"],
        "confidence": e["confidence"], "evidence": e["evidence"], "note": e["note"],
    } for e in graph["edges"]]
    if fmt == "csv":
        import csv
        import io
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=["source", "target", "type", "confidence", "evidence", "note"])
        writer.writeheader()
        writer.writerows(rows)
        return out.getvalue()
    return json.dumps(rows, indent=2, ensure_ascii=False)
