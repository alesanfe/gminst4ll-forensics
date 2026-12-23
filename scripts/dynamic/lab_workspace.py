#!/usr/bin/env python3
"""lab_workspace.py — enriquecimiento pasivo de fichas universales (WS-001..016).

No ejecuta muestras ni modifica evidencias. Correlaciona el registro de artefactos
con los informes ya existentes para exponer cobertura, análisis aplicables,
evidencias, relaciones e historial de forma navegable.
"""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
REPORTS_DIR = REPO / "reports" / "analysis"
EXTRA_REPORTS = [REPO / "reports" / "INFORME-FINAL-GMINST4LL.md", REPO / "BACKLOG.md"]

TABS = [
    ("resumen", "Resumen"),
    ("metadatos", "Metadatos"),
    ("estatico", "Estático"),
    ("comportamiento", "Comportamiento"),
    ("red", "Red/C2"),
    ("persistencia", "Persistencia"),
    ("archivos", "Archivos asociados"),
    ("evidencias", "Evidencias"),
    ("historial", "Historial"),
]

CATEGORY_KEYWORDS = {
    "comportamiento": (
        "comportamiento", "dinamico", "dinámico", "sysmon", "proceso", "ejecut",
        "pid", "instalacion", "instalación", "observado", "sandbox", "vm",
    ),
    "red": (
        "http", "https", "url", "dns", "dominio", "c2", "telegram", "dropbox",
        "pastebin", "reddit", "socket", "ip", "dead-drop", "infra", "descarga",
    ),
    "persistencia": (
        "persistencia", "run key", "registry", "registro", "tarea", "task", "startup",
        "arranque", "safeboot", "safe mode", "servicio", "reinicio", "autorun",
    ),
    "estatico": (
        "estatico", "estático", "entropy", "entropia", "entropía", "pe ", "rust",
        "pyinstaller", "inno", "overlay", "packed", "packing", "strings", "imports",
        "timestamp", "firma", "pdb",
    ),
    "historial": (
        "historial", "timeline", "fecha", "commit", "git", "version", "versión",
        "evolucion", "evolución", "recuperado", "recuperacion", "recuperación", "primera ola",
    ),
}

CATEGORY_LABELS = {
    "comportamiento": "comportamiento",
    "red": "red/C2",
    "persistencia": "persistencia",
    "estatico": "estático",
    "historial": "historial",
}

# Aristas explicitas respaldadas por informes. No sustituyen el grafo CAM futuro;
# dan navegacion inicial sin inventar relaciones no documentadas.
CURATED_EDGES = [
    {
        "source": "zachar.exe", "target": "maximusz.exe", "type": "misma-familia",
        "confidence": "hecho", "evidence": "reports/analysis/RUST-STEALER-COMPARATIVA-20261222.md",
        "note": "Mismo árbol fuente src/modules/{credentials,cookies,discord} — builds distintas del mismo stealer Rust.",
    },
    {
        "source": "x3imvjlb.exe", "target": "postevak.exe", "type": "misma-familia-empaquetado",
        "confidence": "hecho", "evidence": "reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md",
        "note": "Mismo crypter de cuatro primitivos (byte-map XOR, b64+zlib+marshal, chunks fire/water/earth/wind, falsas IPv4) con parámetros distintos.",
    },
    {
        "source": "x3imvjlb.exe", "target": "zachar.exe", "type": "misma-familia",
        "confidence": "hecho", "evidence": "reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md",
        "note": "x3imvjlb contiene Prysmax Python y zachar es Prysmax Rust v1.0.3: misma familia commodity en implementaciones distintas.",
    },
    {
        "source": "x3imvjlb.exe", "target": "Windows_Compatibility_Agent.exe", "type": "misma-infraestructura",
        "confidence": "hecho", "evidence": "reports/analysis/X3IMVJLB-LOADER-ANALYSIS-20261222.md",
        "note": "Ambos exfiltran hacia el chat_id Telegram 6820575341 documentado en la operación.",
    },
    {
        "source": "os6a5v5a.exe", "target": "x3imvjlb.exe", "type": "misma-familia",
        "confidence": "hecho", "evidence": "reports/analysis/PYINSTALLER-BATCH-SCAN-20261222.md",
        "note": "Variantes Prysmax Python con funciones homónimas, mismas capacidades CDP/robo y mismo bot/chat Telegram documentado.",
    },
    {
        "source": "maxi.exe", "target": "x3imvjlb.exe", "type": "misma-familia",
        "confidence": "hecho", "evidence": "reports/analysis/PYINSTALLER-BATCH-SCAN-20261222.md",
        "note": "maxi contiene una build Prysmax marshal compilada; comparte lema, capacidades y chat Telegram con la variante fuente x3imvjlb.",
    },
    {
        "source": "kamzat.exe", "target": "Windows_Compatibility_Agent.exe", "type": "misma-build",
        "confidence": "hecho", "evidence": "reports/analysis/PYINSTALLER-BATCH-SCAN-20261222.md",
        "note": "Sus entradas type-s max producen el mismo marshal final de 6.216 bytes byte a byte.",
    },
    {
        "source": "kamzat.exe", "target": "appy.exe", "type": "descarga-a",
        "confidence": "hecho", "evidence": "reports/analysis/WCA-MARSHAL-PROFILE-20261222.md",
        "note": "El payload común max descarga appy.exe desde github.com/boycots563/wlt56 tras la etapa start.zip/zoro.",
    },
    {
        "source": "Windows_Compatibility_Agent.exe", "target": "appy.exe", "type": "descarga-a",
        "confidence": "hecho", "evidence": "reports/analysis/WCA-MARSHAL-PROFILE-20261222.md",
        "note": "Mismo payload byte a byte que kamzat: descarga y ejecuta appy.exe como etapa posterior.",
    },
    {
        "source": "Windows Compatibility Agent.exe", "target": "appy.exe", "type": "descarga-a",
        "confidence": "hecho", "evidence": "reports/analysis/WCA-MARSHAL-PROFILE-20261222.md",
        "note": "La variante Python 3.14 también descarga y ejecuta appy.exe tras las etapas lulilo.rar/start.zip.",
    },
    {
        "source": "Windows Compatibility Agent.exe", "target": "Windows_Compatibility_Agent.exe", "type": "misma-familia",
        "confidence": "hecho", "evidence": "reports/analysis/WCA-MARSHAL-PROFILE-20261222.md",
        "note": "Comparten patchupdate411.flag, start.zip/zoro, descarga de appy.exe y tradecraft WCA; la variante 3.14 añade minería GPU, tampering Defender y persistencia.",
    },
    {
        "source": "Windows_Compatibility_Agent_Host.exe", "target": "Windows Compatibility Agent.exe", "type": "descarga-a",
        "confidence": "hecho", "evidence": "reports/analysis/WCA-HOST-MARSHAL-PROFILE-20261222.md",
        "note": "Tras limpieza anti-forense y DNS Google, descarga Windows Compatibility Agent.exe desde wlt56 y lo ejecuta elevado/oculto.",
    },
    {
        "source": "zzzzz.exe", "target": "Photos_2024.exe", "type": "descarga-a",
        "confidence": "hecho", "evidence": "reports/analysis/ZZZZZ-UBSER-EXTRACT-20261222.md",
        "note": "UBSER descarga Photos_2024.exe desde github.com/boycots563/wlt56 (extracción pasiva marshal).",
    },
    {
        "source": "zzzzz.exe", "target": "maximusz.exe", "type": "misma-infraestructura",
        "confidence": "indicio", "evidence": "reports/analysis/ZZZZZ-UBSER-EXTRACT-20261222.md",
        "note": "Ambos operan dentro del ecosistema wlt56/boycots563 documentado; webhook Discord de exfiltración.",
    },
    {
        "source": "beket.rar", "target": "appy.exe", "type": "contenido-en",
        "confidence": "hecho", "evidence": "reports/analysis/PULSAR-ORIGINAL-RECOVERY-20261221.md",
        "note": "beket.rar contiene un único appy.exe: el ensamblado Pulsar completo.",
    },
    {
        "source": "SystemSP.rar", "target": "max.vbs", "type": "contenido-en",
        "confidence": "hecho", "evidence": "reports/analysis/SYSTEMSP-ANALISIS.md",
        "note": "SystemSP.rar contiene los scripts de la operación dividida en fases.",
    },
    {
        "source": "SystemSP.rar", "target": "babuchen.bat", "type": "contenido-en",
        "confidence": "hecho", "evidence": "reports/analysis/SYSTEMSP-ANALISIS.md",
        "note": "SystemSP.rar contiene los scripts de la operación dividida en fases.",
    },
    {
        "source": "SystemSP.rar", "target": "rodendron.vbs", "type": "contenido-en",
        "confidence": "hecho", "evidence": "reports/analysis/SYSTEMSP-ANALISIS.md",
        "note": "SystemSP.rar contiene los scripts de la operación dividida en fases.",
    },
    {
        "source": "SystemSP.rar", "target": "WinStatChecking.bat", "type": "contenido-en",
        "confidence": "hecho", "evidence": "reports/analysis/SYSTEMSP-ANALISIS.md",
        "note": "SystemSP.rar contiene los scripts de la operación dividida en fases.",
    },
    {
        "source": "kamzat.exe", "target": "Windows_Compatibility_Agent.exe", "type": "mismo-payload/lógica",
        "confidence": "hecho", "evidence": "reports/analysis/TRIAGE-V2-F02F03.md",
        "note": "Mismo max.pyc byte a byte y similitud ssdeep 99/100.",
    },
    {
        "source": "postevak.exe", "target": "Windows_Compatibility_Agent_Host.exe", "type": "misma-familia-empaquetado",
        "confidence": "indicio", "evidence": "reports/analysis/TRIAGE-V2-F02F03.md",
        "note": "Misma familia de empaquetado PyInstaller; no mismo payload.",
    },
    {
        "source": "zachar.exe", "target": "zachar2.exe", "type": "distribución-asociada",
        "confidence": "indicio", "evidence": "reports/analysis/RUST-ARTIFACTS-PRYSMAX-20261221.md",
        "note": "zachar2 quedó descartado como variante del stealer; se mantiene como lure asociado del ecosistema.",
    },
    {
        "source": "maximusz.exe", "target": "maximusz.bat", "type": "versión-compilada",
        "confidence": "indicio", "evidence": "reports/analysis/OSINT-ATTRIBUTION-EARLIEST-20261221.md",
        "note": "maximusz.exe fue triado como versión compilada de la lógica de maximusz.bat.",
    },
    {
        "source": "Photos_2024.exe", "target": "PAROHY.bat", "type": "descargado-por",
        "confidence": "hecho", "evidence": "reports/analysis/WAVE1-TRIAGE-8-MISSING-ARTIFACTS-20261222.md",
        "note": "Photos_2024.exe es downloader con nombre señuelo hacia PAROHY.bat.",
    },
]

INVERSE_EDGE_TYPES = {
    "contenido-en": "extraído-de",
    "descargado-por": "descarga-a",
    "versión-compilada": "origen-script-de",
}

URL_RE = re.compile(r"https?://[^\s)\]>'\"]+")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|is|ru|me|gg|xyz|top|site|info)\b", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WALLET_RE = re.compile(r"\b(?:bc1[a-z0-9]{20,80}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b")


def norm(value: str) -> str:
    folded = unicodedata.normalize("NFKD", value.lower())
    return "".join(ch for ch in folded if not unicodedata.combining(ch))


def clean_excerpt(line: str, limit: int = 260) -> str:
    text = re.sub(r"\s+", " ", line).strip()
    text = text.strip("|").strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def term_regex(term: str) -> re.Pattern[str]:
    escaped = re.escape(term.lower())
    if re.fullmatch(r"[0-9a-f]{32,64}", term.lower()):
        pattern = escaped
    elif "." in term:
        pattern = rf"(?<![\w.]){escaped}(?![\w.])"
    else:
        pattern = rf"(?<!\w){escaped}(?!\w)"
    return re.compile(pattern, re.I)


def artifact_terms(art: dict[str, Any]) -> list[str]:
    terms: set[str] = set()
    for key in ("sha256", "sha1", "md5"):
        value = str(art.get(key, "")).lower()
        if re.fullmatch(r"[0-9a-f]{32,64}", value):
            terms.add(value)
    names = {str(art.get("name", ""))}
    for alias in art.get("aliases", []) or []:
        names.add(Path(str(alias)).name)
    for name in names:
        name = name.strip()
        if len(name) >= 5:
            terms.add(name.lower())
        stem = Path(name).stem.lower()
        # Evita stems genéricos de una/dos letras o componentes tipo client/core.
        if len(stem) >= 4 and stem not in {"client", "core", "renderer", "engine", "system"}:
            terms.add(stem)
    return sorted(terms, key=len, reverse=True)


def report_paths(repo: Path = REPO) -> list[Path]:
    paths = sorted((repo / "reports" / "analysis").glob("*.md"))
    for extra in (repo / "reports" / "INFORME-FINAL-GMINST4LL.md", repo / "BACKLOG.md"):
        if extra.exists():
            paths.append(extra)
    return paths


def report_fingerprint(repo: Path = REPO) -> tuple[tuple[str, int, int], ...]:
    fingerprint = []
    for path in report_paths(repo):
        try:
            stat = path.stat()
        except OSError:
            continue
        fingerprint.append((str(path), stat.st_size, stat.st_mtime_ns))
    return tuple(fingerprint)


@lru_cache(maxsize=4)
def report_corpus(repo_value: str, fingerprint: tuple[tuple[str, int, int], ...]) -> tuple[dict[str, Any], ...]:
    del fingerprint  # solo forma parte de la clave de cache
    repo = Path(repo_value)
    corpus = []
    for path in report_paths(repo):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        title = next((clean_excerpt(line).lstrip("# ") for line in lines if line.startswith("#")), path.stem)
        corpus.append({"path": path, "text": text, "lines": lines, "title": title})
    return tuple(corpus)


def line_matches(line: str, patterns: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    return [term for term, pattern in patterns if pattern.search(line)]


def categories_for(text: str) -> list[str]:
    normalized = norm(text)
    categories = []
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(norm(keyword) in normalized for keyword in keywords):
            categories.append(category)
    return categories


def select_excerpts(lines: list[str], direct: dict[int, list[str]], document_level: bool, max_items: int = 5) -> list[dict[str, Any]]:
    scored: list[tuple[int, int, str]] = []
    for idx, line in enumerate(lines, 1):
        cleaned = clean_excerpt(line)
        if len(cleaned) < 8 or cleaned in {"---", "```"}:
            continue
        score = 0
        if idx in direct:
            score += 8 + len(direct[idx])
        normalized = norm(cleaned)
        if document_level:
            if cleaned.startswith("#"):
                score += 4
            if categories_for(cleaned):
                score += 3
            if any(word in normalized for word in ("conclusion", "resultado", "veredicto", "evidencia")):
                score += 3
        if score:
            scored.append((score, -idx, cleaned))
    chosen: list[tuple[int, str]] = []
    seen: set[str] = set()
    for _score, neg_idx, cleaned in sorted(scored, reverse=True):
        key = cleaned.lower()
        if key in seen:
            continue
        seen.add(key)
        chosen.append((-neg_idx, cleaned))
        if len(chosen) >= max_items:
            break
    if not chosen and document_level:
        for idx, line in enumerate(lines[:30], 1):
            cleaned = clean_excerpt(line)
            if len(cleaned) >= 20 and not cleaned.startswith("#"):
                chosen.append((idx, cleaned))
                if len(chosen) >= 2:
                    break
    return [{"line": idx, "text": text} for idx, text in sorted(chosen)]


def match_reports(art: dict[str, Any], repo: Path = REPO) -> list[dict[str, Any]]:
    terms = artifact_terms(art)
    patterns = [(term, term_regex(term)) for term in terms]
    matches: list[dict[str, Any]] = []
    if not patterns:
        return matches
    corpus = report_corpus(str(repo), report_fingerprint(repo))
    for report in corpus:
        path = report["path"]
        lines = report["lines"]
        title = report["title"]
        header = "\n".join(lines[:18])
        direct: dict[int, list[str]] = {}
        header_terms = line_matches(header, patterns)
        for idx, line in enumerate(lines, 1):
            found = line_matches(line, patterns)
            if found:
                direct[idx] = found
        document_level = bool(header_terms)
        if not document_level and not direct:
            continue
        excerpts = select_excerpts(lines, direct, document_level)
        matched_terms = sorted({term for values in direct.values() for term in values} | set(header_terms), key=len, reverse=True)
        searchable = "\n".join([title, path.stem] + [item["text"] for item in excerpts])
        categories = categories_for(searchable)
        rel = path.relative_to(repo).as_posix() if path.is_relative_to(repo) else path.as_posix()
        artifact_stem = Path(str(art.get("name", ""))).stem.lower()
        title_haystack = f"{title} {path.stem}".lower()
        artifact_in_title = len(artifact_stem) >= 4 and artifact_stem in title_haystack
        matches.append({
            "path": rel,
            "title": title,
            "terms": matched_terms,
            "document_level": document_level,
            "artifact_in_title": artifact_in_title,
            "categories": categories,
            "excerpts": excerpts,
            "date": extract_date(path.name) or "sin-fecha",
        })
    matches.sort(key=lambda item: (
        item["artifact_in_title"], item["date"] != "sin-fecha", item["date"], item["path"],
    ), reverse=True)
    return matches


def extract_date(value: str) -> str:
    match = re.search(r"(20\d{2})[-_]?(\d{2})[-_]?(\d{2})", value)
    if not match:
        return ""
    return "-".join(match.groups())


def split_evidence(matches: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped = {category: [] for category in CATEGORY_KEYWORDS}
    for match in matches:
        for category in match.get("categories", []):
            grouped.setdefault(category, []).append(match)
    return grouped


def analysis_profile(art: dict[str, Any]) -> list[dict[str, str]]:
    artifact_type = str(art.get("type", ""))
    tags = set(art.get("tags", []) or [])
    family = str(art.get("family", ""))
    rows: list[dict[str, str]] = []

    def add(analysis: str, state: str, note: str) -> None:
        rows.append({"analysis": analysis, "state": state, "note": note})

    add("identificación, hashes y procedencia", "disponible", "registro universal ART v0.1")
    if artifact_type in {"PE", "DLL", "MZ-stub", "PyInstaller"}:
        add("metadatos PE, entropía y packing", "disponible", "cabecera, timestamp y heurísticas de empaquetado")
        add("imports/secciones/firma digital", "pendiente", "perfil STA-PE/DLL de FASE 11")
        add("análisis dinámico aislado", "condicionado", "solo con gate LAB-017 abierto y ventana controlada")
    elif artifact_type in {"BAT", "PS1", "VBS", "Lua", "Python", "script/texto"}:
        add("lectura pasiva de script", "disponible", "sin ejecución; visor y clasificador pendientes")
        add("deobfuscación/AST o linter estático", "pendiente", "perfil STA-script de FASE 11")
        add("replay simulado", "pendiente", "fixtures controlados en workspaces específicos")
    elif artifact_type in {"RAR", "ZIP"}:
        add("inventario de contenedor", "disponible/parcial", "ZIP y RAR5 pasivos; RAR4 y cabeceras cifradas quedan acotados sin descifrar")
        add("navegación recursiva y extracción cuarentenada", "pendiente", "ART/contenedores de FASE 1")
    else:
        add("clasificación de formato", "parcial", "tipo inferido por magic/extension; requiere perfil específico")
    if "rust" in tags:
        add("perfil Rust/DWARF-lite", "aplicable", "strings de toolchain, pánico y símbolos recuperables")
    if "pyinstaller" in tags:
        add("extracción PyInstaller", "aplicable", "panel PYI-001..010 pendiente")
    if "packed?" in tags:
        add("unpacking controlado", "recomendado", "alta entropía; no desempacar en host")
    if family == "pulsar":
        add("workspace Pulsar", "aplicable", "catálogo de comandos y protocolo en FASE 5")
    if family == "windate32":
        add("workspace WinDate32", "aplicable", "panel histórico WIN-001..030 pendiente")
    return rows


def names_index(artifacts: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    index: dict[str, list[dict[str, Any]]] = {}
    for artifact in artifacts:
        index.setdefault(str(artifact.get("name", "")).lower(), []).append(artifact)
    return index


def infer_container_edges(art: dict[str, Any], artifacts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    path = str(art.get("path", "")).replace("/", "\\").lower()
    name = str(art.get("name", ""))
    stem = Path(name).stem.lower()
    if str(art.get("type")) in {"RAR", "ZIP"}:
        prefix = f"derived\\extraction\\{stem.lower()}"
        for other in artifacts:
            other_path = str(other.get("path", "")).replace("/", "\\").lower()
            if other.get("sha256") != art.get("sha256") and other_path.startswith(prefix):
                edges.append({
                    "other": other, "type": "contenido-en", "confidence": "indicio",
                    "evidence": "derived/extraction + inventario registry",
                    "note": "La ruta extraída comparte el nombre del contenedor; confirmar con inventario del contenedor.",
                })
    elif path.startswith("derived\\extraction\\"):
        parts = path.split("\\")
        if len(parts) >= 3:
            container_stem = parts[2]
            for other in artifacts:
                if str(other.get("type")) in {"RAR", "ZIP"} and Path(str(other.get("name", ""))).stem.lower() == container_stem:
                    edges.append({
                        "other": other, "type": "extraído-de", "confidence": "indicio",
                        "evidence": "derived/extraction + inventario registry",
                        "note": "La ruta de extracción comparte el nombre del contenedor; confirmar con inventario del contenedor.",
                    })
    return edges


def relationships_for(art: dict[str, Any], artifacts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    idx = names_index(artifacts)
    artifact_name = str(art.get("name", "")).lower()
    artifact_sha = str(art.get("sha256", ""))

    for edge in CURATED_EDGES:
        source_name = edge["source"].lower()
        target_name = edge["target"].lower()
        if artifact_name not in {source_name, target_name}:
            continue
        outgoing = artifact_name == source_name
        other_name = target_name if outgoing else source_name
        edge_type = edge["type"] if outgoing else INVERSE_EDGE_TYPES.get(edge["type"], edge["type"])
        for other in idx.get(other_name, []):
            if other.get("sha256") == artifact_sha:
                continue
            edges.append({
                "other": other,
                "type": edge_type,
                "confidence": edge["confidence"],
                "evidence": edge["evidence"],
                "note": edge["note"],
            })

    edges.extend(infer_container_edges(art, artifacts))

    for alias in art.get("aliases", []) or []:
        edges.append({
            "other": {"name": Path(str(alias)).name, "path": str(alias), "sha256": artifact_sha,
                      "family_label": art.get("family_label", ""), "type": art.get("type", "")},
            "type": "mismo-hash/alias", "confidence": "hecho",
            "evidence": "registry.json",
            "note": "Mismo contenido observado en otra ruta/procedencia.",
        })

    same_name = [other for other in idx.get(artifact_name, []) if other.get("sha256") != artifact_sha]
    for other in same_name:
        edges.append({
            "other": other,
            "type": "mismo-nombre/variante", "confidence": "hecho",
            "evidence": "registry.json",
            "note": "Mismo nombre con hash distinto; no implica mismo contenido.",
        })

    seen = set()
    unique = []
    for edge in edges:
        other = edge.get("other", {})
        key = (other.get("sha256"), other.get("path"), edge.get("type"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(edge)
    return unique


def same_family(art: dict[str, Any], artifacts: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    family = art.get("family")
    sha = art.get("sha256")
    if not family or family == "sin-clasificar":
        return []
    return [other for other in artifacts
            if other.get("family") == family and other.get("sha256") != sha][:limit]


def extract_iocs(text: str) -> dict[str, list[str]]:
    urls = sorted(set(URL_RE.findall(text)))
    domains = sorted(set(match.group(0).lower() for match in DOMAIN_RE.finditer(text)))
    ips = sorted(set(IP_RE.findall(text)))
    wallets = sorted(set(WALLET_RE.findall(text)))
    return {"urls": urls[:12], "domains": domains[:12], "ips": ips[:12], "wallets": wallets[:12]}


def history_for(art: dict[str, Any], matches: list[dict[str, Any]], registry_generated: str = "") -> list[dict[str, str]]:
    events = [{
        "date": str(art.get("acquired", "sin-fecha")),
        "event": "adquisición/registro local",
        "detail": f"procedencia: {art.get('provenance', 'desconocida')}",
    }]
    if registry_generated:
        events.append({"date": registry_generated[:10], "event": "inventario ART regenerado",
                       "detail": f"registry generated={registry_generated}"})
    if "git-only" in (art.get("tags") or []):
        events.append({"date": "2026-12-21", "event": "recuperación desde historial git",
                       "detail": "blob preservado en wlt56-history; no existe como archivo checkout",
                       })
    for match in matches:
        if match.get("date") != "sin-fecha":
            events.append({"date": match["date"], "event": "evidencia/informe",
                           "detail": f"{match['title']} — {match['path']}"})
    events.sort(key=lambda item: item["date"])
    return events


def coverage_for(art: dict[str, Any], matches: list[dict[str, Any]], relations: list[dict[str, Any]]) -> dict[str, str]:
    grouped = split_evidence(matches)
    has_static = art.get("type") not in {"", "binario"} or art.get("source") == "wlt56-git-blob"
    coverage = {
        "resumen": "disponible",
        "metadatos": "disponible",
        "estatico": "disponible" if has_static else "parcial",
        "comportamiento": "documentado" if grouped.get("comportamiento") else "pendiente",
        "red": "documentado" if grouped.get("red") else "pendiente",
        "persistencia": "documentado" if grouped.get("persistencia") else "pendiente",
        "archivos": "documentado" if relations else "pendiente",
        "evidencias": "documentado" if matches else "pendiente",
        "historial": "documentado" if matches or art.get("acquired") else "parcial",
    }
    return coverage


def build_workspace(art: dict[str, Any], registry: dict[str, Any], repo: Path = REPO) -> dict[str, Any]:
    artifacts = registry.get("artifacts", [])
    matches = match_reports(art, repo)
    grouped = split_evidence(matches)
    relations = relationships_for(art, artifacts)
    evidence_text = "\n".join(
        item["text"] for match in matches for item in match.get("excerpts", [])
    )
    return {
        "artifact": art,
        "tabs": TABS,
        "coverage": coverage_for(art, matches, relations),
        "profile": analysis_profile(art),
        "evidence": matches,
        "evidence_by_category": grouped,
        "relationships": relations,
        "same_family": same_family(art, artifacts),
        "iocs": extract_iocs(evidence_text),
        "history": history_for(art, matches, str(registry.get("generated", ""))),
    }
