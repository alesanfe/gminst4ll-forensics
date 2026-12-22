#!/usr/bin/env python3
"""windate_analysis.py — análisis pasivo del workspace WinDate32 (WIN-001..030).

Todo es lectura pasiva de evidencias ya capturadas: logs del infra-server simulado,
auditoría hash-chain de la consola y scripts históricos/locales. Nada aquí ejecuta
código ni contacta con la VM.

Fuentes parseadas:
  - derived/lab/dyn/infra-run/infra_hits*.log  (DNS/HTTP/HTTP-RESP timestamped)
  - derived/lab/dyn/infra_hits_now.log
  - derived/lab/console/infra_hits.log (pull activo, si existe)
  - derived/lab/console/isolation_audit.jsonl (eventos tasking_send/clear por hash)
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from statistics import median

REPO = Path(__file__).resolve().parents[2]
CONSOLE = REPO / "derived" / "lab" / "console"
AUDIT_LOG = CONSOLE / "isolation_audit.jsonl"

INFRA_LOG_GLOBS = [
    "derived/lab/dyn/infra-run/infra_hits*.log",
    "derived/lab/dyn/infra-run/kamzat-infra-run*.log",
    "derived/lab/dyn/infra_hits_now.log",
    "derived/lab/console/infra_hits.log",
]

TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T[\d:.]+(?:\+00:00|Z)?)\s+(.*)$")
HTTP_RE = re.compile(r"^HTTP (http|https) (\S+) (GET|POST|PUT) (\S+?)(/[^\s]*) len=(\d+) sha256=(\S+) ua=(.*)$")
RESP_RE = re.compile(r"^HTTP-RESP (http|https) (\S+) (GET|POST|PUT) (\S+?)(/[^\s]*) status=(\d+) bytes=(\d+) label=(\S+)")
DNS_RE = re.compile(r"^DNS (\S+) qname=(\S+) qtype=(\d+) answer=(\S+)$")

# Clasificación documentada de endpoints (fuentes: DINAMICO-INFRA-DEADDROP,
# OSINT-REFRESH, APPY-WINDATE32-STATIC). Clave = host o host+path-prefix.
ENDPOINT_CLASSES = {
    "pastebin.com/raw/FgUMQ9vE": ("dead-drop", "token Telegram + chat id (documentado OSINT)", "windate32"),
    "pastebin.com/raw/E3s5iTTz": ("dead-drop", "URL Dropbox SystemSP.rar", "cadena-systemsp"),
    "pastebin.com/raw/H2JvSRJP": ("dead-drop", "paste no reconstruido (respuesta default 2 bytes) — gap de cobertura", "desconocido"),
    "www.reddit.com": ("dead-drop", "reddit dead-drop de token (Over_Media6257)", "windate32"),
    "github.com/boycots563/wlt56": ("payload-delivery", "descarga payload appy.exe / WCA desde repo wlt56", "cadena-gminst4ll"),
    "www.dropbox.com": ("payload-delivery", "descarga start.zip/SystemSP.rar", "cadena-systemsp"),
    "dropbox.com": ("payload-delivery", "descarga SystemSP.rar", "cadena-systemsp"),
}
NOISE_HOSTS = (
    "ctldl.windowsupdate.com", "www.microsoft.com", "settings-win.data.microsoft.com",
    "edge.microsoft.com", "login.live.com", "wdcp.microsoft.com", "ocsp.digicert.com",
    "crl3.digicert.com", "crl4.digicert.com", "cacerts.digicert.com",
)


def classify_endpoint(host: str, path: str) -> tuple[str, str, str]:
    full = host + path
    for key, value in ENDPOINT_CLASSES.items():
        if full.startswith(key) or host == key:
            return value
    if any(host == noise or host.endswith("." + noise) for noise in NOISE_HOSTS):
        return ("os-noise", "telemetría/pki del sistema operativo, no atribuible al implante", "os")
    return ("unknown", "endpoint no documentado — revisar", "?")


def parse_infra_log(path: Path, repo: Path) -> list[dict]:
    events = []
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return events
    rel = path.relative_to(repo).as_posix() if path.is_relative_to(repo) else path.as_posix()
    pending: dict[str, dict] = {}
    for line in lines:
        match = TS_RE.match(line)
        if not match:
            continue
        ts, rest = match.groups()
        ts = ts.replace("+00:00", "Z")
        http_match = HTTP_RE.match(rest)
        if http_match:
            scheme, client, method, host, urlpath, length, sha, ua = http_match.groups()
            key = f"{client} {method} {host}{urlpath}"
            event = {
                "ts": ts, "kind": "http", "scheme": scheme, "client": client, "method": method,
                "host": host, "path": urlpath, "ua": ua.strip() or "(vacío)", "source": rel,
                "status": None, "bytes": 0, "label": "-",
            }
            cls, note, attribution = classify_endpoint(host, urlpath)
            event.update({"class": cls, "class_note": note, "attribution": attribution})
            events.append(event)
            pending[key] = event
            continue
        resp_match = RESP_RE.match(rest)
        if resp_match:
            scheme, client, method, host, urlpath, status, nbytes, label = resp_match.groups()
            key = f"{client} {method} {host}{urlpath}"
            target = pending.get(key)
            if target is not None:
                target["status"] = int(status)
                target["bytes"] = int(nbytes)
                target["label"] = label
            continue
        dns_match = DNS_RE.match(rest)
        if dns_match:
            client, qname, qtype, answer = dns_match.groups()
            cls, note, attribution = classify_endpoint(qname, "/")
            events.append({
                "ts": ts, "kind": "dns", "client": client, "host": qname, "path": "/",
                "answer": answer, "ua": "-", "source": rel, "class": cls,
                "class_note": note, "attribution": attribution, "status": None, "bytes": 0, "label": "-",
            })
    return events


def scan_infra_events(repo: Path = REPO) -> list[dict]:
    seen_files = set()
    events = []
    for pattern in INFRA_LOG_GLOBS:
        for path in sorted(repo.glob(pattern)):
            if path in seen_files or not path.is_file():
                continue
            seen_files.add(path)
            events.extend(parse_infra_log(path, repo))
    # snapshots del mismo log en distintos momentos duplican eventos
    deduped = {}
    for event in events:
        key = (event["ts"], event["kind"], event.get("client"), event["host"], event["path"])
        deduped.setdefault(key, event)
    events = sorted(deduped.values(), key=lambda item: item["ts"])
    return events


def analyze_polling(events: list[dict]) -> list[dict]:
    """Intervalos entre hits repetidos al mismo endpoint (solo http)."""
    by_endpoint: dict[str, list[str]] = {}
    for event in events:
        if event["kind"] != "http":
            continue
        by_endpoint.setdefault(event["host"] + event["path"], []).append(event["ts"])
    rows = []
    for endpoint, stamps in sorted(by_endpoint.items()):
        epochs = sorted(_epoch(ts) for ts in stamps)
        intervals = [round(b - a, 1) for a, b in zip(epochs, epochs[1:])]
        host, _, path = endpoint.partition("/")
        cls, note, attribution = classify_endpoint(host, "/" + path if path else "/")
        rows.append({
            "endpoint": endpoint, "hits": len(stamps), "intervals": intervals,
            "median": round(median(intervals), 1) if intervals else None,
            "min": min(intervals) if intervals else None,
            "max": max(intervals) if intervals else None,
            "class": cls, "note": note, "attribution": attribution,
            "first": stamps[0], "last": stamps[-1],
        })
    return rows


def _epoch(ts: str) -> float:
    from datetime import datetime
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def polling_anomalies(rows: list[dict], events: list[dict]) -> list[str]:
    anomalies = []
    for row in rows:
        if row["class"] == "unknown" and row["attribution"] != "os":
            anomalies.append(f"{row['endpoint']}: endpoint no documentado con {row['hits']} hits — candidato a investigación")
        if row["median"] and row["median"] < 5 and row["hits"] > 10:
            anomalies.append(f"{row['endpoint']}: polling muy agresivo (mediana {row['median']} s, {row['hits']} hits)")
        if row["class"] == "dead-drop" and row["hits"] > 3 and row["median"] and row["median"] < 30:
            anomalies.append(f"{row['endpoint']}: repolling de dead-drop cada ~{row['median']} s — consistente con beaconing de tasking")
    for event in events:
        if event["kind"] == "http" and event.get("label") == "default" and event["class"] in {"dead-drop", "payload-delivery"}:
            anomalies.append(f"{event['ts']} {event['host']}{event['path']}: dead-drop/payload respondido con contenido default — cobertura de reconstrucción incompleta")
            break
    uas = {event["ua"] for event in events if event["kind"] == "http" and event["class"] not in {"os-noise", "unknown"}}
    if len(uas) > 1:
        anomalies.append("mezcla de user-agents en endpoints de la cadena: " + "; ".join(sorted(uas)))
    return sorted(set(anomalies))


# ------------------------------------------------------------- scripts PS
SCRIPT_RULES = [
    ("download-cradle", r"Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|DownloadString|DownloadFile|System\.Net\.WebClient", "alto", "descarga contenido remoto"),
    ("exec-iex", r"Invoke-Expression|\biex\b|Start-Process|\bpsexec\b|Invoke-Command|Start-Job", "alto", "ejecuta código o procesos"),
    ("encoded", r"FromBase64String|-enc\b|-encodedcommand|base64", "alto", "contenido codificado/ofuscado"),
    ("persistence-registry", r"(New-ItemProperty|Set-ItemProperty|New-Item|Set-Item|reg\s+add)[^\n]*CurrentVersion\\Run", "alto", "persistencia por escritura en Run keys"),
    ("recon-persistence", r"Get-(ItemProperty|Item|ScheduledTask)[^\n]*(Run|ScheduledTask)|Get-ScheduledTask", "informativo", "inventario de superficies de persistencia"),
    ("persistence-tasks", r"schtasks|Register-ScheduledTask|New-ScheduledTask", "alto", "persistencia por tareas programadas"),
    ("recon-process", r"Get-Process|Get-Service|tasklist", "informativo", "inventario de procesos/servicios"),
    ("recon-network", r"netstat|Get-NetTCPConnection|Get-NetIPAddress|Resolve-DnsName", "informativo", "inventario de red"),
    ("recon-system", r"Get-ComputerInfo|systeminfo|whoami|Get-WmiObject|Get-CimInstance|\$env:COMPUTERNAME|\$env:USERNAME", "informativo", "reconocimiento del sistema"),
    ("recon-files", r"Get-ChildItem|Get-Item|Test-Path", "informativo", "inventario de archivos"),
    ("file-write", r"Out-File|Set-Content|Add-Content|\[IO\.File\]::WriteAll", "medio", "escribe archivos"),
    ("av-evasion", r"amsi|Add-MpPreference|Set-MpPreference|ExclusionPath|DisableRealtimeMonitoring", "crítico", "evasión/modificación de defensas"),
    ("credential-adjacent", r"lsass|mimikatz|Get-Credential|vaultcli|dpapi", "crítico", "adyacente a credenciales"),
    ("wmi-lateral", r"Win32_Process|Invoke-WmiMethod|wmic", "alto", "ejecución vía WMI"),
    ("exfil-http-post", r"Invoke-WebRequest[^\n]*-Method\s+Post|-Method\s+Post", "alto", "posible exfiltración HTTP POST"),
]
SEVERITY_ORDER = {"informativo": 0, "medio": 1, "alto": 2, "crítico": 3}


def classify_script(text: str) -> dict:
    flags = []
    for name, pattern, severity, note in SCRIPT_RULES:
        matches = []
        for lineno, line in enumerate(text.splitlines(), 1):
            if re.search(pattern, line, re.IGNORECASE):
                matches.append({"line": lineno, "text": line.strip()[:160]})
        if matches:
            flags.append({"name": name, "severity": severity, "note": note,
                          "evidence": matches[:4], "count": len(matches)})
    worst = max((SEVERITY_ORDER[f["severity"]] for f in flags), default=0)
    inv = {v: k for k, v in SEVERITY_ORDER.items()}
    observational = worst == 0 and any(f["name"].startswith("recon") for f in flags)
    return {
        "flags": flags, "worst": inv[worst], "lines": len(text.splitlines()),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "observational_only": observational,
    }


# ------------------------------------------------------------- fixtures
FIXTURES: dict[str, dict] = {
    "recon-procesos": {
        "title": "Inventario de procesos (solo lectura)",
        "mode": "aislado",
        "note": "Fixture de observación: enumera procesos, no modifica estado. Salida en C:\\infra\\logs\\winrecon-procesos.log",
        "script": (
            "$o = 'C:\\infra\\logs\\winrecon-procesos.log'\n"
            "Get-Process | Sort-Object ProcessName | Select-Object Id,ProcessName,Path,StartTime |\n"
            "  Format-Table -AutoSize | Out-String -Width 240 | Out-File $o -Encoding utf8\n"
            "'winrecon-procesos done' | Out-File $o -Append\n"
        ),
    },
    "recon-red": {
        "title": "Inventario de red (solo lectura)",
        "mode": "aislado",
        "note": "Listeners y conexiones TCP; detecta beaconing inesperado. Salida en winrecon-red.log",
        "script": (
            "$o = 'C:\\infra\\logs\\winrecon-red.log'\n"
            "Get-NetTCPConnection | Sort-Object State,LocalPort |\n"
            "  Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess |\n"
            "  Format-Table -AutoSize | Out-String -Width 240 | Out-File $o -Encoding utf8\n"
            "netstat -an | Out-File $o -Append\n"
        ),
    },
    "recon-persistencia": {
        "title": "Snapshot de persistencia (solo lectura)",
        "mode": "aislado",
        "note": "Run keys + tareas programadas + servicios nuevos; base para pre/post diffs. Salida en winrecon-persistencia.log",
        "script": (
            "$o = 'C:\\infra\\logs\\winrecon-persistencia.log'\n"
            "'== RUN KEYS HKLM ==' | Out-File $o\n"
            "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -EA SilentlyContinue | Out-String | Out-File $o -Append\n"
            "'== RUN KEYS HKCU ==' | Out-File $o -Append\n"
            "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -EA SilentlyContinue | Out-String | Out-File $o -Append\n"
            "'== SCHEDULED TASKS ==' | Out-File $o -Append\n"
            "Get-ScheduledTask | Select-Object TaskName,TaskPath,State | Format-Table -AutoSize | Out-String | Out-File $o -Append\n"
        ),
    },
    "recon-sistema": {
        "title": "Huella del sistema (solo lectura)",
        "mode": "aislado",
        "note": "OS, usuario, AV registrado, uptime. Salida en winrecon-sistema.log",
        "script": (
            "$o = 'C:\\infra\\logs\\winrecon-sistema.log'\n"
            "Get-ComputerInfo | Select-Object OsName,OsVersion,OsBuildNumber,CsUserName,CsName | Out-String | Out-File $o\n"
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -EA SilentlyContinue |\n"
            "  Select-Object displayName,productState | Out-String | Out-File $o -Append\n"
        ),
    },
}


def fixture_ids() -> list[str]:
    return sorted(FIXTURES)


def fixture_script(fid: str) -> str | None:
    fixture = FIXTURES.get(fid)
    return fixture["script"] if fixture else None


# ------------------------------------------------------------- historial/auditoría
def tasking_history(audit_path: Path = AUDIT_LOG) -> list[dict]:
    """Eventos tasking de la auditoría hash-chain, correlacionando request/completed."""
    if not audit_path.exists():
        return []
    requested: list[dict] = []
    rows = []
    try:
        lines = audit_path.read_text(errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        details = record.get("details", {})
        action = details.get("action")
        if action == "tasking_send" and record.get("event") == "dynamic_action_requested":
            rows.append({
                "ts": record.get("ts"), "sha256": details.get("sha256"),
                "bytes": details.get("bytes"), "rc": None, "hash": record.get("hash", "")[:12],
            })
            requested.append(rows[-1])
        elif action == "tasking_send" and record.get("event") == "dynamic_action_completed" and requested:
            requested[-1]["rc"] = details.get("rc")
        elif action == "tasking_clear" and record.get("event") == "dynamic_action_completed":
            rows.append({"ts": record.get("ts"), "sha256": None, "bytes": 0, "rc": details.get("rc"),
                         "clear": True, "hash": record.get("hash", "")[:12]})
    rows.reverse()
    return rows


def inventory_scripts(repo: Path = REPO) -> list[dict]:
    """Inventario de scripts PS locales asociados a tasking/evidencia."""
    items = []
    local = repo / "derived" / "lab" / "console" / "tasking.ps1"
    if local.exists():
        text = local.read_text(errors="replace")
        items.append({"id": "local-tasking", "title": "último tasking.ps1 enviado (copia local)",
                      "path": local.relative_to(repo).as_posix(), "text": text,
                      "analysis": classify_script(text)})
    for fid in fixture_ids():
        text = FIXTURES[fid]["script"]
        items.append({"id": f"fixture-{fid}", "title": f"fixture: {FIXTURES[fid]['title']}",
                      "path": "(biblioteca de fixtures)", "text": text, "analysis": classify_script(text)})
    return items


def workspace_summary(events: list[dict]) -> dict:
    http = [e for e in events if e["kind"] == "http"]
    dns = [e for e in events if e["kind"] == "dns"]
    chain = [e for e in http if e["class"] in {"dead-drop", "payload-delivery"}]
    endpoints = sorted({e["host"] + e["path"] for e in chain})
    return {
        "events_total": len(events), "http_total": len(http), "dns_total": len(dns),
        "chain_hits": len(chain), "chain_endpoints": endpoints,
        "noise_hits": len([e for e in http if e["class"] == "os-noise"]),
        "unknown_hits": len([e for e in http if e["class"] == "unknown"]),
        "sources": sorted({e["source"] for e in events}),
        "first": events[0]["ts"] if events else None,
        "last": events[-1]["ts"] if events else None,
    }
