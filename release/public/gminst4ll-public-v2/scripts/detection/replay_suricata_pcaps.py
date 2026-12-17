#!/usr/bin/env python3
"""Reproduce PCAPs locales contra las reglas Suricata del repositorio.

Usa Docker/jasonish/suricata y resume alertas EVE. Los PCAPs del laboratorio fueron
capturados con redireccion loopback/FakeNet, por eso el replay fija HOME_NET y
EXTERNAL_NET a `any` y desactiva checksums con `-k none`. Es una validación offline
de laboratorio, no una configuración recomendada para producción.
"""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "jasonish/suricata:7.0.7@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f"
RULESETS = {
    "uri_http_original": Path("detection/suricata/gminst4ll.rules"),
    "dns_tls_hunting": Path("detection/suricata/gminst4ll_tls_dns_hunting.rules"),
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def docker_path(path: Path) -> str:
    return path.as_posix()


def container_repo_path(path: Path) -> str:
    return "/repo/" + path.relative_to(ROOT).as_posix()


def read_alerts(eve_path: Path) -> tuple[list[dict], Counter]:
    alerts = []
    event_types = Counter()
    if not eve_path.exists():
        return alerts, event_types
    with eve_path.open(encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            event_types[event.get("event_type", "<missing>")] += 1
            if event.get("event_type") != "alert":
                continue
            alert = event.get("alert", {})
            row = {
                "timestamp": event.get("timestamp"),
                "src": f"{event.get('src_ip')}:{event.get('src_port')}",
                "dest": f"{event.get('dest_ip')}:{event.get('dest_port')}",
                "proto": event.get("proto"),
                "app_proto": event.get("app_proto"),
                "sid": alert.get("signature_id"),
                "signature": alert.get("signature"),
                "severity": alert.get("severity"),
            }
            if event.get("http"):
                row["http_host"] = event["http"].get("hostname")
                row["http_url"] = event["http"].get("url")
            if event.get("dns"):
                row["dns_rrname"] = event["dns"].get("rrname")
            if event.get("tls"):
                row["tls_sni"] = event["tls"].get("sni")
                row["tls_ja3"] = event["tls"].get("ja3", {}).get("hash") if isinstance(event["tls"].get("ja3"), dict) else event["tls"].get("ja3")
                row["tls_ja4"] = event["tls"].get("ja4", {}).get("hash") if isinstance(event["tls"].get("ja4"), dict) else event["tls"].get("ja4")
            alerts.append(row)
    return alerts, event_types


def replay_one(pcap: Path, ruleset_name: str, ruleset_path: Path, image: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="gm-suri-replay-") as tmp:
        outdir = Path(tmp)
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{docker_path(ROOT)}:/repo:ro",
            "-v", f"{docker_path(outdir)}:/out",
            "--entrypoint", "suricata", image,
            "-c", "/etc/suricata/suricata.yaml",
            "-r", container_repo_path(pcap),
            "-S", container_repo_path(ruleset_path),
            "-l", "/out",
            "-k", "none",
            "--set", "vars.address-groups.HOME_NET=any",
            "--set", "vars.address-groups.EXTERNAL_NET=any",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        alerts, event_types = read_alerts(outdir / "eve.json")
        counts = Counter((row["sid"], row["signature"]) for row in alerts)
        packet_match = re.search(r"read 1 file, (\d+) packets", combined)
        return {
            "ruleset": ruleset_name,
            "returncode": proc.returncode,
            "packets_read": int(packet_match.group(1)) if packet_match else None,
            "alerts_total": len(alerts),
            "alerts_by_signature": [
                {"sid": key[0], "signature": key[1], "count": count}
                for key, count in sorted(counts.items(), key=lambda item: (item[0][0] or 0, item[0][1] or ""))
            ],
            "alerts": alerts,
            "event_types": dict(sorted(event_types.items())),
            "engine_output_tail": combined.strip().splitlines()[-8:],
        }


def discover_pcaps() -> list[Path]:
    base = ROOT / "derived" / "lab" / "dyn"
    if not base.exists():
        return []
    return sorted(p for p in base.rglob("*.pcap") if p.is_file() and p.stat().st_size >= 1024)


def markdown(report: dict) -> str:
    lines = [
        "# Validación offline Suricata contra PCAPs de laboratorio",
        "",
        f"Fecha de generación: `{report['generated_utc']}`",
        f"Imagen: `{report['image']}`",
        "",
        "Metodología: replay offline con `-k none` por checksums inválidos de captura loopback/offloading y con `HOME_NET=EXTERNAL_NET=any` solo para reproducir la redirección loopback del laboratorio. No es una configuración de producción.",
        "",
        "| PCAP | reglas | paquetes | alertas | firmas |",
        "|---|---|---:|---:|---|",
    ]
    for pcap in report["pcaps"]:
        for run in pcap["runs"]:
            sigs = "; ".join(f"{x['sid']}×{x['count']}" for x in run["alerts_by_signature"]) or "-"
            lines.append(f"| `{pcap['path']}` | {run['ruleset']} | {run['packets_read']} | {run['alerts_total']} | {sigs} |")
    lines += ["", "## Alertas relevantes", ""]
    for pcap in report["pcaps"]:
        lines += ["", f"### `{pcap['path']}`", ""]
        for run in pcap["runs"]:
            lines.append(f"#### {run['ruleset']}")
            lines.append("")
            if not run["alerts"]:
                lines.append("Sin alertas.")
                lines.append("")
                continue
            lines.append("| ts | sid | firma | origen -> destino | contexto |")
            lines.append("|---|---:|---|---|---|")
            for alert in run["alerts"][:100]:
                context = alert.get("http_url") or alert.get("tls_sni") or alert.get("dns_rrname") or alert.get("app_proto") or "-"
                lines.append(f"| {alert['timestamp']} | {alert['sid']} | {alert['signature']} | `{alert['src']} -> {alert['dest']}` | `{context}` |")
            lines.append("")
    lines += [
        "## Interpretación",
        "",
        "- Las reglas URI HTTP originales solo pueden disparar cuando el tráfico está en claro o ha sido descifrado; en los PCAPs HTTPS no se espera alerta.",
        "- Las reglas DNS/TLS-SNI restauran visibilidad de dominio y correlación temporal, pero no recuperan path, token ni `rlkey` dentro de TLS.",
        "- Las alertas atómicas de dominio son hunting de baja confianza porque los servicios son legítimos. La correlación Pastebin→Dropbox reduce ruido, pero sigue sin ser prueba concluyente sin contexto de endpoint.",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps", nargs="*", type=Path, help="PCAPs concretos; por defecto autodescubre los no triviales de derived/lab/dyn")
    ap.add_argument("--image", default=IMAGE)
    ap.add_argument("--json-out", type=Path, default=ROOT / "reports/analysis/suricata-pcap-validation.json")
    ap.add_argument("--md-out", type=Path, default=ROOT / "reports/analysis/SURICATA-PCAP-VALIDATION.md")
    args = ap.parse_args()

    pcaps = [p if p.is_absolute() else ROOT / p for p in args.pcaps] or discover_pcaps()
    pcaps = [p for p in pcaps if p.exists() and p.stat().st_size >= 1024]
    if not pcaps:
        raise SystemExit("No hay PCAPs no triviales para replay")

    report = {
        "generated_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(timespec="seconds"),
        "image": args.image,
        "methodology": {
            "checksums": "disabled with -k none because lab/loopback captures contain offload-invalid checksums",
            "address_groups": "HOME_NET and EXTERNAL_NET overridden to any only for loopback lab replay",
        },
        "rulesets": {name: {"path": str(path), "sha256": sha256(ROOT / path)} for name, path in RULESETS.items()},
        "pcaps": [],
    }
    for pcap in pcaps:
        rel = pcap.relative_to(ROOT).as_posix() if pcap.is_relative_to(ROOT) else str(pcap)
        entry = {"path": rel, "sha256": sha256(pcap), "size": pcap.stat().st_size, "runs": []}
        for name, ruleset in RULESETS.items():
            print(f"replay {rel} :: {name}")
            entry["runs"].append(replay_one(pcap, name, ROOT / ruleset, args.image))
        report["pcaps"].append(entry)

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.md_out.write_text(markdown(report), encoding="utf-8")
    print(json.dumps({"pcaps": len(pcaps), "json": str(args.json_out), "md": str(args.md_out)}, indent=2))


if __name__ == "__main__":
    main()
