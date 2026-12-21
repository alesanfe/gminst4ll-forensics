#!/usr/bin/env python3
"""Construye una copia pública máxima-seguridad del expediente.

Principios:
- no copia muestras, herramientas binarias, historial git ni evidencia dinámica;
- redacta credenciales, IDs de chat, handles, correos, rutas de usuario y contraseñas;
- defanga URLs y redacta parámetros de acceso en enlaces;
- escribe un manifest SHA-256 y un aviso explícito de degradación de IoCs.

La sanitización se hace sobre copias. Los artefactos restringidos originales no se modifican.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

TEXT_SUFFIXES = {
    ".aql", ".csv", ".json", ".kql", ".md", ".ndjson", ".py", ".rules",
    ".spl", ".txt", ".yar", ".yaml", ".yml",
}

# Copia pública deliberadamente mínima. La documentación legacy queda fuera por
# estar superseded; los scripts dinámicos/patching quedan fuera por contener
# credenciales de laboratorio o facilitar ejecución operativa de muestras.
INCLUDE_FILES = [
    "reports/INFORME-FINAL-GMINST4LL.md",
    "release/RELEASE-NOTES-v2.md",
    "release/CHANGELOG-v2.md",
]
INCLUDE_DIRS = [
    "reports/publication",
    "reports/analysis",
    "detection",
    "evidence/inventory",
    "release/security",
    "scripts/release",
    "scripts/detection",
]
EXCLUDED_PREFIXES = (
    ".git/",
    "derived/",
    "malware_samples/",
    "tools/",
    "docs/",
    "scripts/dynamic/",
    "scripts/pulsar/",
    "scripts/utils/",
    "evidence/dynamic/",
    "release/public/",
)

TOKEN_RE = re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,60}\b")
TOKEN_PAIR_RE = re.compile(r"(\d{8,12}:[A-Za-z0-9_-]{30,60})(\\n|\n)(\d{5,15})")
CHAT_ID_CONTEXT_RE = re.compile(r"(?i)\b(?:chat[_ -]?id|chatid|id de chat)\b[^\d]{0,30}(\d{5,15})")
BOT_ENDPOINT_RE = re.compile(r"https?://api\.telegram\.org/bot(\d{6,12})(/[A-Za-z]+)?")
HANDLE_CONTEXT_RE = re.compile(r"(?i)(?:telegram|operador|operator|usuario|user|canal|bot)[^\n]{0,160}?(@[A-Za-z0-9_]{5,32})")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PASSWORD_LINE_RE = re.compile(r"(?i)contrase(?:n|ñ)a|password|pwd")
PASSWORD_BACKTICK_RE = re.compile(r"(?i)(?:contrase(?:n|ñ)a|password|pwd)[^\n`]<password-redacted>`([^`\s]{3,64})`")
PASSWORD_PAREN_RE = re.compile(r"(?i)\((?:password|pwd)\s+([^\s)]+)")
PASSWORD_PLAIN_RE = re.compile(
    r"(?i)\b(?:contrase(?:n|ñ)a|password|pwd)\b\s*(?:[:=])\s*[`'\"]?([A-Za-z0-9_.@$!%*?&-]{3,64})"
)
WINDOWS_USER_RE = re.compile(r"\b([A-Za-z]:[\\/]+Users[\\/]+)([^\\\s/`'|<>]+)")
URL_RE = re.compile(r"https?://[^\s)\]`\"'<>]+")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
GENERIC_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b((?:api[_-]?key|auth[_-]?token|access[_-]?token|secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*[`'\"])([A-Za-z0-9_./:+-]{8,})([`'\"])"
)

PASSWORD_STOPWORDS = {
    "password", "passwd", "pwd", "contraseña", "contrasena", "stores", "store",
    "protected", "protection", "required", "requerida", "requerido", "sin", "the", "and",
    "true", "false", "none", "null", "os", "environ", "get", "actual", "temporal",
    "correcta", "correcto", "incorrecta", "incorrecto", "archivo", "contenedor",
    "extractor", "extraccion", "extracción", "cabeceras", "contenido", "para", "una",
    "uno", "unos", "unas", "original", "usuario", "guestcontrol", "zona", "operativa",
    "barrera", "barrier",
}
SENSITIVE_QUERY_KEYS = ("rlkey", "st", "token", "sig", "signature", "key-pair-id", "access_token")


def posix(path: Path) -> str:
    return path.as_posix()


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data:
        return None
    return data.decode("utf-8", errors="replace")


def iter_tracked_files(root: Path) -> list[Path]:
    import subprocess
    proc = subprocess.run(["git", "ls-files"], cwd=root, check=True, stdout=subprocess.PIPE, text=True)
    return [root / line.strip() for line in proc.stdout.splitlines() if line.strip()]


def plausible_password(candidate: str) -> bool:
    value = candidate.strip("`'\".,);]")
    lower = value.lower()
    if len(value) < 3 or lower in PASSWORD_STOPWORDS:
        return False
    if re.search(r"\.(txt|vbs|bat|exe|rar|zip|py|ps1|json|md|csv)$", lower):
        return False
    if any(ch.isdigit() for ch in value) and len(value) >= 4:
        return True
    if any(ch in "!@$%*?&" for ch in value) and len(value) >= 6:
        return True
    return bool(re.fullmatch(r"[a-z0-9]+", value) and 4 <= len(value) <= 8)


def plausible_username(value: str) -> bool:
    lower = value.lower()
    if lower in {"public", "default", "users", "usuario", "<usuario>", "..."}:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{3,32}", value))


def collect_sensitive_values(root: Path) -> dict[str, set[str]]:
    """Aprende valores exactos desde la copia restringida sin persistirlos en el builder."""
    values: dict[str, set[str]] = {
        "tokens": set(),
        "chat_ids": set(),
        "bot_ids": set(),
        "handles": set(),
        "emails": set(),
        "passwords": set(),
        "usernames": set(),
    }
    try:
        files = iter_tracked_files(root)
    except Exception:
        files = [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]

    for path in files:
        text = read_text(path)
        if text is None:
            continue
        for match in TOKEN_PAIR_RE.finditer(text):
            values["tokens"].add(match.group(1))
            values["chat_ids"].add(match.group(3))
            values["bot_ids"].add(match.group(1).split(":", 1)[0])
        for match in TOKEN_RE.finditer(text):
            values["tokens"].add(match.group(0))
            values["bot_ids"].add(match.group(0).split(":", 1)[0])
        values["chat_ids"].update(m.group(1) for m in CHAT_ID_CONTEXT_RE.finditer(text))
        for match in BOT_ENDPOINT_RE.finditer(text):
            values["bot_ids"].add(match.group(1))
        values["handles"].update(m.group(1) for m in HANDLE_CONTEXT_RE.finditer(text))
        values["emails"].update(m.group(0) for m in EMAIL_RE.finditer(text))
        for match in WINDOWS_USER_RE.finditer(text):
            username = match.group(2).strip(".,);]")
            if plausible_username(username):
                values["usernames"].add(username)
        for line in text.splitlines():
            if not PASSWORD_LINE_RE.search(line):
                continue
            candidates = []
            for pattern in (PASSWORD_BACKTICK_RE, PASSWORD_PAREN_RE, PASSWORD_PLAIN_RE):
                candidates.extend(match.group(1) for match in pattern.finditer(line))
            for candidate in candidates:
                candidate = candidate.strip("`'\".,);]")
                if plausible_password(candidate):
                    values["passwords"].add(candidate)
    # Anti auto-envenenamiento: la copia pública sanitizada también está trackeada y
    # contiene los placeholders de redacción (ceros repetidos de igual longitud). Un
    # identificador numérico real de Telegram nunca es la repetición de un solo dígito;
    # sin este filtro el learner re-aprende el placeholder y el validador/auditor lo
    # marcan como fuga en todos los documentos que lo llevan redactado.
    for key in ("chat_ids", "bot_ids"):
        values[key] = {v for v in values[key] if not (v and len(set(v)) == 1)}
    return values


def selected_public_files(root: Path) -> list[Path]:
    selected: set[Path] = set()
    for rel in INCLUDE_FILES:
        path = root / rel
        if path.is_file():
            selected.add(path)

    for rel_dir in INCLUDE_DIRS:
        base = root / rel_dir
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            rel = posix(path.relative_to(root))
            if any(rel.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
                continue
            if rel in {
                "release/security/SENSITIVE-DATA-AUDIT.md",
                "release/security/sensitive-data-audit.json",
                "release/security/PUBLIC-RELEASE-VALIDATION.md",
                "release/security/public-release-validation.json",
                "release/security/PUBLIC-EXACT-VALIDATION.md",
                "release/security/public-exact-validation.json",
            }:
                continue
            # Solo artefactos textuales/reproducibles; los binarios no pertenecen al release público.
            if path.suffix.lower() in TEXT_SUFFIXES:
                selected.add(path)
    return sorted(selected, key=lambda p: posix(p.relative_to(root)))


def numeric_placeholder(digits: str) -> str:
    return "0" * len(digits)


def redact_query_params(url: str) -> str:
    for key in SENSITIVE_QUERY_KEYS:
        url = re.sub(
            rf"([?&]{re.escape(key)}=)[^&\s]+",
            rf"\1<redacted>",
            url,
            flags=re.IGNORECASE,
        )
    return url


SENSITIVE_URL_MARKERS = (
    "dropbox.", "mediafire.", "pastebin.", "reddit.", "github.", "githubusercontent.",
    "youtube.", "youtu.be", "tumblr.", "canva.", "telegram.",
)


def defang_url(match: re.Match[str]) -> str:
    url = match.group(0)
    rest = url.split("://", 1)[1]
    if any(marker in rest.lower() for marker in SENSITIVE_URL_MARKERS):
        return "<URL-SENSIBLE-REDACTADA>"
    return "hxxps://" + redact_query_params(rest)


def replace_whole_value(text: str, value: str, replacement: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_]+", value):
        return re.sub(rf"(?<![A-Za-z0-9_]){re.escape(value)}(?![A-Za-z0-9_])", replacement, text)
    return text.replace(value, replacement)


def sanitize_text(text: str, values: dict[str, set[str]]) -> str:
    # Bloques criptográficos nunca se copian.
    text = PRIVATE_KEY_RE.sub("<PRIVATE-KEY-MATERIAL-REDACTED>", text)

    # Primero pares token\nchat, después tokens sueltos. Los valores exactos solo viven en memoria.
    text = TOKEN_PAIR_RE.sub(
        lambda m: "<TELEGRAM-BOT-TOKEN-REDACTED>" + m.group(2) + numeric_placeholder(m.group(3)),
        text,
    )
    for token in sorted(values["tokens"], key=len, reverse=True):
        text = text.replace(token, "<TELEGRAM-BOT-TOKEN-REDACTED>")

    # Endpoints Telegram se defangan y pierden el bot ID exacto.
    text = BOT_ENDPOINT_RE.sub(
        lambda m: "hxxps://api.telegram.org/bot<redacted>" + (m.group(2) or ""),
        text,
    )

    # IDs numéricos se sustituyen por ceros de igual longitud para no romper delimitadores/tablas.
    for digits in sorted(values["bot_ids"] | values["chat_ids"], key=len, reverse=True):
        if digits:
            text = text.replace(digits, numeric_placeholder(digits))

    # Handles y correos exactos aprendidos del material restringido.
    for handle in sorted(values["handles"], key=len, reverse=True):
        text = text.replace(handle, "@<redacted>")
    for email in sorted(values["emails"], key=len, reverse=True):
        text = text.replace(email, "<email-redacted>")

    # Contraseñas aprendidas del expediente restringido. Bajo política de máxima
    # seguridad se redactan globalmente con límites de token para no romper hashes.
    for secret in sorted(values["passwords"], key=len, reverse=True):
        text = replace_whole_value(text, secret, "<password-redacted>")

    # Nombres de usuario aprendidos de rutas Windows. Solo se propagan al texto
    # cuando son suficientemente específicos; nombres muy cortos como "max" se
    # redactan en rutas pero no se sustituyen globalmente para no romper artefactos.
    for username in sorted(values["usernames"], key=len, reverse=True):
        if len(username) >= 5:
            text = replace_whole_value(text, username, "<usuario>")
        text = re.sub(
            rf"(?i)((?:alias|seudónimo|operador|usuario)\s*[«\"']){re.escape(username)}([»\"'])",
            r"\1<redacted>\2",
            text,
        )

    # Rutas de usuario Windows, tanto del analista como indicios de actor.
    text = WINDOWS_USER_RE.sub(lambda m: m.group(1) + "<usuario>", text)

    # Asignaciones genéricas de secretos en código/config.
    text = GENERIC_SECRET_ASSIGNMENT_RE.sub(lambda m: m.group(1) + "<secret-redacted>" + m.group(3), text)

    # Máxima seguridad: todas las URLs restantes quedan no clicables y con parámetros sensibles redactados.
    text = URL_RE.sub(defang_url, text)
    return text


def write_public_readme(out_root: Path) -> None:
    content = """# GMinst4ll Forensics — versión pública sanitizada

Esta copia es una **versión pública de máxima seguridad** generada desde el expediente restringido.

## Qué se ha eliminado o transformado

- No incluye muestras de malware, contenedores, binarios de terceros, historial Git ni evidencia dinámica pesada.
- Tokens, chat IDs, handles, correos, rutas de usuario, contraseñas y credenciales de laboratorio están redactados.
- URLs e infraestructura histórica aparecen defangadas (`hxxps://`) y los parámetros de acceso en enlaces están redactados.
- Los IoCs de red exactos quedan degradados deliberadamente. Los hashes y artefactos de host permanecen como indicadores principales.

## Uso previsto

Leer primero `reports/publication/00-RESUMEN-EJECUTIVO.md` y después `reports/publication/01-INFORME-PRINCIPAL.md`. Las reglas YARA/Sigma/Suricata incluidas son una referencia defensiva sanitizada; antes de uso operativo, revisar `reports/publication/08-ANEXO-DETECCIONES.md` y validar contra telemetría propia.

La versión restringida con evidencia primaria y valores exactos permanece fuera de esta copia, bajo control de acceso.
"""
    (out_root / "README.md").write_text(content, encoding="utf-8")


def sha256_file(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(root: Path, out_root: Path) -> dict:
    values = collect_sensitive_values(root)
    files = selected_public_files(root)
    written: list[dict] = []

    for src in files:
        rel = src.relative_to(root)
        dst = out_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        text = read_text(src)
        if text is None:
            # La selección está limitada a texto; si aparece un binario se excluye explícitamente.
            continue
        sanitized = sanitize_text(text, values)
        dst.write_text(sanitized, encoding="utf-8", newline="\n")
        written.append({
            "path": posix(rel),
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
        })

    write_public_readme(out_root)
    written.append({
        "path": "README.md",
        "size_bytes": (out_root / "README.md").stat().st_size,
        "sha256": sha256_file(out_root / "README.md"),
    })

    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    manifest = {
        "generated_utc": generated,
        "policy": "maximum-safety-public",
        "source_root": root.name,
        "files": sorted(written, key=lambda x: x["path"]),
        "counts": {
            "files": len(written),
            "learned_token_values": len(values["tokens"]),
            "learned_chat_ids": len(values["chat_ids"]),
            "learned_bot_ids": len(values["bot_ids"]),
            "learned_handles": len(values["handles"]),
            "learned_emails": len(values["emails"]),
            "learned_password_values": len(values["passwords"]),
        },
        "notes": [
            "Snapshot público sin .git, malware_samples, tools, derived ni evidencia dinámica.",
            "URLs sensibles redactadas, URLs restantes defangadas y secretos eliminados; la utilidad de IoCs de red exactos queda degradada deliberadamente.",
        ],
    }
    manifest_path = out_root / "PUBLIC-RELEASE-MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="raíz del expediente restringido")
    parser.add_argument("--out", default="release/public/gminst4ll-public-v2", help="directorio de salida generado")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    out_root = Path(args.out)
    if not out_root.is_absolute():
        out_root = root / out_root
    if out_root.exists() and any(out_root.iterdir()):
        print(f"error: el directorio de salida ya existe y no está vacío: {out_root}", file=sys.stderr)
        print("borrarlo manualmente solo si es una copia generada anterior; no se sobrescribe para evitar pérdida accidental", file=sys.stderr)
        return 2

    out_root.mkdir(parents=True, exist_ok=True)
    manifest = build(root, out_root)
    print(f"public_files={manifest['counts']['files']}")
    print(f"out={out_root}")
    print("nota: ejecutar auditoría posterior con scripts/release/audit_sensitive_data.py --all-files --root <out>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
