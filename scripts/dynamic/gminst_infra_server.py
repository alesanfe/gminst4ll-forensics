#!/usr/bin/env python3
"""Infraestructura dead-drop mínima para el laboratorio GMinst4ll.

Servidor autónomo (stdlib only) pensado para la VM aislada. Implementa DNS,
HTTP y HTTPS directos sin depender del diverter WinDivert de FakeNet-NG.
"""

import hashlib
import os
import socket
import ssl
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(os.environ.get("GMINST_INFRA_ROOT", r"C:\infra"))
DATA_DIR = ROOT / "data"
CERT_DIR = ROOT / "certs"
LOG_DIR = ROOT / "logs"
POST_DIR = LOG_DIR / "posts"
HIT_LOG = LOG_DIR / "infra_hits.log"

TOKEN_PASTE = b"7675556882:AAFmXL2ulANf1nvaIiWfB6rSypRdsGFqrtU\n6820575341"
SYSTEMSP_PASTE = (
    b"https://www.dropbox.com/scl/fi/5awp2xpk4r65t6dz0bmcu/SystemSP.rar"
    b"?rlkey=p7btu00r5x0gxiqnfafb5py44&st=qpo45q9p&dl=1"
)

_log_lock = threading.Lock()


def utc_ts() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def log(message: str) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    line = f"{utc_ts()} {message}\n"
    with _log_lock:
        with HIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(line)


def parse_dns_question(packet: bytes):
    if len(packet) < 12:
        return None
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        return None
    pos = 12
    labels = []
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length & 0xC0:
            return None
        if pos + length > len(packet):
            return None
        labels.append(packet[pos:pos + length].decode("ascii", "replace"))
        pos += length
    else:
        return None
    if pos + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[pos:pos + 4])
    question_end = pos + 4
    return ".".join(labels).rstrip(".").lower(), qtype, qclass, question_end


def build_dns_response(packet: bytes, question_end: int, answer_a: bool) -> bytes:
    txid = packet[:2]
    flags = b"\x81\x80"
    qdcount = packet[4:6]
    ancount = struct.pack("!H", 1 if answer_a else 0)
    question = packet[12:question_end]
    response = txid + flags + qdcount + ancount + b"\x00\x00\x00\x00" + question
    if answer_a:
        response += (
            b"\xc0\x0c"          # puntero al nombre de la pregunta
            b"\x00\x01"          # A
            b"\x00\x01"          # IN
            + struct.pack("!I", 60)
            + b"\x00\x04"
            + socket.inet_aton("127.0.0.1")
        )
    return response


def dns_server(port: int = 53) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    log(f"DNS-LISTEN udp/{port}")
    while True:
        try:
            packet, addr = sock.recvfrom(4096)
            parsed = parse_dns_question(packet)
            if not parsed:
                continue
            qname, qtype, qclass, question_end = parsed
            answer_a = qclass == 1 and qtype in (1, 255)
            log(f"DNS {addr[0]}:{addr[1]} qname={qname} qtype={qtype} answer={'A/127.0.0.1' if answer_a else 'empty'}")
            sock.sendto(build_dns_response(packet, question_end, answer_a), addr)
        except Exception as exc:
            log(f"DNS-ERROR {type(exc).__name__}: {exc}")


def read_http_request(conn: socket.socket):
    conn.settimeout(20)
    fp = conn.makefile("rb")
    request_line = fp.readline(65536)
    if not request_line:
        return None
    try:
        method, target, version = request_line.decode("iso-8859-1").strip().split(" ", 2)
    except ValueError:
        return None
    headers = {}
    while True:
        line = fp.readline(65536)
        if not line or line in (b"\r\n", b"\n"):
            break
        try:
            key, value = line.decode("iso-8859-1").split(":", 1)
            headers[key.strip().lower()] = value.strip()
        except ValueError:
            continue
    length = 0
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError:
        pass
    body = fp.read(length) if length > 0 else b""
    return method.upper(), target, version, headers, body


def send_http_response(conn: socket.socket, status: int, body: bytes, content_type="text/plain", head_only=False) -> None:
    reasons = {200: "OK", 404: "Not Found", 500: "Internal Server Error"}
    header = (
        f"HTTP/1.0 {status} {reasons.get(status, 'Response')}\r\n"
        "Server: GminstInfra/1.0\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    conn.sendall(header)
    if not head_only:
        view = memoryview(body)
        for offset in range(0, len(view), 8192):
            conn.sendall(view[offset:offset + 8192])


def serve_file(path: Path) -> tuple[int, bytes, str]:
    if path.exists():
        return 200, path.read_bytes(), "application/octet-stream"
    return 404, b"missing artifact", "text/plain"


def select_response(method: str, host: str, target: str, body: bytes):
    split = urlsplit(target)
    path = split.path or "/"
    if split.query:
        path += "?" + split.query
    full = unquote((host + path).lower())

    if "fgumq9ve" in full:
        return 200, TOKEN_PASTE, "text/plain", "token-paste"
    if "e3s5ittz" in full:
        return 200, SYSTEMSP_PASTE, "text/plain", "systemsp-paste"
    if "systemsp.rar" in full or ("dropbox" in host and "5awp2xpk4r65t6dz0bmcu" in full):
        status, data, ctype = serve_file(DATA_DIR / "SystemSP.rar")
        return status, data, ctype, "systemsp-rar"
    if "start.zip" in full or ("dropbox" in host and "6a2vcfj0buo9uzl64j8ql" in full):
        status, data, ctype = serve_file(DATA_DIR / "start_synthetic.zip")
        return status, data, ctype, "startzip-synthetic"
    if "windows compatibility agent" in full or "windows%20compatibility%20agent" in full:
        if "host" in full:
            artifact = DATA_DIR / "Windows_Compatibility_Agent_Host.exe"
            label = "wca-host"
        else:
            artifact = DATA_DIR / "Windows_Compatibility_Agent.exe"
            label = "wca"
        status, data, ctype = serve_file(artifact)
        return status, data, ctype, label
    if "appy.exe" in full or "beket" in full:
        status, data, ctype = serve_file(DATA_DIR / "pulsar_appy.exe")
        return status, data, ctype, "pulsar-appy"
    if "api.telegram.org" in host:
        return 200, b'{"ok":true,"result":{}}', "application/json", "telegram-capture"
    return 200, b"OK", "text/plain", "default"


def handle_http_client(conn: socket.socket, addr, tls_enabled: bool) -> None:
    peer = f"{addr[0]}:{addr[1]}"
    try:
        parsed = read_http_request(conn)
        if not parsed:
            conn.close()
            return
        method, target, _version, headers, body = parsed
        host = headers.get("host", "").split(":", 1)[0].lower()
        ua = headers.get("user-agent", "")[:160]
        digest = hashlib.sha256(body).hexdigest() if body else "-"
        scheme = "https" if tls_enabled else "http"
        log(f"HTTP {scheme} {peer} {method} {host}{target} len={len(body)} sha256={digest} ua={ua}")

        if body:
            POST_DIR.mkdir(parents=True, exist_ok=True)
            safe = "".join(c if c.isalnum() else "_" for c in f"{method}_{host}")[:80]
            post_path = POST_DIR / f"{int(time.time() * 1000)}_{safe}.bin"
            post_path.write_bytes(body)
            log(f"HTTP-POST-SAVED {post_path} len={len(body)}")

        status, response, content_type, label = select_response(method, host, target, body)
        log(f"HTTP-RESP {scheme} {peer} {method} {host}{target} status={status} bytes={len(response)} label={label}")
        send_http_response(conn, status, response, content_type, head_only=(method == "HEAD"))
    except (ConnectionResetError, ConnectionAbortedError, ssl.SSLError, socket.timeout):
        pass
    except Exception as exc:
        log(f"HTTP-ERROR {peer} {type(exc).__name__}: {exc}")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def load_tls_context(cn: str):
    cert = CERT_DIR / f"{cn}.crt"
    key = CERT_DIR / f"{cn}.key"
    if not cert.exists() or not key.exists():
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def make_tls_context():
    default_cn = "fakenet.flare"
    base = load_tls_context(default_cn)
    if base is None:
        raise RuntimeError(f"missing default TLS certificate for {default_cn}")
    contexts = {default_cn: base}

    def sni_callback(sslobj, servername, _initial_context):
        if not servername:
            return
        cn = servername.lower().rstrip(".")
        if cn not in contexts:
            ctx = load_tls_context(cn)
            if ctx is not None:
                contexts[cn] = ctx
        if cn in contexts:
            sslobj.context = contexts[cn]

    base.sni_callback = sni_callback
    return base


def tcp_listener(port: int, tls_enabled: bool) -> None:
    context = make_tls_context() if tls_enabled else None
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(128)
    scheme = "https" if tls_enabled else "http"
    log(f"HTTP-LISTEN {scheme} tcp/{port}")
    while True:
        conn, addr = sock.accept()
        if tls_enabled:
            try:
                conn = context.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, ConnectionResetError, ConnectionAbortedError, socket.timeout):
                try:
                    conn.close()
                except Exception:
                    pass
                continue
        threading.Thread(target=handle_http_client, args=(conn, addr, tls_enabled), daemon=True).start()


def main() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    POST_DIR.mkdir(parents=True, exist_ok=True)
    log("GMINST-INFRA-START")
    threads = [
        threading.Thread(target=dns_server, args=(53,), daemon=True),
        threading.Thread(target=tcp_listener, args=(80, False), daemon=True),
        threading.Thread(target=tcp_listener, args=(443, True), daemon=True),
    ]
    for thread in threads:
        thread.start()
    print("gminst-infra-server listening on udp/53 tcp/80 tcp/443", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
