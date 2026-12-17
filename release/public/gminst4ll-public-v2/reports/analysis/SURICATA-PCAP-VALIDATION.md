# Validación offline Suricata contra PCAPs de laboratorio

Fecha de generación: `2026-12-15T20:16:04+00:00`
Imagen: `jasonish/suricata:7.0.7@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f`

Metodología: replay offline con `-k none` por checksums inválidos de captura loopback/offloading y con `HOME_NET=EXTERNAL_NET=any` solo para reproducir la redirección loopback del laboratorio. No es una configuración de producción.

| PCAP | reglas | paquetes | alertas | firmas |
|---|---|---:|---:|---|
| `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_072817.pcap` | uri_http_original | 587 | 0 | - |
| `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_072817.pcap` | dns_tls_hunting | 587 | 10 | 9000101×3; 9000102×1; 9000111×3; 9000112×1; 9000122×1; 9000124×1 |
| `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_074631.pcap` | uri_http_original | 747 | 0 | - |
| `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_074631.pcap` | dns_tls_hunting | 747 | 10 | 9000102×4; 9000105×1; 9000112×4; 9000115×1 |
| `derived/lab/dyn/pcap/packets_20261215_003136.pcap` | uri_http_original | 4279 | 1 | 9000001×1 |
| `derived/lab/dyn/pcap/packets_20261215_003136.pcap` | dns_tls_hunting | 4279 | 7 | 9000101×3; 9000111×4 |

## Alertas relevantes


### `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_072817.pcap`

#### uri_http_original

Sin alertas.

#### dns_tls_hunting

| ts | sid | firma | origen -> destino | contexto |
|---|---:|---|---|---|
| 2026-12-15T07:28:29.462326+0000 | 9000101 | GMINST4LL hunt DNS pastebin.com | `192.168.56.102:63162 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:28:30.155242+0000 | 9000101 | GMINST4LL hunt DNS pastebin.com | `192.168.56.102:65092 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:29:51.906562+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57630 -> 127.0.0.1:443` | `pastebin.com` |
| 2026-12-15T07:29:51.886471+0000 | 9000101 | GMINST4LL hunt DNS pastebin.com | `192.168.56.102:55754 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:28:29.538760+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57620 -> 127.0.0.1:443` | `pastebin.com` |
| 2026-12-15T07:28:30.264507+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57624 -> 127.0.0.1:443` | `pastebin.com` |
| 2026-12-15T07:38:23.020813+0000 | 9000122 | GMINST4LL TLS sequence Pastebin then Dropbox within 15m | `127.0.0.1:57647 -> 127.0.0.1:443` | `www.dropbox.com` |
| 2026-12-15T07:38:23.020813+0000 | 9000112 | GMINST4LL hunt TLS SNI www.dropbox.com | `127.0.0.1:57647 -> 127.0.0.1:443` | `www.dropbox.com` |
| 2026-12-15T07:38:22.679873+0000 | 9000124 | GMINST4LL DNS sequence Pastebin then Dropbox within 15m | `192.168.56.102:63082 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:38:22.679873+0000 | 9000102 | GMINST4LL hunt DNS www.dropbox.com | `192.168.56.102:63082 -> 192.168.56.102:53` | `dns` |


### `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_074631.pcap`

#### uri_http_original

Sin alertas.

#### dns_tls_hunting

| ts | sid | firma | origen -> destino | contexto |
|---|---:|---|---|---|
| 2026-12-15T07:48:10.132592+0000 | 9000102 | GMINST4LL hunt DNS www.dropbox.com | `192.168.56.102:63306 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:52:20.100109+0000 | 9000112 | GMINST4LL hunt TLS SNI www.dropbox.com | `127.0.0.1:57676 -> 127.0.0.1:443` | `www.dropbox.com` |
| 2026-12-15T07:49:41.316578+0000 | 9000102 | GMINST4LL hunt DNS www.dropbox.com | `192.168.56.102:49770 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:49:41.366098+0000 | 9000112 | GMINST4LL hunt TLS SNI www.dropbox.com | `127.0.0.1:57673 -> 127.0.0.1:443` | `www.dropbox.com` |
| 2026-12-15T07:52:20.010242+0000 | 9000102 | GMINST4LL hunt DNS www.dropbox.com | `192.168.56.102:51260 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T07:48:10.194053+0000 | 9000112 | GMINST4LL hunt TLS SNI www.dropbox.com | `127.0.0.1:57667 -> 127.0.0.1:443` | `www.dropbox.com` |
| 2026-12-15T08:48:35.768020+0000 | 9000115 | GMINST4LL hunt TLS SNI github.com | `127.0.0.1:57716 -> 127.0.0.1:443` | `github.com` |
| 2026-12-15T08:48:35.142393+0000 | 9000102 | GMINST4LL hunt DNS www.dropbox.com | `192.168.56.102:61251 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T08:48:35.652274+0000 | 9000105 | GMINST4LL hunt DNS github.com | `192.168.56.102:50491 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T08:48:35.249879+0000 | 9000112 | GMINST4LL hunt TLS SNI www.dropbox.com | `127.0.0.1:57715 -> 127.0.0.1:443` | `www.dropbox.com` |


### `derived/lab/dyn/pcap/packets_20261215_003136.pcap`

#### uri_http_original

| ts | sid | firma | origen -> destino | contexto |
|---|---:|---|---|---|
| 2026-12-15T00:31:40.390886+0000 | 9000001 | GMINST4LL C2 config Pastebin FgUMQ9vE | `127.0.0.1:57295 -> 127.0.0.1:80` | `/raw/FgUMQ9vE` |

#### dns_tls_hunting

| ts | sid | firma | origen -> destino | contexto |
|---|---:|---|---|---|
| 2026-12-15T00:31:40.318652+0000 | 9000101 | GMINST4LL hunt DNS pastebin.com | `192.168.56.102:56530 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T00:31:41.111371+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57297 -> 127.0.0.1:443` | `pastebin.com` |
| 2026-12-15T00:34:41.207984+0000 | 9000101 | GMINST4LL hunt DNS pastebin.com | `192.168.56.102:53619 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T00:31:40.578426+0000 | 9000101 | GMINST4LL hunt DNS pastebin.com | `192.168.56.102:53771 -> 192.168.56.102:53` | `dns` |
| 2026-12-15T00:31:41.002311+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57296 -> 127.0.0.1:443` | `pastebin.com` |
| 2026-12-15T00:34:41.414896+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57299 -> 127.0.0.1:443` | `pastebin.com` |
| 2026-12-15T00:34:41.668180+0000 | 9000111 | GMINST4LL hunt TLS SNI pastebin.com | `127.0.0.1:57300 -> 127.0.0.1:443` | `pastebin.com` |

## Interpretación

- Las reglas URI HTTP originales solo pueden disparar cuando el tráfico está en claro o ha sido descifrado; en los PCAPs HTTPS no se espera alerta.
- Las reglas DNS/TLS-SNI restauran visibilidad de dominio y correlación temporal, pero no recuperan path, token ni `rlkey` dentro de TLS.
- Las alertas atómicas de dominio son hunting de baja confianza porque los servicios son legítimos. La correlación Pastebin→Dropbox reduce ruido, pero sigue sin ser prueba concluyente sin contexto de endpoint.
