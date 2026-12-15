# Cómo superar las limitaciones de Suricata/TLS — análisis y validación

Fecha: 2026-12-16  
Estado: replay offline implementado; detección pasiva DNS/TLS-SNI prototipada y validada; eficacia en producción no afirmada

## 1. Limitación original

La validación anterior solo probaba que `detection/suricata/gminst4ll.rules` cargara en el motor. Además, casi todas las reglas originales buscan URIs HTTP (`/raw/FgUMQ9vE`, `/raw/E3s5iTTz`, `SystemSP.rar`, endpoints Telegram). Esas URIs no son visibles cuando el malware usa HTTPS, salvo que exista inspección TLS o un proxy descifrante.

## 2. Qué se implementó

### 2.1 Replay offline reproducible

Nuevo script: `scripts/detection/replay_suricata_pcaps.py`.

Artefactos generados:

- `reports/analysis/SURICATA-PCAP-VALIDATION.md`
- `reports/analysis/suricata-pcap-validation.json`

Metodología:

- imagen fija `jasonish/suricata:7.0.7` con digest SHA-256 registrado;
- replay offline de los tres PCAPs no triviales disponibles;
- `-k none` porque las capturas loopback/FakeNet presentan checksums inválidos por offloading;
- `HOME_NET=EXTERNAL_NET=any` solo durante replay porque la redirección del laboratorio convierte los flujos en loopback `127.0.0.1` y las variables de producción impedirían evaluar la lógica.

Resultado clave:

| PCAP | Reglas URI originales | Reglas DNS/TLS hunting |
|---|---:|---:|
| `packets_20261215_072817.pcap` HTTPS | 0 alertas | 10 alertas; incluye correlación Pastebin→Dropbox TLS y DNS |
| `packets_20261215_074631.pcap` HTTPS | 0 alertas | 10 alertas atómicas Dropbox/GitHub; sin correlación Pastebin→Dropbox |
| `packets_20261215_003136.pcap` con HTTP claro | 1 alerta exacta `9000001` para `/raw/FgUMQ9vE` | 7 alertas Pastebin DNS/TLS |

Esto supera la limitación de “solo sintaxis”: ahora existe replay cuantitativo contra PCAPs reales del laboratorio. También demuestra empíricamente la diferencia entre visibilidad URI en claro y visibilidad pasiva TLS.

### 2.2 Reglas pasivas DNS/TLS-SNI

Nuevo archivo: `detection/suricata/gminst4ll_tls_dns_hunting.rules`.

Contiene 14 reglas compatibles con Suricata 7.0.7:

- 5 reglas `dns.query` exact-host para Pastebin, Dropbox, Telegram, Reddit y GitHub;
- 5 reglas `tls.sni` equivalentes;
- 2 pares de correlación `xbits` Pastebin→Dropbox en 15 minutos, uno TLS y uno DNS.

Validación sintáctica: 14/14 reglas cargadas, 0 fallos.

La correlación TLS `sid:9000122` y DNS `sid:9000124` disparó correctamente en `packets_20261215_072817.pcap`, donde Pastebin ocurre antes de Dropbox dentro de la ventana configurada.

## 3. Qué limitación queda superada y cuál no

### Superada parcialmente

1. **Ausencia de replay:** superada para los PCAPs disponibles.
2. **Ceguera total ante HTTPS:** reducida. DNS y SNI permiten detectar contacto con dominios y correlacionar secuencias sin descifrar TLS.

### No superada por estas reglas

1. **No se recuperan paths ni secretos dentro de TLS.** SNI solo revela dominio; no revela `/raw/FgUMQ9vE`, `/raw/E3s5iTTz`, `SystemSP.rar`, token de Telegram ni `rlkey` de Dropbox.
2. **Los dominios son servicios legítimos.** Pastebin, Dropbox, GitHub, Reddit y Telegram tienen uso benigno frecuente. Las reglas atómicas son hunting/retrohunt, no detecciones bloqueantes de alta confianza.
3. **ECH/DoH/DoT pueden ocultar incluso SNI y DNS.** No hay solución pasiva general si ambos están activos; quedan flujos, timing, JA4 parcial, destinos IP y telemetría endpoint.
4. **No hay validación de falsos positivos en producción.** Los PCAPs contienen ruido Windows/OCSP y no se produjeron alertas sobre él, pero no constituyen un corpus benigno representativo de usuarios reales.

## 4. Opciones para superar lo restante

### A. Inspección TLS controlada

Para recuperar URI/token exactos hay que descifrar TLS en un punto controlado:

- proxy empresarial SSL/TLS inspection;
- mitmproxy/sslsplit en laboratorio;
- exportación de claves TLS cuando el cliente lo permita, por ejemplo SSLKEYLOGFILE;
- logs de proxy reverse/forward con categorización.

Impacto esperado: las reglas originales `gminst4ll.rules` vuelven a ser aplicables. Es la única vía de red que restaura alta fidelidad de path/token.

Limitaciones: privacidad/legalidad, excepciones de pinning, certificados raíz, compatibilidad de clientes y posibilidad de que el malware valide certificados o use pinning.

### B. Correlación endpoint-red

Como los paths no son visibles pasivamente, la mejor compensación práctica es correlacionar alertas DNS/SNI con telemetría de proceso:

- Sysmon Event ID 3 para conexiones de red por proceso;
- Event ID 1 para línea de comandos/parentesco;
- Event ID 22 para DNS por proceso cuando esté disponible;
- Sigma/YARA host ya desarrollados en este proyecto.

Una alerta `tls.sni=pastebin.com` generada por `TREZ_cor_systemsp_safe.exe` o un proceso desconocido en `%TEMP%` tiene mucha más confianza que el mismo dominio visitado por un navegador.

### C. JA3/JA4 como enriquecimiento, no firma única

Suricata 7.0.7 soporta `ja3.hash`, `ja3.string` y `ja4.hash`. Se verificó activación de JA3/JA4 en configuración. En el PCAP `072817`:

- Pastebin TLS 1.2 produjo JA3 variables `bd0bf25947d4a37404f0424edf4db9ad` y `74954a0c86284d0d6e1c4efefe92b521` en distintas conexiones;
- Dropbox TLS 1.3 produjo `a48c0d5f95b1ef98f560f324fd275da1`.

Conclusión: JA3 no es suficientemente estable aquí como firma independiente y además identifica stack TLS, no malware. Puede usarse solo como pivote/enriquecimiento junto a SNI, proceso y secuencia.

### D. Validación contra baseline benigno

Para reducir falsos positivos de producción hace falta un corpus separado:

1. Capturar 24–72 h de tráfico normal de laboratorio o de un segmento representativo.
2. Reproducir `gminst4ll_tls_dns_hunting.rules` contra ese baseline.
3. Medir alertas atómicas por host/proceso/contexto.
4. Ajustar `threshold`, suppressions de servidores legítimos y activar solo correlaciones en modo alerta.
5. Mantener las atómicas como retrohunt/SIEM, no como bloqueo.

Sin ese baseline no es honesto afirmar baja tasa de falsos positivos.

## 5. Recomendación de despliegue

- `gminst4ll.rules`: conservar para tráfico en claro, laboratorio y entornos con TLS inspection. Sus URIs son más específicas.
- `gminst4ll_tls_dns_hunting.rules`: usar como hunting/retrohunt pasivo; no bloquear automáticamente.
- Priorizar la correlación Pastebin→Dropbox y la correlación endpoint-red sobre las alertas atómicas.
- No usar JA3/JA4 como única condición.
- Tratar ECH+DoH como una limitación estructural de red pasiva; la compensación realista es endpoint telemetry.

## 6. Decisión de alcance

La limitación de validación queda cerrada en lo que dependía del laboratorio: existe replay reproducible y se demostró una detección pasiva funcional. La limitación de eficacia producción queda explícitamente abierta porque requiere datos benignos/operativos que no existen en este corpus.
