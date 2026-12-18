# Addendum de evidencia y cadena de custodia — cierre 2026-12-15/16

Este addendum extiende `EVIDENCE-INDEX.md` e `INVENTORY_MASTER.md` con artefactos generados en laboratorio y reversing. Los artefactos derivados no sustituyen a los originales; los binarios parcheados son instrumentación defensiva lab-only y nunca se tratan como evidencia original.

## Reglas de custodia aplicadas

1. Las muestras originales bajo `malware_samples/` permanecen read-only lógico; todo análisis se realiza sobre copias en `derived/` o dentro de la VM aislada.
2. Toda ejecución se limitó a la VM `gminst4ll-analysis`, sin salida real a Internet y con infraestructura local controlada.
3. No se contactó infraestructura viva del actor. Las plataformas Reddit/Pastebin/Dropbox/Telegram/GitHub observadas en laboratorio fueron simuladas.
4. Las variantes `*_forcescanpass.exe`, `*_forceendgame*.exe` y parches de Pulsar son derivados de laboratorio. Sus hashes no reemplazan los hashes de evidencia original.
5. Token/chat_id Telegram y datos OSINT potencialmente personales se citan solo parcialmente en informes generales. Valores completos quedan restringidos a evidencia interna/backup; no deben publicarse en release externo.
6. Cuando un artefacto procede de una variante neutralizada, se etiqueta explícitamente como tal para evitar confundir efectos simulados con efectos reales del malware.

## Nuevos identificadores estables

| ID | Artefacto | Descripción | SHA-256 / referencia |
|---|---|---|---|
| EV-DYN-PCAP-20261215-01 | `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_072817.pcap` | PCAP FakeNet ventana TREZ/Pulsar inicial | `dc9355e536486b58e740a57b8eb7b2b377e60ae735d77b66e2d4c02985c2937a` |
| EV-DYN-PCAP-20261215-02 | `derived/lab/dyn/evidence-20261215-fakenet/packets_20261215_074631.pcap` | PCAP FakeNet ventana Dropbox/GitHub | `508e7fd1dcc24f021cd505c1b5cedbbb3c59336a0d4e484b69c56039b5b62d04` |
| EV-DYN-PCAP-SUMMARY-20261215 | `pcap-summary.{json,md}` | Parseo reproducible DNS/SNI/HTTP de PCAPs | ver hashes de fichero en directorio |
| EV-DYN-SYSMON-SEEDEXP-20261215 | `derived/lab/dyn/seedexp-20261215/sysmon-seedexp.evtx` | Sysmon completo experimento seeding | artefacto EVTX preservado |
| EV-DYN-SYSMON-SYSTEMSP-V2-20261215 | `derived/lab/dyn/systemsp-v2-evidence/sysmon-systemsp-v2.evtx` | Sysmon campaña SystemSP v2; con laguna documentada | artefacto EVTX preservado |
| EV-DYN-ENDGAME-20261215 | `derived/dynamic/endgame-20261215/` | Artefactos forceendgame3: archive.rar, dlldll, scripts SystemSP neutralizados, TXT1/TXT2, logs | manifiesto `manifest-sha256.json` |
| EV-REV-POSTEVAK-UNPACK-20261215 | `derived/pyinstaller/analysis/postevak-unpacked/` | Capas estáticas postevak y payload final | manifiesto interno `manifest.json` |
| EV-REV-TREZ-GATE-20261215 | `derived/lab/systemsp-neutralized/*.asm` | Desensamblados anotados de gate/downloader/staging TREZ | material de reversing no versionado |
| EV-DET-FINAL-20261215 | `detection/` | YARA/Sigma/Suricata/IoC/STIX/ATT&CK consolidados | contenido versionado en git |

## Hashes clave del endgame

| Artefacto | SHA-256 |
|---|---|
| `archive.rar` | `3195bd100511b167a03e02b87caf661ab2609d693c94d8bcb28f0e37a1bbfe0f` |
| `dlldll.bat` | `ca9960c5c27d6cbf571fc4fb5c413e77fe31764c5e1c409a240bf0741efff4c9` |
| `max.vbs` neutralizado | `2fed949e6de18a76c5bf8d611619b0618feb47d3a5a49f57d03be07bc6da97d9` |
| `SystemSP-neutralized.log` | `add3f67fc87cee1c4b28adc3bb9433c38fa126380de65b051b5471241718e034` |
| `TXT1` | `c67dda48e105be9207bfa0cb5d6cd5179555b9821222bdcc3ea6f1bf937c3506` |
| `TXT2` | `dda2cd6ddfcbac06f0676855a4c3c4a1211393124b5309903f4c0ea7567b13ed` |

## Divergencias y limitaciones de custodia

- `malware_samples/pulsar_rat/appy_patched.exe` era eliminado repetidamente por Microsoft Defender en el host (detecciones confirmadas en telemetría). La custodia se corrigió sustituyendo el binario expuesto por `malware_samples/pulsar_rat/appy_patched.exe.enc`, contenedor AES-256-CBC/PBKDF2 con contraseña de <password-redacted> `<password-redacted>`. La contraseña no es un secreto; sirve para evitar ejecución accidental y escaneo/borrado automático. `scripts/utils/verify_appy_patched_enc.py` verifica por streaming que el contenido descifrado conserva SHA256 `eabe4c16caa0ad6e2228e10664a5add26202d5c68ce9a8ebd30481b7daded699` sin escribir texto plano. El blob también permanece recuperable en el historial git `4e7f8f2f59daab8c7681773b09d9262c3226433c`. La entrada EV-S031/EV-036 se mantiene como evidencia original, ahora preservada en forma cifrada.
- El contenido de `SystemSP.rar` servido en forceendgame3 era variante neutralizada controlada; prueba la máquina de ejecución del implante, no los efectos dañinos reales.
- Los EVTX grandes y desensamblados generados están bajo `derived/` y no se versionan por tamaño; los informes versionados contienen hashes, rutas y conclusiones.
