# Validación de schemas de detección — YARA/Sigma/STIX/Suricata

Fecha: 2026-12-16  
Estado: validación de formato/schema/backend completada; no implica eficacia completa en producción

## Resumen

| Componente | Herramienta/versión | Resultado |
|---|---|---|
| YARA | `yara-python 4.5.4` | 4/4 reglas compilan |
| Sigma | `sigma-cli 4.1.2` + PyYAML | 12/12 reglas parsean y convierten a Splunk |
| STIX | `stix2-validator 3.3.2` | bundle válido, 0 errores |
| Suricata | `suricata 7.0.7` en contenedor | 8/8 reglas cargadas, 0 fallos |

Esto completa la parte de revalidación de schemas de `F19-014` con las herramientas disponibles. La eficacia operativa sigue dependiendo de la validación contra telemetría/tráfico documentada aparte.

## YARA

Comando conceptual ejecutado con `yara-python 4.5.4`:

```python
yara.compile(filepath=ruta_regla)
```

Resultado: compilan correctamente las cuatro reglas:

- `detection/yara/gminst4ll_stealer.yar`
- `detection/yara/pulsar_aes_gcm_config.yar`
- `detection/yara/pulsar_deobfuscated_strings.yar`
- `detection/yara/trez_systemsp_artifacts.yar`

La validación positiva/negativa contra muestras ya quedó documentada en `DETECCIONES-Y-FRAMEWORK.md`; aquí se revalida compilación/schema.

## Sigma

Validaciones ejecutadas:

```bash
python - <<'PY'
import yaml, glob
for f in glob.glob('detection/sigma/*.yml'):
    yaml.safe_load(open(f, encoding='utf-8'))
PY
sigma convert -t splunk -p splunk_windows detection/sigma --skip-unsupported
```

Resultado:

- 12/12 reglas parsean como YAML.
- `sigma-cli 4.1.2` termina con código 0.
- Las reglas corregidas `trez_av_scan_tasklist.yml` y `systemsp_directory_creation.yml` generan backend Splunk válido.

La validación contra Sysmon y las correcciones de falsos positivos/negativos están en `SIGMA-SYSMON-VALIDATION-ANALISIS.md`.

## STIX 2.1

Se instaló y ejecutó `stix2-validator==3.3.2` sobre `detection/stix/stix_bundle.json`.

Resultado actual:

```text
[+] STIX JSON: Valid
```

No hay errores de schema. Antes de la normalización había 92 advertencias agrupadas así:

- 67 × `{103}` IDs UUIDv5/deterministas no conformes a UUIDv4.
- 23 × `{303}` indicadores sin `description`.
- 1 × `{216}` `malware_types` fuera del vocabulario abierto.
- 1 × `{219}` `threat_actor_types` fuera del vocabulario abierto.

Correcciones aplicadas mediante `scripts/static/update_iocs_stix.py` (`stix_normalized=25`):

- Los 23 indicadores sin descripción recibieron descripciones trazables.
- `malware_types` quedó normalizado a vocabulario STIX: `spyware`, `downloader`, `remote-access-trojan`.
- `threat_actor_types` quedó normalizado a `criminal`.

Quedan 67 advertencias `{103}`, todas del mismo tipo: los IDs actuales son UUIDv5 deterministas, no UUIDv4. Decisión documentada: se conservan porque aportan estabilidad/reproducibilidad y el validador los reporta como advertencia, no como error de schema. Si el bundle se publica a un consumidor que exija estrictamente UUIDv4, debe planificarse una migración única de IDs preservando el mapping antiguo→nuevo.

Salida completa: `reports/analysis/stix-validation-output.txt`.

## Suricata

Se usó la imagen:

```text
jasonish/suricata:7.0.7
digest sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f
```

Comando:

```bash
docker run --rm \
  -v "$PWD/detection/suricata:/rules:ro" \
  jasonish/suricata:7.0.7 \
  suricata -T -vv -S /rules/gminst4ll.rules -c /etc/suricata/suricata.yaml
```

Resultado relevante:

```text
1 rule files processed. 8 rules successfully loaded, 0 rules failed
8 signatures processed. 8 inspect application layer
Configuration provided was successfully loaded. Exiting.
```

Salida completa: `reports/analysis/suricata-validation-output.txt`.

Limitación persistente ya documentada: las reglas `http` sobre Pastebin/Dropbox/Telegram/GitHub representan la lógica de red, pero en producción esos servicios usan TLS; requieren inspección TLS/proxy o complemento DNS/SNI/flow. Esta sección prueba carga del motor. El replay PCAP posterior quedó implementado en `reports/analysis/SURICATA-PCAP-VALIDATION.md` y su interpretación/limites en `reports/analysis/SURICATA-TLS-HUNTING-ANALISIS.md`.

## Conclusión

`F19-014` queda cerrado para alcance v2: las cuatro familias de detección tienen validación de schema/backend con versiones y limitaciones explícitas. No se detectan incompatibilidades de schema bloqueantes. Las limitaciones restantes son de eficacia/cobertura —no de formato— y ya están separadas en los informes de validación dinámica/Sysmon.
