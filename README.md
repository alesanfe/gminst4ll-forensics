# GMinst4ll Forensics

**Estado:** cierre técnico v2 documentado — 2026-12-16  
**Tipo:** análisis defensivo de un ecosistema modular de malware Windows  
**Importante:** este repositorio contiene evidencia y muestras reales en la versión restringida. No ejecutar nada fuera de una VM aislada.

## Lectura recomendada

1. **Resumen ejecutivo consolidado:** `reports/publication/00-RESUMEN-EJECUTIVO.md`
2. **Informe principal vigente:** `reports/publication/01-INFORME-PRINCIPAL.md`
3. **Metodología reproducible:** `reports/publication/02-METODOLOGIA-FORENSE.md`
4. **Matriz de capacidades:** `reports/publication/05-MATRIZ-CAPACIDADES.md`
5. **Limitaciones:** `reports/publication/10-LIMITACIONES-Y-PREGUNTAS.md`

Los documentos bajo `docs/01..08` son principalmente históricos o de contexto. Si difieren de `reports/publication/` o `reports/INFORME-FINAL-GMINST4LL.md`, prevalece la versión editorial vigente.

## Resultado técnico en una página

`GMinst4ll 2.03.rar` contiene `TREZ_cor 4.52.3.exe`, un stage-1 Rust que resuelve configuración mediante dead-drops, roba o prepara robo de credenciales, incorpora exfiltración Telegram y puede descargar `SystemSP.rar`. SystemSP implementa persistencia, safeboot y sabotaje de defensas. En paralelo, `kamzat`/`Windows_Compatibility_Agent` y `postevak` forman una vía redundante de descarga/reinstalación que conduce a `appy.exe` y Pulsar RAT. Pulsar quedó validado contra C2 emulado, incluido clipper BTC.

Puntos clave ya cerrados:

- análisis dinámico y reconstrucción dead-drop ejecutados en laboratorio;
- cadena TREZ→SystemSP validada con infraestructura simulada y componentes neutralizados;
- `postevak` completamente desempaquetado;
- kamzat/WCA confirmados como esencialmente el mismo downloader;
- Pulsar validado frente a C2 de laboratorio;
- YARA/Sigma/STIX/Suricata validados estructuralmente;
- copia pública sanitizada generada y validada sin secretos ni muestras.

## Estructura principal

```text
├── reports/publication/       # paquete editorial vigente
├── reports/analysis/          # evidencia técnica detallada por línea
├── detection/                 # YARA, Sigma, Suricata, STIX, IoCs, queries
├── evidence/inventory/        # inventario y cadena de custodia
├── release/security/          # política de redacción y validación pública
├── release/restricted/        # manifiesto de la versión restringida
├── scripts/                   # scripts de análisis, detección y release
├── docs/backlog/              # backlog, tracker y estado de tareas
├── docs/                      # documentos históricos de fases iniciales
└── malware_samples/           # muestras reales — custodia restringida
```

## Seguridad y custodia

- No publicar `.git` ni el directorio `malware_samples/`.
- No copiar muestras a entornos no controlados.
- No asumir que documentos históricos reflejan el estado final.
- La versión pública se genera como snapshot sanitizado, nunca desde el historial Git.
- La política exacta está en `release/security/PUBLIC-REDACTION-POLICY.md`.

## Generar y validar la versión pública

```powershell
python scripts/release/build_public_release.py
python scripts/release/audit_sensitive_data.py --all-files --root release/public/gminst4ll-public-v2 --out-json ../../security/public-release-validation.json --out-md ../../security/PUBLIC-RELEASE-VALIDATION.md
python scripts/release/validate_public_release.py
```

La última validación registrada obtuvo 0 hallazgos de patrones, 0 coincidencias exactas de valores sensibles y 0 artefactos prohibidos.

## Detecciones

La carpeta `detection/` contiene:

- 4 reglas YARA;
- 12 reglas Sigma;
- reglas Suricata incluyendo hunting DNS/TLS-SNI;
- bundle STIX 2.1 válido;
- consultas Splunk/Elastic/Sentinel/QRadar;
- capa ATT&CK Navigator y mapeo MBC.

Ver `reports/publication/08-ANEXO-DETECCIONES.md` antes de desplegar. La validación de formato no equivale a eficacia completa en producción.

## Estado del backlog

El tracker activo está en `docs/backlog/TRACKER.md` y `docs/backlog/tracker.json`. Tras el cierre de `P3-016`, el estado era **187 DONE / 17 PARCIAL**. Las tareas abiertas pertenecen a documentación editorial final, revisión humana cruzada y release formal.

## Advertencia legal y ética

Este material existe para investigación defensiva, detección y formación. No debe usarse para ejecutar, distribuir o facilitar malware. Toda experimentación debe ocurrir en entorno aislado, con autorización y controles adecuados.
