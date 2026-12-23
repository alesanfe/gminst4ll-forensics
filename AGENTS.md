# Notas operativas para agentes

## Consola de laboratorio

- Ejecutar consola: `python scripts/dynamic/lab_console.py --port 8777` (bind loopback por defecto).
- Verificación puntual de aislamiento: `python scripts/dynamic/lab_isolation.py`.
- Watcher periódico opcional: `python scripts/dynamic/lab_isolation.py --watch 300`.
- Estado/cache: `derived/lab/console/isolation_status.json`; auditoría hash-chain: `derived/lab/console/isolation_audit.jsonl`.
- No ejecutar acciones dinámicas si el gate LAB-017 está cerrado. Los paneles operativos actuales exigen confirmación, pero siguen pendientes de transición a documentado/simulado en FASE 4-5.

## Verificación de código

- Compilar consola/aislamiento/workspace/análisis: `python -m py_compile scripts/dynamic/lab_console.py scripts/dynamic/lab_isolation.py scripts/dynamic/lab_workspace.py scripts/dynamic/static_analysis.py`
- Tests actuales: `python -m pytest tests/test_lab_isolation.py tests/test_lab_console_gate.py tests/test_lab_workspace.py tests/test_pulsar_catalog.py tests/test_windate_analysis.py tests/test_static_analysis.py tests/test_old_workspace.py tests/test_campaign_graph.py tests/test_evidence_chain.py tests/test_detections.py -q`
- `xdis` es dependencia opcional para desensamblar marshal Python 3.14; sin él los perfiles por constantes siguen funcionando y el test específico se omite.
- Tratar code objects Python 3.14 cargados por `marshal` de host 3.13 como hostiles: no consultar `co_code` por duck typing ni pasarlos a `dis` nativo; usar objetos portables `xdis`/`opcode_314` para evitar violaciones de acceso del analizador.

## Regenerar registro de artefactos

- `python scripts/dynamic/lab_registry.py`
