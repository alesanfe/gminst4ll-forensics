# Backlog próxima sesión — estado contra backlog maestro (2026-12-23)

Mapeo honesto del backlog maestro (FASE 0–19) contra lo implementado.
Leyenda: **[hecho]** verificado con tests · **[parcial]** primer corte funcional · **[pendiente]** · **[bloqueado]** requiere decisión/VM.

Suite actual: **122 tests verdes** · último commit `3a18e29` · consola `python scripts/dynamic/lab_console.py --port 8777`.

## Resumen ejecutivo por fase

| Fase | Estado | Cobertura real |
|---|---|---|
| 0 Seguridad/aislamiento LAB-001..018 | [hecho] | verificación formal implementada, gate pre-detonación activo, hash-chain de auditoría, pausa emergencia. LAB-005 restauración ahora ejercitable vía `vm_sessions.restore_baseline`. LAB-018 watcher periódico manual |
| 1 Registro artefactos ART-001..030 | [parcial] | registry universal con sha256/tipo/familia/procedencia para 52 artefactos. Pendiente: explorador de archivos completo (hex, vista PE, contenedores), importación interactiva ART-021..030, firma digital ART-011, packing ART-013 |
| 2 Dashboard UI-001..015 | [parcial] | `/infra` + panel laboratorio + `/dyn/sesiones` cubren salud VM/guestcontrol/canal. Pendiente: consumo recursos UI-011, auto-refresh UI-015 |
| 3 Ficha universal WS-001..016 | [parcial] | ficha por artefacto con tabs incl. comportamiento con telemetría Sysmon integrada. Pendiente: timeline WS-012, notas analista WS-014 |
| 4 WinDate32 WIN-001..030 | [parcial] | panel con fixtures pre-aprobados (editor arbitrario eliminado), clasificador de scripts, dead-drops. Pendiente: comparador scripts WIN-015, simulador respuestas WIN-018 |
| 5 Pulsar PUL-001..054 | [parcial] | catálogo 94 comandos data-driven, matriz cobertura, frames con inspección. Pendiente: correlación req/resp de frames PUL-050, comparador de frames PUL-049, fixtures sintéticos PUL-021 |
| 6 Fixer/lulilo FIX-001..025 | [parcial] | perfiles en informes de análisis estático (RUST-STEALER/WCA marshal). Pendiente: panel específico clipper/minería |
| 7 Akuzativ/Prysmax/WCA AKU/PRY/WCA | [parcial] | análisis estático marshal completo (flag patchupdate411 triangulado con dinámico). Pendiente: paneles específicos |
| 8 TREZ/systemsp TREZ-001..014 | [parcial] | evidencia dinámica f22-f28 catalogada. Pendiente: panel específico de la cadena |
| 9 Artefactos olvidados OLD-001..009 | [parcial] | batch-scan PyInstaller (9 entradas), wave1 triage, kamzat↔WCA byte a byte. **mims.exe dinámico día-0: infraestructura LISTA, esperando autorización explícita de sesión VM** |
| 10 Grafo CAM-001..012 | [hecho] | grafo con 32 aristas evidenciadas, tipos, confianza, navegación |
| 11 Estático STA-001..020 | [hecho] | analizadores por formato + batch-scan + perfiles marshal/Rust/PyInstaller |
| 12 Dinámico DYN-001..020 | [parcial-alto] | **vm_sessions.py: ciclo create→stage(hash verificado in-guest)→collect→finalize + restore_baseline, panel `/dyn/sesiones`, VM conectada en vivo**. Pendiente: DYN-011 timeline sesión, DYN-012 árbol procesos, DYN-018 comparador sesiones, DYN-010 replay |
| 13 Infra/logs INF/LOG | [hecho-alto] | ingesta Sysmon 14 exports, correlación corpus, búsqueda global, inventario+decodificación pcap, errores repetidos, **correlación req/resp 1.563 pares + atribución proceso por SourcePort**, `/infra`. Pendiente: LOG EVTX binario (evaluar dependencia), LOG-024 timeline global |
| 14 IOC | [hecho] | inventario limpio 51 IOCs, STIX 2.1, panel |
| 15 EVD/informes | [hecho-alto] | custodia hash-chain + sellado local verificable, **12/12 informes MD/JSON/PDF**. Pendiente: sellado TSA externo + firma — **decisión usuario: proveedor TSA y gestión de claves** |
| 16 CMP | [hecho] | comparador pares con veredicto, diff strings/funciones, multi-comparación, export MD/JSON/PDF |
| 17 UX | [parcial] | búsqueda global `/buscar`, navegación ampliada. Pendiente: UX-006 favoritos, UX-007 recientes, UX-012 oscuro, UX-013 atajos, UX-003 pestañas persistentes |
| 18 Backend BE-001..020 | [pendiente] | arquitectura actual por módulos Python+Flask funciona; sistema de plugins formal es refactor grande — evaluar ROI antes de emprender |
| 19 Tests TEST-001..020 | [parcial] | 122 tests cubriendo módulos principales. Pendiente: TEST-020 rendimiento |

## Prioridades propuestas para la próxima sesión (en orden)

### 1. mims.exe dinámico día-0 (OLD-001/MIMS-005..008) — REQUIERE AUTORIZACIÓN EXPLÍCITA
Toda la infraestructura lista: VM conectada, gate verificado, ciclo de sesión operativo con
staging hash-verificado. Flujo: `vm_sessions.create` + `stage` → ejecución manual autorizada →
recolección sysmon/estado → finalize → restore_baseline. **Lección de cobertura aplicada**:
lanzar captura pcap concurrente (los análisis de 2026-12-15..19 carecen de red por no capturar
en ventana). Si el usuario autoriza, es el ítem de mayor valor forense pendiente.

### 2. DYN visualización (DYN-011/012/013/014)
Con sesiones gestionadas reales, construir timeline + árbol de procesos desde los eventos
Sysmon recolectados por sesión. Datos ya disponibles en exports + sesiones futuras.

### 3. Sellado TSA externo del ledger (EVD) — REQUIERE DECISIÓN
Proveedor TSA (FreeTSA u otro RFC 3161) + gestión de claves de firma. Sin decisión, bloqueado.

### 4. UX restante (UX-006/007/012/013)
Favoritos/recientes (localStorage o estado servidor), modo oscuro, atajos teclado. Pequeño y seguro.

### 5. Ingesta EVTX binaria (LOG) — evaluar dependencia
`evtx` crate bindings o parser propio; alternativa honesta: exportar desde la VM como XML
(ya cubierto) y declarar EVTX-crudo fuera de scope pasivo documentándolo.

### 6. LOG-024 timeline global unificado
Vista cronológica merged de sysmon+hits+pcap+audit — datos todos presentes, es solo la vista.

### 7. Explorador de archivos ART (vista hex, metadatos PE inline, navegación contenedores)
Mejora incremental de fichas existentes con datos ya computados por static_analysis.

### 8. TEST-020 rendimiento + BE refactor plugins — evaluar ROI antes de emprender.

## Deuda técnica y lecciones operativas (todas consolidadas en AGENTS.md/handoff)

- Suite verde ANTES de commit, nunca en la misma cadena de comandos.
- Fallos que pasan aislados pero fallan en suite completa = contaminación de estado; biseccionar por parejas.
- Heredocs largos se truncan (~8 KB); usar editor directo para archivos grandes.
- No imprimir Unicode en consola Windows cp1252 en scripts de verificación.
- VM: no dejar procesos de larga duración sin cerrar en el guest — agotan las 32 sesiones
  guestcontrol (causa del reset 2026-12-23). Las sesiones gestionadas deben finalizar+restaurar.
- Secretos: verificar diff antes de cada push.

## Decisiones pendientes del usuario (bloquean ítems)

1. **Autorización ejecución mims.exe día-0** en sesión VM aislada (sí/no/cuándo).
2. **Proveedor TSA** para sellado externo del ledger (FreeTSA RFC 3161 u otro).
3. **Gestión de claves** para firma del ledger (GPG existente, cert autofirmado lab, o nada).
4. **EVTX**: ¿dependencia externa aceptable o fuera de scope?
5. **BE plugins**: ¿refactor arquitectónico grande o incrementalismo actual?
