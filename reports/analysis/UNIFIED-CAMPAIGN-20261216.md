# Campaña unificada PCAP+Sysmon — 2026-12-16 (experimento nulo, lecciones corregidas)

## Resultado: experimento nulo por causa de laboratorio identificada

La campaña se ejecutó mecánicamente con éxito tras revertir a `clean-tooled` y desbloquear VirtualBox (VBoxSVC zombie), pero **TREZ nunca se ejecutó**: el snapshot `clean-tooled` es anterior a la copia de `C:	ools\TREZ_cor_systemsp_safe.exe` e `C:\infra` en el guest. Los 239 eventos Sysmon exportados de la ventana no contienen EID 1 de TREZ ni consultas a dominios de campaña — son ruido de fondo del sistema.

Esto NO es una refutación de nada; es un experimento inválido correctamente identificado gracias a la telemetría (exactamente el tipo de control que la validación exige).

## Hallazgos operativos válidos

1. **VBoxSVC zombie**: `VirtualBoxVM.exe` muerto dejó VMState `stopping` permanente; `taskkill /F /IM VBoxSVC.exe` restauró la gestión sin afectar al host. Documentado como procedimiento de recuperación.
2. **guestcontrol copyto/copyfrom devuelve VERR_GENERAL_FAILURE en este snapshot**; la exfiltración base64-por-stdout funciona (507.365 bytes de XML recuperados así). Mismo método aplicable en dirección contraria para archivos pequeños.
3. El orquestador `scripts/dynamic/run_unified_campaign.py` es válido pero debe **verificar la existencia de los binarios en el guest antes de lanzar** y fallar rápido — lección incorporada como pendiente.

## Pasos restantes para la campaña real

1. Copiar al guest (vía copyto tras crear directorios, o base64 para archivos pequeños; TREZ_safe es grande y requeriría copyto funcional): `TREZ_cor_systemsp_safe.exe`, `gminst-infra-server.exe`, FakeNet si se quiere PCAP.
2. Relanzar `run_unified_campaign.py` con pre-verificación.
3. Correlacionar con `correlate_suricata_sysmon.py` en la misma ventana.

VM actual: arrancada headless desde `clean-tooled`, guestcontrol funcional para ejecución.
