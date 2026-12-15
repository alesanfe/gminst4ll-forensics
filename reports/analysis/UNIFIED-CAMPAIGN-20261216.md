# Campaña unificada PCAP+Sysmon — 2026-12-16

## Veredicto: campaña ejecutada; la cadena de TREZ no llegó a correr por bloqueo ambiental. Lecciones de laboratorio documentadas con evidencia.

## Qué se logró (validado con evidencia)

1. **Pipeline de despliegue reproducible** — `scripts/dynamic/deploy_infra_guest.py` copia el bundle completo (exe + certs/ + data/ + support/) a la VM y verifica listeners. `run_unified_campaign.py` ahora pre-verifica binarios antes de lanzar (lección del experimento nulo) y exfiltra por stdout-base64 cuando `copyfrom` falla.
2. **Infra v3 operativa en el guest**: udp/53, tcp/80, tcp/443 y tls/4444 escuchando; 247 líneas de hits reales en `logs/infra_hits.log` durante la ventana (ruido Windows: ctldl.windowsupdate.com, go.microsoft.com — prueba de que la diversión DNS capta todo el sistema).
3. **Diversión DNS resuelta tras dos hallazgos de plataforma**:
   - La VM `clean-tooled` no tiene NIC (`nic1=none`, aislamiento deliberado). Se añadió NIC `intnet` aislada (sin salida a Internet) con IP estática 10.10.10.10.
   - **Windows rechaza servidores DNS loopback**: con DNS=127.0.0.1 las consultas nunca salen del resolver y `Resolve-DnsName` devuelve el artefacto 192.0.2.123 (TEST-NET-1) sin que ninguna consulta llegue a la infra. Solución validada: apuntar el DNS a la propia IP del adaptador (10.10.10.10), donde la infra escucha al bindear 0.0.0.0.
4. **Sysmon EID1 en la misma ventana**: la primera ejecución orquestada capturó la creación del proceso `C:	ools\TREZ_cor_systemsp_safe.exe` a las 22:22:46 UTC dentro de la ventana exportada — join temporal parcial endpoint evidenciado.

## Bloqueo ambiental documentado (la cadena no corrió)

TREZ, lanzado vía guestcontrol (sesión 0, no interactiva), queda como **proceso cáscara: 0 CPU, 1 hilo, 1 MB working set** durante 15+ minutos, sin crear el marcador `%TEMP%\seksys7netsy` ni emitir un solo evento de red (EID 3/22) ni hit en la infra. La infraestructura de red era funcional (probada con el ruido del sistema), el binario está íntegro (875.765.248 bytes exactos) y el lanzamiento de otros ejecutables por la misma vía funciona (la propia infra corre). Hipótesis abiertas, sin evidencia suficiente para discriminar:

- H1: bloqueo de Defender en la creación del proceso pese a las exclusiones de carpeta documentadas (el binario de 875 MB con overlay gigante es un patrón de scan costoso).
- H2: diálogo/error de sesión 0 no interactiva bloqueando el arranque (la muestra muestra el señuelo `System Exception` muy temprano).
- H3: problema del loader de Windows con imágenes de overlay extremo en este contexto de lanzamiento.

Dato discriminante pendiente: en las campañas originales de diciembre la cadena sí corrió en la VM; la diferencia de contexto de lanzamiento es la variable no controlada. **Recomendación operativa**: lanzar TREZ interactivamente en la consola de la VM (o vía tarea programada en sesión interactiva) y repetir la campaña — la infraestructura ya desplegada lo hace un experimento de minutos.

## Lecciones de estabilidad del laboratorio

- **guestcontrol se bloquea con cmdlets pesados** (`Get-MpPreference`, `Get-NetAdapter`, WMI, `Resolve-DnsName` con DNS inalcanzable): la sesión huérfana deja el canal en `starting` permanente. Recuperación validada: `controlvm poweroff` (nivel hipervisor, no depende del canal) y rearranque. Matar `VBoxSVC.exe` recupera la gestión cuando el proceso de la VM ya murió.
- Exfiltración robusta sin copyto/copyfrom: base64 por stdout (`[Convert]::ToBase64String([IO.File]::ReadAllBytes(...))`).
- El ruido CLIXML de PowerShell se suprime con `$ProgressPreference='SilentlyContinue'` (ya incorporado a `vbox_guest.py`).

## Estado de la correlación endpoint-red

El método queda validado sobre los datos de campaña originales (ver ATTRIBUTION-SURICATA-SYSMON.md). La repetición unificada en ventana única queda **pendiente del lanzamiento interactivo de TREZ**; todo el tooling y la infraestructura quedan listos y documentados para completarla en una sesión breve.
