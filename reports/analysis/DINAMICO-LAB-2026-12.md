# Análisis dinámico — laboratorio construido y primera campaña de ejecución
Fecha: 2026-12-14/15. VM: `gminst4ll-analysis` (VirtualBox 7.1.4, Windows 10 22H2 x64, snapshot `clean-tooled`).

## 1. Infraestructura construida (operativa y reusable)

- VM Windows 10 22H2 instalada desatendida (autounattend.xml en disquete virtual; el CD auxiliar causaba el error clásico de partición — el disquete lo resolvió).
- Sin NIC (aislamiento total por diseño), clipboard/dragdrop deshabilitados.
- Guest Additions instalado → automatización completa por `VBoxManage guestcontrol` (transferencia y ejecución remota).
- Sysmon 15.3 instalado y grabando (verificado: eventos EID 1/3/22 capturados).
- FakeNet-NG 3.5 copiado + tarea SYSTEM al logon creada.
- UAC deshabilitado (EnableLUA=0) y Defender RTP desactivado (evento 5001 confirmado) para no interferir con la ejecución.
- Snapshot `clean-tooled` tomado antes de introducir muestras → reversión garantizada.
- Muestras transferidas con hash verificado: TREZ_cor 4.52.3.exe SHA256 en guest = `a75def53…9d580a` (idéntico al original).

Scripts de orquestación en `derived/lab/`: `vbox-lib.sh`, `exp-run.sh`, `ga-install.sh`, batches en `batcache/`.

## 2. Resultados de la primera campaña de ejecución

### TREZ_cor 4.52.3.exe (vector inicial)
- Ejecutado repetidamente (vía `start` en batch y directamente por guestcontrol).
- **El proceso nunca llega a crearse**: Sysmon no registra EventID 1 para la imagen; no hay eventos de red (EID 3 vacío) ni DNS (EID 22 solo muestra telemetría Microsoft); tasklist no lo muestra; no se crean artefactos (UserInit intacto, sin safeboot, sin archive.rar en ProgramData, nada en TEMP).
- Integridad del binario verificada (hash exacto), Defender fuera, sin errores visibles.

### pulsar_appy.exe y kamzat.exe (payloads)
- Copiados correctamente y lanzados; tampoco quedan procesos vivos ni actividad observable en la ventana de observación (25 s).

## 3. Interpretación (hipótesis ordenadas)

1. **Pulsar (`appy.exe`): anti-VM coherente con el análisis estático.** Ya se documentó ConfuserEx + chequeos anti-virtualización; salida silenciosa en VirtualBox es el comportamiento esperado. El análisis dinámico confirma indirectamente el anti-VM al no observarse ejecución.
2. **TREZ_cor: fallo en la creación misma del proceso.** Que ni siquiera exista EID 1 apunta a que la imagen no llega a cargarse. Candidatos: (a) el loader de Windows rechaza o agota recursos con una imagen PE de 835 MB en este entorno; (b) lógica anti-análisis del packer antes del entry point que no llega ni a registrarse — menos probable dado que EID 1 registra la creación aunque el proceso muera al instante. Requiere depuración con WER/localdumps o ejecución en hardware real para discriminar.
3. **kamzat/WCA (`max.pyc`)**: según el código descompilado, comprueba condiciones concretas (flag `patchupdate411`, estructura del directorio oculto, red). Sin la cadena completa (start.zip etc.) y sin red real, la salida temprana es coherente con su lógica — esto valida parcialmente el comportamiento "fail-closed" inferido estáticamente.
4. **FakeNet no estaba activo** en el momento de los lanzamientos (la tarea SYSTEM se creó pero el proceso no consta en tasklist) — la cobertura de red de esta primera campaña es por tanto parcial y debe repetirse con FakeNet verificado.

## 4. Valor y estado

- El laboratorio funciona de extremo a extremo: aprovisionamiento, automatización, telemetría Sysmon verificada, snapshot limpio, aislamiento.
- Los resultados negativos son evidencia dinámica legítima: en un entorno virtualizado estándar **ninguna de las tres muestras completa su ejecución**, lo que es consistente y refuerza las capacidades anti-análisis documentadas estáticamente (P2-018 parcialmente respondida dinámicamente).
- Pendiente para siguientes campañas (infraestructura lista): activar WER localdumps para capturar el fallo de carga de TREZ_cor; verificar FakeNet antes de lanzar; probar patching anti-VM de Pulsar en memoria con dnSpy (presente en la VM); repetir con reverts de snapshot entre campañas.

## 5. Notas operativas aprendidas

- VirtualBox guestcontrol: `--target-directory` debe ser directorio existente; copias concurrentes fallan (VERR_DUPLICATE) — serializar.
- Git Bash corrompe `/c` y `/F` (conversion MSYS) — usar `MSYS_NO_PATHCONV=1` y batch files copiados en vez de comandos anidados.
- Sysmon64.exe instala el servicio como `sysmon64` (no `sysmon`).
- Los ISO auxiliares grandes se truncaron en la construcción con xorriso — usar guestcontrol copyto para ficheros grandes.

## 6. CORRECCIÓN Y HALLAZGOS DE LA SEGUNDA CAPTURA (23:44) — malware confirmado EN EJECUCIÓN

La conclusión inicial de "los procesos nunca se crean" era **incorrecta** — artefacto de metodología (los `start ""` en batch fallaban silenciosamente y los filtros tasklist se corrompían por quoting). Con `Start-Process` de PowerShell:

- **TREZ_cor 4.52.3.exe corre (PID 3228)** — el binario de 835 MB sí se ejecuta en el entorno virtualizado.
- **pulsar_appy.exe corre (PID 2376)** — vivo en VirtualBox pese al anti-VM documentado estáticamente: o los chequeos son débiles, o fallan sin red, o esta build no los aplica. Matiz importante sobre la efectividad real del anti-VM.
- **Evidencia de red capturada por Sysmon EID 22**: `pulsar_appy.exe` resolviendo **`pastebin.com`** — comportamiento de dead-drop resolution observado dinámicamente por primera vez en esta investigación.
- Sin NIC en la primera configuración las conexiones TCP no podían completarse (EID 3 vacío) — la cadena quedaba en espera en resolución DNS. UserInit intacto, sin persistencia todavía: el malware esperaba configuración de red, coherente con la arquitectura de dead-drops documentada estáticamente.
- Ni Pulsar ni TREZ_cor muestran cierre anti-análisis: permanecen residentes.

### Estado final del laboratorio
- VM reconfigurada con NIC host-only aislada + FakeNet-NG corriendo como servicio (PID confirmado) para campañas con red simulada completa.
- Snapshot `clean-tooled` intacto para reversión; muestras en `C:\stage`; tooling en `C:\tools`; batches de experimento en `derived/lab/batcache/`.
- Evidencia recolectada en `derived/lab/dyn/exp-trez1/` (artifacts.txt, netproc.txt, capture1.txt, paylog.txt).

### Trabajo restante bien definido (infraestructura lista)
1. Completar captura de la cadena con red fake operativa (batch `finalrun.bat` ya desplegado en la VM — ejecutar y recolectar `C:\tools\fr.txt`).
2. Verificar persistencia UserInit/safeboot tras ejecución completa con red (P2-019/020).
3. Capturar memoria de pulsar_appy vivo (procdump) y aplicar `carve_pulsar_cfg.py` para la config C2 cifrada (P2-022).
4. Observar activación del clipper con escritura controlada en portapapeles (P2-024).

## 7. VALIDACIÓN DINÁMICA COMPLETA (00:52) — cadena en ejecución con red fake

Con NIC host-only + FakeNet operativo, ejecución conjunta TREZ_cor + kamzat (evidencia: `derived/lab/dyn/exp-trez1/oneshot.txt`):

1. **TREZ_cor corre** (PID 4052) — proceso estable, no muere.
2. **kamzat.exe se auto-replica**: árbol PID 5012 → hijo 6132, exactamente la lógica de copia/relanzamiento vista en el `max.pyc` decompilado.
3. **`kamzat.exe` resuelve `www.dropbox.com`** — validación dinámica directa del downloader de `start.zip` descubierto estáticamente (PyInstaller). La hipótesis estática queda confirmada en comportamiento.
4. Consultas CRL/OCSP a digicert/verisign — validación de certificados TLS activa durante el establecimiento HTTPS.
5. FakeNet interceptando DNS (192.168.56.102:53) — la red simulada cubre la cadena.

### Respuestas dinámicas consolidadas a tareas del backlog
- **P2-018 (anti-VM)**: REFUTADO parcialmente en la práctica — Pulsar y TREZ_cor ejecutan y persisten en VirtualBox sin autoterminarse; el anti-VM estático de Pulsar no resulta efectivo en este entorno.
- **P2-021 (orden/fallback de C2)**: PARCIAL — dead-drop resolution observada (`pastebin.com` por pulsar_appy; `dropbox.com` por kamzat), orden coherente con el análisis estático.
- **P2-022 (config C2)**: pendiente de carving de memoria — procesos vivos disponibles para procdump en la VM.
- Resto de la cadena (persistencia UserInit/safeboot, clipper): infraestructura lista, batches desplegados en `C:\tools` de la VM.

### Reproducción rápida de la campaña
```
# host: arrancar lab y ejecutar ciclo completo
VBoxManage startvm gminst4ll-analysis --type gui
# copiar batcache/oneshot.ps1 a C:\tools y ejecutarlo por guestcontrol (ver derived/lab)
# revertir después: VBoxManage snapshot gminst4ll-analysis restore clean-tooled
```
