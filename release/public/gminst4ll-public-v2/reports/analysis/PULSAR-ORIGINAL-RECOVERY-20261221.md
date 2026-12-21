# Recuperación del binario Pulsar original + estado del experimento capstone (2026-12-21)

## 1. Pulsar original recuperado del historial git del actor

El binario .NET Pulsar original (SHA256 `5b20cb36abbacc69ee5d0c7008f1ad081db2767625659b4bb8eba6ecc511bd2a`,
1.950.208 bytes, .NET 4.7.2 ConfuserEx) se ha recuperado íntegro y **verificado byte a byte**
desde el blob git `95d7cf5b` (`beket.rar`) del historial clonado de `boycots563/wlt56`.

El archivo `beket.rar` contiene un único `appy.exe` = el ensamblado Pulsar completo analizado
estáticamente en PULSAR-NET.md. Esto confirma la cadena de distribución original:
`beket.rar` en el repo GitHub → víctima extrae `appy.exe` → Pulsar se despliega.

**Custodia** (Windows Defender del host purga el binario extraído — firma conocida de la familia):
- `derived/osint-git-20261221/recovered/pulsar/pulsar-quarantine.rar` — rar con contraseña `<password-redacted>`
  que contiene `beket-rar.bin` (copia byte-exacta del blob git). Extracción: `unrar p -pinfected` dos niveles.
- El blob git original `95d7cf5b` permanece en el clon `derived/osint-git-20261221/wlt56-history`.
- Copia sin cifrar `beket-rar.bin` en el mismo directorio (Defender no la detecta comprimida en rar).

## 2. Versiones históricas de appy.exe recuperadas (inventario evolutivo completo)

| Blob | bytes | sha256 | identidad |
|---|---|---|---|
| `078345b0` | 274.432 | `0900ed82…` | **appy v1 — loader Rust temprano** (nuevo artefacto, sin analizar aún) |
| `5200635095` | 719.360 | `e5c606ae…` | appy v2 — loader Rust (el ya conocido de rust_executables) |
| `c826ce86` | 7.690.101 | `d06ad2da…` | appy v2026 — loader Rust debug (ya analizado) |

La coexistencia de `appy.exe` el loader Rust y `appy.exe` el Pulsar .NET dentro de beket.rar
explica la confusión histórica de nombres documentada en PULSAR-NET.md: **el actor reutiliza
el nombre appy.exe para dos artefactos distintos de la cadena** — el loader Rust que se
distribuye suelto y el payload Pulsar dentro de beket.rar.

## 3. Estado del experimento capstone (tasking → Pulsar) — EJECUTADO (ver CAPSTONE-PULSAR-TASKING-DEPLOY-20261221.md)

Verificado en esta sesión:
- VM `gminst4ll-analysis` reanudada desde savestate: **el RAT WinDate32 sigue vivo con los
  mismos PIDs de la sesión F28** (powershell pid 1960 = el del canary proof, pid 3120)
- El binario Pulsar original ya está disponible en el laboratorio (antes era el bloqueo)
- El patcher de certificado existe: `scripts/dynamic/patch_pulsar_labcert.py`
- Cert/key de laboratorio: `derived/lab/pulsar-c2/pulsar_labc2.crt/.key`
- La infra fake ya sirve `pulsar_appy.exe` cuando se descarga `appy.exe`/`beket` (ruta preparada)
- El canal de tasking responde `{"new_run": true, "scripts": [...]}` — verificado con canary en F28

Pasos restantes para ejecutar el capstone (est. 30-45 min de sesión):
1. Ejecutar `patch_pulsar_labcert.py` sobre el binario recuperado → `pulsar_appy.exe` parcheado
2. Copiarlo al guest como `C:\infra\data\pulsar_appy.exe` (la infra corre DENTRO del guest
   como tarea programada F28Infra; verificar/relanzar con `relaunch_infra.py`)
3. Reconstruir `gminst-infra-server.exe` con el tasking canario sustituido por el script de
   despliegue (descarga de appy.exe vía infra + ejecución) — requiere rebuild PyInstaller
   desde `derived/lab/infra-build/gminst_infra_server.py`; alternativa más barata: servir el
   tasking por archivo si se modifica el handler `/api/client/`
4. Esperar ciclo de polling (~15 s) → observar descarga+ejecución en Sysmon
5. Verificar connect-back de Pulsar al emulador C2 (127.0.0.1:4444, frames en dyn/pulsar-c2-run)
6. Colectar evidencia y comparar con la ejecución directa del 2026-12-15

## 4. Hallazgo operativo: Defender del host purga Pulsar en segundos

Extraer el PE de Pulsar al filesystem del host (cualquier extensión, incluido `.bin`)
provoca su purga por Defender en menos de un minuto — la familia tiene firma. Los demás
artefactos de la operación (loaders Rust, stealers) NO son detectados: sobreviven como
archivos. Dato relevante para la eficacia de la cadena del actor: sus loaders custom
evaden Defender mientras que el payload final commodity (Pulsar) no — de ahí la necesidad
de las exclusiones quirúrgicas que la cadena establece antes del despliegue.
