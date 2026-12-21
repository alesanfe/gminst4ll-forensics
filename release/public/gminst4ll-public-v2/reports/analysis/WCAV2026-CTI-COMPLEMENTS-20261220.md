# Complementos CTI v2026: maximusz.bat, cuantificación de víctimas y DWARF-lite del appy v2026 (2026-12-20)

> Continuación de `WCA-V2026-EVOLUTION-CLIPPER-MINER-20261220.md` y
> `APPY-V2026-WINDATE32-DIFF-20261220.md`. Todo pasivo/estático — sin contacto con
> infraestructura viva del actor.

## 1. maximusz.bat — dropper alternativo de neutralización Defender

Análisis completo (2.134 bytes, mismo repo `boycots563/wlt56`):

- **Mismo bucle UAC** que PROMOTIO.BAT (auto-elevación infinita hasta que el usuario acepta).
- Una vez elevado: exclusiones Defender agresivas al estilo de la campaña ORIGINAL —
  `C:\` completa **más binarios de sistema específicos**: `cmd.exe`, `conhost.exe`,
  `cvtres.exe`, `powershell.exe`, `Wscript.exe` y — **TTP nuevo** —
  **`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSbuild.exe`**.
- `ExclusionProcess` para `appy.exe` **y `Service Runtime Management Agent.exe`** —
  vinculación explícita de este artefacto con la cadena (ya sospechada por PROMOTIO.BAT).
- Crea flag **`%ProgramData%\flag1_errorlog.txt`** (IoC de marcado nuevo) y se auto-borra.

### Implicaciones

1. **MSBuild.exe excluido indica ejecución/inyección .NET vía LOLBIN** (MSBuild inline tasks
   ejecutan C# arbitrario — MITRE T1127.001). Refuerza la hipótesis de que
   `Process Guard Runtime System.exe`/`Observer.exe` son payloads .NET — coherente con el
   nombre "Runtime" y con la cadena original documentada.
2. La exclusión de `cvtres.exe` (compilador de recursos MS) sugiere toolchains de build
   on-host o ejecución encadenada adicional.
3. Dos droppers (PROMOTIO/maximusz) con roles complementarios: maximusz neutraliza defensas
   (sin descargar nada), PROMOTIO descarga y persiste. La cadena de entrada real probablemente
   los ejecuta en secuencia.

## 2. Cuantificación de víctimas — estado de las wallets del actor

Consultas pasivas a exploradores públicos (2026-12-20). Las wallets proceden del bytecode
del clipper (`detection/iocs/crypto_wallets.csv`).

| Chain | Estado | Detalle |
|---|---|---|
| **BTC** | **ACTIVA** | 2 txs: recepción y reenvío de 62.878 sats (~patrón de consolidación) |
| **ETH** | **ACTIVA** | balance residual presente |
| **SOL** | **FONDOS RETENIDOS** | balance **107.554.795 lamports ≈ 0,107 SOL** sin mover |
| **LTC** | **ACTIVA** | 1 transacción, 25.632 litoshi |
| **ATOM** | **ACTIVA** | balance 2.752 uatom |
| XTZ, DOGE, DASH, TRX, ALGO | sin uso | balance 0, sin transacciones |
| XRP, ADA, ZEC, BCH, NEAR, SEI, INJ | no determinado | APIs públicas inestables/sin respuesta en la ventana de consulta |
| **XMR** | **opaco por diseño** | Monero es privado: balance/txs invisibles sin viewkey. Su inclusión en el clipper es **elección deliberada de opsec** — la cadena de mayor volumen podría estar completamente oculta |

### Lectura

1. **El clipper está monetizando**: al menos 5 chains (BTC/ETH/SOL/LTC/ATOM) muestran
   actividad o fondos. Volúmenes pequeños (céntimos a unos pocos dólares por chain) —
   operación de volumen amplio y bajo unitario, consistente con distribución masiva vía
   dead-drops públicos.
2. SOL reteniendo fondos sin consolidar puede indicar víctima reciente o acumulación
   pendiente de batch.
3. **XMR como caja negra**: es posible que la mayor parte del beneficio real esté en la
   chain no observable. La cuantificación total es imposible por diseño del actor.

## 3. DWARF-lite del appy v2026 — confirmación de arquitectura

Extracción asistida por debug info (9.432 símbolos v0 presentes por el build sin strip):

- Los símbolos del crate propio (`...CskMq0r77X7c3_4appy`) son **monomorfizaciones de std**:
  `std::process::Command::new/arg`, `std::fs::File::create`, `DirBuilder::create`,
  `OpenOptions::open`, `Path::join/new`, escritura de bytes. Nada más.
- Único API Windows referenciado en strings operativos: **`CreateProcessW`** — spawn normal
  de procesos.
- **Ausencia confirmada**: `VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread`,
  manipulación de registro directa, LOLBins (schtasks/regsvr32/mshta/certutil/bitsadmin) —
  **ninguno presente en la capa Rust**.

Conclusión: la capa Rust del appy v2026 es exactamente el dropper fino documentado (escribe
payloads a disco + los lanza como procesos hijos). Toda la lógica ofensiva vive en el
PowerShell WinDate32 embebido y en las etapas descargadas — arquitectura sin cambios
estructurales respecto a la versión original. La decompilación asistida no revela
capacidades ocultas adicionales; el valor del DWARF queda agotado a este nivel de detalle.

## 4. IoCs nuevos derivados de esta fase

| Tipo | Valor | Contexto |
|---|---|---|
| artifact | `%ProgramData%\flag1_errorlog.txt` | flag de maximusz.bat post-elevación |
| behavior | exclusión Defender de `MSBuild.exe`/`cvtres.exe` | sospecha de ejecución .NET LOLBIN |
| artifact | `Service Runtime Management Agent.exe` | confirmado como proceso excluido por el propio actor |

Detección: la regla `wcav2026_defender_exclusions.yml` cubre las exclusiones por proceso;
la exclusión de MSBuild/cvtres/conhost es cubierta por reglas genéricas de abuso Defender
(fuera de alcance específico de este proyecto — recomendado para defensores: alertar
cualquier exclusión de binarios de sistema en `ExclusionPath`).
