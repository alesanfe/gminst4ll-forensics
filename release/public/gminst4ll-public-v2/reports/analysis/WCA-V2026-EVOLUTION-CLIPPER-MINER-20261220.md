# WCA v2026 — evolución de la campaña: cryptomining + clipper multi-chain (2026-12-20)

> Análisis estático offline de las versiones adquiridas vía OSINT pasivo (`OSINT-REFRESH-20261220.md`).
> Nada se ejecutó en el host; toda la extracción es parsing de archives PyInstaller.

## 1. Resumen ejecutivo

La versión actual del dropper (`Windows Compatibility Agent.exe` v2026, 17,6 MB, sha256
`adf6975c…`) revela que la campaña **evolucionó de robo/RAT a una operación cripto-financiera
completa** manteniendo la cadena original intacta:

```
WCA v2026 (max.py, Python 3.14, 22,7 KB — antes 6 KB)
├── cadena original: start.zip (mismo Dropbox, mismo password <password-redacted>) → Process Guard… + appy.exe
├── NUEVO: lulilo.rar (github dingomakido-web/lulioooo, password <password-redacted>)
│   └── max.exe (PyInstaller, 12 MB) = CLIPPER multi-chain + exfiltración Telegram
├── NUEVO: perfilado GPU de la víctima (WMI + lista 80+ modelos) → gpu_detect.json
├── NUEVO: anti-VM por GPU (vmware/virtualbox/hyper-v/llvmpipe/basic display/…)
├── NUEVO: miner wildrig.exe en %APPDATA%\VLCManager\ (masquerade VLC)
└── NUEVO: powercfg anti-suspensión (mining persistente)
```

La vinculación con el actor original es **concluyente**: el clipper exfiltra al **mismo
chat_id de Telegram `0000000000`** que TREZ/GMinst4ll (junio 2026), aunque con un bot nuevo.

## 2. max.py v2026 (primera etapa) — capacidades nuevas

Extraído del archive PyInstaller (Python **3.14** — antes 3.13; 98 entradas — antes 89;
ahora bundla `cryptography`/openssl). Lógica reconstruida de las constantes del bytecode:

### 2.1 Perfilado GPU de víctimas — 80+ modelos hardcodeados

Lista `SUPPORTED_GPUS` con matching regex de: RTX 50xx/40xx/30xx/20xx completas, RTX PRO,
H100/DGX B200/B300 (datacenter), CMP mining cards (170hx→30hx), AMD RX 9070→6300, MI250x-MI355x
(datacenter), Radeon PRO W7600/W6800/W6400, Huawei Ascend 910B, Intel Arc A750.

Recolección vía WMI: `Get-CimInstance Win32_VideoController` (nombre, VideoProcessor,
DriverVersion, AdapterRAM, Status) → escribe **`gpu_detect.json`** (IoC de artefacto nuevo).

### 2.2 Anti-análisis: detección de VM por GPU

Keywords de rechazo: `virtual`, `vmware`, `virtualbox`, `citrix`, `remote`, `basic display`,
`spacedesk`, `sunshine`, `hyper-v`, `llvmpipe`. **Implicación directa para el laboratorio**:
la cadena v2026 probablemente NO correría en nuestra VM VirtualBox (GPU virtual) — el
experimento dinámico F28 queda enmarcado a la versión antigua; reproducir la nueva requiere
parchear la lista o GPU passthrough. Documentar en limitaciones.

### 2.3 Cryptomining con masquerade VLC

- Miner **`wildrig.exe`** (WildRig — miner GPU conocido) en `%APPDATA%\VLCManager\` junto a
  `VLCManager.exe`, y `%ProgramData%\SystemHostSvc\Process Guard Runtime System.exe`.
- Exclusiones Defender **quirúrgicas** ahora (ya no C:\ completo): rutas y procesos
  `wildrig.exe`, `VLCManager.exe`, `Process Guard Runtime System.exe` — más sigilo.
- **powercfg anti-suspensión**: `VIDEOIDLE 0` en AC/DC + reactivar esquema — mantiene la
  máquina despierta para minar.
- **Nombre variante nuevo**: `Process Guard Runtime System.exe` (además del conocido
  `…Observer.exe` — ambos aparecen como targets de extracción de zips).

### 2.4 Persistencia renovada

- Tarea `WinCompUpdateTask` + `WinCompUpdate.vbs` (launcher de `System Host Service System
  Host Service.exe` en `C:\ProgramData\SystemHostSvc`).
- Doble método de creación de tarea: `schtasks` legacy y `Register-ScheduledTask` con
  RunLevel Highest vía PowerShell.
- Mismo flag de ejecución única `patchupdate411.flag` (continuidad de diseño).

### 2.5 Segunda etapa: lulilo.rar

URL pineada a commit: `raw.githubusercontent.com/dingomakido-web/lulioooo/d25f14ee…/lulilo.rar`
(11,8 MB, sha256 `45ca8d6e…` — adquirido). Password **`<password-redacted>`** (variante del patrón `<password-redacted>`).
Contenido: un solo `max.exe` (12 MB, sha256 `072c02cd…`) — PyInstaller Python 3.14.

## 3. max.exe (segunda etapa) — CLIPPER multi-chain + Telegram

Script `max` de 7,4 KB descompilado por constantes. Capacidades:

1. **Clipboard hijacking** con `pyperclip`: bucle `waitForNewPaste`, matching regex de
   ~18 redes crypto y reemplazo por la wallet del actor.
2. **Exfiltración/notificación Telegram** a `api.telegram.org` con `CERT_NONE` (sin verificación).
3. Ocultación de consola (`ShowWindow(GetConsoleWindow(), 0)`).

### 3.1 Redes soportadas (regex reconstruidos)

Bitcoin (bc1/legacy), Ethereum, Solana, Cardano (addr1), Cosmos, NEAR, Algorand, Tezos,
Zcash, Sei, Injective, Dogecoin, Litecoin, Monero, Bitcoin Cash, Dash, Tron, Ripple.

### 3.2 Telegram — mismo actor confirmado

- Bot token: `<TELEGRAM-BOT-TOKEN-REDACTED>` — **VIVO a 2026-12-20**:
  `getMe` devuelve bot `z1z256Bot` ("ZZZZ1"). Bot distinto del original TREZ
  (`0000000000:…`) pero…
- **chat_id `0000000000` — IDÉNTICO al de la campaña GMinst4ll/TREZ de junio 2026** —
  mismo operador detrás de toda la evolución.

### 3.3 Wallets del actor (clipper destinations) — IoCs financieros

| Red | Dirección |
|---|---|
| BTC | `1MZuLRd8p6NiEHLCPayAw2GLDcC874kY9E` |
| ETH/EVM | `0x880Ef41878291e1E85B4E1Bc69b1d0520fbF6E85` |
| SOL | `CyMcbMnJPLb9G5kS5ty4CZyxEhBjPPsprAyVizJSFuHC` |
| ADA | `addr1q8lunchtfhu2rtkp80967c293vwnv6g7kup0vw6faxk9fkan9zkyvcfhtet6wpk2d7p269hk7qns29q6deer0ax3lvhs6ty349` |
| ATOM | `cosmos13sryq663s54x8q9atqmnf6egt28c2cx6kukmp0` |
| NEAR | `8dc0938cc0c76ae17cb41648bc4e95836724302888cc4f6f31ffa89965d30487` |
| ALGO | `OMOBGQRYHSNFGUSF2DKANVZXWKXCRFGQ4JNVJHBHM2O2FFCO4LRUY2YDMM` |
| XTZ | `tz1ba2zjGkj8BjCG2gcZDNss9GvNDP444Swo` |
| ZEC | `t1eKcbTogqXijSHTE1ZFnUonnrSMt8hfwx1` |
| SEI | `sei13sryq663s54x8q9atqmnf6egt28c2cx6ms8d8w` |
| INJ | `inj1fz8z0lm7ka602knt32jgqws8vvkhvfjyf9d2m2` |
| DOGE | `D6UfraZvuHjshs9wFuGhGYgLFraod4P4oe` |
| LTC | `LRqbDDM4YrAkS6P6SB5ngEBBue5kZXahmH` |
| XMR | `424d4ZzDsSc9eE7iedh5y6HYDPiYx2heoMojxTcFnNrnKukRpAh39BtGaTgGAJ71hYREzpwJJDBg4CejncZmwmhND5Q5EXb` |
| BCH | `bitcoincash:qrgmruwmqm54ax808f26kl9lvenspdfx0yu26x4x8y` |
| DASH | `XeH8rnFaHfAFaZDTFoF7kLB4R87TBhwqQR` |
| TRX | `TU7MHuDei1oFcyfHp4sehphagBU2WKAoeo` |
| XRP | `rQ9ZapLeGnCCJ8UHjB8TtXFTRvKQGzrdve` |

Verificación pasiva de actividad (2026-12-20, exploradores públicos):

- **BTC `1MZuLRd8…4kY9E`: 2 transacciones, 62.878 sats recibidos y totalmente reenviados** —
  la wallet ha movido fondos reales; el patrón receive→forward es consistente con
  consolidación de fondos robados.
- **ETH `0x880Ef4…F6E85`: balance residual 0.000273288 ETH** — actividad presente.

El clipper está operacionalmente activo. Las demás redes son consultables pasivamente en
exploradores públicos — oportunidad abierta para cuantificar víctimas y revenue por chain.

## 4. Continuidad de la cadena original

Dentro del mismo max.py v2026 siguen intactos: descarga de `start.zip` (misma URL Dropbox
`/scl/fi/6a2vcfj0buo9uzl64j8ql/`, mismo password `<password-redacted>`), descarga de `appy.exe` desde
`boycots563/wlt56`, flag `patchupdate411.flag`, directorio oculto aleatorio. La campaña no
pivotó — **añadió monetización crypto encima de todo lo anterior**.

## 5. Nueva infraestructura del actor documentada

| Recurso | Detalle |
|---|---|
| `github.com/dingomakido-web` | cuenta creada 2026-09-12, monopropósito (1 repo, 1 commit) |
| `dingomakido-web/lulioooo` | repo desechable con solo `lulilo.rar` — infra throwaway |
| `z1z256Bot` | bot Telegram del clipper (vivo) |
| `%APPDATA%\VLCManager\` | directorio staging miner |
| `%ProgramData%\SystemHostSvc\` | directorio persistencia |
| `gpu_detect.json` | artefacto de perfilado en disco |
| `WinCompUpdateTask` / `WinCompUpdate.vbs` | persistencia renovada |

## 6. Gaps que quedan

- `start.zip` real sigue sin estar disponible (Dropbox no accesible pasivamente; probablemente
  contiene wildrig.exe + VLCManager + Process Guard Runtime System/Observer). Las exclusiones
  Defender del propio max.py confirman sus nombres y rutas de destino.
- El `Process Guard Runtime Observer.exe` real sigue sin binario — pero ahora sabemos que es
  uno de los targets de extracción de start.zip junto a la variante `…System.exe`.
- Análisis del nuevo appy.exe v2026 (7,7 MB) pendiente — comparación del blob WinDate32.

## 7. Detecciones sugeridas (pendientes de implementar)

- Sigma: presencia de `wildrig.exe`/`VLCManager.exe`/`Process Guard Runtime System.exe` en
  cualquier ruta (nombres de masquerade sin legitimidad conocida).
- Sigma: exclusiones Defender que mencionen `wildrig`/`VLCManager`/`SystemHostSvc` (EID 1/PS
  4104 con Add-MpPreference).
- Sigma: `powercfg` con VIDEOIDLE 0 + proceso padre no interactivo.
- YARA/Sigma: regex de clipper multi-chain (el conjunto de ~18 regex es huella muy específica).
- Red: `api.telegram.org/bot0000000000` como IoC de exfiltración.
