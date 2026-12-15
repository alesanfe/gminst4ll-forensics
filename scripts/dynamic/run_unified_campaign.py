#!/usr/bin/env python3
"""Campaña unificada PCAP+Sysmon para cerrar el join temporal alerta↔proceso.

Laboratorio aislado, uso defensivo. Pasos: verifica Sysmon/infra, limpia marcador,
inicia captura FakeNet si disponible, ejecuta TREZ_cor_systemsp_safe.exe, espera,
detiene captura, exporta Sysmon EID relevantes y copia evidencia al host.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from vbox_guest import guest_powershell, copyfrom

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "derived/lab/dyn/unified-20261216"


def ps(cmd, timeout=60):
    rc, out = guest_powershell(cmd, timeout=timeout)
    return rc, out


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    log = {"steps": []}
    def step(name, rc, out):
        log["steps"].append({"name": name, "rc": rc, "tail": out[-400:]})
        print(f"[{name}] rc={rc}")

    # 0. Pre-verificación: sin binarios la campaña es un experimento nulo (lección 2026-12-16)
    rc, out = ps("$ok=(Test-Path 'C:/tools/TREZ_cor_systemsp_safe.exe') -and (Test-Path 'C:/infra/gminst-infra-server.exe'); Write-Output ('BINOK='+$ok)", timeout=30)
    step("preverify", rc, out)
    if "BINOK=True" not in out:
        print("ABORT: binarios no presentes en guest; copiar antes de lanzar")
        (OUT / "campaign-log.json").write_text(json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
        return 1

    # 1. Preparación: matar capturas previas, limpiar marcador, asegurar Sysmon e infra
    rc, out = ps(r"""
$ErrorActionPreference='SilentlyContinue'
Get-Process fakenet -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item "$env:TEMP\seksys7netsy" -Force
$sysmon=(Get-Service sysmon64,sysmon -ErrorAction SilentlyContinue | Select-Object -First 1).Status
$infra=(Get-Process gminst-infra-server -ErrorAction SilentlyContinue) -ne $null
if (-not $infra) { Start-Process -FilePath 'C:\infra\gminst-infra-server.exe' -WorkingDirectory 'C:\infra' -WindowStyle Hidden; Start-Sleep 3 }
"sysmon=$sysmon infra_was_running=$infra"
""", timeout=60)
    step("prep", rc, out)

    # 2. Iniciar captura FakeNet si está disponible
    rc, out = ps(r"""
if (Test-Path 'C:\fakenet\fakenet.exe') {
  Start-Process -FilePath 'C:\fakenet\fakenet.exe' -WorkingDirectory 'C:\fakenet' -WindowStyle Hidden
  'fakenet-started'
} else { 'no-fakenet' }
""", timeout=30)
    step("capture-start", rc, out)
    time.sleep(4)

    # 3. Lanzar TREZ y registrar timestamp exacto
    rc, out = ps(r"""
$t0=[DateTime]::UtcNow.ToString('o')
Start-Process -FilePath 'C:\tools\TREZ_cor_systemsp_safe.exe' -WorkingDirectory 'C:\tools'
Start-Sleep 2
$p=Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue
"t0=$t0 pid=$($p.Id -join ',')"
""", timeout=30)
    step("trez-launch", rc, out)

    # 4. Ventana de observación
    time.sleep(75)

    # 5. Estado post-ejecución y artefactos host
    rc, out = ps(r"""
$r=Get-Process TREZ_cor_systemsp_safe -ErrorAction SilentlyContinue
$marker=Test-Path "$env:TEMP\seksys7netsy"
$rar=Test-Path 'C:\ProgramData\archive.rar'
"running=$($r -ne $null) marker=$marker archive=$rar"
""")
    step("post-state", rc, out)

    # 6. Detener captura y exportar Sysmon EID 1/3/22 de la ventana
    rc, out = ps(r"""
Get-Process fakenet -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 2
$start=[DateTime]::UtcNow.AddMinutes(-6)
$events=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,3,22;StartTime=$start} -ErrorAction SilentlyContinue
$xml=($events | ForEach-Object { $_.ToXml() }) -join "`n"
$out='C:\infra\unified-sysmon.xml'
Set-Content -Path $out -Value $xml -Encoding UTF8
"events=$($events.Count)"
""")
    step("sysmon-export", rc, out)

    # 7. Copiar evidencia al host; fallback stdout-base64 si copyfrom falla
    import base64 as b64mod
    import re as remod

    def fetch(guest, name):
        rc, out = copyfrom(guest, OUT / name)
        if rc == 0 and (OUT / name).exists() and (OUT / name).stat().st_size > 0:
            step("copy-" + name, rc, out)
            return
        rc2, out2 = ps("[Convert]::ToBase64String([IO.File]::ReadAllBytes('%s'))" % guest.replace("'", "''"), timeout=180)
        b64 = "".join(remod.findall(r"[A-Za-z0-9+/=]{60,}", out2))
        try:
            (OUT / name).write_bytes(b64mod.b64decode(b64))
            step("copy-" + name + "-b64", 0, "b64-chars=%d" % len(b64))
        except Exception as exc:
            step("copy-" + name, 1, str(exc)[:200])

    for guest, name in [
        (r"C:\infra\unified-sysmon.xml", "unified-sysmon.xml"),
        (r"C:\infra\infra_hits.jsonl", "unified-infra-hits.jsonl"),
        (r"C:\infra\infra_hits.log", "unified-infra-hits.log"),
    ]:
        fetch(guest, name)

    (OUT / "campaign-log.json").write_text(json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
    print("done")


if __name__ == "__main__":
    main()
