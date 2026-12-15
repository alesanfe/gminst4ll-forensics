#!/usr/bin/env python3
"""Despliega el bundle infra-server completo en el guest y verifica listeners.

Reproducible: copia certs/, data/, support/ y el exe a C:\\infra, reinicia el
servidor y comprueba udp/53, tcp/80, tcp/443 y tls/4444.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from vbox_guest import guest_powershell, copyto

BASE = Path("derived/lab/infra-server-deploy")


def main():
    rc, out = guest_powershell(
        "New-Item -ItemType Directory -Force -Path C:/infra/certs,C:/infra/data,C:/infra/support | Out-Null; 'dirs'",
        timeout=30,
    )
    fails = []
    for f in BASE.rglob("*"):
        if f.is_file():
            rel = f.relative_to(BASE)
            dst = "C:\\infra\\" + str(rel).replace("/", "\\")
            rc, o = copyto(f, dst, timeout=120)
            if rc != 0:
                fails.append((str(rel), o[-80:]))
    print("copy-fails:", len(fails), fails[:3])

    rc, out = guest_powershell(
        r"""
Get-Process gminst-infra-server -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
Start-Process -FilePath 'C:\infra\gminst-infra-server.exe' -WorkingDirectory 'C:\infra' -WindowStyle Hidden -RedirectStandardOutput 'C:\infra\infra-stdout.log' -RedirectStandardError 'C:\infra\infra-stderr.log'
Start-Sleep 4
$l53=(netstat -ano | Select-String 'UDP\s+0.0.0.0:53') -ne $null
$l443=(netstat -ano | Select-String 'TCP\s+0.0.0.0:443') -ne $null
$l80=(netstat -ano | Select-String 'TCP\s+0.0.0.0:80') -ne $null
$l4444=(netstat -ano | Select-String 'TCP\s+0.0.0.0:4444') -ne $null
Write-Output ("LSN udp53=" + $l53 + " tcp443=" + $l443 + " tcp80=" + $l80 + " tls4444=" + $l4444)
""",
        timeout=60,
    )
    clean = re.sub(r"<[^>]+>", "", out)
    m = re.search(r"LSN udp53=(\w+) tcp443=(\w+) tcp80=(\w+) tls4444=(\w+)", clean)
    print("listeners:", m.groups() if m else clean[-250:])


if __name__ == "__main__":
    main()
