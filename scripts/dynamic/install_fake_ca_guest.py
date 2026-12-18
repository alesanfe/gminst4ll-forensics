#!/usr/bin/env python3
"""Instala la CA estática de la infra fake en Trusted Root del guest de laboratorio.

Motivación F27: el intento de descarga de Windows Compatibility Agent.exe falló y
la hipótesis principal es que el guest no confiaba en `fakenet-static-ca`, así que
el TLS interception de github.com/raw.githubusercontent.com era rechazado antes de
llegar al servidor (por eso tampoco había hits en infra_hits.log).

Solo laboratorio aislado: instalar una CA de intercepción en Trusted Root es una
operación de alto impacto y no debe hacerse fuera de la VM sin NICs.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from vbox_guest import copyfrom, copyto, guest_powershell

DEFAULT_CA = Path("derived/lab/infra-server-deploy/certs/fakenet_static_ca.crt")
GUEST_CA = r"C:\infra\certs\fakenet_static_ca.crt"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca", type=Path, default=DEFAULT_CA)
    parser.add_argument("--skip-verify", action="store_true")
    args = parser.parse_args()

    if not args.ca.exists():
        raise SystemExit(f"CA no encontrada: {args.ca}")

    rc, out = copyto(args.ca, GUEST_CA, timeout=60)
    print(f"copyto rc={rc} {out[-160:]}")
    if rc != 0:
        return 1

    rc, out = guest_powershell(
        r"""
$ErrorActionPreference='Stop'
certutil -addstore -f Root 'C:\infra\certs\fakenet_static_ca.crt' | Out-String | Write-Output
Start-Sleep 1
$hit = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -match 'fakenet|FakeNet' } | Select-Object -First 1
if ($hit) { Write-Output ('CA-INSTALLED subject=' + $hit.Subject + ' thumbprint=' + $hit.Thumbprint) } else { Write-Output 'CA-MISSING' }
""",
        timeout=60,
    )
    clean = re.sub(r"<[^>]+>", "", out)
    print(clean[-800:])
    if "CA-INSTALLED" not in clean:
        print("install-fake-ca: FAIL")
        return 2
    print("install-fake-ca: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
