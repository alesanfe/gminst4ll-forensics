#!/usr/bin/env python3
"""Helper reproducible para operaciones guestcontrol de la VM de laboratorio.

Uso defensivo/laboratorio. Evita problemas de quoting de MSYS usando PowerShell
-EncodedCommand y captura stdout/stderr/exitcode de VBoxManage.
"""

import argparse
import base64
import os
import subprocess
import sys
from pathlib import Path

VBOXMANAGE = os.environ.get("VBOXMANAGE", r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")
VM = os.environ.get("GMINST_VM", "gminst4ll-analysis")
USER = os.environ.get("GMINST_VM_USER", "analyst")
PASSWORD = os.environ.get("GMINST_VM_PASSWORD", "Malware2026!")
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def run_vbox(args, timeout=60):
    cmd = [VBOXMANAGE, *args]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def guest_powershell(command: str, timeout=60, vm=VM, user=USER, password=PASSWORD):
    # Suprimir registros de progreso CLIXML que contaminan stdout/stderr capturado
    command = "$ProgressPreference='SilentlyContinue';" + command
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    args = [
        "guestcontrol", vm, "run",
        "--exe", POWERSHELL,
        "--username", user,
        "--password", password,
        "--wait-stdout", "--wait-stderr", "--timeout", str(timeout * 1000),
        "--", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded,
    ]
    return run_vbox(args, timeout + 10)


def copyto(host: Path, guest: str, timeout=120, vm=VM, user=USER, password=PASSWORD):
    args = [
        "guestcontrol", vm, "copyto", str(host.resolve()), guest,
        "--username", user, "--password", password,
    ]
    return run_vbox(args, timeout)


def copyfrom(guest: str, host: Path, timeout=180, recursive=False, vm=VM, user=USER, password=PASSWORD):
    args = [
        "guestcontrol", vm, "copyfrom", guest, str(host.resolve()),
        "--username", user, "--password", password,
    ]
    if recursive:
        args.insert(4, "--recursive")
    return run_vbox(args, timeout)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    ps = sub.add_parser("ps")
    ps.add_argument("command")
    ps.add_argument("--timeout", type=int, default=60)
    ct = sub.add_parser("copyto")
    ct.add_argument("host", type=Path)
    ct.add_argument("guest")
    cf = sub.add_parser("copyfrom")
    cf.add_argument("guest")
    cf.add_argument("host", type=Path)
    cf.add_argument("--recursive", action="store_true")
    args = parser.parse_args()

    if args.mode == "ps":
        code, out = guest_powershell(args.command, timeout=args.timeout)
    elif args.mode == "copyto":
        code, out = copyto(args.host, args.guest)
    else:
        code, out = copyfrom(args.guest, args.host, recursive=args.recursive)
    sys.stdout.write(out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
