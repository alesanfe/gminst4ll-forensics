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
CMD = r"C:\Windows\System32\cmd.exe"


def run_vbox(args, timeout=60):
    cmd = [VBOXMANAGE, *args]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return proc.returncode, proc.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "SUBPROCESS-TIMEOUT\n"


def guest_run(exe: str, exe_args=None, timeout=60, vm=VM, user=USER, password=PASSWORD):
    args = [
        "guestcontrol", vm, "run",
        "--exe", exe,
        "--username", user,
        "--password", password,
        "--wait-stdout", "--wait-stderr", "--timeout", str(timeout * 1000),
        "--", *(exe_args or []),
    ]
    return run_vbox(args, timeout + 10)


def probe(timeout=30, vm=VM, user=USER, password=PASSWORD):
    code, out = guest_run(CMD, ["/c", "echo", "UP"], timeout=timeout, vm=vm, user=user, password=password)
    return code, out, "UP" in out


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
    sub.add_parser("probe")
    gr = sub.add_parser("run")
    gr.add_argument("exe")
    gr.add_argument("exe_args", nargs=argparse.REMAINDER)
    gr.add_argument("--timeout", type=int, default=60)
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

    if args.mode == "probe":
        code, out, ok = probe()
        sys.stdout.write(("PROBE-OK\n" if ok else "PROBE-FAIL\n") + out)
        return 0 if ok else 1
    if args.mode == "run":
        code, out = guest_run(args.exe, args.exe_args, timeout=args.timeout)
    elif args.mode == "ps":
        code, out = guest_powershell(args.command, timeout=args.timeout)
    elif args.mode == "copyto":
        code, out = copyto(args.host, args.guest)
    else:
        code, out = copyfrom(args.guest, args.host, recursive=args.recursive)
    sys.stdout.write(out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
