#!/usr/bin/env python3
"""Crea una copia de TREZ con la rama SystemSP observada pero desarmada.

No modifica el artefacto original. La copia resultante está pensada únicamente
para laboratorio aislado:

- fuerza la rama de extracción cambiando RUNNING por XXXXXXX;
- termina el batch tras ejecutar max.vbs (NET SESSION -> exit /b);
- comenta comandos destructivos/persistentes residuales (reg add, bcdedit,
  shutdown y autoelevación) como defensa en profundidad.
"""

import argparse
import hashlib
import shutil
from pathlib import Path

PATCHES = [
    ("force_extraction_branch", 9689960, b'sc query Themes | find "RUNNING"', b'sc query Themes | find "XXXXXXX"'),
    ("exit_before_admin_section", 9693104, b'NET SESSION >nul 2>&1', b'exit /b' + b' ' * 14),
    ("neutralize_uac_loop", 9693191, b'powershell -WindowStyle Hidden -Command "Start-Process', b'rem ' + b'powershell -WindowStyle Hidden -Command "Start-Process'[4:]),
    ("neutralize_userinit_reg", 9693416, br'reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"', b'rem ' + br'reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"'[4:]),
    ("neutralize_safeboot", 9693581, b'bcdedit /set {default} safeboot minimal', b'rem ' + b'bcdedit /set {default} safeboot minimal'[4:]),
    ("neutralize_shutdown", 9693635, b'shutdown /r /t 300', b'rem ' + b'shutdown /r /t 300'[4:]),
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('input', type=Path)
    ap.add_argument('output', type=Path)
    args = ap.parse_args()

    if args.input.resolve() == args.output.resolve():
        raise SystemExit('input y output deben ser distintos')
    shutil.copyfile(args.input, args.output)

    with args.output.open('r+b') as fh:
        for name, offset, expected, replacement in PATCHES:
            if len(expected) != len(replacement):
                raise SystemExit(f'{name}: longitud de reemplazo inválida')
            fh.seek(offset)
            actual = fh.read(len(expected))
            if actual != expected:
                raise SystemExit(f'{name}: bytes inesperados en offset {offset}: {actual!r}')
            fh.seek(offset)
            fh.write(replacement)
            print(f'{name}: patched @{offset}')

    print(f'output={args.output}')
    print(f'size={args.output.stat().st_size}')
    print(f'sha256={sha256(args.output)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
