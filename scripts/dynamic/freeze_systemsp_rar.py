#!/usr/bin/env python3
"""Reempaqueta un RAR SystemSP sustituyendo el reboot final de babuchen.bat por una pausa freeze.

Motivación: dlldll.bat re-extrae archive.rar en cada arranque Safe Mode, así que
parchear el babuchen.bat ya extraído en el guest no sobrevive. Como el laboratorio
controla los bytes del RAR servido/staged, la congelación limpia es repaquetar el
propio archivo antes del primer reboot.

El script extrae con UnRAR, reemplaza ``shutdown /r /t 5 /f`` por
``timeout /t <secs> /nobreak`` en babuchen.bat, recrea el RAR con las mismas
propiedades (RAR5, cabeceras cifradas, misma contraseña, nombres planos) y verifica
el resultado re-extrayéndolo: todos los ficheros deben ser idénticos salvo
babuchen.bat, que no debe contener ``shutdown /r``.
"""
import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_RAR = r"C:\Program Files\WinRAR\Rar.exe"
DEFAULT_UNRAR = r"C:\Program Files\WinRAR\UnRAR.exe"
ORIGINAL_CMD = b"shutdown /r /t 5 /f"


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, timeout=120, cwd=None):
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd)
    return proc.returncode, (proc.stdout + proc.stderr).decode("utf-8", "replace")


def extract(unrar, archive, password, dest):
    dest.mkdir(parents=True, exist_ok=True)
    rc, out = run([unrar, "x", "-y", f"-p{password}", str(archive), str(dest) + "\\"])
    if rc != 0:
        raise RuntimeError(f"unrar extract rc={rc}: {out[-300:]}")
    return sorted(p for p in dest.rglob("*") if p.is_file())


def repack(rar, output, password, files, workdir):
    if output.exists():
        output.unlink()
    names = [str(p.relative_to(workdir)) for p in files]
    rc, out = run([rar, "a", "-y", "-ma5", "-ep1", f"-hp{password}", str(output), *names], cwd=workdir)
    if rc != 0 or not output.exists():
        raise RuntimeError(f"rar repack rc={rc}: {out[-300:]}")
    return output


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="archive.rar/SystemSP.rar original")
    parser.add_argument("output", type=Path, help="RAR congelado de salida")
    parser.add_argument("--password", default="zoroz")
    parser.add_argument("--freeze-seconds", type=int, default=3600)
    parser.add_argument("--rar", default=DEFAULT_RAR)
    parser.add_argument("--unrar", default=DEFAULT_UNRAR)
    parser.add_argument("--keep-work", type=Path, help="conservar directorio de trabajo para inspección")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.input.resolve() == args.output.resolve():
        raise SystemExit("input y output deben ser distintos")
    if not Path(args.rar).exists():
        raise SystemExit(f"Rar.exe no encontrado: {args.rar}")
    if not Path(args.unrar).exists():
        raise SystemExit(f"UnRAR.exe no encontrado: {args.unrar}")

    freeze_cmd = f"timeout /t {args.freeze_seconds} /nobreak".encode("ascii")
    work = args.keep_work or Path(tempfile.mkdtemp(prefix="freeze-rar-"))
    src_dir = work / "original"
    out_dir = work / "verify"
    try:
        original_files = extract(args.unrar, args.input.resolve(), args.password, src_dir)
        names = [str(p.relative_to(src_dir)) for p in original_files]
        print(f"extracted files={names}")
        babu = [p for p in original_files if p.name.lower() == "babuchen.bat"]
        if len(babu) != 1:
            raise SystemExit(f"esperado exactamente un babuchen.bat, encontrados: {len(babu)}")
        babu = babu[0]
        content = babu.read_bytes()
        hits = content.count(ORIGINAL_CMD)
        if hits != 1:
            raise SystemExit(f"esperado 1 ocurrencia de {ORIGINAL_CMD!r}, encontradas {hits}")
        patched = content.replace(ORIGINAL_CMD, freeze_cmd + b"\r\nrem " + ORIGINAL_CMD + b" (neutralizado por freeze harness)")
        babu.write_bytes(patched)
        print(f"freeze applied: {freeze_cmd.decode()} (reboot original comentado)")

        repack(args.rar, args.output.resolve(), args.password, original_files, src_dir)

        verify_files = extract(args.unrar, args.output.resolve(), args.password, out_dir)
        verify_names = sorted(str(p.relative_to(out_dir)) for p in verify_files)
        if verify_names != sorted(names):
            raise SystemExit(f"nombres no coinciden tras repack: {verify_names} vs {names}")
        mismatches = []
        for name in names:
            a = (src_dir / name).read_bytes()
            b = (out_dir / name).read_bytes()
            if name.lower().endswith("babuchen.bat"):
                if freeze_cmd not in b:
                    mismatches.append(f"{name}: freeze ausente en verificación")
                active = [ln for ln in b.splitlines() if ln.strip().lower().startswith(b"shutdown")]
                if active:
                    mismatches.append(f"{name}: línea shutdown activa residual: {active}")
            elif a != b:
                mismatches.append(f"{name}: contenido difiere del original")
        if mismatches:
            raise SystemExit("verificación fallida: " + "; ".join(mismatches))

        print(f"verify OK files={len(names)}")
        print(f"input  sha256={sha256(args.input)}")
        print(f"output sha256={sha256(args.output)} size={args.output.stat().st_size}")
        print(f"frozen rar: {args.output}")
        return 0
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
