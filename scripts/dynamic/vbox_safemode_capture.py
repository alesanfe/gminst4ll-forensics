#!/usr/bin/env python3
"""Captura una ventana estable de Windows Safe Mode en una VM VirtualBox.

Observa screenshots host-side, detecta el escritorio negro característico de Safe
Mode, revalida la pantalla inmediatamente antes de pausar y ejecuta dumpvmcore.
No prepara ni reinicia el guest; debe invocarse cuando el trigger ya esté armado.
"""
import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image

DEFAULT_VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", default="gminst4ll-analysis")
    parser.add_argument("--vbox", default=DEFAULT_VBOX)
    parser.add_argument("--base", type=Path, required=True, help="directorio de salida para core/log/screenshots")
    parser.add_argument("--prefix", default="safemode", help="prefijo de artefactos de salida")
    parser.add_argument("--core", type=Path, help="ruta explícita del core; por defecto <base>/<prefix>.core")
    parser.add_argument("--detect-seconds", type=int, default=720)
    parser.add_argument("--settle-seconds", type=int, default=30)
    parser.add_argument("--capture-timeout", type=int, default=900)
    parser.add_argument("--overwrite", action="store_true", help="permitir reemplazar un core existente")
    parser.add_argument("--no-resume", action="store_true", help="no reanudar la VM tras dumpvmcore")
    return parser.parse_args()


def make_logger(path):
    fh = path.open("w", buffering=1, encoding="utf-8")

    def log(msg):
        line = f'{time.strftime("%H:%M:%S")} {msg}'
        fh.write(line + "\n")
        print(line, flush=True)

    return log


def run_vbox(vbox, args, timeout=30):
    try:
        proc = subprocess.run([vbox, *args], capture_output=True, timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, "SUBPROCESS-TIMEOUT"
    except Exception as exc:
        return -2, str(exc)


def screenshot(vbox, vm, path):
    return run_vbox(vbox, ["controlvm", vm, "screenshotpng", str(path)], timeout=15)


def safe_mode_desktop(path):
    try:
        image = Image.open(path).convert("RGB").resize((160, 90))
    except Exception:
        return False, {}
    pixels = list(image.getdata())
    black = sum(1 for r, g, b in pixels if r < 30 and g < 30 and b < 30) / len(pixels)
    white = sum(1 for r, g, b in pixels if r > 200 and g > 200 and b > 200) / len(pixels)
    width, height = image.size
    corners = {
        "tl": (0, 0, width // 4, height // 12),
        "tr": (3 * width // 4, 0, width, height // 12),
        "bl": (0, 11 * height // 12, width // 4, height),
        "br": (3 * width // 4, 11 * height // 12, width, height),
    }
    ratios = {}
    for name, (x0, y0, x1, y1) in corners.items():
        corner_pixels = [image.getpixel((x, y)) for x in range(x0, x1) for y in range(y0, y1)]
        ratios[name] = sum(1 for r, g, b in corner_pixels if r > 180 and g > 180 and b > 180) / len(corner_pixels)
    ok = black > 0.88 and white > 0.004 and max(ratios.values()) > 0.10
    return ok, {"black": black, "white": white, **ratios}


def main():
    args = parse_args()
    args.base.mkdir(parents=True, exist_ok=True)
    core = args.core or args.base / f"{args.prefix}.core"
    log_path = args.base / f"{args.prefix}-capture.log"
    log = make_logger(log_path)
    live = args.base / f"{args.prefix}-live.png"

    if core.exists() and not args.overwrite:
        log(f"ERROR core already exists: {core}")
        return 2

    log(f"capture-start vm={args.vm} core={core}")
    started = time.time()
    detected = False
    while time.time() - started < args.detect_seconds:
        elapsed = int(time.time() - started)
        rc, _ = screenshot(args.vbox, args.vm, live)
        ok, metrics = safe_mode_desktop(live)
        log(f"poll t+{elapsed}s shot_rc={rc} safe={ok} metrics={metrics}")
        if ok:
            shutil.copyfile(live, args.base / f"{args.prefix}-detected.png")
            log(f"SAFEMODE-DESKTOP-DETECTED t+{elapsed}s")
            detected = True
            break
        time.sleep(2)

    if not detected:
        log("ERROR no Safe Mode desktop detected")
        return 3

    log(f"settling {args.settle_seconds}s before pause")
    time.sleep(args.settle_seconds)
    pre_pause = args.base / f"{args.prefix}-pre-pause.png"
    screenshot(args.vbox, args.vm, pre_pause)
    still_safe, pre_metrics = safe_mode_desktop(pre_pause)
    log(f"pre-pause-still-safe={still_safe} metrics={pre_metrics}")
    if not still_safe:
        log("ERROR screen is no longer stable Safe Mode; aborting before capture")
        return 4

    rc, out = run_vbox(args.vbox, ["controlvm", args.vm, "pause"], timeout=20)
    log(f"pause rc={rc} {out[-160:]}")
    if rc != 0:
        return 5

    if core.exists():
        core.unlink()
    capture_started = time.time()
    rc, out = run_vbox(
        args.vbox,
        ["debugvm", args.vm, "dumpvmcore", "--filename", str(core)],
        timeout=args.capture_timeout,
    )
    size = core.stat().st_size if core.exists() else 0
    log(f"core-dump rc={rc} elapsed={time.time()-capture_started:.0f}s size={size} out={out[-200:]}")

    if not args.no_resume:
        rc_resume, out_resume = run_vbox(args.vbox, ["controlvm", args.vm, "resume"], timeout=20)
        log(f"resume rc={rc_resume} {out_resume[-160:]}")
    else:
        log("resume skipped by --no-resume")

    done = rc == 0 and size > 1024 * 1024 * 1024
    log("capture-end " + ("DONE" if done else "INCOMPLETE"))
    return 0 if done else 6


if __name__ == "__main__":
    sys.exit(main())
