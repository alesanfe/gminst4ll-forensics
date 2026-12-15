"""Verify the encrypted appy_patched evidence container without writing plaintext to disk.

The plaintext is stream-decrypted in memory and compared with the preserved SHA-256.
Password is the standard malware-archive placeholder `infected`; it is not a secret,
only an execution/AV-scanning barrier.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENC = ROOT / "malware_samples" / "pulsar_rat" / "appy_patched.exe.enc"
EXPECTED = "eabe4c16caa0ad6e2228e10664a5add26202d5c68ce9a8ebd30481b7daded699"


def main() -> int:
    cmd = [
        "openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000",
        "-in", str(ENC), "-pass", "pass:infected",
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        print(proc.stderr.decode("utf-8", "replace"), file=sys.stderr)
        return 2
    digest = hashlib.sha256(proc.stdout).hexdigest()
    print(f"sha256(decrypted)={digest}")
    print(f"expected          ={EXPECTED}")
    if digest != EXPECTED:
        print("MISMATCH", file=sys.stderr)
        return 1
    print("OK: encrypted evidence verifies without writing plaintext")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
