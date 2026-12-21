#!/usr/bin/env python3
"""Build a lab-copy of Pulsar pinned to a laboratory-controlled C2 certificate.

For use only inside the isolated analysis VM. The patch preserves the malware logic but
replaces the encrypted certificate and certificate-signature configuration blobs with
equivalent blobs for a keypair controlled by the lab.
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
from pathlib import Path

from Crypto.Cipher import AES
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

MASTER_KEY = "73DFD4EE13E7B50468F7BC26F31DD5F1B55A8173"
SALT = bytes([
    90, 35, 248, 57, 70, 64, 203, 158, 64, 101,
    132, 70, 160, 76, 11, 186, 232, 45, 201, 61,
    4, 112, 225, 178, 164, 6, 169, 15, 210, 82,
    3, 130,
])
CERT_RE = re.compile(r'public static string dK66hVSsAnW2Llzh9HjHd0 = "([^"]+)";')
SIG_RE = re.compile(r'public static string L6kE5zXkE8 = "([^"]+)";')


def key_material():
    keymat = hashlib.pbkdf2_hmac("sha1", MASTER_KEY.encode(), SALT, 50000, 96)
    return keymat[:32], keymat[32:]


def encrypt_config_string(plaintext: bytes) -> str:
    key, auth = key_material()
    iv = os.urandom(16)
    padlen = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([padlen]) * padlen
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(padded)
    mac = hmac.new(auth, iv + ct, hashlib.sha256).digest()
    return base64.b64encode(mac + iv + ct).decode()


def decrypt_config_string(ciphertext_b64: str) -> bytes:
    key, auth = key_material()
    data = base64.b64decode(ciphertext_b64)
    mac, iv, ct = data[:32], data[32:48], data[48:]
    if hmac.new(auth, iv + ct, hashlib.sha256).digest() != mac:
        raise ValueError("invalid MAC")
    padded = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    return padded[:-padded[-1]]


def generate_lab_cert(cn_prefix="labc2"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    best = None
    now = datetime.datetime.now(datetime.timezone.utc)
    for pad in range(80):
        cn = cn_prefix + ("x" * pad)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(0x4C4142 + pad)
            .not_valid_before(now - datetime.timedelta(days=2))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        b64len = len(base64.b64encode(der))
        best = (b64len, pad, cert, der)
        if 1744 <= b64len <= 1759:
            break
    b64len, pad, cert, der = best
    if not 1744 <= b64len <= 1759:
        raise RuntimeError(f"no suitable DER/base64 length: {b64len}")
    return key, cert, der, b64len, pad


def pem_bytes(key, cert):
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    return key_pem, cert_pem


def replace_user_string(src: bytes, original_cipher: str, new_cipher: str, label: str):
    if len(new_cipher) != len(original_cipher):
        raise RuntimeError(
            f"cipher length mismatch in {label}: new={len(new_cipher)} original={len(original_cipher)}"
        )
    old_u16 = original_cipher.encode("utf-16-le")
    new_u16 = new_cipher.encode("utf-16-le")
    positions = []
    start = 0
    while True:
        pos = src.find(old_u16, start)
        if pos < 0:
            break
        positions.append(pos)
        start = pos + 1
    if len(positions) != 1:
        raise RuntimeError(f"unexpected user-string occurrences in {label}: {positions}")
    return src[:positions[0]] + new_u16 + src[positions[0] + len(old_u16):], positions[0]


def build_patched_pulsar(src: bytes):
    decomp = Path("derived/dotnet/decomp/appy.decompiled.cs").read_text(errors="replace")
    original_cert_cipher = CERT_RE.search(decomp).group(1)
    original_sig_cipher = SIG_RE.search(decomp).group(1)
    original_cert_plain = decrypt_config_string(original_cert_cipher)
    original_sig_plain = decrypt_config_string(original_sig_cipher)

    key, cert, der, der_b64len, cn_pad = generate_lab_cert()
    cert_b64 = base64.b64encode(der).decode()
    # Convert.FromBase64String ignores whitespace in .NET. Padding with spaces lets us
    # preserve the exact ciphertext/string length while keeping the certificate parseable.
    target_cert_plain_len = 1759
    padded_cert_plain = (cert_b64 + " " * (target_cert_plain_len - len(cert_b64))).encode()
    new_cert_cipher = encrypt_config_string(padded_cert_plain)
    if base64.b64decode(decrypt_config_string(new_cert_cipher).decode().strip()) != der:
        raise RuntimeError("certificate round-trip failed")

    # The client verifies an RSA/SHA256 signature over SHA256(masterKey). Since the lab
    # controls this keypair, generate the equivalent valid signature for the lab cert.
    # VerifyHash recibe SHA256(masterKey); por tanto la firma RSA/SHA256 debe ser
    # la firma del mensaje masterKey, no del hash ya calculado (evita doble hash).
    signature = key.sign(MASTER_KEY.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.b64encode(signature).decode()
    if len(sig_b64) != len(original_sig_plain):
        raise RuntimeError(f"signature length mismatch new={len(sig_b64)} original={len(original_sig_plain)}")
    new_sig_cipher = encrypt_config_string(sig_b64.encode())
    if decrypt_config_string(new_sig_cipher).decode() != sig_b64:
        raise RuntimeError("signature round-trip failed")

    patched, cert_pos = replace_user_string(src, original_cert_cipher, new_cert_cipher, "certificate")
    patched, sig_pos = replace_user_string(patched, original_sig_cipher, new_sig_cipher, "signature")
    if len(patched) != len(src):
        raise RuntimeError("patch changed binary size")

    key_pem, cert_pem = pem_bytes(key, cert)
    meta = {
        "input_sha256": hashlib.sha256(src).hexdigest(),
        "output_sha256": hashlib.sha256(patched).hexdigest(),
        "cert_patch_offset_user_string_bytes": cert_pos,
        "sig_patch_offset_user_string_bytes": sig_pos,
        "original_cert_cipher_b64_len": len(original_cert_cipher),
        "new_cert_cipher_b64_len": len(new_cert_cipher),
        "original_sig_cipher_b64_len": len(original_sig_cipher),
        "new_sig_cipher_b64_len": len(new_sig_cipher),
        "original_cert_plaintext_len": len(original_cert_plain),
        "new_cert_plaintext_len": target_cert_plain_len,
        "original_sig_plaintext_len": len(original_sig_plain),
        "new_sig_plaintext_len": len(sig_b64),
        "cert_der_len": len(der),
        "cert_der_base64_len": der_b64len,
        "cert_cn_padding": cn_pad,
        "cert_sha256": hashlib.sha256(der).hexdigest(),
        "signature_sha256": hashlib.sha256(signature).hexdigest(),
    }
    return patched, key_pem, cert_pem, meta


def patch_pulsar(input_path: Path, outdir: Path):
    patched, key_pem, cert_pem, meta = build_patched_pulsar(input_path.read_bytes())
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "pulsar_appy_labcert.exe").write_bytes(patched)
    (outdir / "pulsar_labc2.key").write_bytes(key_pem)
    (outdir / "pulsar_labc2.crt").write_bytes(cert_pem)
    (outdir / "pulsar_labcert_patch.json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    patch_pulsar(Path("derived/lab/fakenet-custom/pulsar_appy.exe"), Path("derived/lab/pulsar-c2"))

