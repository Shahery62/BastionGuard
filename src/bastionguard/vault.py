from __future__ import annotations

import hashlib
import hmac
import os
import struct
from pathlib import Path

MAGIC = b"BGV1"
PBKDF2_ITERS = 200_000


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERS, dklen=64)
    return master[:32], master[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + struct.pack(">Q", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def seal_bytes(plaintext: bytes, passphrase: str) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = _derive_keys(passphrase, salt)
    ks = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, ks))
    header = MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + ciphertext + tag


def unseal_bytes(blob: bytes, passphrase: str) -> bytes:
    if len(blob) < 4 + 16 + 16 + 32 or blob[:4] != MAGIC:
        raise ValueError("Invalid BastionGuard vault envelope")
    header = blob[:36]
    salt = blob[4:20]
    nonce = blob[20:36]
    ciphertext = blob[36:-32]
    tag = blob[-32:]
    enc_key, mac_key = _derive_keys(passphrase, salt)
    expected = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Vault authentication failed (wrong passphrase or tampered data)")
    ks = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, ks))


def seal_file(in_path: str | Path, out_path: str | Path, passphrase: str) -> int:
    data = Path(in_path).read_bytes()
    sealed = seal_bytes(data, passphrase)
    Path(out_path).write_bytes(sealed)
    return len(sealed)


def unseal_file(in_path: str | Path, out_path: str | Path, passphrase: str) -> int:
    sealed = Path(in_path).read_bytes()
    plain = unseal_bytes(sealed, passphrase)
    Path(out_path).write_bytes(plain)
    return len(plain)
