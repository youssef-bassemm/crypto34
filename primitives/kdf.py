"""
kdf.py - HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869), from scratch.
"""
from primitives.sha256 import sha256

BLOCK = 64


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    if len(key) > BLOCK:
        key = sha256(key)
    key = key.ljust(BLOCK, b"\x00")
    inner = bytes(k ^ 0x36 for k in key)
    outer = bytes(k ^ 0x5C for k in key)
    return sha256(outer + sha256(inner + message))


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """Extract: PRK = HMAC(salt, IKM). Expand: T(i) = HMAC(PRK, T(i-1) | info | i)."""
    prk = hmac_sha256(salt or b"\x00" * 32, ikm)
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        okm += block
        counter += 1
    return okm[:length]


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare every byte, so the time taken does not reveal where the first difference is."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0
