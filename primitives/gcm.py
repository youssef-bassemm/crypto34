"""
gcm.py - AES-GCM (NIST SP 800-38D) written from scratch.

GCM = Counter mode (confidentiality) + GHASH (integrity).
  * Counter mode: encrypt the counter blocks J0+1, J0+2, ... with AES and XOR them with the data.
    Every block gets a different counter, so identical plaintext blocks encrypt differently.
  * GHASH: polynomial evaluation in GF(2^128) over the AAD and ciphertext, keyed with H = AES_K(0^128).
    The tag is AES_K(J0) XOR GHASH. Changing any bit of the ciphertext or AAD changes the tag.
"""
from primitives.aes import encrypt_block, expand_key
from primitives.kdf import constant_time_equal

R = 0xE1 << 120                   # the GCM reduction polynomial x^128 + x^7 + x^2 + x + 1


class AuthenticationError(Exception):
    """The GCM tag did not match: the ciphertext or AAD was modified, or the key is wrong."""


def _gf128_mul(x: int, y: int) -> int:
    """Multiplication in GF(2^128) with GCM's bit ordering (bit 0 = most significant)."""
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ciphertext: bytes) -> int:
    def blocks(data):
        padded = data + b"\x00" * (-len(data) % 16)
        return [int.from_bytes(padded[i:i + 16], "big") for i in range(0, len(padded), 16)]

    y = 0
    for block in blocks(aad) + blocks(ciphertext):
        y = _gf128_mul(y ^ block, h)
    lengths = ((len(aad) * 8) << 64) | (len(ciphertext) * 8)
    return _gf128_mul(y ^ lengths, h)


def _inc32(counter: bytes) -> bytes:
    low = (int.from_bytes(counter[12:], "big") + 1) & 0xFFFFFFFF
    return counter[:12] + low.to_bytes(4, "big")


def _setup(key: bytes, iv: bytes):
    if len(iv) != 12:
        raise ValueError("this implementation uses 96-bit IVs")
    rk = expand_key(key)
    h = int.from_bytes(encrypt_block(rk, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    return rk, h, j0


def _ctr(rk, start: bytes, data: bytes) -> bytes:
    out, counter = bytearray(), start
    for i in range(0, len(data), 16):
        keystream = encrypt_block(rk, counter)
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], keystream))
        counter = _inc32(counter)
    return bytes(out)


def _tag(rk, h, j0, aad, ciphertext) -> bytes:
    s = _ghash(h, aad, ciphertext)
    return (int.from_bytes(encrypt_block(rk, j0), "big") ^ s).to_bytes(16, "big")


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    rk, h, j0 = _setup(key, iv)
    ciphertext = _ctr(rk, _inc32(j0), plaintext)
    return ciphertext, _tag(rk, h, j0, aad, ciphertext)


def gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    rk, h, j0 = _setup(key, iv)
    expected = _tag(rk, h, j0, aad, ciphertext)
    if not constant_time_equal(expected, tag):
        raise AuthenticationError("GCM tag mismatch - data was modified or the key is wrong")
    return _ctr(rk, _inc32(j0), ciphertext)          # decrypt only after the tag is verified
