"""
aes.py - AES block cipher (FIPS 197) written from scratch. Supports 128 and 256-bit keys.

Only the forward (encrypt) direction is needed, because GCM uses AES in counter mode for both
encryption and decryption. The S-box is calculated, not typed in: multiplicative inverse in
GF(2^8) followed by the AES affine transformation.
"""


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def gf_mul(a, b):
    """Multiply two bytes in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _gf_inverse(a):
    if a == 0:
        return 0
    result, base, exp = 1, a, 254           # a^254 = a^-1 in GF(2^8)
    while exp:
        if exp & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        exp >>= 1
    return result


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    box = []
    for i in range(256):
        b = _gf_inverse(i)
        box.append(b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63)
    return box


SBOX = _build_sbox()
MUL2 = [gf_mul(i, 2) for i in range(256)]
MUL3 = [gf_mul(i, 3) for i in range(256)]


def expand_key(key: bytes):
    """Key schedule: returns a list of round keys (16 bytes each)."""
    nk = len(key) // 4
    if nk not in (4, 8):
        raise ValueError("AES key must be 16 or 32 bytes")
    rounds = nk + 6                                   # 10 for AES-128, 14 for AES-256
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                # RotWord
            temp = [SBOX[x] for x in temp]            # SubWord
            temp[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[x] for x in temp]
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    return [bytes(sum(words[4 * r:4 * r + 4], [])) for r in range(rounds + 1)]


def encrypt_block(round_keys, block: bytes) -> bytes:
    """Encrypt one 16-byte block. State is column-major: s[row + 4*col]."""
    s = [b ^ k for b, k in zip(block, round_keys[0])]                 # AddRoundKey
    rounds = len(round_keys) - 1
    for rnd in range(1, rounds + 1):
        s = [SBOX[x] for x in s]                                      # SubBytes
        s = [s[(r + 4 * ((c + r) % 4))] for c in range(4) for r in range(4)]   # ShiftRows
        if rnd != rounds:                                             # MixColumns (not in last round)
            mixed = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                mixed += [MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3,
                          a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3,
                          a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3],
                          MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[rnd])]               # AddRoundKey
    return bytes(s)
