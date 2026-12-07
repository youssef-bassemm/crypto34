"""
sha256.py - SHA-256 (FIPS 180-4) written from scratch.

The round constants are not typed in by hand: they are calculated exactly as the standard defines
them (fractional parts of the square / cube roots of the first primes), using integer maths only.
"""

MASK = 0xFFFFFFFF


def _first_primes(count):
    primes, n = [], 2
    while len(primes) < count:
        if all(n % p for p in primes):
            primes.append(n)
        n += 1
    return primes


def _int_root(x, k):
    """Largest integer r with r**k <= x (exact, no floating point)."""
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


# Initial hash values: first 32 bits of the fractional parts of sqrt(first 8 primes)
H0 = [_int_root(p << 64, 2) & MASK for p in _first_primes(8)]
# Round constants: first 32 bits of the fractional parts of cbrt(first 64 primes)
K = [_int_root(p << 96, 3) & MASK for p in _first_primes(64)]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def sha256(data: bytes) -> bytes:
    # 1. Padding: append 1 bit, zeros, then the original length in bits (64-bit big-endian)
    msg = bytearray(data)
    bit_length = len(data) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += bit_length.to_bytes(8, "big")

    h = list(H0)
    # 2. Process each 512-bit block
    for start in range(0, len(msg), 64):
        w = [int.from_bytes(msg[start + 4 * j:start + 4 * j + 4], "big") for j in range(16)]
        for j in range(16, 64):                       # message schedule
            s0 = _rotr(w[j - 15], 7) ^ _rotr(w[j - 15], 18) ^ (w[j - 15] >> 3)
            s1 = _rotr(w[j - 2], 17) ^ _rotr(w[j - 2], 19) ^ (w[j - 2] >> 10)
            w.append((w[j - 16] + s0 + w[j - 7] + s1) & MASK)

        a, b, c, d, e, f, g, hh = h
        for j in range(64):                           # 64 compression rounds
            s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch = (e & f) ^ (~e & g)
            t1 = (hh + s1 + ch + K[j] + w[j]) & MASK
            s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & MASK
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASK, c, b, a, (t1 + t2) & MASK
        h = [(x + y) & MASK for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

    return b"".join(x.to_bytes(4, "big") for x in h)
