"""
rsa.py - RSA key generation and signatures (PKCS#1 v1.5 with SHA-256), written from scratch.

  Key generation: two random primes p, q (Miller-Rabin), n = p*q, e = 65537, d = e^-1 mod phi(n)
  Sign:   s = EM^d mod n     where EM = 00 01 FF..FF 00 || DigestInfo(SHA-256) || SHA-256(m)
  Verify: s^e mod n must equal EM rebuilt from the received message
"""
import secrets

from primitives.kdf import constant_time_equal
from primitives.sha256 import sha256

E = 65537
# ASN.1 DigestInfo header that says "the following 32 bytes are a SHA-256 hash" (RFC 8017)
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _small_primes(limit=2000):
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [i for i, ok in enumerate(sieve) if ok]


SMALL_PRIMES = _small_primes()


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin test: the chance a composite passes 40 rounds is below 4^-40."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if (candidate - 1) % E != 0 and is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048) -> dict:
    while True:
        p, q = generate_prime(bits // 2), generate_prime(bits // 2)
        n = p * q
        if p != q and n.bit_length() == bits:
            break
    phi = (p - 1) * (q - 1)
    d = pow(E, -1, phi)                       # modular inverse of e
    return {"n": n, "e": E, "d": d, "p": p, "q": q}


def public_part(key: dict) -> dict:
    return {"n": key["n"], "e": key["e"]}


def key_bits(key: dict) -> int:
    return key["n"].bit_length()


def _encode(message: bytes, k: int) -> bytes:
    """EMSA-PKCS1-v1_5 encoding of SHA-256(message) into k bytes."""
    t = SHA256_DIGEST_INFO + sha256(message)
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def sign(private_key: dict, message: bytes) -> bytes:
    n, d, p, q = private_key["n"], private_key["d"], private_key["p"], private_key["q"]
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_encode(message, k), "big")
    # Chinese Remainder Theorem: same result as pow(m, d, n), about 4x faster
    dp, dq, q_inv = d % (p - 1), d % (q - 1), pow(q, -1, p)
    m1, m2 = pow(m, dp, p), pow(m, dq, q)
    s = m2 + q * ((q_inv * (m1 - m2)) % p)
    return s.to_bytes(k, "big")


def verify(public_key: dict, message: bytes, signature: bytes) -> bool:
    n, e = public_key["n"], public_key["e"]
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != k or s >= n:
        return False
    recovered = pow(s, e, n).to_bytes(k, "big")       # s^e mod n
    return constant_time_equal(recovered, _encode(message, k))


def to_json(key: dict) -> dict:
    return {name: format(value, "x") for name, value in key.items()}


def from_json(data: dict) -> dict:
    return {name: int(value, 16) for name, value in data.items()}
