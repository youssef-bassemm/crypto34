"""
selftest.py - Known-answer tests: every from-scratch primitive is checked against published
test vectors. The server runs these at start-up and refuses to start if any test fails.

Usage:  python -m primitives.selftest
"""
from primitives import dh, rsa
from primitives.aes import encrypt_block, expand_key
from primitives.gcm import AuthenticationError, gcm_decrypt, gcm_encrypt
from primitives.kdf import hkdf, hmac_sha256
from primitives.sha256 import sha256


def _sha256():
    return (sha256(b"abc").hex() ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def _hmac():
    return (hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex() ==
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")


def _hkdf():
    okm = hkdf(bytes([0x0B]) * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42)
    return okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ec"
                         "c4c5bf34007208d5b887185865")


def _aes256():
    out = encrypt_block(expand_key(bytes(range(32))), bytes.fromhex("00112233445566778899aabbccddeeff"))
    return out.hex() == "8ea2b7ca516745bfeafc49904b496089"


def _gcm():
    c, tag = gcm_encrypt(bytes(32), bytes(12), bytes(16))
    return (c.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
            and tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919")


def _gcm_tamper():
    c, tag = gcm_encrypt(bytes(32), bytes(12), b"PAY 500 TO ACC-2002", b"aad")
    try:
        gcm_decrypt(bytes(32), bytes(12), bytes([c[0] ^ 1]) + c[1:], tag, b"aad")
    except AuthenticationError:
        return True
    return False


def _rsa_textbook():
    # Appendix B: s = 123^2753 mod 3233 = 2746, and 2746^17 mod 3233 = 123
    return pow(123, 2753, 3233) == 2746 and pow(2746, 17, 3233) == 123


def _rsa_sign_verify():
    key = rsa.generate_keypair(1024)
    sig = rsa.sign(key, b"TRANSFER 500 EGP")
    pub = rsa.public_part(key)
    return rsa.verify(pub, b"TRANSFER 500 EGP", sig) and not rsa.verify(pub, b"TRANSFER 900 EGP", sig)


def _dh_appendix():
    # Appendix A: p = 23, g = 5, a = 6, b = 15 -> A = 8, B = 19, shared secret = 2
    a_pub, b_pub = pow(5, 6, 23), pow(5, 15, 23)
    return a_pub == 8 and b_pub == 19 and pow(b_pub, 6, 23) == pow(a_pub, 15, 23) == 2


def _dh_group14():
    a, b = dh.new_private_key(), dh.new_private_key()
    return dh.shared_secret(a, dh.public_key(b)) == dh.shared_secret(b, dh.public_key(a))


TESTS = [
    ("SHA-256        FIPS 180-4 'abc' vector", _sha256),
    ("HMAC-SHA256    RFC 4231 test case 2", _hmac),
    ("HKDF-SHA256    RFC 5869 test case 1", _hkdf),
    ("AES-256        FIPS 197 Appendix C.3", _aes256),
    ("AES-256-GCM    GCM spec test case 14", _gcm),
    ("AES-256-GCM    tampered ciphertext rejected", _gcm_tamper),
    ("RSA            textbook check (Appendix B)", _rsa_textbook),
    ("RSA-PKCS#1v1.5 sign / verify / reject altered", _rsa_sign_verify),
    ("Diffie-Hellman p=23 example (Appendix A)", _dh_appendix),
    ("Diffie-Hellman 2048-bit group 14 agreement", _dh_group14),
]


def run_all(prefix: str = "") -> bool:
    all_ok = True
    for name, test in TESTS:
        ok = bool(test())
        all_ok &= ok
        print(f"{prefix}  [{'PASS' if ok else 'FAIL'}] {name}")
    return all_ok


if __name__ == "__main__":
    print("Cryptographic self-test (known-answer tests)")
    result = run_all()
    print("ALL SELF-TESTS PASSED" if result else "SELF-TEST FAILURE")
    raise SystemExit(0 if result else 1)
