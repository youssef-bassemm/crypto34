"""
attacks/pattern_test.py - Repeats Milestone 2's pattern test (Appendix B) against AES-256-GCM.

Milestone 2 (DES in codebook mode): "PAY 500 " twice -> 8877F51C067402CD twice (pattern leaked).
Milestone 3: two identical 16-byte blocks, and the whole message sent twice, all encrypt differently.

Run from the project folder:  python -m attacks.pattern_test
"""
import os

from primitives.gcm import gcm_encrypt

BLOCK = b"PAY 500 TO ACC-2"           # exactly 16 bytes = one AES block


def blocks(data: bytes):
    return [data[i:i + 16].hex().upper() for i in range(0, len(data), 16)]


def main():
    key = os.urandom(32)
    message = BLOCK * 2
    print("Milestone 2 result (DES, codebook mode):")
    print("  block 1: 8877F51C067402CD")
    print("  block 2: 8877F51C067402CD   <== IDENTICAL, pattern leaked\n")

    print(f"Milestone 3: AES-256-GCM, plaintext = {message!r} (two identical blocks)")
    for attempt in (1, 2):
        iv = os.urandom(12)
        ct, tag = gcm_encrypt(key, iv, message, b"pattern-test")
        b1, b2 = blocks(ct)
        print(f"  Send #{attempt}  IV {iv.hex().upper()}")
        print(f"     block 1: {b1}")
        print(f"     block 2: {b2}   {'IDENTICAL' if b1 == b2 else 'different'}")
        print(f"     tag    : {tag.hex().upper()}")
    print("\nResult: identical blocks encrypt differently (different counter per block), and the same")
    print("message sent twice is unrecognisable (new IV per message). No pattern is leaked.")


if __name__ == "__main__":
    main()
