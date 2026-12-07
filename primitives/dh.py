"""
dh.py - Ephemeral Diffie-Hellman over the 2048-bit MODP group 14 (RFC 3526), from scratch.

Exactly the maths from Appendix A (A = g^a mod p, s = B^a mod p), with a 2048-bit prime
instead of p = 23. Python's built-in pow(base, exponent, modulus) does the modular exponentiation.
"""
import secrets

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
G = 2
Q = (P - 1) // 2           # P is a safe prime, so Q is prime too
BYTES = 256                # 2048 bits


def new_private_key() -> int:
    """A fresh random exponent for every handshake. It is never written to disk."""
    return secrets.randbelow(Q - 2) + 2


def public_key(private_key: int) -> int:
    return pow(G, private_key, P)


def shared_secret(private_key: int, peer_public: int) -> bytes:
    if not 1 < peer_public < P - 1:
        raise ValueError("invalid DH public value (0, 1 or p-1)")
    if pow(peer_public, Q, P) != 1:
        raise ValueError("DH public value is not in the prime-order subgroup")
    return pow(peer_public, private_key, P).to_bytes(BYTES, "big")
