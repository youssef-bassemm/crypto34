# Legacy Bank – Milestones 3 & 4

Milestone 2's client/server tunnel, upgraded after the CISO's penetration test (Milestone 3) and
extended with NIS2 evidence tools (Milestone 4). **All cryptography is written from scratch** using
only the Python standard library (`secrets` for random numbers, `pow()` for modular exponentiation).

## Fixes (Milestone 3)

| Attack | Milestone 2 flaw | Fix |
|---|---|---|
| ECB leakage | Identical blocks → identical ciphertext | AES-256-GCM (authenticated encryption) |
| Static key theft | One hardcoded key forever | Ephemeral DH (2048-bit): new key per session, rotated every 3 messages |
| MITM | Unauthenticated key exchange | Server signs its DH value (RSA); client checks the certificate against the Root CA |
| No signatory identity | Anyone can send a transaction | Client signs every transaction (RSA); server checks its truststore |

## Files

| Path | Purpose |
|---|---|
| `primitives/` | `sha256.py`, `kdf.py` (HMAC, HKDF), `aes.py`, `gcm.py`, `rsa.py`, `dh.py`, `selftest.py` |
| `pki.py`, `setup_pki.py` | Certificates, Root CA, server/client keys, truststore |
| `protocol.py` | Handshake transcript, key derivation, encrypted records, framing |
| `server.py`, `client.py` | Mainframe and mobile app |
| `integrity_log.py`, `verify_log.py` | Tamper-evident transaction log and its checker (Task 4.3) |
| `crypto_audit.py` | Banned-algorithm scan, key-size inventory, self-tests (Task 4.1) |
| `attacks/` | `mitm_proxy.py`, `forged_transaction.py`, `pattern_test.py`, `tamper_log.py` |

## Run

    python setup_pki.py            # once
    python server.py               # terminal 1
    python client.py --count 7     # terminal 2 (key rotates after messages 3 and 6)

## Attack demos (server running)

    python -m attacks.pattern_test                         # GCM: identical blocks encrypt differently
    python client.py --tamper                              # flipped bit rejected by the GCM tag
    python -m attacks.forged_transaction                   # rogue signer / altered amount rejected
    python -m attacks.mitm_proxy                           # terminal 3, then:
    python client.py --port 5051                           #   attack detected
    python client.py --port 5051 --insecure-skip-verify    #   unauthenticated DH: attack succeeds
    python -m attacks.mitm_proxy --fake-cert               # fake CA certificate: rejected

## NIS2 evidence (Milestone 4)

    python crypto_audit.py ..\crypto       # Evidence 1: control test on the old Milestone 2 code
    python crypto_audit.py                  # Evidence 2: live system compliant
    python client.py --count 7              # Evidence 3: key rotated twice in one session
    python client.py --count 5 --no-rotate  # Evidence 4: server refuses an expired key
    python verify_log.py                    # Evidence 5: log intact
    python -m attacks.tamper_log --entry 2  # then python verify_log.py -> Evidence 6

`pki/`, `logs/` and `reports/` contain keys and generated data and are excluded from Git.
