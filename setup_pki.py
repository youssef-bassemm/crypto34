"""
setup_pki.py - One-time setup: creates Legacy Bank's PKI and the transaction-log key.

  pki/ca/root_cert.json          Root CA certificate (RSA-3072), pre-installed in the app as the trust anchor
  pki/ca/root_key.json           Root CA private key (would be kept offline in production)
  pki/server/                    Mainframe key + certificate (RSA-2048) and its client truststore
  pki/client/                    Mobile app key + certificate (RSA-2048)
  pki/attacker/                  Rogue key and a fake CA-issued certificate, for the attack demos
  logs/log_key.hex               Secret key for the tamper-evident transaction log (HMAC-SHA256)

Usage:  python setup_pki.py
"""
import secrets
import shutil
import time

from pki import (CLIENT_CERT, CLIENT_ID, CLIENT_KEY, FAKE_SERVER_CERT, FAKE_SERVER_KEY, PKI_DIR,
                 ROGUE_KEY, ROOT_CERT, SERVER_CERT, SERVER_KEY, SERVER_NAME, TRUSTSTORE,
                 issue_certificate, save_json)
from primitives import rsa
from integrity_log import KEY_FILE, LOG_DIR

ROOT_NAME = "Legacy Bank Root CA"


def keypair(label, bits):
    start = time.time()
    print(f"[PKI] Generating RSA-{bits} key for {label} ...", end=" ", flush=True)
    key = rsa.generate_keypair(bits)
    print(f"done ({time.time() - start:.1f} s)")
    return key


def main():
    if PKI_DIR.exists():
        shutil.rmtree(PKI_DIR)

    root_key = keypair(ROOT_NAME, 3072)
    root_cert = issue_certificate(ROOT_NAME, "ca", root_key, ROOT_NAME, root_key, 3650)  # self-signed
    save_json(PKI_DIR / "ca" / "root_key.json", rsa.to_json(root_key))
    save_json(ROOT_CERT, root_cert)

    server_key = keypair(SERVER_NAME, 2048)
    save_json(SERVER_KEY, rsa.to_json(server_key))
    save_json(SERVER_CERT, issue_certificate(SERVER_NAME, "server", server_key, ROOT_NAME, root_key, 365))

    client_key = keypair(CLIENT_ID, 2048)
    client_cert = issue_certificate(CLIENT_ID, "client", client_key, ROOT_NAME, root_key, 365)
    save_json(CLIENT_KEY, rsa.to_json(client_key))
    save_json(CLIENT_CERT, client_cert)
    save_json(TRUSTSTORE / f"{CLIENT_ID}.json", client_cert)
    print(f"[PKI] Added '{CLIENT_ID}' to the server truststore")

    # Attacker material: a key that is in no truststore, and a server certificate from a FAKE CA
    save_json(ROGUE_KEY, rsa.to_json(keypair("attacker (rogue signer)", 2048)))
    fake_ca = keypair("attacker's fake CA", 2048)
    fake_server = keypair("attacker's fake server", 2048)
    save_json(FAKE_SERVER_KEY, rsa.to_json(fake_server))
    save_json(FAKE_SERVER_CERT, issue_certificate(SERVER_NAME, "server", fake_server, ROOT_NAME, fake_ca, 365))

    LOG_DIR.mkdir(exist_ok=True)
    if not KEY_FILE.exists():
        KEY_FILE.write_text(secrets.token_hex(32))
        print("[PKI] Created the transaction-log HMAC key (logs/log_key.hex)")
    print(f"[PKI] Done. Root CA: '{ROOT_NAME}' (RSA-3072)")


if __name__ == "__main__":
    main()
