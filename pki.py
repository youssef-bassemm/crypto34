"""
pki.py - A small Public Key Infrastructure built on our own RSA.

A certificate is a JSON document that binds a name and a role to an RSA public key, plus the
issuing CA's RSA signature over all of those fields:

  {"subject": ..., "role": "server" | "client" | "ca", "issuer": ..., "serial": ...,
   "not_before": ..., "not_after": ..., "public_key": {"n": ..., "e": ...}, "signature": ...}

A public key is only trusted if a key we already trust (the Root CA) has signed it.
"""
from __future__ import annotations

import json
import secrets
import time
from pathlib import Path

from primitives import rsa

BASE = Path(__file__).resolve().parent
PKI_DIR = BASE / "pki"
ROOT_CERT = PKI_DIR / "ca" / "root_cert.json"          # the pre-trusted trust anchor
SERVER_KEY = PKI_DIR / "server" / "server_key.json"
SERVER_CERT = PKI_DIR / "server" / "server_cert.json"
TRUSTSTORE = PKI_DIR / "server" / "truststore"
CLIENT_KEY = PKI_DIR / "client" / "client_key.json"
CLIENT_CERT = PKI_DIR / "client" / "client_cert.json"
ROGUE_KEY = PKI_DIR / "attacker" / "rogue_key.json"
FAKE_SERVER_KEY = PKI_DIR / "attacker" / "fake_server_key.json"
FAKE_SERVER_CERT = PKI_DIR / "attacker" / "fake_server_cert.json"

SERVER_NAME = "Legacy Bank Mainframe"
CLIENT_ID = "mobile-app-01"


class CertificateError(Exception):
    pass


def canonical(obj) -> bytes:
    """One exact byte encoding, so the signer and the verifier hash identical bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _tbs(cert: dict) -> bytes:
    """'To be signed': every field except the signature itself."""
    return canonical({k: v for k, v in cert.items() if k != "signature"})


def issue_certificate(subject: str, role: str, public_key: dict, issuer: str,
                      issuer_private_key: dict, days: int) -> dict:
    now = int(time.time())
    cert = {"subject": subject, "role": role, "issuer": issuer,
            "serial": secrets.token_hex(8), "not_before": now - 300,
            "not_after": now + days * 86400, "public_key": rsa.to_json(rsa.public_part(public_key))}
    cert["signature"] = rsa.sign(issuer_private_key, _tbs(cert)).hex()
    return cert


def verify_certificate(cert: dict, root: dict, expected_subject: str, expected_role: str) -> dict:
    """Return the certificate's public key if, and only if, every check passes."""
    if cert.get("issuer") != root["subject"]:
        raise CertificateError(f"issued by '{cert.get('issuer')}', not by the trusted '{root['subject']}'")
    root_pub = rsa.from_json(root["public_key"])
    if not rsa.verify(root_pub, _tbs(cert), bytes.fromhex(cert["signature"])):
        raise CertificateError("CA signature on the certificate is INVALID")
    now = time.time()
    if not cert["not_before"] <= now <= cert["not_after"]:
        raise CertificateError("certificate expired or not yet valid")
    if cert["subject"] != expected_subject or cert["role"] != expected_role:
        raise CertificateError(f"certificate is for '{cert['subject']}' ({cert['role']}), "
                               f"expected '{expected_subject}' ({expected_role})")
    return rsa.from_json(cert["public_key"])


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def save_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def load_private_key(path: Path) -> dict:
    return rsa.from_json(load_json(path))
