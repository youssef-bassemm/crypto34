"""
protocol.py - Message formats shared by the client, the server and the attack scripts.

Handshake (at the start of a connection and again at every key rotation):
  1. client -> server   client_hello / rekey : client_id, random nonce, epoch
  2. server -> client   server_hello : certificate, A = g^a mod p, server nonce, signature over
                        (client_id, both nonces, A, epoch, session_id) with the server's RSA key
  3. client             checks the certificate against the Root CA, then the signature on A
  4. client -> server   client_key : B = g^b mod p
  5. both               key = HKDF-SHA256(g^ab mod p, salt = both nonces, info = epoch)

Records: AES-256-GCM, random 96-bit IV, AAD = session_id | epoch | sequence number | direction.
"""
from __future__ import annotations

import json
import os
import socket
import struct

from primitives.gcm import gcm_decrypt, gcm_encrypt
from primitives.kdf import hkdf
from primitives.sha256 import sha256

HOST = "127.0.0.1"
PORT = 5050
MITM_PORT = 5051

# Key rotation policy (NIS2 Task 4.2)
ROTATE_AFTER_MESSAGES = 3      # client starts a new DH handshake after this many messages ...
ROTATE_AFTER_SECONDS = 300     # ... or after this many seconds, whichever comes first
KEY_MAX_MESSAGES = 3           # server refuses to use a session key for more messages than this
KEY_MAX_SECONDS = 300          # ... or for longer than this

ALGORITHMS = [
    ("Encryption", "AES-256-GCM (96-bit IV, 128-bit tag)"),
    ("Key exchange", "Ephemeral Diffie-Hellman, 2048-bit MODP group 14"),
    ("Key derivation", "HKDF-SHA256"),
    ("Signatures", "RSA-2048 / RSA-3072 (CA), PKCS#1 v1.5, SHA-256"),
    ("Log integrity", "HMAC-SHA256 hash chain"),
    ("Key rotation", f"every {ROTATE_AFTER_MESSAGES} messages or {ROTATE_AFTER_SECONDS} s"),
]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def handshake_transcript(client_id, client_nonce, server_nonce, server_public, epoch, session_id) -> bytes:
    """Exactly what the server signs. The client's fresh nonce stops an old signature being replayed."""
    return canonical({"protocol": "LegacyBank-DHE-v3", "client_id": client_id,
                      "client_nonce": client_nonce, "server_nonce": server_nonce,
                      "A": format(server_public, "x"), "epoch": epoch, "session_id": session_id})


def derive_session_key(shared_secret: bytes, client_nonce: str, server_nonce: str, epoch: int) -> bytes:
    return hkdf(shared_secret, bytes.fromhex(client_nonce + server_nonce),
                f"legacy-bank session key, epoch {epoch}".encode(), 32)


def key_fingerprint(key: bytes) -> str:
    """Safe to print: a hash of the key, not the key itself."""
    return sha256(key).hex()[:12].upper()


def _aad(session_id, epoch, seq, direction) -> bytes:
    return f"{session_id}|{epoch}|{seq}|{direction}".encode()


def seal(key: bytes, session_id: str, epoch: int, seq: int, direction: str, payload: dict) -> dict:
    iv = os.urandom(12)                                   # new random IV for every record
    ct, tag = gcm_encrypt(key, iv, canonical(payload), _aad(session_id, epoch, seq, direction))
    return {"type": "record", "epoch": epoch, "seq": seq, "dir": direction,
            "iv": iv.hex(), "ct": ct.hex(), "tag": tag.hex()}


def open_record(key: bytes, session_id: str, record: dict) -> dict:
    """Raises primitives.gcm.AuthenticationError if anything was changed."""
    plaintext = gcm_decrypt(key, bytes.fromhex(record["iv"]), bytes.fromhex(record["ct"]),
                            bytes.fromhex(record["tag"]),
                            _aad(session_id, record["epoch"], record["seq"], record["dir"]))
    return json.loads(plaintext)


# --- framing (same idea as Milestone 2): [4-byte length][JSON] ---------------
def send_json(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def recv_json(sock: socket.socket) -> dict:
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    return json.loads(_recv_exact(sock, length))


def listening_socket(host: str, port: int) -> socket.socket:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen()
    srv.settimeout(1.0)
    return srv


def short(hex_text: str, n: int = 16) -> str:
    hex_text = hex_text.upper()
    return hex_text if len(hex_text) <= n else hex_text[:n] + "..."
