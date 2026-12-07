"""
client.py - Legacy Bank mobile app (Client), Milestones 3 and 4.

  * Verifies the server's certificate against the pre-installed Root CA, then the RSA signature on
    the server's DH value, before deriving any key. Aborts if either check fails.
  * Signs every transaction with its own RSA private key, then encrypts it with AES-256-GCM.
  * Rotates the session key (a new signed DH handshake) every 3 messages or 300 seconds.

Usage:
  python client.py                         one transaction
  python client.py --count 7               long session: key rotated after messages 3 and 6
  python client.py --count 5 --no-rotate   client never rotates: server refuses message 4
  python client.py --tamper                flips one ciphertext bit: GCM tag rejects it
  python client.py --port 5051             through the attacker's proxy (attacks/mitm_proxy.py)
  python client.py --port 5051 --insecure-skip-verify    DEMO ONLY: unauthenticated DH
"""
from __future__ import annotations

import argparse
import secrets
import socket
import time

from pki import (CLIENT_ID, CLIENT_KEY, ROOT_CERT, SERVER_NAME, CertificateError, canonical,
                 load_json, load_private_key, verify_certificate)
from primitives import dh, rsa
from protocol import (ALGORITHMS, HOST, PORT, ROTATE_AFTER_MESSAGES, ROTATE_AFTER_SECONDS,
                      derive_session_key, handshake_transcript, key_fingerprint, open_record,
                      recv_json, seal, send_json, short)

TAG = "[CLIENT]"


class HandshakeError(Exception):
    pass


class BankClient:
    def __init__(self, host=HOST, port=PORT, verify=True, rotate=True):
        self.sock = socket.create_connection((host, port), timeout=60)
        self.verify = verify
        self.rotate = rotate
        self.signing_key = load_private_key(CLIENT_KEY)
        self.root = load_json(ROOT_CERT)                  # pre-trusted trust anchor
        self.epoch = 0
        self.session_id = None
        self.key = b""
        self.key_created = 0.0
        self.seq = 0

    # ------------------------------------------------------------------ handshake
    def handshake(self) -> None:
        epoch = self.epoch + 1
        nonce = secrets.token_hex(16)
        kind = "client_hello" if epoch == 1 else "rekey"
        send_json(self.sock, {"type": kind, "client_id": CLIENT_ID, "nonce": nonce, "epoch": epoch})
        sh = recv_json(self.sock)
        A = int(sh["A"], 16)
        print(f"{TAG} Handshake epoch {epoch}: received A = {short(sh['A'])}")

        if not self.verify:
            print(f"{TAG}    !! WARNING: --insecure-skip-verify: certificate and signature NOT checked")
        else:
            try:
                server_pub = verify_certificate(sh["cert"], self.root, SERVER_NAME, "server")
            except CertificateError as exc:
                raise HandshakeError(f"server certificate REJECTED: {exc}")
            print(f"{TAG}    [OK] Certificate '{SERVER_NAME}' issued by trusted '{self.root['subject']}'")
            transcript = handshake_transcript(CLIENT_ID, nonce, sh["nonce"], A, epoch, sh["session_id"])
            if not rsa.verify(server_pub, transcript, bytes.fromhex(sh["sig"])):
                raise HandshakeError("server's RSA signature on its DH value is INVALID - possible MITM")
            print(f"{TAG}    [OK] Server's RSA signature on A is valid")

        b = dh.new_private_key()
        B = dh.public_key(b)
        send_json(self.sock, {"type": "client_key", "B": format(B, "x")})
        shared = dh.shared_secret(b, A)
        self.key = derive_session_key(shared, nonce, sh["nonce"], epoch)
        del b, shared                                        # ephemeral values discarded
        self.session_id = sh["session_id"]
        self.epoch = epoch
        self.key_created = time.time()
        self.seq = 0
        print(f"{TAG}    Sent B = {short(format(B, 'x'))}; session key fingerprint {key_fingerprint(self.key)}")

    def rotation_due(self) -> bool:
        return self.rotate and (self.seq >= ROTATE_AFTER_MESSAGES or
                                time.time() - self.key_created > ROTATE_AFTER_SECONDS)

    # ------------------------------------------------------------------ transactions
    def send_transaction(self, txn: dict, signing_key=None, alter_after_sign=False, tamper=False):
        if self.rotation_due():
            print(f"\n{TAG} KEY ROTATION: key {key_fingerprint(self.key)} used for {self.seq} messages "
                  f"-> new signed DH handshake")
            self.handshake()
        signature = rsa.sign(signing_key or self.signing_key, canonical(txn))
        if alter_after_sign:
            txn = dict(txn, amount=txn["amount"] * 100)
            print(f"{TAG}    (demo) Amount changed to {txn['amount']:.2f} AFTER signing")
        self.seq += 1
        record = seal(self.key, self.session_id, self.epoch, self.seq, "c2s",
                      {"transaction": txn, "signature": signature.hex()})
        print(f"\n{TAG} Transaction {txn['txn_id']}: {txn['amount']:.2f} {txn['currency']} -> {txn['to']} "
              f"(epoch {self.epoch}, seq {self.seq})")
        print(f"{TAG}    RSA signature {short(signature.hex())}; GCM ciphertext {short(record['ct'])}")
        if tamper:
            flipped = format(int(record["ct"][0], 16) ^ 1, "x")
            record["ct"] = flipped + record["ct"][1:]
            print(f"{TAG}    (demo) Flipped one bit of the ciphertext in transit")
        send_json(self.sock, record)
        reply = recv_json(self.sock)
        if reply["type"] == "error":
            print(f"{TAG}    SERVER REJECTED: {reply['reason']}")
            return False
        ack = open_record(self.key, self.session_id, reply)
        print(f"{TAG}    Server: {ack['status']} (log entry #{ack['log_index']})")
        return True

    def close(self):
        try:
            send_json(self.sock, {"type": "bye"})
        finally:
            self.sock.close()


def new_transaction(amount: float, to: str) -> dict:
    return {"txn_id": secrets.token_hex(4), "client_id": CLIENT_ID, "from": "ACC-1001", "to": to,
            "amount": round(amount, 2), "currency": "EGP", "timestamp": int(time.time())}


def main():
    parser = argparse.ArgumentParser(description="Legacy Bank Milestone 3/4 client")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--amount", type=float, default=500.0)
    parser.add_argument("--to", default="ACC-2002")
    parser.add_argument("--no-rotate", action="store_true")
    parser.add_argument("--tamper", action="store_true")
    parser.add_argument("--insecure-skip-verify", action="store_true")
    args = parser.parse_args()

    print(f"{TAG} Legacy Bank mobile app '{CLIENT_ID}'")
    for name, value in ALGORITHMS:
        print(f"{TAG}   {name:<15}: {value}")
    client = BankClient(args.host, args.port, verify=not args.insecure_skip_verify,
                        rotate=not args.no_rotate)
    try:
        client.handshake()
    except HandshakeError as exc:
        print(f"{TAG} !! ABORTED, no key created: {exc}")
        client.sock.close()
        return
    for i in range(args.count):
        client.send_transaction(new_transaction(args.amount + 100 * i, args.to), tamper=args.tamper)
    client.close()


if __name__ == "__main__":
    main()
