"""
server.py - Legacy Bank mainframe (Server), Milestones 3 and 4.

Start-up: runs every cryptographic self-test and refuses to start if one fails.
Per connection: signed ephemeral DH handshake (repeated at every key rotation), then for every
encrypted record, in this order:
  1. key lifetime   - the session key must not be older than its message / time limit
  2. GCM tag        - the record was not modified in transit
  3. sequence       - no replayed or reordered records
  4. signature      - the transaction was signed by a client in the truststore
  5. duplicate id   - the same transaction cannot be processed twice
then it is written to the tamper-evident log and acknowledged.

Usage:  python server.py [--host 0.0.0.0] [--port 5050]
"""
from __future__ import annotations

import argparse
import secrets
import socket
import sys
import time

import integrity_log
from pki import (ROOT_CERT, SERVER_CERT, SERVER_KEY, SERVER_NAME, TRUSTSTORE, CertificateError,
                 canonical, load_json, load_private_key, verify_certificate)
from primitives import dh, rsa, selftest
from primitives.gcm import AuthenticationError
from protocol import (ALGORITHMS, HOST, KEY_MAX_MESSAGES, KEY_MAX_SECONDS, PORT, derive_session_key,
                      handshake_transcript, key_fingerprint, listening_socket, open_record,
                      recv_json, seal, send_json, short)

TAG = "[SERVER]"


class Session:
    def __init__(self, client_id: str):
        self.client_id = client_id
        self.session_id = secrets.token_hex(8)
        self.epoch = 0
        self.key = b""
        self.key_created = 0.0
        self.messages_on_key = 0
        self.last_seq = 0
        self.seen_txn_ids = set()


class Mainframe:
    def __init__(self):
        self.rsa_key = load_private_key(SERVER_KEY)
        self.cert = load_json(SERVER_CERT)
        self.root = load_json(ROOT_CERT)

    def client_public_key(self, client_id: str) -> dict:
        """Look the client up in the local truststore and check the CA issued its certificate."""
        path = TRUSTSTORE / f"{client_id}.json"
        if not path.exists():
            raise CertificateError(f"'{client_id}' is not in the truststore")
        return verify_certificate(load_json(path), self.root, client_id, "client")

    # ------------------------------------------------------------------ handshake
    def handshake(self, conn, hello: dict, session: Session | None) -> Session:
        if session is None:
            session = Session(hello["client_id"])
        epoch = hello["epoch"]
        a = dh.new_private_key()                          # ephemeral secret exponent
        A = dh.public_key(a)
        server_nonce = secrets.token_hex(16)
        transcript = handshake_transcript(session.client_id, hello["nonce"], server_nonce, A,
                                          epoch, session.session_id)
        signature = rsa.sign(self.rsa_key, transcript)
        send_json(conn, {"type": "server_hello", "cert": self.cert, "A": format(A, "x"),
                         "nonce": server_nonce, "epoch": epoch, "session_id": session.session_id,
                         "sig": signature.hex()})
        print(f"{TAG} Signed DH handshake, epoch {epoch}: A = g^a mod p = {short(format(A, 'x'))}")
        print(f"{TAG}    RSA signature on A: {short(signature.hex())}")

        reply = recv_json(conn)
        shared = dh.shared_secret(a, int(reply["B"], 16))
        session.key = derive_session_key(shared, hello["nonce"], server_nonce, epoch)
        del a, shared                                     # ephemeral values discarded
        session.epoch = epoch
        session.key_created = time.time()
        session.messages_on_key = 0
        session.last_seq = 0
        print(f"{TAG}    New session key, epoch {epoch}, fingerprint {key_fingerprint(session.key)} "
              f"(a and g^ab discarded)")
        return session

    # ------------------------------------------------------------------ records
    def reject(self, conn, reason: str) -> None:
        print(f"{TAG}    !! REJECTED: {reason}")
        send_json(conn, {"type": "error", "reason": reason})

    def process_record(self, conn, s: Session, rec: dict) -> None:
        print(f"\n{TAG} Record epoch {rec['epoch']} seq {rec['seq']}: ciphertext {short(rec['ct'])}")
        age = time.time() - s.key_created
        if s.messages_on_key >= KEY_MAX_MESSAGES or age > KEY_MAX_SECONDS:
            return self.reject(conn, f"session key {key_fingerprint(s.key)} has expired "
                                     f"(already used for {s.messages_on_key} messages, limit "
                                     f"{KEY_MAX_MESSAGES}) - client must rotate keys")
        if rec["epoch"] != s.epoch:
            return self.reject(conn, f"record uses old key epoch {rec['epoch']}")
        try:
            payload = open_record(s.key, s.session_id, rec)
        except AuthenticationError:
            return self.reject(conn, "AES-256-GCM tag check FAILED - record was modified in transit")
        s.messages_on_key += 1
        print(f"{TAG}    [OK] GCM tag valid")
        if rec["seq"] != s.last_seq + 1:
            return self.reject(conn, f"sequence {rec['seq']} out of order (expected {s.last_seq + 1}) - replay?")
        s.last_seq = rec["seq"]

        txn, signature = payload["transaction"], payload["signature"]
        try:
            client_pub = self.client_public_key(txn["client_id"])
        except CertificateError as exc:
            return self.reject(conn, f"signatory not trusted: {exc}")
        if not rsa.verify(client_pub, canonical(txn), bytes.fromhex(signature)):
            return self.reject(conn, f"transaction signature INVALID - not signed by '{txn['client_id']}'")
        print(f"{TAG}    [OK] RSA signature valid - signed by '{txn['client_id']}' (truststore)")
        if txn["txn_id"] in s.seen_txn_ids:
            return self.reject(conn, f"duplicate transaction id {txn['txn_id']} (replay)")
        s.seen_txn_ids.add(txn["txn_id"])

        entry = integrity_log.append(txn["client_id"], txn, signature)
        print(f"{TAG}    PROCESSED {txn['amount']:.2f} {txn['currency']} {txn['from']} -> {txn['to']} "
              f"(id {txn['txn_id']}), log entry #{entry['index']}")
        reply = {"status": "accepted", "txn_id": txn["txn_id"], "log_index": entry["index"]}
        send_json(conn, seal(s.key, s.session_id, s.epoch, rec["seq"], "s2c", reply))

    # ------------------------------------------------------------------ connection
    def serve(self, conn) -> None:
        session = None
        while True:
            msg = recv_json(conn)
            kind = msg["type"]
            if kind in ("client_hello", "rekey"):
                if kind == "rekey":
                    print(f"\n{TAG} KEY ROTATION requested by client (old key "
                          f"{key_fingerprint(session.key)}, used for {session.messages_on_key} messages)")
                session = self.handshake(conn, msg, session)
            elif kind == "record" and session:
                self.process_record(conn, session, msg)
            elif kind == "bye":
                print(f"{TAG} Session closed by client.")
                return


def main():
    parser = argparse.ArgumentParser(description="Legacy Bank Milestone 3/4 server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()

    print(f"{TAG} Running cryptographic self-tests ...")
    if not selftest.run_all(TAG):
        print(f"{TAG} SELF-TEST FAILED - refusing to start.")
        sys.exit(1)
    print(f"{TAG} All self-tests passed.")
    server = Mainframe()
    for name, value in ALGORITHMS:
        print(f"{TAG}   {name:<15}: {value}")

    with listening_socket(args.host, args.port) as srv:
        print(f"{TAG} '{SERVER_NAME}' listening on {args.host}:{args.port}. Ctrl+C to stop.\n")
        try:
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    conn.settimeout(60)
                    print(f"{TAG} Connection from {addr[0]}:{addr[1]}")
                    try:
                        server.serve(conn)
                    except (ConnectionError, socket.timeout, ValueError, KeyError) as exc:
                        print(f"{TAG} !! Session ended: {exc}")
                    print("-" * 80)
        except KeyboardInterrupt:
            print(f"\n{TAG} Shutting down.")


if __name__ == "__main__":
    main()
