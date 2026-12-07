"""
attacks/mitm_proxy.py - "Mallory", a man-in-the-middle between the client and the server.

Listens on port 5051 and forwards to the real server on 5050. In every handshake she replaces the
server's DH value A with her own M = g^m mod p, and the client's B with M as well, so she shares
one key with the client (g^bm) and another with the server (g^am).

  default      keeps the server's real signature, which no longer matches M
  --fake-cert  shows a certificate from her own fake CA and signs M with her own key

Run from the project folder:
  python -m attacks.mitm_proxy [--fake-cert]
  python client.py --port 5051                          -> attack detected, client aborts
  python client.py --port 5051 --insecure-skip-verify   -> unauthenticated DH: attack succeeds
"""
import argparse
import json
import socket

from pki import FAKE_SERVER_CERT, FAKE_SERVER_KEY, load_json, load_private_key
from primitives import dh, rsa
from protocol import (HOST, MITM_PORT, PORT, derive_session_key, handshake_transcript,
                      key_fingerprint, listening_socket, open_record, recv_json, seal, send_json, short)

TAG = "[MALLORY]"


def intercept_handshake(client, server, hello, fake_cert):
    send_json(server, hello)
    sh = recv_json(server)
    A = int(sh["A"], 16)
    m = dh.new_private_key()
    M = dh.public_key(m)
    print(f"{TAG} Intercepted server's A = g^a = {short(sh['A'])}")
    print(f"{TAG} Sending the client my own M = g^m = {short(format(M, 'x'))} instead")
    forged = dict(sh, A=format(M, "x"))
    if fake_cert:
        forged["cert"] = load_json(FAKE_SERVER_CERT)
        transcript = handshake_transcript(hello["client_id"], hello["nonce"], sh["nonce"], M,
                                          sh["epoch"], sh["session_id"])
        forged["sig"] = rsa.sign(load_private_key(FAKE_SERVER_KEY), transcript).hex()
        print(f"{TAG} ... with a certificate from MY fake CA, and M signed with MY key")
    else:
        print(f"{TAG} ... keeping the server's signature (I can't sign: no server private key)")
    send_json(client, forged)

    try:
        ck = recv_json(client)
    except ConnectionError:
        print(f"{TAG} The client hung up after checking the PKI -> ATTACK DETECTED, NO KEY CREATED")
        return None
    B = int(ck["B"], 16)
    print(f"{TAG} Intercepted client's B = g^b = {short(ck['B'])}, sending M to the server instead")
    send_json(server, {"type": "client_key", "B": format(M, "x")})
    k_client = derive_session_key(dh.shared_secret(m, B), hello["nonce"], sh["nonce"], sh["epoch"])
    k_server = derive_session_key(dh.shared_secret(m, A), hello["nonce"], sh["nonce"], sh["epoch"])
    print(f"{TAG} Key with client g^bm: {key_fingerprint(k_client)}   key with server g^am: "
          f"{key_fingerprint(k_server)}")
    print(f"{TAG} ATTACK SUCCEEDED: both sides think they are talking to each other.\n")
    return k_client, k_server, sh["session_id"]


def relay(client, fake_cert):
    with socket.create_connection((HOST, PORT), timeout=60) as server:
        keys = None
        while True:
            msg = recv_json(client)
            if msg["type"] in ("client_hello", "rekey"):
                keys = intercept_handshake(client, server, msg, fake_cert)
                if keys is None:
                    return
            elif msg["type"] == "record":
                k_client, k_server, sid = keys
                payload = open_record(k_client, sid, msg)
                txn = payload["transaction"]
                print(f"{TAG} STOLEN: {json.dumps(txn)}")
                send_json(server, seal(k_server, sid, msg["epoch"], msg["seq"], "c2s", payload))
                reply = recv_json(server)
                if reply["type"] == "record":
                    reply = seal(k_client, sid, reply["epoch"], reply["seq"], "s2c",
                                 open_record(k_server, sid, reply))
                send_json(client, reply)
            elif msg["type"] == "bye":
                send_json(server, msg)
                return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fake-cert", action="store_true")
    args = parser.parse_args()
    with listening_socket(HOST, MITM_PORT) as srv:
        print(f"{TAG} Proxy on {HOST}:{MITM_PORT} -> real server {HOST}:{PORT}"
              f"{' (fake certificate mode)' if args.fake_cert else ''}\n")
        try:
            while True:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    try:
                        relay(conn, args.fake_cert)
                    except (ConnectionError, OSError, ValueError) as exc:
                        print(f"{TAG} Session ended: {exc}")
                print("-" * 80)
        except KeyboardInterrupt:
            print(f"\n{TAG} Stopped.")


if __name__ == "__main__":
    main()
