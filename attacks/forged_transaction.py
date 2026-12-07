"""
attacks/forged_transaction.py - Tries to spoof the signatory (Attack 4).

Over a genuine, correctly encrypted session it sends:
  1. a transaction signed with the attacker's own (rogue) RSA key   -> must be rejected
  2. a genuine signed transaction whose amount is changed afterwards  -> must be rejected
  3. a genuine signed transaction, for comparison                     -> accepted

Run from the project folder (server running):  python -m attacks.forged_transaction
"""
from client import BankClient, new_transaction
from pki import ROGUE_KEY, load_private_key


def main():
    client = BankClient()
    client.handshake()

    print("\n=== Attack 4a: attacker signs a transaction with their OWN key ===")
    client.send_transaction(new_transaction(9000, "ACC-6666"), signing_key=load_private_key(ROGUE_KEY))

    print("\n=== Attack 4b: genuine signature, amount changed after signing ===")
    client.send_transaction(new_transaction(90, "ACC-2002"), alter_after_sign=True)

    print("\n=== Control: genuine transaction, signed by mobile-app-01 ===")
    client.send_transaction(new_transaction(500, "ACC-2002"))
    client.close()


if __name__ == "__main__":
    main()
