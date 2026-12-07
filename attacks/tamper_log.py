"""
attacks/tamper_log.py - Simulates a hacker editing the transaction history (Task 4.3).

The attacker changes one field directly in logs/transactions.log. They do not have the secret
log key, so they cannot recompute the HMAC.

Run from the project folder:
  python -m attacks.tamper_log --entry 2 --amount 50000
  python -m attacks.tamper_log --delete-last
"""
import argparse
import json

from integrity_log import LOG_FILE


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--entry", type=int, default=2)
    parser.add_argument("--amount", type=float, default=50000.0)
    parser.add_argument("--delete-last", action="store_true")
    args = parser.parse_args()

    lines = LOG_FILE.read_text().splitlines()
    if args.delete_last:
        removed = json.loads(lines.pop())
        print(f"[HACKER] Deleted the last entry #{removed['index']} from {LOG_FILE.name}")
    else:
        entry = json.loads(lines[args.entry - 1])
        old = entry["transaction"]["amount"]
        entry["transaction"]["amount"] = args.amount
        lines[args.entry - 1] = json.dumps(entry, sort_keys=True)
        print(f"[HACKER] Entry #{args.entry}: changed amount {old:.2f} -> {args.amount:.2f} "
              f"in {LOG_FILE.name} (MAC left unchanged: no log key)")
    LOG_FILE.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
