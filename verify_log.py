"""
verify_log.py - Checks the tamper-evident transaction log (NIS2 Article 23).

Recomputes the HMAC-SHA256 chain over every entry. If anything was changed, inserted, deleted or
reordered, it names the first affected entry and writes an incident report for the NIS2
early warning (24 h), incident notification (72 h) and final report (1 month).

Usage:  python verify_log.py
"""
import time
from pathlib import Path

import integrity_log

REPORT_DIR = Path(__file__).resolve().parent / "reports"


def main():
    ok, entries, problems = integrity_log.verify()
    print(f"Integrity check of {integrity_log.LOG_FILE.name}: {len(entries)} entries, "
          f"HMAC-SHA256 chain\n")
    bad = {index for index, _ in problems}
    for e in entries:
        t = e.get("transaction", {})
        status = "TAMPERED" if e.get("index") in bad else "ok"
        print(f"  #{e.get('index'):<3} {t.get('txn_id', '?'):<9} {t.get('amount', 0):>10.2f} "
              f"{t.get('currency', ''):<4} {t.get('to', ''):<9} mac {e.get('mac', '')[:16]}...  [{status}]")

    if ok:
        print(f"\nRESULT: LOG INTACT - all {len(entries)} entries and the chain head verify.")
        return 0

    print("\n!! RESULT: TAMPERING DETECTED")
    for index, reason in problems:
        print(f"   entry #{index}: {reason}")
    REPORT_DIR.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    report = REPORT_DIR / f"incident_{stamp}.txt"
    report.write_text(
        "LEGACY BANK - SECURITY INCIDENT REPORT (NIS2 Article 23)\n"
        f"Detected at        : {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        "Type               : Integrity breach of the transaction log\n"
        f"First entry hit    : #{problems[0][0]}\n"
        "Findings           :\n" + "".join(f"  - entry #{i}: {r}\n" for i, r in problems) +
        "Required actions   :\n"
        "  - Early warning to the CSIRT / competent authority within 24 hours\n"
        "  - Incident notification within 72 hours\n"
        "  - Final report within 1 month\n"
        "  - Restore the log from the last verified backup and investigate access\n")
    print(f"\n   Incident report written: reports/{report.name}")
    print("   NIS2 Art. 23: early warning due within 24 hours.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
