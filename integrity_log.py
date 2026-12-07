"""
integrity_log.py - Tamper-evident transaction log (Milestone 4, NIS2 Art. 23).

Every accepted transaction is appended as one JSON line. Each entry is chained to the one before:

    mac_i = HMAC-SHA256(log_key, canonical(entry_i including prev = mac_{i-1}))

Changing, inserting, deleting or reordering any entry breaks the chain from that point on. The
HMAC key is secret, so an attacker who edits the file cannot recompute valid MACs. The latest
entry count and MAC (the "chain head") are also stored in a separate file, so cutting entries off
the end is detected as well.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from primitives.kdf import constant_time_equal, hmac_sha256

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
LOG_FILE = LOG_DIR / "transactions.log"
HEAD_FILE = LOG_DIR / "chain_head.json"
KEY_FILE = LOG_DIR / "log_key.hex"
GENESIS = "0" * 64


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _key() -> bytes:
    return bytes.fromhex(KEY_FILE.read_text().strip())


def _mac(entry: dict) -> str:
    return hmac_sha256(_key(), _canonical({k: v for k, v in entry.items() if k != "mac"})).hex()


def read_entries() -> list[dict]:
    if not LOG_FILE.exists():
        return []
    return [json.loads(line) for line in LOG_FILE.read_text().splitlines() if line.strip()]


def append(client_id: str, transaction: dict, signature_hex: str) -> dict:
    LOG_DIR.mkdir(exist_ok=True)
    entries = read_entries()
    entry = {"index": len(entries) + 1,
             "logged_at": time.strftime("%Y-%m-%d %H:%M:%S"),
             "client_id": client_id,
             "transaction": transaction,
             "client_signature": signature_hex[:32] + "...",
             "prev": entries[-1]["mac"] if entries else GENESIS}
    entry["mac"] = _mac(entry)
    with LOG_FILE.open("a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    HEAD_FILE.write_text(json.dumps({"count": entry["index"], "head": entry["mac"]}))
    return entry


def verify() -> tuple[bool, list[dict], list[tuple[int, str]]]:
    """Walk the whole chain. Returns (ok, entries, problems) where problems = [(index, reason)]."""
    entries = read_entries()
    problems = []
    prev = GENESIS
    for position, entry in enumerate(entries, start=1):
        if entry.get("index") != position:
            problems.append((position, f"index {entry.get('index')} found where {position} expected "
                                       "(entry inserted, deleted or reordered)"))
        if entry.get("prev") != prev:
            problems.append((position, "link to the previous entry is broken"))
        if not constant_time_equal(_mac(entry).encode(), entry.get("mac", "").encode()):
            problems.append((position, "HMAC does not match the contents - entry was MODIFIED"))
        prev = entry.get("mac", "")
    if HEAD_FILE.exists():
        head = json.loads(HEAD_FILE.read_text())
        if head["count"] != len(entries) or (entries and head["head"] != entries[-1].get("mac")):
            problems.append((len(entries), f"chain head says {head['count']} entries, log has "
                                           f"{len(entries)} (entries deleted from the end)"))
    return not problems, entries, problems
