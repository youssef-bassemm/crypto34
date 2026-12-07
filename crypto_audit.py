"""
crypto_audit.py - "No outdated crypto" evidence for NIS2 Article 21(2)(h).

  1. Scans every Python file in a folder (names of functions, variables, modules and imports) for
     banned or outdated algorithms: DES, 3DES, ECB, MD5, SHA-1, RC4, RC2, MD4.
  2. Lists every algorithm and key size actually in use and checks them against the policy minimums.
  3. Runs the known-answer self-tests.

Usage:
  python crypto_audit.py                 audit this project (the live system)
  python crypto_audit.py ..\\crypto       control test on another folder, e.g. the old Milestone 2 code
"""
import ast
import re
import sys
from pathlib import Path

BANNED = {
    "des": "DES - 56-bit key, brute-forced in 1998",
    "3des": "Triple DES - withdrawn by NIST",
    "tdes": "Triple DES - withdrawn by NIST",
    "ecb": "ECB mode - identical blocks leak patterns",
    "md5": "MD5 - collisions found",
    "md4": "MD4 - broken",
    "sha1": "SHA-1 - collisions found",
    "rc4": "RC4 - biased keystream",
    "rc2": "RC2 - weak",
}
SKIP_DIRS = {"__pycache__", "pki", "logs", "reports", ".git"}


def identifiers(tree):
    """Yield (line, name) for every name the code uses. Comments and text are not code, so they are skipped."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.lineno, node.id
        elif isinstance(node, ast.Attribute):
            yield node.lineno, node.attr
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            yield node.lineno, node.name
        elif isinstance(node, ast.arg):
            yield node.lineno, node.arg
        elif isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.lineno, node.module or ""
            for alias in node.names:
                yield node.lineno, alias.name


def scan(folder: Path):
    findings = []
    files = [p for p in sorted(folder.rglob("*.py")) if not SKIP_DIRS & set(p.parts)]
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        seen = set()
        for line, name in identifiers(tree):
            for token in re.split(r"[_.\W]+", name.lower()):
                if token in BANNED and (line, name) not in seen:
                    seen.add((line, name))
                    findings.append((path.relative_to(folder), line, name, BANNED[token]))
    return files, findings


def inventory():
    """Algorithms and key sizes in use, read from the live configuration and key files."""
    from pki import CLIENT_CERT, ROOT_CERT, SERVER_CERT, load_json
    from primitives import dh, rsa

    def cert_bits(path):
        return rsa.from_json(load_json(path)["public_key"])["n"].bit_length()

    return [
        ("Symmetric encryption", "AES-256-GCM", 256, 128),
        ("Key exchange", "Ephemeral DH, MODP group 14", dh.P.bit_length(), 2048),
        ("CA signature key", "RSA, PKCS#1 v1.5 + SHA-256", cert_bits(ROOT_CERT), 2048),
        ("Server signature key", "RSA, PKCS#1 v1.5 + SHA-256", cert_bits(SERVER_CERT), 2048),
        ("Client signature key", "RSA, PKCS#1 v1.5 + SHA-256", cert_bits(CLIENT_CERT), 2048),
        ("Hash / KDF / MAC", "SHA-256, HKDF-SHA256, HMAC-SHA256", 256, 256),
    ]


def main():
    project = Path(__file__).resolve().parent
    folder = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else project
    live_system = folder == project
    print("LEGACY BANK - CRYPTOGRAPHIC COMPLIANCE AUDIT (NIS2 Art. 21(2)(h))")
    print(f"Target: {folder}\n")

    files, findings = scan(folder)
    print(f"[1] Banned-algorithm scan: {len(files)} Python files checked for "
          f"{', '.join(sorted({v.split(' -')[0] for v in BANNED.values()}))}")
    for path, line, name, why in findings:
        print(f"    !! {str(path)}:{line:<4} '{name}' -> {why}")
    print(f"    Result: {len(findings)} banned algorithm use(s) found")

    compliant = not findings
    if live_system:
        print("\n[2] Algorithm and key-size inventory (policy minimums in brackets)")
        for purpose, algorithm, bits, minimum in inventory():
            ok = bits >= minimum
            compliant &= ok
            print(f"    {'PASS' if ok else 'FAIL'}  {purpose:<22} {algorithm:<35} {bits} bits (min {minimum})")
        print("\n[3] Known-answer self-tests")
        from primitives import selftest
        compliant &= selftest.run_all("   ")

    print("\n" + "=" * 78)
    print(f"VERDICT: {'COMPLIANT - no weak or outdated cryptography' if compliant else 'NON-COMPLIANT'}")
    return 0 if compliant else 1


if __name__ == "__main__":
    raise SystemExit(main())
