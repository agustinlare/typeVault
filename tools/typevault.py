#!/usr/bin/env python3
"""Builds import.tvi for the TypeVault Flipper app. Stdlib only. Format: see vault.c."""
import argparse, getpass, hashlib, hmac, os, secrets, sys

ITER = 20000
SAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-_.=?@"


def stretch(pin: bytes, salt: bytes) -> bytes:
    k = hashlib.sha256(pin + salt).digest()
    for _ in range(ITER):
        k = hashlib.sha256(k + salt).digest()
    return k


def keys(pin: bytes, salt: bytes):
    k = stretch(pin, salt)
    return hashlib.sha256(b"enc" + k).digest(), hashlib.sha256(b"mac" + k).digest()


def xor_stream(ke: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(data)
    for i in range(0, len(data), 32):
        ks = hashlib.sha256(ke + nonce + (i // 32).to_bytes(4, "little")).digest()
        for j, b in enumerate(ks[: len(data) - i]):
            out[i + j] ^= b
    return bytes(out)


def pack(records, pin: bytes) -> bytes:
    pt = b"".join(n.encode() + b"\0" + s.encode() + b"\0" + l.encode() + b"\0" for n, s, l in records) + b"\0"
    salt, nonce = os.urandom(16), os.urandom(16)
    ke, km = keys(pin, salt)
    body = b"TVI1" + salt + nonce + xor_stream(ke, nonce, pt)
    return body + hmac.new(km, body, hashlib.sha256).digest()


def unpack(blob: bytes, pin: bytes):
    if blob[:4] != b"TVI1" or len(blob) < 69:
        sys.exit("import file is not valid")
    salt, nonce, ct, tag = blob[4:20], blob[20:36], blob[36:-32], blob[-32:]
    ke, km = keys(pin, salt)
    if not hmac.compare_digest(tag, hmac.new(km, blob[:-32], hashlib.sha256).digest()):
        sys.exit("wrong PIN or corrupted import file")
    parts = xor_stream(ke, nonce, ct).split(b"\0")
    recs = []
    for i in range(0, len(parts) - 1, 3):
        if not parts[i]:
            break
        recs.append((parts[i].decode(), parts[i + 1].decode(), parts[i + 2].decode()))
    return recs


def check(name, secret, layout):
    bad = [c for c in secret if not 0x20 <= ord(c) <= 0x7E or (layout == "E" and c in "^`")]
    if bad:
        sys.exit(f"characters not typeable on layout {layout}: {sorted(set(bad))!r}")
    if not 0 < len(name) < 24 or not 0 < len(secret) < 64 or "\0" in name:
        sys.exit("name must be 1-23 chars and secret 1-63 chars")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("name")
    ap.add_argument("--gen", action="store_true", help="generate a random password")
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--layout", choices=["us", "es"], default="us")
    ap.add_argument("--out", default="import.tvi")
    a = ap.parse_args()
    layout = "U" if a.layout == "us" else "E"

    pin = getpass.getpass("PIN (same one you use on the Flipper): ").encode()
    if len(pin) < 6:
        sys.exit("PIN must have at least 6 characters")
    recs = unpack(open(a.out, "rb").read(), pin) if os.path.exists(a.out) else []
    if not recs and not os.path.exists(a.out) and getpass.getpass("Repeat PIN: ").encode() != pin:
        sys.exit("PINs do not match")

    if a.gen:
        secret = "".join(secrets.choice(SAFE) for _ in range(a.length))
        print("generated:", secret)
    else:
        secret = getpass.getpass(f"Password for {a.name}: ")
    check(a.name, secret, layout)

    recs = [r for r in recs if r[0] != a.name] + [(a.name, secret, layout)]
    open(a.out, "wb").write(pack(recs, pin))
    print(f"{a.out}: {len(recs)} entries. Copy it to /ext/apps_data/typevault/import.tvi on the Flipper.")


if __name__ == "__main__":
    main()
