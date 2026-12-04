#!/usr/bin/env python3
"""
decrypt.py - recover files encrypted by the Content Sync service.

Usage:
    python3 decrypt.py assets/*.enc pages/*.enc
    python3 decrypt.py -o recovered assets/report.pdf.enc

Passphrase is read from CONTENT_SYNC_PASSPHRASE if set, otherwise prompted.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

import secure_store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Decrypt Content Sync .enc files")
    ap.add_argument("paths", nargs="+", help=".enc files to decrypt")
    ap.add_argument("-o", "--out-dir", default="decrypted",
                    help="Directory to write recovered files (default: decrypted/)")
    args = ap.parse_args(argv)

    passphrase = os.environ.get("CONTENT_SYNC_PASSPHRASE") or getpass.getpass("Passphrase: ")
    if not passphrase:
        print("No passphrase provided.", file=sys.stderr)
        return 2

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)

    failures = 0
    for raw in args.paths:
        p = Path(raw)
        try:
            data = secure_store.decrypt_bytes(p.read_bytes(), passphrase)
        except Exception as exc:  # InvalidTag, ValueError, FileNotFound, ...
            print(f"FAIL  {p}  ({exc.__class__.__name__})", file=sys.stderr)
            failures += 1
            continue
        name = p.name[:-4] if p.name.endswith(".enc") else p.name + ".dec"
        dest = out / name
        dest.write_bytes(data)
        os.chmod(dest, 0o600)
        print(f"OK    {p} -> {dest}")

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
