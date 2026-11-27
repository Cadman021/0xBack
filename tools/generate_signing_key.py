#!/usr/bin/env python3
"""Generate a Veloce config-signing key pair.

Writes only the private seed to an ignored local file and prints the public
key (safe to commit). Store the seed file content as the GitHub Actions secret
VELOCE_CONFIG_SIGNING_KEY, then delete the local file.
"""
from __future__ import annotations

import argparse
import base64
import os
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-id", default="v1")
    parser.add_argument("--out", default=".signing-key.local")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    if not KEY_ID_PATTERN.fullmatch(args.key_id):
        print("invalid key id", file=sys.stderr)
        return 2
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"refusing to overwrite {out}; use --force", file=sys.stderr)
        return 2

    seed = os.urandom(32)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(base64.b64encode(seed).decode("ascii"), encoding="ascii")
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass

    print(f"key_id={args.key_id}")
    print(f"public_key={public_key}")
    print(f"private_seed_file={out.resolve()}")
    print("Store the file content as VELOCE_CONFIG_SIGNING_KEY, then delete the file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
