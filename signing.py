"""Detached Ed25519 signatures for published Xray configs.

The private key is read from VELOCE_CONFIG_SIGNING_KEY as a base64-encoded
32-byte Ed25519 seed. Each JSON config gets a sibling `.sig` file containing
a small envelope; the app verifies the exact bytes it downloaded.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SIGNATURE_VERSION = 1
SIGNATURE_ALGORITHM = "ed25519"
SIGNATURE_DOMAIN = b"veloce-xray-config-v1\n"
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


class ConfigSigner:
    """Signs published config bytes with a short, explicit key id."""

    def __init__(self, seed: bytes, key_id: str) -> None:
        if len(seed) != 32:
            raise ValueError("signing seed must be exactly 32 bytes")
        if not KEY_ID_PATTERN.fullmatch(key_id):
            raise ValueError("invalid signing key id")
        self._key = Ed25519PrivateKey.from_private_bytes(seed)
        self.key_id = key_id

    @property
    def public_key(self) -> bytes:
        return self._key.public_key().public_bytes_raw()

    @classmethod
    def from_env(cls) -> "ConfigSigner | None":
        raw = (os.getenv("VELOCE_CONFIG_SIGNING_KEY") or "").strip()
        if not raw:
            return None
        try:
            seed = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise ValueError("VELOCE_CONFIG_SIGNING_KEY is not valid base64") from exc
        key_id = (os.getenv("VELOCE_CONFIG_SIGNING_KEY_ID") or "v1").strip()
        return cls(seed, key_id)

    def sign_payload(self, payload: bytes) -> dict:
        signature = self._key.sign(SIGNATURE_DOMAIN + payload)
        return {
            "version": SIGNATURE_VERSION,
            "algorithm": SIGNATURE_ALGORITHM,
            "key_id": self.key_id,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "signature": base64.b64encode(signature).decode("ascii"),
        }

    def write_sidecar(self, path: str | Path, payload: bytes) -> Path:
        sidecar = Path(f"{path}.sig")
        sidecar.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(
            self.sign_payload(payload), ensure_ascii=True, separators=(",", ":")
        ).encode("utf-8")
        sidecar.write_bytes(encoded)
        return sidecar


def load_signer() -> "ConfigSigner | None":
    """Load the signer, failing closed in CI when the key is required."""
    signer = ConfigSigner.from_env()
    if signer is not None:
        return signer
    required = (os.getenv("VELOCE_REQUIRE_CONFIG_SIGNATURES") or "").strip() == "1"
    if required:
        raise RuntimeError("VELOCE_CONFIG_SIGNING_KEY is required but is not set")
    print("WARNING: config signing is disabled (VELOCE_CONFIG_SIGNING_KEY is not set).")
    return None


def public_key_base64(seed: bytes) -> str:
    """Helper for the key generator; never prints the private seed."""
    return base64.b64encode(
        Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    ).decode("ascii")
