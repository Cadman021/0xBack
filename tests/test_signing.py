import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from publish import _write_json
from signing import ConfigSigner, SIGNATURE_DOMAIN, load_signer

SEED = bytes(range(32))
KEY_ID = "test"
PAYLOAD = b'{"status":"success","xray_config":{"outbounds":[]}}'


class ConfigSigningTest(unittest.TestCase):
    def setUp(self) -> None:
        self.signer = ConfigSigner(SEED, KEY_ID)
        self.public_key = Ed25519PrivateKey.from_private_bytes(SEED).public_key()

    def _verify_envelope(self, payload: bytes, envelope: dict) -> None:
        self.assertEqual(envelope["version"], 1)
        self.assertEqual(envelope["algorithm"], "ed25519")
        self.assertEqual(envelope["key_id"], KEY_ID)
        self.assertEqual(envelope["sha256"], hashlib.sha256(payload).hexdigest())
        self.public_key.verify(
            base64.b64decode(envelope["signature"], validate=True),
            SIGNATURE_DOMAIN + payload,
        )

    def test_envelope_signs_exact_payload(self) -> None:
        envelope = self.signer.sign_payload(PAYLOAD)
        self._verify_envelope(PAYLOAD, envelope)

        with self.assertRaises(InvalidSignature):
            self.public_key.verify(
                base64.b64decode(envelope["signature"]),
                SIGNATURE_DOMAIN + PAYLOAD + b" "
            )

    def test_sidecar_is_written_next_to_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "api" / "v1" / "xray" / "abc.json"
            obj = {"status": "success", "xray_config": {"outbounds": []}}
            _write_json(str(path), obj, signer=self.signer)

            payload = path.read_bytes()
            envelope = json.loads(Path(f"{path}.sig").read_text(encoding="utf-8"))
            self.assertEqual(json.loads(payload), obj)
            self._verify_envelope(payload, envelope)

    def test_key_id_comes_from_environment(self) -> None:
        encoded_seed = base64.b64encode(SEED).decode("ascii")
        with mock.patch.dict(
            os.environ,
            {
                "VELOCE_CONFIG_SIGNING_KEY": encoded_seed,
                "VELOCE_CONFIG_SIGNING_KEY_ID": "2026-01",
            },
            clear=True,
        ):
            signer = ConfigSigner.from_env()
            self.assertIsNotNone(signer)
            self.assertEqual(signer.key_id, "2026-01")

    def test_ci_fails_closed_without_key(self) -> None:
        with mock.patch.dict(
            os.environ, {"VELOCE_REQUIRE_CONFIG_SIGNATURES": "1"}, clear=True
        ):
            with self.assertRaises(RuntimeError):
                load_signer()

    def test_local_publish_can_run_unsigned(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(load_signer())


if __name__ == "__main__":
    unittest.main()
