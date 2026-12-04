"""Exercise the wire encoding, transcript and private file lifecycle with real OpenSSL."""

import base64
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/subscription"))
import identity


class MachineIdentity(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.key = self.root / "machine.pem"
        self.nonce = secrets.token_urlsafe(32)
        self.context = ("ack", "east", self.nonce, "192.0.2.1")
        self.body = {"name": "east", "receipt": {"revision": 7, "nodes": ["节点"]}, "id": "job-1"}

    def test_openssl_interoperability_and_canonical_json(self):
        public = identity.ensure_key(self.key)
        self.assertRegex(public, r"^[A-Za-z0-9_-]{43}$")
        signature = identity.sign(self.key, *self.context, self.body)
        self.assertRegex(signature, r"^[A-Za-z0-9_-]{86}$")
        self.assertTrue(identity.verify(public, signature, *self.context, self.body))

        # Generate an independent signature over the exact expected protocol bytes.
        wire = ('["sing-box/agent/v1","ack","east","' + self.nonce + '","192.0.2.1",'
                '{"id":"job-1","name":"east","receipt":{"nodes":["\\u8282\\u70b9"],"revision":7}}]')
        with tempfile.NamedTemporaryFile(dir=self.root) as data:
            data.write(wire.encode("ascii"))
            data.flush()
            result = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(self.key),
                                     "-in", data.name], check=True, capture_output=True)
        self.assertEqual(result.stdout, base64.urlsafe_b64decode(signature + "=="))

        reordered = {"receipt": {"nodes": ["节点"], "revision": 7}, "id": "job-1", "name": "east"}
        signed_body = dict(reordered, proof={"nonce": self.nonce, "signature": signature})
        mapped = ("ack", "east", self.nonce, "::ffff:c000:201")
        self.assertTrue(identity.verify(public, signature, *mapped, signed_body))
        self.assertEqual(identity.sign(self.key, *mapped, reordered), signature)
        self.assertNotIn("proof", self.body)

    def test_signature_binds_key_context_and_complete_body(self):
        public = identity.ensure_key(self.key)
        sig = identity.sign(self.key, *self.context, self.body)
        for context in [("poll", "east", self.nonce, "192.0.2.1"), ("ack", "west", self.nonce, "192.0.2.1"),
                        ("ack", "east", secrets.token_urlsafe(32), "192.0.2.1"), ("ack", "east", self.nonce, "::1")]:
            with self.subTest(field=context):
                self.assertFalse(identity.verify(public, sig, *context, self.body))
        for body in [dict(self.body, name="west"), dict(self.body, id="job-2"), dict(self.body, extra=True),
                     dict(self.body, receipt={"revision": 8, "nodes": ["节点"]}),
                     dict(self.body, receipt=dict(self.body["receipt"], proof={})),
                     {"name": "east", "id": "job-1"}]:
            self.assertFalse(identity.verify(public, sig, *self.context, body))
        self.assertFalse(identity.verify(identity.ensure_key(self.root / "other.pem"), sig, *self.context, self.body))
        raw = bytearray(base64.urlsafe_b64decode(sig + "=="))
        raw[0] ^= 1
        modified = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        self.assertFalse(identity.verify(public, modified, *self.context, self.body))
        self.assertFalse(identity.verify(public, sig, *self.context, dict(self.body, revision=float("nan"))))

    def test_wire_encoding_is_strict(self):
        public = identity.ensure_key(self.key)
        sig = identity.sign(self.key, *self.context, self.body)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

        def invalid_encodings(value):
            # A permissive decoder ignores the unused bits of the last character.
            alias = value[:-1] + alphabet[alphabet.index(value[-1]) + 1]
            return [alias, value + "=", value[:-1], value[:-1] + "+", value[:-1] + "/",
                    value[:-1] + "é", value[:-1] + "\n", value.encode(), None]

        for key in invalid_encodings(public):
            self.assertFalse(identity.verify(key, sig, *self.context, self.body))
        for signature in invalid_encodings(sig):
            self.assertFalse(identity.verify(public, signature, *self.context, self.body))

    def test_ip_literals_are_normalized(self):
        self.assertEqual(identity.normalize_ip("::ffff:192.0.2.1"), "192.0.2.1")
        self.assertEqual(identity.normalize_ip("2001:0DB8:0:0:0:0:0:1"), "2001:db8::1")
        self.assertEqual(identity.normalize_ip("127.0.0.1"), "127.0.0.1")
        for value in ("host.example", "192.0.2.1:443", "fe80::1%en0", "192.0.2.1, 127.0.0.1",
                      "[::1]", "", " ::1", "::1\n", 1, True, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                identity.normalize_ip(value)

    def test_concurrent_creation_reuses_one_complete_private_key(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            public_keys = list(pool.map(identity.ensure_key, [self.key] * 12))
        self.assertEqual(set(public_keys), {identity.public_key(self.key)})
        self.assertEqual(identity.ensure_key(self.key), public_keys[0])
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.iterdir()), [self.key])

    def test_existing_key_type_permissions_and_symlinks_are_checked(self):
        with self.key.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            # X25519 exports the same number of raw bytes but a different DER algorithm identifier.
            subprocess.run(["openssl", "genpkey", "-algorithm", "X25519"], stdout=stream,
                           stderr=subprocess.DEVNULL, check=True)
        for derive in (identity.public_key, identity.ensure_key):
            with self.assertRaisesRegex(ValueError, "Ed25519"):
                derive(self.key)
        with self.assertRaisesRegex(ValueError, "Ed25519"):
            identity.sign(self.key, *self.context, self.body)
        self.key.unlink()
        identity.ensure_key(self.key)
        self.key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            identity.ensure_key(self.key)
        self.key.chmod(0o600)
        link = self.root / "link.pem"
        link.symlink_to(self.key)
        with self.assertRaisesRegex(ValueError, "0600"):
            identity.sign(link, *self.context, self.body)

    def test_openssl_arguments_and_temporary_files(self):
        real_run = subprocess.run
        commands = []

        def inspect(command, **kwargs):
            commands.append(" ".join(map(str, command)))
            for flag in ("-in", "-inkey", "-sigfile"):
                if flag in command:
                    path = Path(command[command.index(flag) + 1])
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            return real_run(command, **kwargs)

        with patch.object(identity.subprocess, "run", side_effect=inspect):
            public = identity.ensure_key(self.key)
            sig = identity.sign(self.key, *self.context, self.body)
            self.assertTrue(identity.verify(public, sig, *self.context, self.body))
        command_text = "\n".join(commands)
        private_lines = self.key.read_text().splitlines()
        self.assertFalse(any(secret in command_text for secret in [*private_lines, self.nonce, "job-1"]))


if __name__ == "__main__":
    unittest.main()
