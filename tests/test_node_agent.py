"""Exercise outbound enrollment, retry and certificate validation without a real VPS."""

import contextlib
import hashlib
import io
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

MODULES = Path(__file__).resolve().parents[1] / "src/subscription"
sys.path.insert(0, str(MODULES))
import agent
import identity


class OutboundAgent(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "subscription-agent/state.json"
        self.signing_key = self.path.with_name(agent.KEY_FILE)
        self.enter(patch.dict(os.environ, SING_BOX_HOME=str(self.root)))
        self.invite = secrets.token_urlsafe(32)
        self.url = "https://center.example"
        self.calls = []
        self.requests = []
        self.challenges = {}
        self.peer_ip = "192.0.2.17"
        self.key_hash = None
        self.public_key = None
        self.job = None
        self.deny_enroll = False
        self.lose_register = False
        self.lose_ack = False
        self.stale = False

    def enter(self, cm):
        result = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return result

    def post(self, state, action, bearer, payload):
        self.requests.append((action, payload))
        if action == "challenge":
            self.assertEqual(payload.keys(), {"name", "action"})
            operation = payload["action"]
            if operation == "register":
                if self.deny_enroll or bearer != self.invite:
                    raise agent._HTTPStatus(403, action)
            elif hashlib.sha256(bearer.encode()).hexdigest() != self.key_hash:
                raise agent._HTTPStatus(401, action)
            nonce = secrets.token_urlsafe(32)
            self.challenges[nonce] = (operation, payload["name"], bearer)
            return {"nonce": nonce, "peer_ip": self.peer_ip}
        body = payload.copy()
        proof = body.pop("proof")
        self.assertEqual(proof.keys(), {"nonce", "signature"})
        ticket = self.challenges.pop(proof["nonce"])
        self.assertTrue(ticket == (action, body["name"], bearer), "challenge context changed")
        public = body["public_key"] if action == "register" else self.public_key
        self.assertTrue(identity.verify(public, proof["signature"], action, body["name"],
                                        proof["nonce"], self.peer_ip, body))
        self.calls.append((action, bearer, body))
        if action == "register":
            self.key_hash = body["key_hash"]
            self.public_key = public
            self.deny_enroll = True
            if self.lose_register:
                self.lose_register = False
                raise ValueError("模拟注册回执丢失")
            return {"registered": True}
        if action == "poll":
            return {"job": self.job}
        if self.lose_ack:
            self.lose_ack = False
            raise ValueError("模拟 ACK 连接中断")
        if self.stale:
            self.stale = False
            raise agent._HTTPStatus(409, action)
        self.job = None
        return {"accepted": True}

    def join(self, **kwargs):
        agent.join(self.url, "east", "", self.invite, **kwargs)

    def test_local_add_edit_delete_and_lost_receipt_use_the_enrolled_identity(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        conf = self.root / "conf"
        conf.mkdir()
        file = conf / "test.json"
        file.write_text('{"password":"test-private-password"}')
        first = agent.inventory_notice()
        self.job = {"id": "added", "request": {"operation": "inventory"}, "inventory_notice": first}
        read_node = self.enter(patch.object(agent.node, "apply", return_value={"nodes": []}))
        self.lose_ack = True
        with self.assertRaisesRegex(ValueError, "中断"):
            agent.once()
        file.write_text('{"password":"test-private-password-changed"}')
        changed = agent.inventory_notice()
        self.assertNotEqual(first, changed)
        self.assertEqual(agent.once(), "applied")
        self.assertEqual(json.loads(self.path.read_text())["reported_inventory"], first)
        self.job = {"id": "changed", "request": {"operation": "inventory"}, "inventory_notice": changed}
        self.assertEqual(agent.once(), "applied")
        self.assertEqual(agent.once(), "idle")
        self.assertNotIn("inventory_notice", self.calls[-1][2])
        file.unlink()
        deleted = agent.inventory_notice()
        self.job = {"id": "deleted", "request": {"operation": "inventory"}, "inventory_notice": deleted}
        self.assertEqual(agent.once(), "applied")
        self.assertEqual([body["inventory_notice"] for action, _, body in self.calls
                          if action == "poll" and "inventory_notice" in body], [first, changed, deleted])
        self.assertEqual(read_node.call_count, 3)
        self.assertEqual(len([a for a, _, _ in self.calls if a == "register"]), 1)
        self.assertNotIn("test-private-password", json.dumps(self.requests))

    def test_older_center_can_continue_serving_work_while_notification_is_pending(self):
        def old_center(state, action, bearer, payload):
            response = self.post(state, action, bearer, payload)
            if action == "poll" and "inventory_notice" in payload:
                raise agent._HTTPStatus(400, action)
            return response
        self.enter(patch.object(agent, "_post", old_center))
        self.join()
        (self.root / "conf").mkdir()
        self.job = {"id": "prior-release", "request": {"operation": "inventory"}}
        self.enter(patch.object(agent.node, "apply", return_value={"nodes": []}))
        self.assertEqual(agent.once(), "applied")
        polls = [body for action, _, body in self.calls if action == "poll"]
        self.assertIn("inventory_notice", polls[-2])
        self.assertEqual(polls[-1], {"name": "east"})
        self.assertNotIn("reported_inventory", json.loads(self.path.read_text()))

    def test_registration_recovers_with_same_machine_identity_after_lost_response(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.lose_register = True
        with self.assertRaisesRegex(ValueError, "丢失"):
            self.join()
        old = json.loads(self.path.read_text())
        self.assertTrue(old["invite"] == self.invite)
        self.assertEqual(len(old["key"]), 43)
        self.assertEqual(old["public_key"], self.public_key)
        self.assertEqual(self.calls[0][2]["address"], "")
        self.assertFalse(old["key"] in self.calls[0][2].values())
        self.assertEqual(agent.once(), "idle")
        enrolled = json.loads(self.path.read_text())
        self.assertTrue(old["key"] == enrolled["key"])
        self.assertEqual(identity.public_key(self.signing_key), self.public_key)
        self.assertFalse(self.invite in self.path.read_text())
        self.assertEqual([action for action, _ in self.requests],
                         ["challenge", "register", "challenge", "challenge", "poll", "challenge", "poll"])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
        with self.assertRaisesRegex(ValueError, "退役"):
            agent.join("https://wrong.example", "east", "", self.invite)

    def test_lost_ack_is_retried_without_rerunning_local_mutation(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        self.job = {"id": "job-4", "request": {"operation": "retire"}}
        apply = self.enter(patch.object(agent.node, "apply", return_value={"nodes": [], "revision": 4}))
        self.lose_ack = True
        with self.assertRaisesRegex(ValueError, "中断"):
            agent.once()
        self.assertEqual(json.loads(self.path.read_text())["pending_ack"]["id"], "job-4")
        self.assertEqual(agent.once(), "retired")
        self.assertEqual(agent.once(), "retired")
        apply.assert_called_once_with({"operation": "retire"})
        self.assertTrue(self.calls[-1] == self.calls[-2])
        acks = [payload["proof"] for action, payload in self.requests if action == "ack"]
        self.assertEqual(len(acks), 2)
        self.assertNotEqual(acks[0]["nonce"], acks[1]["nonce"])
        self.assertNotEqual(acks[0]["signature"], acks[1]["signature"])
        after = json.loads(self.path.read_text())
        self.assertNotIn("key", after)
        self.assertNotIn("pending_ack", after)

    def test_superseded_receipt_polls_new_work_immediately(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        self.job = {"id": "old", "request": {"revision": 14}}
        apply = self.enter(patch.object(agent.node, "apply", return_value={"nodes": []}))
        self.lose_ack = True
        with self.assertRaises(ValueError):
            agent.once()
        self.job = {"id": "new", "request": {"revision": 15}}
        self.stale = True
        self.assertEqual(agent.once(), "applied")
        self.assertEqual([call.args[0]["revision"] for call in apply.call_args_list], [14, 15])
        self.assertEqual([c[0] for c in self.calls[-3:]], ["ack", "poll", "ack"])
        self.assertNotIn("pending_ack", json.loads(self.path.read_text()))

    def test_apply_failure_reports_only_a_public_error_code(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        self.job = {"id": "job1", "request": {"operation": "inventory"}}
        self.enter(patch.object(agent.node, "apply", side_effect=ValueError("secret in local error")))
        with self.assertRaisesRegex(ValueError, "检查本机配置") as error:
            agent.once()
        self.assertNotIn("secret", str(error.exception))
        self.assertEqual(self.calls[-1][2], {"name": "east", "id": "job1", "error": "apply-failed"})
        self.assertNotIn("pending_ack", json.loads(self.path.read_text()))

    def test_rejected_inventory_is_read_again_after_a_local_fix(self):
        def reject_bad_inventory(state, action, bearer, payload):
            if action == "ack" and payload["receipt"]["nodes"] == ["bad"]:
                raise agent._HTTPStatus(400, action)
            return self.post(state, action, bearer, payload)

        self.enter(patch.object(agent, "_post", reject_bad_inventory))
        self.join()
        self.job = {"id": "same-job", "request": {"operation": "inventory"}}
        apply = self.enter(patch.object(agent.node, "apply", side_effect=[{"nodes": ["bad"]}, {"nodes": ["ok"]}]))
        with self.assertRaisesRegex(ValueError, "重新读取"):
            agent.once()
        self.assertNotIn("pending_ack", json.loads(self.path.read_text()))
        self.assertEqual(agent.once(), "applied")
        self.assertEqual(apply.call_count, 2)

    def test_address_and_state_permissions_are_checked_before_transport(self):
        for url in ("http://center.example", "https://user@center.example", "https://center.example/path",
                    "https://center.example/?q=1", "https://center.example/#foo", "https://[::1]other",
                    "https://example.com:0", "https://example.com:65536", "https://exa\nmple.net"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                agent.join(url, "east", "", self.invite)
        self.assertEqual(agent._origin("https://[2001:db8::1]:8443/"), "https://[2001:db8::1]:8443")
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        self.path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            agent.once()
        self.assertEqual([c[0] for c in self.calls], ["register"])

    def test_malformed_challenge_stops_before_signing_or_submitting(self):
        good = {"nonce": secrets.token_urlsafe(32), "peer_ip": self.peer_ip}
        replies = [None, {}, {"nonce": good["nonce"]}, dict(good, extra=True), dict(good, nonce=None),
                   dict(good, nonce=""), dict(good, nonce="x" * 42), dict(good, nonce="x" * 44),
                   dict(good, nonce="x" * 1024), dict(good, nonce="a" * 42 + "\n"),
                   dict(good, peer_ip="example.net"), dict(good, peer_ip="1.1.1.1, 2.2.2.2")]
        for index, reply in enumerate(replies):
            with self.subTest(case=index), patch.object(agent, "_post", return_value=reply) as post:
                with patch.object(identity, "sign") as sign, self.assertRaises(ValueError):
                    self.join()
                sign.assert_not_called()
                self.assertEqual(post.call_count, 1)
                self.assertEqual(post.call_args.args[1], "challenge")
        self.assertIn("invite", json.loads(self.path.read_text()))

    def test_first_rejected_invite_only_sends_registration_challenge(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.deny_enroll = True
        with self.assertRaisesRegex(ValueError, "HTTP 403"):
            self.join()
        self.assertEqual(self.requests, [("challenge", {"name": "east", "action": "register"})])
        saved = json.loads(self.path.read_text())
        self.deny_enroll = False
        self.join()
        self.assertTrue(saved["key"] == json.loads(self.path.read_text())["key"])
        self.assertEqual(saved["public_key"], self.public_key)

    def test_duplicate_challenge_fields_are_rejected_before_signing(self):
        with patch.object(agent, "_post", self.post):
            self.join()
        nonce = secrets.token_urlsafe(32)
        ambiguous = f'{{"nonce":"{nonce}","peer_ip":"192.0.2.1","peer_ip":"192.0.2.2"}}'.encode()
        with patch.object(agent.http.client, "HTTPSConnection") as connect, patch.object(identity, "sign") as sign:
            response = io.BytesIO(ambiguous)
            response.status = 200
            connect.return_value.getresponse.return_value = response
            with self.assertRaisesRegex(ValueError, "JSON"):
                agent.once()
            self.assertEqual(connect.call_count, 1)
            sign.assert_not_called()

    def test_challenge_errors_keep_pending_receipts_and_registration(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        self.job = {"id": "job", "request": {"operation": "inventory"}}
        apply = self.enter(patch.object(agent.node, "apply", return_value={"nodes": []}))
        self.lose_ack = True
        with self.assertRaisesRegex(ValueError, "中断"):
            agent.once()
        for status in (400, 409, 410, 413):
            with self.subTest(status=status), patch.object(agent, "_post", side_effect=agent._HTTPStatus(status, "challenge")):
                with self.assertRaisesRegex(ValueError, f"HTTP {status}"):
                    agent.once()
                self.assertIn("pending_ack", json.loads(self.path.read_text()))
        self.assertEqual(agent.once(), "applied")
        apply.assert_called_once()
        with patch.object(agent, "_post", side_effect=agent._HTTPStatus(410, "challenge")):
            with self.assertRaisesRegex(ValueError, "HTTP 410"):
                agent.once()
        self.assertEqual(agent.once(), "idle")

    def test_legacy_credentials_require_administrator_recovery(self):
        self.path.parent.mkdir(mode=0o700)
        self.enter(patch.object(agent, "_post", side_effect=AssertionError("unexpected network request")))
        old = {"center": self.url, "name": "east", "address": "", "interval": 15, "key": secrets.token_urlsafe(32)}
        for state in (old, dict(old, invite=self.invite)):
            agent.write_json(self.path, state)
            for operation in (self.join, agent.once):
                with self.assertRaisesRegex(ValueError, "管理员"):
                    operation()
            self.assertFalse(self.signing_key.exists())
            self.assertTrue(json.loads(self.path.read_text()) == state)

    def test_missing_or_replaced_signing_key_never_reenrolls(self):
        with patch.object(agent, "_post", self.post):
            self.join()
        registered = json.loads(self.path.read_text())
        self.signing_key.unlink()
        with patch.object(agent, "_post", side_effect=AssertionError("unexpected network request")):
            with self.assertRaisesRegex(ValueError, "管理员"):
                self.join()
            self.assertFalse(self.signing_key.exists())
            replacement = identity.ensure_key(self.signing_key)
            self.assertNotEqual(replacement, registered["public_key"])
            for operation in (agent.once, self.join):
                with self.assertRaisesRegex(ValueError, "管理员"):
                    operation()
            self.assertTrue(json.loads(self.path.read_text()) == registered)

    def test_interrupted_initial_key_creation_resumes_with_the_same_credentials(self):
        durable_write = agent.write_json

        def interrupted(path, state):
            if "public_key" in state:
                raise OSError("模拟公钥尚未写入状态")
            durable_write(path, state)

        self.enter(patch.object(agent, "_post", self.post))
        with patch.object(agent, "write_json", side_effect=interrupted), self.assertRaises(OSError):
            self.join()
        self.assertFalse(self.requests)
        pending = json.loads(self.path.read_text())
        public = identity.public_key(self.signing_key)
        self.assertEqual(agent.once(), "idle")
        enrolled = json.loads(self.path.read_text())
        self.assertEqual(public, enrolled["public_key"])
        self.assertTrue(pending["key"] == enrolled["key"])
        self.assertNotIn("creating_key", enrolled)

    def test_unknown_key_is_preserved_without_an_enrollment_or_matching_retirement(self):
        self.path.parent.mkdir(mode=0o700)
        unknown = identity.ensure_key(self.signing_key)
        self.enter(patch.object(agent, "_post", side_effect=AssertionError("unexpected network request")))
        with self.assertRaisesRegex(ValueError, "管理员"):
            self.join()
        self.assertFalse(self.path.exists())
        old = identity.ensure_key(self.root / "old.pem")
        agent.write_json(self.path, {"center": self.url, "name": "east", "address": "", "retired": True,
                                     "public_key": old, "interval": 15})
        with self.assertRaisesRegex(ValueError, "管理员"):
            self.join()
        self.assertEqual(identity.public_key(self.signing_key), unknown)

    def test_explicit_reenrollment_after_retirement_uses_fresh_credentials(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join()
        previous = json.loads(self.path.read_text())
        self.job = {"id": "last", "request": {"operation": "retire"}}
        with patch.object(agent.node, "apply", return_value={"nodes": []}):
            self.assertEqual(agent.once(), "retired")
        self.invite = secrets.token_urlsafe(32)
        self.deny_enroll = False
        self.join()
        current = json.loads(self.path.read_text())
        self.assertNotEqual(previous["public_key"], current["public_key"])
        self.assertTrue(previous["key"] != current["key"])
        self.assertEqual(agent.once(), "idle")

    def test_persistent_run_recovers_after_transport_failure(self):
        self.enter(patch.object(agent, "_post", self.post))
        self.join(interval=5)
        self.enter(patch.object(agent, "once",
                               side_effect=[ValueError("失联"), ValueError("失联"), "idle", "retired", KeyboardInterrupt]))
        sleep = self.enter(patch.object(agent.time, "sleep"))
        with contextlib.redirect_stderr(io.StringIO()) as log, self.assertRaises(KeyboardInterrupt):
            agent.run()
        self.assertEqual(log.getvalue().count("失联"), 1)
        self.assertEqual([c.args for c in sleep.call_args_list], [(5,), (5,), (5,), (5,)])

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for a local TLS certificate")
    def test_https_verifies_ca_and_name_and_never_follows_redirects(self):
        seen = []
        center_post = self.post

        class Center(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, self.headers["Authorization"], payload))
                action = self.path.rsplit("/", 1)[1]
                if self.server.redirect and self.server.redirect[0] == action:
                    self.send_response(307)
                    self.send_header("Location", self.server.redirect[1])
                    self.end_headers()
                    return
                if self.server.error_body:
                    status, reply = 403, self.server.error_body
                else:
                    token = self.headers["Authorization"].removeprefix("Bearer ")
                    try:
                        reply = center_post(None, action, token, payload)
                        status = 200
                    except agent._HTTPStatus as error:
                        status, reply = error.status, {}
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        try:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Center)
        except PermissionError:
            self.skipTest("loopback listening is not permitted in this sandbox")
        self.addCleanup(server.server_close)
        config = self.root / "cert.cnf"
        cert, key = self.root / "tls.crt", self.root / "tls.key"
        config.write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=server\n"
                          "[dn]\nCN=localhost\n[server]\nsubjectAltName=DNS:localhost\n"
                          "basicConstraints=critical,CA:TRUE\n")
        subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.redirect = None
        server.error_body = None
        self.peer_ip = "::ffff:127.0.0.1"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        self.url = f"https://localhost:{port}"
        with self.assertRaisesRegex(ValueError, "TLS"):
            self.join()
        with self.assertRaisesRegex(ValueError, "TLS"):
            agent.join(f"https://127.0.0.1:{port}", "east", "", self.invite, ca_file=cert)
        self.assertEqual(seen, [])
        self.join(ca_file=cert)
        cert.unlink()  # The next process must use persisted trust and signing credentials.
        state = json.loads(self.path.read_text())
        restart = subprocess.run([sys.executable, "-B", str(MODULES / "cli.py"), "agent-once"],
                                 capture_output=True, text=True, timeout=20)
        self.assertEqual(restart.returncode, 0)
        self.assertEqual(restart.stdout.strip(), "idle")
        self.job = {"id": "inventory", "request": {"operation": "inventory"}}
        with patch.object(agent.node, "apply", return_value={"nodes": []}):
            self.assertEqual(agent.once(), "applied")
        operations = ["challenge", "register", "challenge", "poll", "challenge", "poll", "challenge", "ack"]
        self.assertEqual([entry[0] for entry in seen], ["/agent/v1/" + op for op in operations])
        self.assertTrue(all(auth == "Bearer " + self.invite for _, auth, _ in seen[:2]))
        self.assertTrue(all(auth == "Bearer " + state["key"] for _, auth, _ in seen[2:]))
        self.assertEqual(seen[1][2]["key_hash"], hashlib.sha256(state["key"].encode()).hexdigest())
        private_lines = self.signing_key.read_text().splitlines()
        wire = json.dumps(seen)
        self.assertFalse(any(line in wire for line in private_lines))

        for stage in ("challenge", "poll"):
            for target in (f"https://localhost:{port}/other", f"http://127.0.0.1:{port}/other"):
                server.redirect = (stage, target)
                count = len(seen)
                with self.assertRaisesRegex(ValueError, "307"):
                    agent.once()
                self.assertEqual(len(seen) - count, 1 if stage == "challenge" else 2)
        self.assertTrue(all(path.startswith("/agent/v1/") for path, _, _ in seen))

        server.redirect = None
        # Even a center that echoes submitted credentials in an error must not put them into daemon logs.
        server.error_body = {"detail": self.invite + state["key"]}
        with patch.object(agent.time, "sleep", side_effect=KeyboardInterrupt):
            with contextlib.redirect_stderr(io.StringIO()) as log, self.assertRaises(KeyboardInterrupt):
                agent.run()
        self.assertIn("HTTP 403", log.getvalue())
        output = log.getvalue() + restart.stderr + restart.stdout
        self.assertFalse(any(secret in output for secret in [self.invite, state["key"], *private_lines]))


if __name__ == "__main__":
    unittest.main()
