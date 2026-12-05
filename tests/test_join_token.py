"""Verify IP-only enrollment through real TLS, the production CLI and the signed registry."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

MODULES = Path(__file__).resolve().parents[1] / "src/subscription"
sys.path.insert(0, str(MODULES))
import agent
import cli
import enrollment
import hub
import identity


AUTHORITY = "center.join-test.invalid"
# Stand in for the connection peer that Caddy observes on a public node.
# TCP in every test stays on the local loopback interface.
NODE_PEER = "1.1.1.1"


def sha256(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def certificate_chain(folder):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=folder, check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-new", "-x509", *key, "-days", "1", "-subj", "/CN=Join Test Root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    contexts = []
    for serial, domain in enumerate((AUTHORITY, "other.join-test.invalid"), 1):
        openssl("req", "-new", *key, "-subj", "/CN=" + domain, "-keyout", "leaf.key", "-out", "leaf.csr")
        (folder / "leaf.ext").write_text(f"basicConstraints=CA:FALSE\nsubjectAltName=DNS:{domain}\n"
                                        "extendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-days", "1", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", str(serial),
                "-in", "leaf.csr", "-extfile", "leaf.ext", "-out", "leaf.pem")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(folder / "leaf.pem", folder / "leaf.key")
        contexts.append(tls)
    return contexts


class RecordingCenter(cli.SubscriptionHandler):
    def do_POST(self):
        length = int(self.headers["Content-Length"])
        raw = self.rfile.read(length)
        bearer = self.headers["Authorization"].removeprefix("Bearer ")
        self.server.events.append({
            "action": self.path.rsplit("/", 1)[1],
            "host": self.headers["Host"],
            "destination": self.connection.getsockname()[:2],
            "bearer_hash": sha256(bearer),
            "body": json.loads(raw),
        })
        self.headers["X-Sing-Box-Peer"] = NODE_PEER
        stream = self.rfile
        try:
            self.rfile = io.BytesIO(raw)
            super().do_POST()
        finally:
            self.rfile = stream


@unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL 3 to generate TLS and machine keys")
class JoinTokenTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="sb-join-token-")))
        self.ca = self.root / "ca.pem"
        self.stack.enter_context(patch.object(hub, "state_dir", return_value=self.root / "center" / "subscription"))
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)

    def listen(self, ip="127.0.0.1"):
        class Server(ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ":" in ip else socket.AF_INET

        try:
            httpd = Server((ip, 0), RecordingCenter)
        except PermissionError:
            self.skipTest("this sandbox cannot listen on loopback")
        except OSError:
            if ip == "::1":
                self.skipTest("IPv6 loopback unavailable")
            raise
        self.stack.callback(httpd.server_close)
        correct, other = certificate_chain(self.root)
        httpd.names = []
        httpd.events = []
        httpd.wrong_cert = False

        def identify(ssl_socket, name, _context):
            httpd.names.append(name)
            if httpd.wrong_cert:
                ssl_socket.context = other

        correct.set_servername_callback(identify)
        httpd.socket = correct.wrap_socket(httpd.socket, server_side=True)
        worker = threading.Thread(target=httpd.serve_forever, daemon=True)
        worker.start()
        self.stack.callback(worker.join, 3)
        self.stack.callback(httpd.shutdown)
        port = httpd.server_address[1]
        hub.initialize(AUTHORITY, 18765 if port != 18765 else 18766, port)
        return httpd

    def run_cli(self, *args, stdin="", home=None):
        stdout = io.StringIO()
        with patch.object(sys, "argv", ["cli", *args]), patch.object(sys, "stdin", io.StringIO(stdin)), \
                patch.dict(os.environ, SING_BOX_HOME=str(home or self.root / "node")), contextlib.redirect_stdout(stdout):
            self.assertEqual(cli.main(), 0)
        return stdout.getvalue().strip()

    def token(self):
        value = self.run_cli("token", "--minutes", "1", "--ca-file", str(self.ca))
        self.assertEqual(len(value.splitlines()), 1)
        self.assertTrue(value and "PRIVATE KEY" not in value)
        return value

    def node(self, name):
        home = self.root / name
        (home / "conf").mkdir(parents=True)
        (home / "config.json").write_text("{}")
        return home

    @contextlib.contextmanager
    def no_domain_lookup(self):
        resolver = socket.getaddrinfo

        def resolve(host, *args, **kwargs):
            if host in (AUTHORITY, AUTHORITY.encode()):
                raise AssertionError("the certificate authority name must never be resolved as the TCP destination")
            return resolver(host, *args, **kwargs)

        with patch.object(socket, "getaddrinfo", side_effect=resolve):
            yield

    def test_only_ip_and_token_registers_and_restarts_with_the_persisted_identity(self):
        center = self.listen()
        home = self.node("first")
        token = self.token()
        with self.no_domain_lookup(), patch.object(cli, "enable_agent_service") as enable:
            output = self.run_cli("join", "127.0.0.1", stdin=token + "\n", home=home)
        enable.assert_called_once_with()
        self.assertFalse(token in output)
        state_file = home / "subscription-agent/state.json"
        state = json.loads(state_file.read_text())
        machine_key = state["key"]
        public = identity.public_key(state_file.with_name(agent.KEY_FILE))
        registration = next(event for event in center.events if event["action"] == "register")
        body = registration["body"]
        self.assertTrue(registration["bearer_hash"] != sha256(machine_key))
        self.assertEqual(body["key_hash"], sha256(machine_key))
        self.assertEqual(body["public_key"], public)
        self.assertEqual(body["name"], state["name"])
        self.assertFalse(machine_key in json.dumps(body) or "PRIVATE KEY" in json.dumps(body))
        self.assertFalse(token in state_file.read_text())
        source = hub.snapshot()["sources"][state["name"]]
        self.assertEqual((source["public_key"], source["address"], source["peer_ip"]), (public, NODE_PEER, NODE_PEER))
        self.assertEqual(hub.snapshot().get("invites", {}), {})

        # A new process reads only the node's files. Expire the enrollment interval
        # at the center and remove the original CA file in case a path was cached.
        self.ca.unlink()
        with patch("time.time", return_value=time.time() + 3600):
            cmd = [sys.executable, "-B", str(MODULES / "cli.py"), "agent-once"]
            fresh = subprocess.run(cmd, env=dict(os.environ, SING_BOX_HOME=str(home)), capture_output=True,
                                   timeout=12, text=True)
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        self.assertFalse(machine_key in fresh.stdout + fresh.stderr or token in fresh.stdout + fresh.stderr)
        self.assertEqual(source["public_key"], identity.public_key(state_file.with_name(agent.KEY_FILE)))
        polls = [event for event in center.events if event["action"] in ("poll", "ack")]
        self.assertEqual({event["action"] for event in polls}, {"poll", "ack"})
        self.assertTrue(all(e["bearer_hash"] == sha256(machine_key) and "signature" in e["body"]["proof"]
                            for e in polls))
        self.assertEqual(sum(e["action"] == "register" for e in center.events), 1)
        self.assertEqual(set(center.names), {AUTHORITY})
        self.assertEqual({e["host"] for e in center.events}, {f"{AUTHORITY}:{center.server_port}"})
        self.assertEqual({e["destination"] for e in center.events}, {("127.0.0.1", center.server_port)})

    def test_wrong_certificate_name_refuses_connection_before_sending_authorization(self):
        center = self.listen()
        center.wrong_cert = True
        home = self.node("untrusted")
        token = self.token()
        with self.no_domain_lookup(), patch.object(cli, "enable_agent_service") as enable, self.assertRaises(ValueError):
            self.run_cli("join", "127.0.0.1", stdin=token + "\n", home=home)
        enable.assert_not_called()
        self.assertEqual(center.names, [AUTHORITY])
        self.assertEqual(center.events, [])
        self.assertEqual(hub.snapshot()["sources"], {})
        center.wrong_cert = False
        with self.no_domain_lookup(), patch.object(cli, "enable_agent_service") as enable:
            self.run_cli("join", "127.0.0.1", "--no-enable", stdin=token + "\n", home=home)
        enable.assert_not_called()
        self.assertEqual(len(hub.snapshot()["sources"]), 1)

    def test_same_hostnames_get_independent_automatic_source_names(self):
        self.listen()
        with self.no_domain_lookup(), patch.object(socket, "gethostname", return_value="localhost"), \
                patch.object(cli, "enable_agent_service") as enable:
            for n in ("first", "second"):
                self.run_cli("join", "127.0.0.1", "--no-enable", stdin=self.token() + "\n", home=self.node(n))
        enable.assert_not_called()
        records = hub.snapshot()["sources"]
        self.assertEqual(len(records), 2)
        self.assertEqual(len({v["public_key"] for v in records.values()}), 2)
        self.assertEqual(len({v["agent_key_hash"] for v in records.values()}), 2)

    def test_ipv6_literal_keeps_the_dns_authority_and_token_port(self):
        center = self.listen("::1")
        home = self.node("v6")
        token = self.token()
        with self.no_domain_lookup(), patch.object(cli, "enable_agent_service") as enable:
            self.run_cli("join", "::1", "--no-enable", stdin=token + "\n", home=home)
        enable.assert_not_called()
        self.assertEqual(set(center.names), {AUTHORITY})
        self.assertEqual({e["destination"] for e in center.events}, {("::1", center.server_port)})
        self.assertEqual({e["host"] for e in center.events}, {f"{AUTHORITY}:{center.server_port}"})

    def test_bad_bootstrap_parameters_neither_mint_nor_transmit_a_secret(self):
        hub.initialize(AUTHORITY, 18765, 8443)
        for minutes in ("0", "61"):
            with self.subTest(minutes=minutes), self.assertRaises(ValueError):
                self.run_cli("token", "--minutes", minutes)
        self.ca.write_text("-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----\n")
        with self.assertRaises(ValueError):
            self.run_cli("token", "--ca-file", str(self.ca))
        self.assertFalse(hub.snapshot().get("invites"))

        token = self.run_cli("token")
        secret, origin, ca = enrollment.unpack(token)
        self.assertEqual((origin, ca), ("https://" + AUTHORITY + ":8443", None))
        invites = hub.snapshot()["invites"]
        self.assertEqual(set(invites), {sha256(secret)})
        self.assertIsNone(invites[sha256(secret)]["peer_ip"])
        bad_token = token.split(".")[0] + ".%25." + secret
        with patch.object(agent, "_post") as post:
            for target, code in (("127.0.0.1:443", token), ("https://other.invalid", token),
                                 ("http://127.0.0.1", token), ("127.0.0.1", bad_token)):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    self.run_cli("join", target, "--no-enable", stdin=code + "\n")
            post.assert_not_called()
        self.assertEqual(hub.snapshot()["invites"], invites)


if __name__ == "__main__":
    unittest.main()
