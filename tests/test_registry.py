"""Exercise the outbound agent protocol against real publisher state and node reconciliation."""

import copy
import datetime
import json
import os
import secrets
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/subscription"))
import hub
import node
import registry


def registration(name, key):
    return {"name": name, "address": name + ".example.net", "key_hash": registry.digest(key)}


def receipt(job, nodes=None):
    request = job["request"]
    signature = (request["signature"] if request["operation"] == "inventory"
                 else node.account_signature(request["accounts"]))
    return {"owner": request["owner"], "revision": request["revision"], "signature": signature,
            "nodes": [] if nodes is None else nodes, "restarted": False}


class RegistryTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="sb-agent-registry-")
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        env = patch.dict(os.environ, SING_BOX_HOME=str(self.folder / "center"))
        env.start()
        self.addCleanup(env.stop)
        hub.initialize("center.example.net", 18765)
        self.keys = {}

    def join(self, name):
        invite = registry.invite()
        self.keys[name] = secrets.token_urlsafe(32)
        body = registration(name, self.keys[name])
        self.assertEqual(registry.route("register", invite, body), (200, {"registered": True}))
        return invite, body

    def poll(self, name):
        status, reply = registry.route("poll", self.keys[name], {"name": name})
        self.assertEqual(status, 200, reply)
        return reply["job"]

    def ack(self, name, job, data=None):
        payload = {"name": name, "id": job["id"], "receipt": data if data is not None else receipt(job)}
        self.assertEqual(registry.route("ack", self.keys[name], payload), (200, {"accepted": True}))
        return payload

    def test_invites_are_single_use_retryable_and_expiring(self):
        with patch("time.time", return_value=100):
            invite, initial = self.join("east")
            expiring = registry.invite(1)
            first_revision = hub.snapshot()["revision"]
        with patch("time.time", return_value=120):
            self.assertEqual(registry.route("register", invite, initial)[0], 200)
        with patch("time.time", return_value=5000):
            self.assertEqual(registry.route("register", invite, initial)[0], 403)
            self.assertEqual(hub.snapshot()["revision"], first_revision)
            self.assertEqual(registry.route("register", invite, dict(initial, address="elsewhere.test"))[0], 403)
            self.assertEqual(registry.route("register", invite, dict(initial, key_hash="1" * 64))[0], 403)
            self.assertEqual(registry.route("register", expiring, registration("late", "l" * 43))[0], 403)
            another = registry.invite()
            self.assertEqual(registry.route("register", another, dict(initial, key_hash="0" * 64))[0], 409)
            self.assertEqual(registry.route("register", another, dict(initial, name="clone"))[0], 409)
            self.assertEqual(registry.route("register", another, registration("valid", "k" * 43))[0], 200)
        stored = (hub.state_dir() / "state.json").read_text()
        for secret in (invite, expiring, another, self.keys["east"]):
            self.assertNotIn(secret, stored)
        for bad in (0, -1, True, 1.5):
            with self.assertRaises(ValueError):
                registry.invite(bad)

    def test_concurrent_enrollment_and_polls_are_idempotent(self):
        invite = registry.invite()
        keys = [secrets.token_urlsafe(32) for _ in range(2)]
        bodies = [registration("machine" + str(index), key) for index, key in enumerate(keys)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda body: registry.route("register", invite, body)[0], bodies))
            self.assertEqual(sorted(results), [200, 403])
            index = results.index(200)
            name = bodies[index]["name"]
            self.keys[name] = keys[index]
            jobs = list(pool.map(lambda _: self.poll(name), range(8)))
            self.assertTrue(all(job == jobs[0] for job in jobs))
            acks = list(pool.map(lambda _: self.ack(name, jobs[0]), range(8)))
            self.assertTrue(all(body == acks[0] for body in acks))
        self.assertIsNone(self.poll(name))

    def test_legacy_adapter_cannot_consume_signed_invites_or_serve_bound_records(self):
        import identity
        import signed_registry
        key = secrets.token_urlsafe(32)
        body = registration("east", key)
        code = signed_registry.invite()
        self.assertEqual(registry.route("register", code, body)[0], 403)
        path = self.folder / "east.pem"
        signed_body = dict(body, public_key=identity.ensure_key(path))
        peer = "127.0.0.1"
        status, challenge = signed_registry.route("challenge", code, {"name": "east", "action": "register"}, peer)
        self.assertEqual(status, 200)
        nonce = challenge["nonce"]
        signature = identity.sign(path, "register", "east", nonce, peer, signed_body)
        request = dict(signed_body, proof={"nonce": nonce, "signature": signature})
        self.assertEqual(signed_registry.route("register", code, request, peer)[0], 200)
        with patch.object(hub, "edit", side_effect=AssertionError("unsigned request reached state writer")):
            self.assertEqual(registry.route("register", code, body)[0], 403)
            self.assertEqual(registry.route("poll", key, {"name": "east"})[0], 403)
            self.assertEqual(registry.route("ack", key, {"name": "east", "id": "job", "error": "apply-failed"})[0], 403)
        legacy_code, _ = self.join("legacy")
        for action, bearer in (("register", legacy_code), ("poll", self.keys["legacy"]), ("ack", self.keys["legacy"])):
            challenge = {"name": "legacy", "action": action}
            self.assertEqual(signed_registry.route("challenge", bearer, challenge, peer)[0], 403)

    def test_machine_and_subscriber_identities_cannot_cross_sources(self):
        self.join("east")
        self.join("west")
        share = hub.grant("Alice", None).rsplit("/", 1)[-1]
        east_job, west_job = self.poll("east"), self.poll("west")
        self.assertNotEqual(east_job["request"]["accounts"][0]["password"], west_job["request"]["accounts"][0]["password"])
        self.assertNotIn(self.keys["west"], json.dumps(east_job))
        for key in (self.keys["east"], share, secrets.token_urlsafe(32)):
            self.assertEqual(registry.route("poll", key, {"name": "west"})[0], 403)
        wrong = {"name": "east", "id": west_job["id"], "receipt": receipt(west_job)}
        self.assertEqual(registry.route("ack", self.keys["east"], wrong)[0], 409)
        wrong["id"] = east_job["id"]
        self.assertEqual(registry.route("ack", self.keys["east"], wrong)[0], 400)
        self.assertEqual(hub.profile(share)[0], 503)
        hub.add_source("local", "local.example.net", None)
        with self.assertRaises(ValueError):
            hub.add_source("another-local", "second.example.net", None)
        with self.assertRaises(ValueError):
            hub.add_source("east", "shadow.example.net", "ssh-alias")
        active_invite = registry.invite()
        self.assertEqual(registry.route("register", active_invite, registration("attempt", share))[0], 409)
        self.assertEqual(registry.route("register", active_invite, registration("local", "r" * 43))[0], 409)

    def test_daily_and_manual_inventory_and_drift_repair(self):
        start = datetime.datetime(2026, 1, 1, 0, 0, tzinfo=datetime.timezone.utc).timestamp()
        with patch("time.time", return_value=start):
            hub.schedule("03:15", "UTC")
            self.join("east")
            hub.grant("Alice", None)
            initial = self.poll("east")
            self.ack("east", initial)
            self.assertIsNone(self.poll("east"))
            self.assertFalse(hub.reconcile(force=True))
            manual = self.poll("east")
            self.assertEqual(manual["request"]["operation"], "inventory")
            self.assertNotIn("accounts", manual["request"])
            self.assertFalse(hub.reconcile(force=True))
            self.assertEqual(self.poll("east"), manual)
            self.ack("east", manual)
            self.assertTrue(hub.reconcile())
        with patch("time.time", return_value=start + 4 * 3600):
            daily = self.poll("east")
            self.assertEqual(daily["request"]["operation"], "inventory")
            self.assertNotIn("accounts", daily["request"])
            failed = {"name": "east", "id": daily["id"], "error": "apply-failed"}
            self.assertEqual(registry.route("ack", self.keys["east"], failed)[0], 200)
            repair = self.poll("east")
            self.assertEqual(repair["request"], initial["request"])
            self.assertNotEqual(repair["id"], daily["id"])
            self.assertEqual(registry.route("ack", self.keys["east"], failed)[0], 200)
            self.ack("east", repair)
            self.assertIsNone(self.poll("east"))
            self.assertNotIn("last_error", hub.snapshot()["sources"]["east"])

    def test_expiry_invalidates_in_flight_even_without_central_tick(self):
        self.join("east")
        with patch("time.time", return_value=100):
            link = hub.grant("short", 1).rsplit("/", 1)[-1]
            job = self.poll("east")
            old = {"name": "east", "id": job["id"], "receipt": receipt(job)}
        with patch("time.time", return_value=86500):
            self.assertEqual(registry.route("ack", self.keys["east"], old)[0], 409)
            self.assertEqual(hub.profile(link)[0], 404)
            new = self.poll("east")
            self.assertEqual(new["request"]["accounts"], [])
            self.ack("east", new)
            self.assertEqual(registry.route("ack", self.keys["east"], old)[0], 409)

    def test_retirement_survives_lost_ack_and_cannot_rebind_old_key(self):
        invite, body = self.join("east")
        key = self.keys["east"]
        hub.grant("Alice", None)
        old = self.poll("east")
        self.ack("east", old)
        hub.remove_source("east")
        self.assertFalse(hub.reconcile())
        retiring = self.poll("east")
        self.assertEqual(retiring["request"]["operation"], "retire")
        self.assertEqual(retiring["request"]["accounts"], [])
        final = self.ack("east", retiring)
        self.assertTrue(hub.reconcile())
        self.assertEqual(registry.route("register", invite, body)[0], 403)
        self.assertEqual(registry.route("ack", key, final)[0], 200)
        self.assertEqual(registry.route("poll", key, {"name": "east"})[0], 410)
        self.assertEqual(registry.route("register", registry.invite(), body)[0], 409)
        self.join("east")
        self.assertNotEqual(self.poll("east")["request"]["accounts"], old["request"]["accounts"])
        self.assertEqual(registry.route("ack", key, final)[0], 200)
        self.assertTrue(registry.pending(hub.snapshot(), hub.snapshot()["sources"]["east"]))

    def test_malformed_and_untrusted_fields_never_reach_profiles(self):
        self.join("east")
        key = self.keys["east"]
        for action, payload in [("poll", []), ("register", {"name": []}), ("poll", {"name": "bad/name"}),
                                ("ack", {"name": "east", "id": []}), ("poll", {"name": "east", "ssh": "root@host"})]:
            self.assertEqual(registry.route(action, key, payload)[0], 400)
        job = self.poll("east")
        good = {"name": "node", "type": "trojan", "port": 443, "udp": True, "skip-cert-verify": False,
                "network": "ws", "ws-opts": {"headers": {"Host": "example.net"}, "path": "/public"}}
        for extra in [{"password": "secret"}, {"private-key": "secret"}, {"dns": {}}, {"dialer-proxy": "west/node"},
                      {"skip-cert-verify": True}, {"server": {"bad": "type"}}, {"tls": False}, {"network": "tcp"},
                      {"ws-opts": {"path": "/ok", "headers": {"Authorization": "sensitive"}}},
                      {"ws-opts": {"path": "/ok", "private-key": "bad"}}, {"ws-opts": []}, {"name": []}]:
            invalid = receipt(job, [dict(good, **extra)])
            self.assertEqual(registry.route("ack", key, {"name": "east", "id": job["id"], "receipt": invalid})[0], 400)
        valid = self.ack("east", job, receipt(job, [good]))
        self.assertEqual(hub.snapshot()["sources"]["east"]["nodes"], [good])
        conflict = copy.deepcopy(valid)
        conflict["receipt"]["nodes"] = []
        self.assertEqual(registry.route("ack", key, conflict)[0], 409)

    def test_public_schema_accepts_protocol_fields_emitted_by_the_node(self):
        self.join("east")
        job = self.poll("east")
        metadata = []
        for protocol in ("vless", "trojan", "anytls"):
            for transport in (("tcp", "ws", "httpupgrade", "http") if protocol != "anytls" else ("tcp",)):
                name = protocol + "-" + transport
                tls = {"enabled": True, "server_name": "node.example.net", "certificate_path": "cert.pem"}
                inbound = {"type": protocol, "listen_port": 443, "tls": tls, "users": [{"flow": "xtls-rprx-vision"}]}
                if transport != "tcp":
                    inbound["transport"] = {"type": transport, "path": "/public", "headers": {"Host": "front.example.net"}}
                with patch.object(node, "certificate_pin", return_value="2a" * 32), patch.object(node, "frontend_port", return_value=8443):
                    metadata.append(node.describe({}, inbound, name, self.folder))
        key = secrets.token_urlsafe(32)
        inbound = {"type": "vless", "listen_port": 443, "users": [{"flow": "xtls-rprx-vision"}],
                   "tls": {"server_name": "real.example.net", "reality": {"enabled": True, "short_id": ["aabb"]}}}
        metadata.append(node.describe({"outbounds": [{"tag": "public_key_" + key}]}, inbound, "reality", self.folder))
        self.ack("east", job, receipt(job, metadata))
        self.assertEqual(hub.snapshot()["sources"]["east"]["nodes"], metadata)

    def test_two_real_agents_reconcile_revocation_after_one_reconnects(self):
        for name in ("east", "west"):
            self.join(name)
            local = self.folder / name
            (local / "conf").mkdir(parents=True)
            (local / "config.json").write_text("{}")
            inbound = {"type": "anytls", "listen_port": 443, "users": [{"password": "original"}],
                       "tls": {"enabled": True, "certificate_provider": {"type": "acme", "domain": [name + ".example.net"]}}}
            (local / "conf/secure.json").write_text(json.dumps({"inbounds": [inbound]}))

        def round_trip(name):
            job = self.poll(name)
            local = self.folder / name
            with patch.object(node, "core_dir", return_value=local), patch.object(node.subprocess, "run"), patch.object(node, "restart"):
                result = node.apply(job["request"])
            self.ack(name, job, result)

        def stored(name):
            config = json.loads((self.folder / name / "conf/secure.json").read_text())
            return {u["password"] for u in config["inbounds"][0]["users"]}

        alice = hub.grant("Alice", None).rsplit("/", 1)[-1]
        bob = hub.grant("Bob", None).rsplit("/", 1)[-1]
        passwords = {name: self.poll(name)["request"]["accounts"] for name in ("east", "west")}
        for name in passwords:
            round_trip(name)
            self.assertEqual(stored(name), {"original"} | {u["password"] for u in passwords[name]})
        saved = hub.profile(bob)
        self.assertEqual(saved[0], 200)
        hub.revoke("Alice")
        self.assertEqual(hub.profile(alice)[0], 404)
        with patch.object(hub, "deliver", side_effect=AssertionError("hub attempted an inbound connection")):
            self.assertFalse(hub.reconcile())
        round_trip("east")
        self.assertFalse(hub.reconcile())
        self.assertEqual(len(stored("east")), 2)
        self.assertEqual(len(stored("west")), 3)
        self.assertEqual(hub.profile(bob), saved)
        round_trip("west")
        self.assertTrue(hub.reconcile())
        self.assertEqual(len(stored("west")), 2)
        self.assertEqual(hub.profile(bob), saved)
        for name in passwords:
            own = hub.account(hub.snapshot()["shares"]["Bob"], hub.snapshot()["sources"][name]["credential_scope"])
            self.assertEqual(stored(name), {"original", own["password"]})


if __name__ == "__main__":
    unittest.main()
