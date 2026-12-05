"""Exercise the public machine protocol with real Ed25519 keys and isolated center state."""

import base64
import copy
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/subscription"))
import hub
import identity
import registry
import rotation
import signed_registry as signed
from test_registry import receipt


IP = "1.1.1.1"
MAPPED = "::ffff:1.1.1.1"
NEW_IP = "2606:4700:4700::1111"


class SignedRegistryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="sb-signed-registry-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for change in (patch.dict(os.environ, SING_BOX_HOME=str(root / "center")),
                       patch.object(signed, "_challenges", OrderedDict()), patch.object(signed, "_counts", Counter())):
            change.start()
            self.addCleanup(change.stop)
        hub.initialize("center.example.net", 18765)
        self.key = root / "east.pem"
        self.public = identity.ensure_key(self.key)
        self.other = root / "west.pem"
        self.other_public = identity.ensure_key(self.other)
        self.token = secrets.token_urlsafe(32)
        self.code = signed.invite(peer_ip=MAPPED)
        self.registration = {"name": "east", "address": "", "key_hash": registry.digest(self.token),
                             "public_key": self.public}

    def prepare(self, action, bearer, body, ip=IP, key=None):
        status, challenge = signed.route("challenge", bearer, {"action": action, "name": body["name"]}, ip)
        self.assertEqual(status, 200, challenge)
        self.assertEqual(challenge["peer_ip"], identity.normalize_ip(ip))
        nonce = challenge["nonce"]
        signature = identity.sign(key or self.key, action, body["name"], nonce, challenge["peer_ip"], body)
        return dict(body, proof={"nonce": nonce, "signature": signature})

    def send(self, action, bearer, body, ip=IP, key=None):
        return signed.route(action, bearer, self.prepare(action, bearer, body, ip, key), ip)

    def enroll(self):
        self.assertEqual(self.send("register", self.code, self.registration), (200, {"registered": True}))

    def job(self, ip=IP):
        status, response = self.send("poll", self.token, {"name": "east"}, ip)
        self.assertEqual(status, 200, response)
        return response["job"]

    def test_signed_local_changes_supersede_unconfirmed_notices_and_publish_on_ack(self):
        self.enroll()
        base = self.job()
        def ack(job, nodes=None):
            return self.send("ack", self.token, {"name": "east", "id": job["id"], "receipt": receipt(job, nodes)})
        self.assertEqual(ack(base)[0], 200)
        poll = {"name": "east", "inventory_notice": "a" * 64}
        signed_poll = self.prepare("poll", self.token, poll)
        self.assertEqual(signed.route("poll", self.token, dict(signed_poll, inventory_notice="b" * 64), IP)[0], 403)
        self.assertEqual(signed.route("challenge", self.code, {"name": "east", "action": "poll"}, IP)[0], 403)
        self.assertEqual(self.send("poll", self.token, dict(poll, inventory_notice="invalid"))[0], 400)
        self.assertIsNone(self.job())
        first = self.send("poll", self.token, poll)[1]["job"]
        self.assertEqual(first["request"]["operation"], "inventory")
        self.assertNotIn("accounts", first["request"])
        self.assertEqual(self.send("poll", self.token, poll)[1]["job"], first)
        poll["inventory_notice"] = "b" * 64
        current = self.send("poll", self.token, poll)[1]["job"]
        self.assertNotEqual(first["id"], current["id"])
        self.assertEqual(ack(first)[0], 409)
        nodes = [{"name": "new", "type": "trojan", "port": 24001, "skip-cert-verify": False}]
        self.assertEqual(ack(current, nodes)[0], 200)
        self.assertEqual(ack(current, nodes)[0], 200)
        self.assertEqual(hub.snapshot()["sources"]["east"]["nodes"], nodes)
        self.assertEqual(self.send("poll", self.token, poll), (200, {"job": None, "inventory_notice": "b" * 64}))
        poll["inventory_notice"] = "c" * 64
        deletion = self.send("poll", self.token, poll)[1]["job"]
        self.assertEqual(ack(deletion, [dict(nodes[0], password="private")])[0], 400)
        self.assertEqual(hub.snapshot()["sources"]["east"]["nodes"], nodes)
        self.assertEqual(ack(deletion, [])[0], 200)
        self.assertEqual(hub.snapshot()["sources"]["east"]["nodes"], [])

    def test_signed_rotation_requires_a_generation_receipt_before_switch_and_removal(self):
        self.enroll()
        hub.grant("Alice", None)
        base = self.job()
        def ack(job, *, echo=True):
            result = receipt(job)
            if echo and "protocol_rotation" in job["request"]:
                result["protocol_rotation"] = job["request"]["protocol_rotation"]
            return self.send("ack", self.token, {"name": "east", "id": job["id"], "receipt": result})
        self.assertEqual(ack(base)[0], 200)
        with hub.edit() as state:
            rotation.configure(state, 1, 10, 30, 0)
            publish = state["credential_schedule"]["next_at"]
        with patch("time.time", return_value=publish - 600):
            prepare = self.job()
            self.assertEqual(prepare["request"]["protocol_rotation"]["phase"], "prepare")
            self.assertEqual(len(prepare["request"]["accounts"]), 2)
            self.assertEqual(ack(prepare, echo=False)[0], 400)
        with patch("time.time", return_value=publish + 60):
            self.assertNotIn("credential_epoch", hub.snapshot()["sources"]["east"])
            self.assertEqual(self.job()["id"], prepare["id"])
            self.assertEqual(ack(prepare)[0], 200)
            activate = self.job()
            self.assertEqual(activate["request"]["protocol_rotation"]["phase"], "activate")
            self.assertEqual(hub.snapshot()["sources"]["east"]["credential_epoch"], 1)
            self.assertEqual(ack(activate)[0], 200)
        with patch("time.time", return_value=publish + 31 * 60):
            clean = self.job()
            self.assertEqual(clean["request"]["protocol_rotation"]["phase"], "clean")
            self.assertEqual(clean["request"]["accounts"], prepare["request"]["accounts"][1:])
            self.assertEqual(ack(clean)[0], 200)
            self.assertIsNone(self.job())

    def test_verify_the_wire_body_before_deriving_default_address(self):
        request = self.prepare("register", self.code, self.registration, MAPPED)
        self.assertEqual(signed.route("register", self.code, dict(request, address=IP), IP)[0], 403)
        self.assertEqual(signed.route("register", self.code, request, IP)[0], 403)
        self.assertNotIn("east", hub.snapshot()["sources"])
        request = self.prepare("register", self.code, self.registration, MAPPED)
        original = copy.deepcopy(request)
        self.assertEqual(signed.route("register", self.code, request, IP), (200, {"registered": True}))
        self.assertEqual(request, original)
        state = hub.snapshot()
        source = state["sources"]["east"]
        self.assertEqual((source["peer_ip"], source["address"], source["public_key"]), (IP, IP, self.public))
        self.assertTrue(source["address_auto"])
        self.enroll()  # Lost enrollment response, fresh challenge.
        for change in ({"public_key": self.other_public}, {"key_hash": "0" * 64}, {"address": "other.example.net"},
                       {"address": IP}):
            key = self.other if "public_key" in change else self.key
            self.assertEqual(self.send("register", self.code, dict(self.registration, **change), key=key)[0], 403)
        self.assertEqual(hub.snapshot(), state)
        for secret in (self.code, self.token, request["proof"]["nonce"], request["proof"]["signature"]):
            self.assertNotIn(secret, json.dumps(state))

    def test_only_authorized_bearer_name_and_ip_can_receive_a_challenge(self):
        challenge = {"action": "register", "name": "east"}
        share = hub.grant("Alice", None).rsplit("/", 1)[1]
        with patch.object(hub, "edit", side_effect=AssertionError("unauthenticated write lock")):
            for bearer, body, ip in ((self.code, challenge, NEW_IP), (self.code, challenge, ""),
                                     (self.code, challenge, "bad.example.net"), (share, challenge, IP),
                                     (self.token, challenge, IP), (self.code, dict(challenge, action="poll"), IP)):
                self.assertEqual(signed.route("challenge", bearer, body, ip)[0], 403)
            for body in ({"name": "east"}, dict(challenge, name="bad/name"), dict(challenge, action=[]),
                         dict(challenge, proof={}), dict(challenge, action="challenge")):
                self.assertEqual(signed.route("challenge", self.code, body, IP)[0], 400)
            self.assertFalse(signed._challenges)
            self.assertFalse(signed._counts)
            self.assertEqual(signed.route("register", self.code, self.registration, IP)[0], 403)
        self.enroll()
        name = {"name": "east"}
        forged = self.prepare("poll", self.token, name, key=self.other)
        with patch.object(hub, "edit", side_effect=AssertionError("invalid proof reached writer")):
            self.assertEqual(signed.route("poll", self.token, forged, IP)[0], 403)
            for op in ("poll", "ack"):
                for bearer, source, ip in ((self.code, "east", IP), (self.token, "west", IP),
                                           (self.token, "east", NEW_IP), (share, "east", IP)):
                    self.assertEqual(signed.route("challenge", bearer, {"action": op, "name": source}, ip)[0], 403)
            self.assertEqual(signed.route("poll", self.token, name, IP)[0], 403)

    def test_nonce_is_bound_to_bearer_action_name_and_peer(self):
        code = signed.invite()
        other_code = signed.invite()
        request = self.prepare("register", code, self.registration)
        for bearer, body, ip in ((other_code, request, IP), (code, dict(request, name="west"), IP),
                                 (code, request, NEW_IP)):
            self.assertEqual(signed.route("register", bearer, body, ip)[0], 403)
        self.assertEqual(signed.route("register", code, request, IP)[0], 200)
        job = self.job()
        ack = {"name": "east", "id": job["id"], "receipt": receipt(job)}
        poll_proof = self.prepare("poll", self.token, {"name": "east"})["proof"]
        self.assertEqual(signed.route("ack", self.token, dict(ack, proof=poll_proof), IP)[0], 403)
        changed = self.prepare("ack", self.token, ack)
        changed["receipt"] = dict(ack["receipt"], restarted=True)
        self.assertEqual(signed.route("ack", self.token, changed, IP)[0], 403)
        self.assertEqual(self.job(), job)

    def test_cache_bounds_expiry_and_restart_allow_fresh_requests(self):
        other_code = signed.invite()
        challenge = {"action": "register", "name": "east"}
        with (patch.object(signed, "MAX_CHALLENGES", 3), patch.object(signed, "MAX_PER_BEARER", 2),
              patch("time.monotonic", return_value=100) as clock):
            stale = self.prepare("register", self.code, self.registration)
            self.assertEqual(signed.route("challenge", self.code, challenge, IP)[0], 200)
            self.assertEqual(signed.route("challenge", self.code, dict(challenge, name="elsewhere"), IP)[0], 429)
            self.assertEqual(signed.route("challenge", other_code, challenge, IP)[0], 200)
            self.assertEqual(signed.route("challenge", other_code, challenge, IP)[0], 429)
            clock.return_value += signed.CHALLENGE_TTL
            self.assertEqual(signed.route("register", self.code, stale, IP)[0], 403)
            fresh = self.prepare("register", self.code, self.registration)
            self.assertEqual(len(signed._challenges), 1)
            self.assertEqual(sum(signed._counts.values()), 1)
            # A restarted serving process has no outstanding nonces.
            with patch.object(signed, "_challenges", OrderedDict()), patch.object(signed, "_counts", Counter()):
                self.assertEqual(signed.route("register", self.code, fresh, IP)[0], 403)
                self.enroll()
                self.assertIsNotNone(self.job())

    def test_racing_registrations_install_one_identity_and_concurrent_jobs_are_idempotent(self):
        other_token = secrets.token_urlsafe(32)
        other_body = dict(self.registration, public_key=self.other_public, key_hash=registry.digest(other_token))
        requests = [self.prepare("register", self.code, self.registration),
                    self.prepare("register", self.code, other_body, key=self.other)]
        verify = identity.verify
        barrier = threading.Barrier(2)

        def simultaneous_verification(*args):
            result = verify(*args)
            barrier.wait(timeout=5)
            return result

        with ThreadPoolExecutor(max_workers=6) as pool:
            with patch.object(identity, "verify", side_effect=simultaneous_verification):
                statuses = list(pool.map(lambda req: signed.route("register", self.code, req, IP)[0], requests))
            self.assertEqual(sorted(statuses), [200, 403])
            if statuses[1] == 200:
                self.key, self.token = self.other, other_token
            source = hub.snapshot()["sources"]["east"]
            self.assertEqual(source["public_key"], identity.public_key(self.key))
            self.assertEqual(source["agent_key_hash"], registry.digest(self.token))
            single = self.prepare("poll", self.token, {"name": "east"})
            statuses = list(pool.map(lambda _: signed.route("poll", self.token, single, IP)[0], range(6)))
            self.assertEqual(sorted(statuses), [200] + [403] * 5)
            jobs = list(pool.map(lambda _: self.job(), range(6)))
            self.assertTrue(all(job == jobs[0] for job in jobs))
            ack = {"name": "east", "id": jobs[0]["id"], "receipt": receipt(jobs[0])}
            acks = list(pool.map(lambda _: self.send("ack", self.token, ack), range(6)))
            self.assertEqual(acks, [(200, {"accepted": True})] * 6)
        self.assertIsNone(self.job())

    def test_rebind_preserves_accounts_and_jobs_and_fences_old_requests(self):
        self.enroll()
        code = signed.invite()
        token = secrets.token_urlsafe(32)
        body = dict(self.registration, name="west", address="west.example.net",
                    key_hash=registry.digest(token), public_key=self.other_public)
        self.assertEqual(self.send("register", code, body, key=self.other)[0], 200)
        self.assertEqual(self.send("poll", token, {"name": "west"}, key=self.key)[0], 403)
        self.assertEqual(signed.route("challenge", self.token, {"name": "west", "action": "poll"}, IP)[0], 403)
        share = hub.grant("Alice", None).rsplit("/", 1)[1]
        job = self.job()
        nodes = [{"name": "direct", "type": "trojan", "port": 443, "skip-cert-verify": False}]
        ack = {"name": "east", "id": job["id"], "receipt": receipt(job, nodes)}
        pending = self.prepare("ack", self.token, ack)
        verify = identity.verify

        def move_during_verification(*args):
            result = verify(*args)
            signed.rebind("east", NEW_IP)
            return result

        with patch.object(identity, "verify", side_effect=move_during_verification):
            self.assertEqual(signed.route("ack", self.token, pending, IP)[0], 403)
        self.assertEqual(signed.route("challenge", self.token, {"name": "east", "action": "poll"}, IP)[0], 403)
        self.assertEqual(self.job(NEW_IP), job)
        self.assertEqual(self.send("ack", self.token, ack, NEW_IP), (200, {"accepted": True}))
        source = hub.snapshot()["sources"]["east"]
        self.assertEqual((source["address"], source["peer_ip"], source["public_key"]), (NEW_IP, NEW_IP, self.public))
        self.assertEqual(hub.profile(share)[0], 200)
        self.assertIn(('"server": "' + NEW_IP + '"').encode(), hub.profile(share)[1])
        self.assertIn(job["request"]["accounts"][0]["password"].encode(), hub.profile(share)[1])
        old = self.prepare("poll", self.token, {"name": "east"}, NEW_IP)
        signed.rebind("east", IP)
        signed.rebind("east", NEW_IP)
        self.assertEqual(signed.route("poll", self.token, old, NEW_IP)[0], 403)
        signed.rebind("west", NEW_IP)
        self.assertEqual(hub.snapshot()["sources"]["west"]["address"], "west.example.net")
        self.assertEqual(self.send("poll", token, {"name": "west"}, NEW_IP, self.other)[0], 200)
        # A locally authorized move can put a machine on a private network.
        signed.rebind("east", "10.0.0.17")
        self.assertEqual(hub.snapshot()["sources"]["east"]["address"], "10.0.0.17")
        self.assertEqual(signed.route("challenge", self.code, {"name": "east", "action": "register"}, "10.0.0.17")[0], 403)
        self.assertEqual(self.send("poll", self.token, {"name": "east"}, "10.0.0.17")[0], 200)

    def test_retired_machine_retries_only_its_authenticated_final_ack(self):
        self.enroll()
        hub.remove_source("east")
        job = self.job()
        self.assertEqual(job["request"]["operation"], "retire")
        final = {"name": "east", "id": job["id"], "receipt": receipt(job)}
        requests = [self.prepare("ack", self.token, final) for _ in range(2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda req: signed.route("ack", self.token, req, IP), requests))
        self.assertEqual(results, [(200, {"accepted": True})] * 2)
        self.assertFalse(hub.snapshot()["sources"])
        self.assertEqual(signed.route("challenge", self.code, {"name": "east", "action": "register"}, IP)[0], 403)
        self.assertEqual(signed.route("challenge", self.token, {"name": "east", "action": "ack"}, NEW_IP)[0], 403)
        self.assertEqual(self.send("ack", self.token, final, key=self.other)[0], 403)
        with self.assertRaises(ValueError):
            signed.rebind("east", NEW_IP)
        new_code, new_token = signed.invite(), secrets.token_urlsafe(32)
        self.assertEqual(self.send("register", new_code, self.registration)[0], 409)
        replacement = dict(self.registration, public_key=self.other_public, key_hash=registry.digest(new_token))
        self.assertEqual(self.send("register", new_code, replacement, key=self.other)[0], 200)
        self.assertEqual(self.send("ack", self.token, final), (200, {"accepted": True}))
        self.assertEqual(self.send("ack", self.token, dict(final, id="different"))[0], 410)
        self.assertEqual(self.send("poll", self.token, {"name": "east"})[0], 410)
        self.assertEqual(self.send("ack", new_token, final, key=self.other)[0], 409)

    def test_expiry_and_cancellation_are_rechecked_after_signature_verification(self):
        verify = identity.verify
        with patch("time.time", return_value=100) as clock:
            expiring = signed.invite(1)
            request = self.prepare("register", expiring, self.registration)

            def expire_invite(*args):
                clock.return_value = 160
                return verify(*args)

            with patch.object(identity, "verify", side_effect=expire_invite):
                self.assertEqual(signed.route("register", expiring, request, IP)[0], 403)
        pending = self.prepare("register", self.code, self.registration)

        def cancel(*args):
            self.assertEqual(signed.cancel_invites(), 1)
            return verify(*args)

        with patch.object(identity, "verify", side_effect=cancel):
            self.assertEqual(signed.route("register", self.code, pending, IP)[0], 403)
        self.assertFalse(hub.snapshot()["sources"])
        self.assertEqual(signed.cancel_invites(), 0)
        self.code = registry.invite()  # An unused invitation from a pre-signature center.
        self.enroll()
        with patch("time.time", return_value=100) as clock:
            hub.grant("short", 1)
            job = self.job()
            ack = {"name": "east", "id": job["id"], "receipt": receipt(job)}
            pending = self.prepare("ack", self.token, ack)
            clock.return_value += 86400
            self.assertEqual(signed.route("ack", self.token, pending, IP)[0], 409)
            self.assertEqual(self.job()["request"]["accounts"], [])

    def test_consumed_invite_expires_and_only_the_bound_long_term_identity_can_operate(self):
        register = {"action": "register", "name": "east"}
        name = {"name": "east"}
        verify = identity.verify
        with patch("time.time", return_value=100) as clock:
            self.code = signed.invite(1, peer_ip=IP)
            self.assertNotEqual(self.code, self.token)
            self.assertEqual(len(base64.urlsafe_b64decode(self.token + "=")), 32)
            self.enroll()
            self.assertEqual(hub.snapshot()["sources"]["east"]["enrollment_expires"], 160)
            clock.return_value = 159
            self.enroll()  # The first receipt was lost; all enrollment conditions still match.
            self.assertEqual(signed.route("challenge", self.code, dict(register, name="west"), IP)[0], 403)
            self.assertEqual(signed.route("challenge", self.code, register, NEW_IP)[0], 403)
            for action in ("poll", "ack"):
                self.assertEqual(signed.route("challenge", self.code, dict(name, action=action), IP)[0], 403)
            pending = self.prepare("register", self.code, self.registration)
            other_pending = self.prepare("register", self.code, self.registration)

            def expire_after_verification(*args):
                result = verify(*args)
                clock.return_value = 160
                return result

            with patch.object(identity, "verify", side_effect=expire_after_verification):
                self.assertEqual(signed.route("register", self.code, pending, IP)[0], 403)
            self.assertEqual(signed.route("register", self.code, other_pending, IP)[0], 403)
            self.assertEqual(signed.route("challenge", self.code, register, IP)[0], 403)
            clock.return_value += 86400
            job = self.job()
            ack = {"name": "east", "id": job["id"], "receipt": receipt(job)}
            for action, body in (("poll", name), ("ack", ack)):
                self.assertEqual(signed.route("challenge", self.token, dict(name, action=action), NEW_IP)[0], 403)
                self.assertEqual(signed.route(action, self.token, body, IP)[0], 403)
                self.assertEqual(self.send(action, self.token, body, key=self.other)[0], 403)
            self.assertEqual(self.send("ack", self.token, ack), (200, {"accepted": True}))
            self.assertIsNone(self.job())

    def test_v125_record_without_original_deadline_recovers_using_long_term_identity(self):
        self.enroll()
        with hub.edit() as state:
            del state["sources"]["east"]["enrollment_expires"]
        stored = hub.snapshot()["sources"]["east"]
        self.assertEqual(signed.route("challenge", self.code, {"name": "east", "action": "register"}, IP)[0], 403)
        job = self.job()
        ack = {"name": "east", "id": job["id"], "receipt": receipt(job)}
        self.assertEqual(self.send("ack", self.token, ack), (200, {"accepted": True}))
        self.assertIsNone(self.job())
        current = hub.snapshot()["sources"]["east"]
        for field in ("public_key", "peer_ip", "agent_key_hash"):
            self.assertEqual(current[field], stored[field])

    def test_draining_discards_an_inflight_invite_and_still_accepts_signed_retirement(self):
        self.enroll()
        code = signed.invite()
        late = dict(self.registration, name="late", public_key=self.other_public,
                    key_hash=registry.digest(secrets.token_urlsafe(32)))
        pending = self.prepare("register", code, late, key=self.other)
        verify = identity.verify

        def drain(*args):
            result = verify(*args)
            self.assertFalse(hub.retire_all())
            return result

        with patch.object(identity, "verify", side_effect=drain):
            self.assertEqual(signed.route("register", code, pending, IP)[0], 403)
        self.assertEqual(signed.cancel_invites(), 0)
        self.assertEqual(signed.route("challenge", code, {"name": "late", "action": "register"}, IP)[0], 403)
        with self.assertRaises(ValueError):
            signed.invite()
        job = self.job()
        self.assertEqual(job["request"]["operation"], "retire")
        final = {"name": "east", "id": job["id"], "receipt": receipt(job)}
        pending = self.prepare("ack", self.token, final)
        with patch.object(identity, "verify", side_effect=ValueError("backend unavailable")):
            self.assertEqual(signed.route("ack", self.token, pending, IP)[0], 503)
        self.assertEqual(self.send("ack", self.token, final), (200, {"accepted": True}))
        self.assertTrue(hub.retire_all())


if __name__ == "__main__":
    unittest.main()
