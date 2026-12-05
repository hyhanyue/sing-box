import copy
import datetime as dt
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src/subscription"))
import hub
import node_rotation
import rotation


def at(day, time):
    return int(dt.datetime.fromisoformat(f"2026-12-{day:02d}T{time}:00+08:00").timestamp())


class RotationTests(unittest.TestCase):
    def test_three_day_schedule_waits_for_ack_and_finishes_after_disable(self):
        source = {"retiring": False}
        state = {"revision": 10, "sources": {"east": source}}
        rotation.configure(state, 3, 5, 30, at(5, "02:00"))
        rotation.advance(state, at(5, "02:54"))
        self.assertIsNone(rotation.plan(source))
        rotation.advance(state, at(5, "02:55"))
        self.assertEqual(rotation.plan(source), {"phase": "prepare", "from": 0, "to": 1})
        self.assertEqual(state["credential_schedule"]["next_at"], at(8, "03:00"))
        rotation.configure(state, 3, 5, 30, at(6, "00:00"))
        self.assertEqual(state["credential_schedule"]["next_at"], at(8, "03:00"))
        rotation.advance(state, at(5, "03:04"))
        self.assertNotIn("credential_epoch", source)
        rotation.confirm(source, {"protocol_rotation": rotation.plan(source)})
        rotation.advance(state, at(5, "03:06"))
        self.assertEqual(source["credential_epoch"], 1)
        self.assertEqual(rotation.epochs(source), (0, 1))
        rotation.configure(state, 0, 5, 30, at(5, "03:07"))
        rotation.advance(state, at(5, "03:36"))
        self.assertEqual(rotation.plan(source)["phase"], "activate")
        rotation.confirm(source, {"protocol_rotation": rotation.plan(source)})
        rotation.advance(state, at(5, "03:36"))
        self.assertEqual(rotation.plan(source)["phase"], "clean")
        self.assertEqual(rotation.epochs(source), (1,))
        rotation.confirm(source, {"protocol_rotation": rotation.plan(source)})
        rotation.advance(state, at(8, "03:00"))
        self.assertIsNone(rotation.plan(source))
        self.assertEqual(state["revision"], 13)

    def test_catches_up_only_latest_window_and_supports_previous_day_preparation(self):
        state = {"revision": 1, "schedule": {"time": "00:03", "zone": "Asia/Shanghai"},
                 "sources": {"east": {"retiring": False}}}
        rotation.configure(state, 2, 10, 30, at(4, "12:00"))
        source = state["sources"]["east"]
        rotation.advance(state, at(4, "23:52"))
        self.assertIsNone(rotation.plan(source))
        rotation.advance(state, at(4, "23:53"))
        self.assertEqual(source["rotation"]["publish_at"], at(5, "00:03"))
        rotation.advance(state, at(14, "23:53"))
        self.assertEqual(source["rotation"]["publish_at"], at(15, "00:03"))
        self.assertEqual(state["credential_schedule"]["next_at"], at(17, "00:03"))
        self.assertEqual(rotation.epochs(source), (0, 2))
        rotation.advance(state, at(15, "12:30"))
        self.assertEqual(state["credential_generation"], 2)

    def test_supported_native_logins_rotate_once_even_with_unnamed_or_reordered_users(self):
        foreign = {"name": "sbsub-other-owner", "password": "test-share"}
        owner, salt = "a" * 32, "b" * 64
        for proto in sorted(node_rotation.PROTOCOLS):
            with self.subTest(proto=proto):
                key = "uuid" if proto == "vless" else "password"
                originals = ([str(uuid.uuid4()), str(uuid.uuid4())] if key == "uuid"
                             else ["private-one", "private-two"])
                users = [{key: originals[0]}, {key: originals[1], "name": "operator"}]
                if key == "uuid":
                    users[0]["flow"] = "xtls-rprx-vision"
                data = {"inbounds": [{"type": proto, "listen_port": 20001, "users": users + [foreign]}]}
                inbound = data["inbounds"][0]
                plan = {"phase": "prepare", "from": 0, "to": 1}
                self.assertTrue(node_rotation.update(data, owner, plan, salt))
                prepared = copy.deepcopy(inbound["users"])
                self.assertFalse(node_rotation.update(data, owner, plan, salt))
                self.assertEqual(prepared[:2], users)
                future = [u[key] for u in prepared[2:4]]
                self.assertEqual(len(set(future + originals)), 4)
                if key == "uuid":
                    self.assertEqual(uuid.UUID(future[0]).version, 4)
                    self.assertEqual(prepared[2]["flow"], "xtls-rprx-vision")
                else:
                    self.assertGreaterEqual(len(future[0]), 43)
                inbound["users"][:2] = reversed(inbound["users"][:2])
                plan["phase"] = "activate"
                self.assertTrue(node_rotation.update(data, owner, plan, salt))
                self.assertFalse(node_rotation.update(data, owner, plan, salt))
                self.assertEqual([u[key] for u in inbound["users"][:4]], future[::-1] + originals[::-1])
                plan["phase"] = "clean"
                self.assertTrue(node_rotation.update(data, owner, plan, salt))
                self.assertFalse(node_rotation.update(data, owner, plan, salt))
                self.assertEqual([u[key] for u in inbound["users"][:2]], future[::-1])
                self.assertEqual(inbound["users"][-1], foreign)
                self.assertEqual(inbound["listen_port"], 20001)

    def test_installed_cli_configures_and_displays_schedule_without_changing_credentials(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, SING_BOX_HOME=folder):
            hub.initialize("test.example", 18765)
            def cli(*args):
                return subprocess.run(["bash", str(REPO / "sing-box.sh"), "rotate", *args],
                                      capture_output=True, text=True, timeout=20)
            self.assertIn("关闭", cli().stdout)
            configured = cli("1", "--lead", "5", "--grace", "45")
            self.assertEqual(configured.returncode, 0, configured.stderr)
            self.assertIn("02:55", cli().stdout)
            self.assertIn("03:00", cli().stdout)
            state = hub.snapshot()
            self.assertEqual(state["credential_schedule"]["grace"], 45)
            self.assertNotIn("credential_generation", state)
            self.assertNotEqual(cli("1", "--lead", "1440").returncode, 0)
            self.assertNotEqual(cli("-3").returncode, 0)
            self.assertEqual(hub.snapshot(), state)
            self.assertIn("关闭", cli("off").stdout)
