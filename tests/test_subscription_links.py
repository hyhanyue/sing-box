"""Exercise subscription link management through the installed sb entry point."""

import hashlib
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src/subscription"))

import hub


class SubscriptionLinks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = Path(directory.name)
        env = patch.dict(os.environ, SING_BOX_HOME=str(home))
        env.start()
        self.addCleanup(env.stop)
        self.sb = home / "sb"
        self.sb.symlink_to(REPO / "sing-box.sh")
        hub.initialize("sub.example.test", 18765)
        self.origin = "https://sub.example.test:58473"
        self.state_file = hub.state_dir() / "state.json"

    def cli(self, *args):
        result = subprocess.run([str(self.sb), "sub", *args], text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def legacy(self, name, expires=0):
        token = secrets.token_urlsafe(32)
        share = {"id": uuid.uuid4().hex, "secret": secrets.token_hex(32),
                 "token_hash": hashlib.sha256(token.encode()).hexdigest(), "expires": expires}
        with hub.edit() as state:
            state["shares"][name] = share
        return token, share

    def provision(self, *recipients):
        hub.add_source("one", "node.example.test", None)
        with hub.edit() as state:
            state["sources"]["one"].update(
                members=[state["shares"][name]["id"] for name in recipients],
                tags={"*": ["容灾"]}, nodes=[{"name": "test", "type": "trojan", "port": 8443}],
            )

    def test_add_list_filter_and_stable_urls(self):
        self.assertNotIn("https://", self.cli("link"))
        added = self.cli("link", "add", "小王", "--days", "7")
        entry, = hub.link_entries("小王")
        url = entry["url"]
        self.assertGreater(entry["expires"], time.time())
        self.assertIn(url, added.replace(url + "/fancyss", ""))
        self.assertIn(url + "/fancyss", added)
        self.assertNotIn(url, self.cli("status"))
        self.assertNotIn(url.rsplit("/", 1)[1], self.state_file.read_text())
        other = self.cli("grant", "Alice").strip()
        self.legacy("Expired", expires=1)
        before = self.state_file.read_bytes()
        shown = self.cli("link")
        for name, address in (("Alice", other), ("小王", url)):
            self.assertIn(name, shown)
            self.assertIn(address, shown.replace(address + "/fancyss", ""))
            self.assertIn(address + "/fancyss", shown)
        self.assertNotIn("Expired", shown)
        self.assertEqual(self.cli("link"), shown)
        tagged = self.cli("link", "--name", "小王", "--tag", "容灾")
        for path in ("", "/fancyss"):
            self.assertIn(url + path + "?tag=" + quote("容灾"), tagged)
        self.assertNotIn(other, tagged)
        self.assertNotIn("Alice", tagged)
        self.assertEqual(self.state_file.read_bytes(), before)
        self.cli("revoke", "Alice")
        self.assertNotIn(other, self.cli("link"))

    def test_revoke_batch_is_atomic_and_reissue_is_independent(self):
        urls = {name: hub.grant(name, None) for name in ("Alice", "Bob", "Keep")}
        before = hub.snapshot()
        failed = subprocess.run([str(self.sb), "sub", "link", "del", "Alice", "Unknown"],
                                text=True, capture_output=True, timeout=30)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("sb sub link", failed.stderr)
        self.assertEqual(hub.snapshot(), before)
        self.cli("link", "del", "Alice", "Bob")
        self.assertEqual(hub.snapshot()["revision"], before["revision"] + 1)
        self.assertEqual([entry["name"] for entry in hub.link_entries()], ["Keep"])
        for name in ("Alice", "Bob"):
            for fmt in ("fancyss", "clash"):
                self.assertEqual(hub.profile(urls[name].rsplit("/", 1)[1], fmt)[0], 404)
        self.assertEqual(hub.link_entries("Keep")[0]["url"], urls["Keep"])
        original = hub.account(before["shares"]["Alice"], "test-source")
        new_url = hub.grant("Alice", None)
        self.assertNotEqual(new_url, urls["Alice"])
        self.assertNotEqual(hub.account(hub.snapshot()["shares"]["Alice"], "test-source"), original)

    def test_legacy_client_can_recover_the_exact_url_once(self):
        token, original = self.legacy("Legacy")
        url = self.origin + "/s/" + token
        ready = hub.grant("Ready", None)
        shown = self.cli("link")
        self.assertIn("Legacy", shown)
        self.assertIn("刷新", shown)
        self.assertIn(ready, shown)
        self.assertNotIn(token, shown)
        self.assertEqual(hub.profile(token)[0], 503)
        self.provision("Legacy")
        revision = hub.snapshot()["revision"]
        self.assertEqual(hub.profile(secrets.token_urlsafe(32))[0], 404)
        self.assertEqual(hub.profile(token, tag="absent")[0], 404)
        self.assertIsNone(hub.link_entries("Legacy")[0]["url"])
        self.assertEqual(hub.profile(token, "fancyss", "容灾")[0], 200)
        migrated = hub.snapshot()
        self.assertEqual(migrated["revision"], revision)
        for key, value in original.items():
            self.assertEqual(migrated["shares"]["Legacy"][key], value)
        self.assertEqual(hub.link_entries("Legacy")[0]["url"], url)
        self.assertIn(url + "/fancyss", self.cli("link", "--name", "Legacy"))
        self.assertNotIn(token, self.state_file.read_text())
        self.assertEqual(self.state_file.stat().st_mode & 0o077, 0)
        self.assertEqual(hub.profile(token)[0], 200)
        self.assertEqual(hub.snapshot(), migrated)

    def test_missing_key_keeps_serving_and_migration_retries(self):
        url = hub.grant("Ready", None)
        token, _ = self.legacy("Legacy")
        self.provision("Ready", "Legacy")
        key = hub.state_dir() / "link-key.pem"
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        backup = key.with_suffix(".backup")
        key.rename(backup)
        before = hub.snapshot()
        with self.assertRaises(ValueError):
            hub.link_entries("Ready")
        with self.assertRaises(ValueError):
            hub.grant("Another", None)
        self.assertEqual(hub.profile(url.rsplit("/", 1)[1])[0], 200)
        self.assertEqual(hub.profile(token)[0], 200)
        self.assertEqual(hub.snapshot(), before)
        self.assertFalse(key.exists())
        backup.rename(key)
        self.assertEqual(hub.link_entries("Ready")[0]["url"], url)
        self.assertEqual(hub.profile(token)[0], 200)
        self.assertEqual(hub.link_entries("Legacy")[0]["url"], self.origin + "/s/" + token)

    def test_late_legacy_download_cannot_restore_a_revoked_grant(self):
        token, _ = self.legacy("Legacy")
        self.provision("Legacy")
        render = hub.clash_yaml

        def regrant_while_rendering(*args):
            hub.revoke("Legacy")
            hub.grant("Legacy", None)
            return render(*args)

        with patch.object(hub, "clash_yaml", side_effect=regrant_while_rendering):
            self.assertEqual(hub.profile(token), (404, b""))
        self.assertNotIn(token, hub.link_entries("Legacy")[0]["url"])
        self.assertEqual(hub.profile(token), (404, b""))

    def menu(self, answers):
        return subprocess.run([str(self.sb), "sub", "link", "--menu"], input=answers,
                              capture_output=True, text=True, timeout=30, check=True)

    def test_main_menu_opens_subscriptions_and_returns(self):
        url = hub.grant("Private", None)
        script = '. "$1/src/core.sh"; is_sh_bin=$2; is_core_name=sing-box; main main'
        result = subprocess.run(["bash", "-c", script, "sb", str(REPO), str(self.sb)],
                                input="11\n0\n\n", text=True, capture_output=True, timeout=15, check=True)
        displayed = result.stdout + result.stderr
        self.assertEqual(displayed.count("11) 订阅链接管理"), 2)
        self.assertIn("3) 撤销订阅链接", displayed)
        self.assertIn("4) 配置直连域名", displayed)
        self.assertNotIn(url, displayed)

    def test_direct_rules_are_personal_and_preserve_existing_links(self):
        tokens = {name: hub.grant(name, None).rsplit("/", 1)[1] for name in ("Alice", "Bob")}
        self.provision(*tokens)
        revision = hub.snapshot()["revision"]
        fancyss = hub.profile(tokens["Alice"], "fancyss")
        self.assertIn("office.example.test", self.cli(
            "link", "direct", "Alice", "Office.Example.Test.", "*intranet*", "office.example.test"
        ))
        self.assertEqual(hub.direct_domains("Alice"), ["office.example.test", "*intranet*"])
        self.assertEqual(hub.snapshot()["revision"], revision)
        for tag in (None, "容灾"):
            status, content = hub.profile(tokens["Alice"], tag=tag)
            self.assertEqual(status, 200)
            default = b'"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"'
            match = b'"MATCH,PROXY"'
            for rule in (default, b'"IP-CIDR6,fc00::/7,DIRECT,no-resolve"',
                         b'"DOMAIN-SUFFIX,local,DIRECT"', b'"DOMAIN-SUFFIX,office.example.test,DIRECT"',
                         b'"DOMAIN-KEYWORD,intranet,DIRECT"'):
                self.assertLess(content.index(rule), content.index(match))
            bob = hub.profile(tokens["Bob"], tag=tag)[1]
            self.assertIn(default, bob)
            self.assertNotIn(b"office.example.test", bob)
            self.assertNotIn(b"DOMAIN-KEYWORD", bob)
        self.assertEqual(hub.profile(tokens["Alice"], "fancyss"), fancyss)
        before = hub.snapshot()
        with self.assertRaisesRegex(ValueError, "有效的域名"):
            hub.direct_domains("Alice", ["new.example.test", "bad,DIRECT"])
        self.assertEqual(hub.snapshot(), before)
        self.assertIn("未设置", self.cli("link", "direct", "Alice", "--clear"))
        self.assertNotIn(b"office.example.test", hub.profile(tokens["Alice"])[1])

    def test_direct_menu_operates_on_the_selected_grant(self):
        hub.grant("Alice", None)
        hub.grant("Bob", None)
        self.menu("4\n2\n2\noffice.example.test，*intranet*\n0\n")
        self.assertEqual(hub.direct_domains("Alice"), [])
        self.assertIn("*intranet*", self.menu("4\n2\n1\n0\n").stdout)
        self.menu("4\n2\n3\n0\n")
        self.assertEqual(hub.direct_domains("Bob"), [])
        grant_id = hub.snapshot()["shares"]["Bob"]["id"]
        hub.revoke("Bob")
        hub.grant("Bob", None)
        with self.assertRaisesRegex(ValueError, "重新签发"):
            hub.direct_domains("Bob", ["office.example.test"], expected_id=grant_id)
        self.assertEqual(hub.direct_domains("Bob"), [])

    def test_menu_add_list_cancel_and_revoke_selected_people(self):
        keep = hub.grant("Alice", None)
        self.menu("2\n同事 A\n30\n2\n同事 B\n\n0\n")
        a, b = hub.link_entries()[1:]
        self.assertGreater(a["expires"], time.time())
        self.assertEqual(b["expires"], 0)
        listing = self.menu("1\n0\n").stdout
        self.assertIn(a["url"] + "/fancyss", listing)
        self.assertIn(b["url"], listing)
        before = hub.snapshot()
        result = self.menu("3\n2 99\n3\n2 3\n\n2\n取消新增\n")
        self.assertIn("编号", result.stderr)
        self.assertNotIn(keep, result.stdout)
        self.assertEqual(hub.snapshot(), before)
        self.menu("3\n2 3\ny\n0\n")
        self.assertEqual(hub.snapshot()["revision"], before["revision"] + 1)
        self.assertEqual(hub.link_entries()[0]["url"], keep)
        for entry in (a, b):
            self.assertEqual(hub.profile(entry["url"].rsplit("/", 1)[1])[0], 404)

    def test_menu_selection_cannot_revoke_reissued_name(self):
        hub.grant("Alice", None)
        hub.grant("Bob", None)
        selected = {name: s["id"] for name, s in hub.snapshot()["shares"].items()}
        hub.revoke("Bob")
        hub.grant("Bob", None)
        before = hub.snapshot()
        with self.assertRaisesRegex(ValueError, "重新签发"):
            hub.revoke_many(["Alice", "Bob"], expected_ids=selected)
        self.assertEqual(hub.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
