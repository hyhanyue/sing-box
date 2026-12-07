import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/subscription"))
import cli
import enrollment
import hub


class ProfilesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ, SING_BOX_HOME=directory.name)
        env.start()
        self.addCleanup(env.stop)
        hub.initialize("sub.example.test", 18765)
        self.token = hub.grant("recipient", None).rsplit("/", 1)[-1]
        for label in ["one", "two", "three"]:
            hub.add_source(label, label + ".example.test", label)
        with hub.edit() as state:
            share = state["shares"]["recipient"]
            for source in state["sources"].values():
                source.update(members=[share["id"]], nodes=[{
                    "name": "Trojan-443", "type": "trojan", "port": 443, "skip-cert-verify": False,
                    "fingerprint": "2a" * 32}])

    def test_tag_candidates_survive_same_node_names(self):
        hub.set_tags("one", "*", ["回程", "private"])
        hub.set_tags("two", "Trojan-443", ["回程"])
        code, content = hub.profile(self.token, tag="回程")
        self.assertEqual(code, 200)
        lines = [json.loads(line[4:]) for line in content.decode().splitlines() if line.startswith("  - {")]
        nodes = lines[:2]
        select, fallback, fastest = lines[2:]
        self.assertEqual([n["name"] for n in nodes], ["one/Trojan-443", "two/Trojan-443"])
        self.assertNotEqual(nodes[0]["password"], nodes[1]["password"])
        self.assertEqual([fallback["type"], fastest["type"]], ["fallback", "url-test"])
        self.assertEqual(fallback["proxies"], fastest["proxies"])
        self.assertEqual(select["proxies"][0], fallback["name"])
        self.assertNotIn(b"three.example.test", content)
        self.assertEqual(hub.profile(self.token, tag="missing")[0], 404)
        hub.set_tags("one", "*", [])
        self.assertNotIn(b"one.example.test", hub.profile(self.token, tag="回程")[1])

    def test_public_routes_are_read_only_and_validate_filters(self):
        path = "/s/" + self.token
        with patch.object(cli, "parse_qs", side_effect=ValueError("empty query")) as parse:
            self.assertEqual(cli.subscription_target(path), (self.token, "clash", None))
            self.assertEqual(cli.subscription_target(path + "/fancyss"), (self.token, "fancyss", None))
            parse.assert_not_called()
        self.assertEqual(cli.subscription_target(path + "/fancyss?tag=" + quote("容灾")),
                         (self.token, "fancyss", "容灾"))
        for other in ["/admin", path + "/revoke", path + "?unknown=all", path + "/fancyss/"]:
            self.assertIsNone(cli.subscription_target(other))
        for bad in ["?tag=", "?tag=A&tag=B", "?tag=bad%0Avalue"]:
            with self.assertRaises(ValueError):
                cli.subscription_target(path + bad)
        self.assertNotIn(self.token, (hub.state_dir() / "state.json").read_text())

    def test_revoked_link_denied_for_every_format_and_tag(self):
        hub.set_tags("one", "*", ["group"])
        hub.revoke("recipient")
        for kind in ("clash", "fancyss"):
            for tag in (None, "group"):
                self.assertEqual(hub.profile(self.token, kind, tag), (404, b""))

    def test_connection_ip_uses_the_caddy_header_only_on_loopback(self):
        headers = Message()
        headers["X-Sing-Box-Peer"] = "1.1.1.1"
        self.assertEqual(cli.connection_ip(("127.0.0.1", 443), headers), "1.1.1.1")
        self.assertEqual(cli.connection_ip(("192.0.2.1", 443), headers), "192.0.2.1")
        self.assertEqual(cli.connection_ip(("::ffff:10.0.0.1", 443), Message()), "10.0.0.1")

    def test_router_uses_same_identity_and_only_tagged_candidates(self):
        hub.set_tags("one", "*", ["容灾"])
        hub.set_tags("three", "Trojan-443", ["容灾"])
        status, body = hub.profile(self.token, "fancyss", "容灾")
        self.assertEqual(status, 200)
        uris = [urlsplit(uri) for uri in base64.b64decode(body, validate=True).decode().splitlines()]
        self.assertEqual([u.hostname for u in uris], ["one.example.test", "three.example.test"])
        self.assertTrue(all("容灾" in unquote(u.fragment) for u in uris))
        share = hub.snapshot()["shares"]["recipient"]
        self.assertEqual([u.username for u in uris], [hub.account(share, s)["password"] for s in ("one", "three")])
        self.assertEqual(hub.profile(self.token, "fancyss", "不存在")[0], 404)

    def test_empty_reconciled_nodes_never_enable_direct(self):
        hub.direct_domains("recipient", ["office.example.test"])
        with hub.edit() as state:
            for source in state["sources"].values():
                source["nodes"] = []
        code, content = hub.profile(self.token)
        self.assertEqual(code, 200)
        self.assertIn(b"proxies: []", content)
        self.assertIn(b'"REJECT"', content)
        self.assertNotIn(b'DIRECT', content)

    def test_public_https_port_is_shared_by_caddy_enrollment_and_subscriptions(self):
        launcher = Path(__file__).resolve().parents[1] / "sing-box.sh"
        cmd = ["bash", str(launcher), "sub"]
        for options, authority in (([], "sub.example.test:58473"),
                                   (["--https-port", "62351"], "sub.example.test:62351"),
                                   (["--https-port", "443"], "sub.example.test")):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as directory:
                env = dict(os.environ, SING_BOX_HOME=directory)
                subprocess.run(cmd + ["init", "sub.example.test", *options], env=env, check=True)
                site = subprocess.check_output(cmd + ["caddy"], env=env, text=True)
                url = subprocess.check_output(cmd + ["grant", "Friend"], env=env, text=True).strip()
                token = subprocess.check_output(cmd + ["token"], env=env, text=True).strip()
                status = subprocess.check_output(cmd + ["status"], env=env, text=True)
                origin = "https://" + authority
                self.assertIn(origin + " {", site)
                self.assertIn("reverse_proxy 127.0.0.1:18765", site)
                self.assertEqual(urlsplit(url).netloc, authority)
                self.assertIn(origin, status.splitlines()[0])
                expected = enrollment.unpack(token)[1]
                self.assertEqual(enrollment.target("192.0.2.1", expected), (origin, "192.0.2.1"))

    def test_bare_ip_with_legacy_invite_uses_the_high_port_and_honors_explicit_ports(self):
        self.assertEqual(enrollment.target("192.0.2.1", None), ("https://192.0.2.1:58473", "192.0.2.1"))
        self.assertEqual(enrollment.target("2001:db8::1", None), ("https://[2001:db8::1]:58473", "2001:db8::1"))
        self.assertEqual(enrollment.target("192.0.2.1:443", None), ("https://192.0.2.1", "192.0.2.1"))

    def test_join_enables_the_packaged_agent_for_each_service_manager(self):
        for systemd in (True, False):
            with self.subTest(systemd=systemd), patch.object(Path, "is_dir", return_value=systemd), \
                    patch.object(cli.shutil, "which", return_value="/sbin/rc-service"), \
                    patch.object(subprocess, "run") as run:
                cli.enable_agent_service()
                commands = [call.args[0] for call in run.call_args_list]
                template = Path(commands[0][3])
                self.assertTrue(template.is_file())
                self.assertIn("sub agent-run", template.read_text())
                if systemd:
                    self.assertEqual(commands[-1], ["systemctl", "enable", "--now", "sing-box-subscription-agent.service"])
                else:
                    self.assertEqual(commands[-1], ["rc-service", "sing-box-subscription-agent", "start"])


if __name__ == "__main__":
    unittest.main()
