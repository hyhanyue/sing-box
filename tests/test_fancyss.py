import base64
import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "subscription"))
import fancyss


UUID = "00000000-1111-4222-8333-444444444444"
PUBLIC = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
PIN = bytes(range(32)).hex()


def node(kind, **fields):
    data = {"name": "香港/备线 #1 + 2%", "tags": ["香港", "home"], "type": kind,
            "server": "2001:db8::42", "port": 8443, "udp": True, "skip-cert-verify": False}
    if kind == "vless":
        data.update(uuid=UUID, tls=True, servername="tls.example")
    else:
        data.update(password="personal-credential_1", sni="tls.example")
    data.update(fields)
    return data


def decode(body):
    return [urlsplit(line) for line in base64.b64decode(body, validate=True).decode("ascii").splitlines()]


class FancySS(unittest.TestCase):
    def test_hy2_exports_native_certificate_pin_and_personal_password(self):
        proxy = node("hysteria2", fingerprint=PIN, password="test@value")
        uri, = decode(fancyss.render([proxy]))
        self.assertEqual((uri.scheme, unquote(uri.username), uri.port), ("hysteria2", "test@value", 8443))
        self.assertEqual(parse_qs(uri.query), {"pinSHA256": [PIN], "insecure": ["0"], "sni": ["tls.example"]})

    def test_recipient_names_tags_and_ipv6_round_trip(self):
        proxy = node("trojan", tags=["香港", "home", "香港"], fingerprint=PIN)
        original = copy.deepcopy(proxy)
        first, second = decode(fancyss.render([proxy, node("anytls", tags=[], server="[2001:db8::42]")]))
        self.assertEqual(proxy, original)
        self.assertEqual((first.username, first.hostname, first.port),
                         ("personal-credential_1", "2001:db8::42", 8443))
        self.assertEqual(unquote(first.fragment), "【home】【香港】 香港/备线 #1 + 2%")
        self.assertEqual(unquote(second.fragment), original["name"])
        self.assertEqual(second.hostname, first.hostname)
        self.assertEqual(parse_qs(first.query)["pcs"], [PIN])
        self.assertEqual(parse_qs(second.query), {"insecure": ["0"], "sni": ["tls.example"]})

    def test_der_pin_and_clienthello_fingerprint_are_independent(self):
        colon_pin = ":".join(f"{value:02X}" for value in range(32))
        for kind in ("vless", "trojan"):
            with self.subTest(kind=kind):
                proxy = node(kind, fingerprint=colon_pin)
                if kind == "vless":
                    proxy["client-fingerprint"] = "firefox"
                else:
                    del proxy["sni"]  # The project's direct, self-signed Trojan has no SNI override.
                uri, = decode(fancyss.render([proxy]))
                params = parse_qs(uri.query)
                self.assertEqual(params["pcs"], [PIN])
                self.assertEqual(params["allowInsecure"], ["0"])
                self.assertEqual(params.get("fp"), ["firefox"] if kind == "vless" else None)
                self.assertEqual(params.get("sni"), ["tls.example"] if kind == "vless" else None)
                self.assertEqual(params["security"], ["tls"])

    def test_reality_preserves_public_key_short_id_flow_and_sni(self):
        for short in ("", "01ab"):
            with self.subTest(short=short):
                proxy = node("vless", flow="xtls-rprx-vision", **{
                    "reality-opts": {"public-key": PUBLIC, "short-id": short},
                    "client-fingerprint": "chrome",
                })
                uri, = decode(fancyss.render([proxy]))
                params = parse_qs(uri.query, keep_blank_values=True)
                self.assertEqual(uri.username, UUID)
                self.assertEqual((params["security"], params["pbk"], params["sid"], params["sni"]),
                                 (["reality"], [PUBLIC], [short], ["tls.example"]))
                self.assertEqual((params["fp"], params["flow"]), (["chrome"], ["xtls-rprx-vision"]))
                self.assertNotIn("pcs", params)

    def test_anytls_exports_pinned_leaf_with_verification_enabled(self):
        pin = ":".join(f"{value:02X}" for value in range(32))
        proxy = node("anytls", fingerprint=pin, password="a@b:+/%#")
        uri, = decode(fancyss.render([proxy]))
        self.assertEqual(parse_qs(uri.query), {"insecure": ["0"], "pcs": [PIN], "sni": ["tls.example"]})
        self.assertEqual((unquote(uri.username), uri.hostname, uri.port),
                         (proxy["password"], "2001:db8::42", 8443))
        self.assertEqual(unquote(uri.fragment), "【home】【香港】 " + proxy["name"])

    def test_transport_and_uri_escaping(self):
        path = "/服务/a+b?token=a%2Fb&mode=1"
        for kind, upgrade, transport in (("vless", True, "httpupgrade"), ("vless", False, "ws"),
                                         ("trojan", False, "ws")):
            with self.subTest(kind=kind, transport=transport):
                opts = {"path": path, "headers": {"Host": "ws.example"}, "v2ray-http-upgrade": upgrade}
                uri, = decode(fancyss.render([node(kind, network="ws", **{"ws-opts": opts})]))
                params = parse_qs(uri.query)
                self.assertEqual((params["type"], params["host"], params["path"]),
                                 ([transport], ["ws.example"], [path]))
        password = "a@b:# +?%/"
        uri, = decode(fancyss.render([node("anytls", password=password)]))
        self.assertEqual(unquote(uri.username), password)

    def test_unsupported_or_insecure_nodes_never_degrade(self):
        invalid = [
            node("hysteria2", network="ws"),
            node("hysteria2", fingerprint=PIN[:-1]),
            node("anytls", fingerprint=""),
            node("anytls", fingerprint=PIN[:-1]),
            node("anytls", fingerprint=PIN, **{"skip-cert-verify": True}),
            node("vless", fingerprint="chrome"),
            node("trojan", fingerprint=""),
            node("vless", network="h2", **{"h2-opts": {"host": ["tls.example"], "path": "/"}}),
            node("trojan", network="h2"),
            node("trojan", network="ws", **{"ws-opts": {"v2ray-http-upgrade": True}}),
            node("vless", network="ws", **{"ws-opts": {"headers": {"Origin": "https://ws.example"}}}),
            node("vless", **{"reality-opts": {"short-id": ""}}),
            node("vless", fingerprint=PIN, **{"reality-opts": {"public-key": PUBLIC}}),
            node("trojan", **{"ca-str": "private trust root"}),
            node("trojan", password="cannot/round-trip"),
            node("anytls", **{"skip-cert-verify": True}),
            node("vless", tls=False),
            node("trojan", server="example.test/path"),
        ]
        for proxy in invalid:
            with self.subTest(kind=proxy["type"], fields=list(proxy)):
                with self.assertLogs("fancyss", "WARNING"), self.assertRaisesRegex(ValueError, "没有 FancySS 可用节点"):
                    fancyss.render([proxy])
        with self.assertRaisesRegex(ValueError, "候选列表为空"):
            fancyss.render([])

    def test_mixed_subscription_keeps_valid_nodes_and_safe_diagnostics(self):
        blocked = node("anytls", name="private-name", password="private-token", fingerprint="invalid")
        with self.assertLogs("fancyss", "WARNING") as report:
            uris = decode(fancyss.render([node("vless"), blocked, node("trojan")]))
        self.assertEqual([uri.scheme for uri in uris], ["vless", "trojan"])
        message = " ".join(report.output)
        self.assertIn("证书指纹", message)
        self.assertNotIn(blocked["password"], message)
        self.assertNotIn(blocked["name"], message)

    @unittest.skipUnless(os.getenv("FANCYSS_SUB_TOOL"), "set FANCYSS_SUB_TOOL to run the upstream parser")
    def test_native_fancyss_import_full_lite_and_keyword_filter(self):
        def load(body, *args):
            result = subprocess.run([os.environ["FANCYSS_SUB_TOOL"], "parse-uri-lines", "--format",
                                     "fancyss", "--sub-ai", "0", "--include-raw", *args],
                                    input=body, capture_output=True, timeout=30, check=True)
            return [json.loads(line) for line in result.stdout.splitlines()]

        body = fancyss.render([
            node("vless", flow="xtls-rprx-vision", **{"reality-opts": {"public-key": PUBLIC, "short-id": "abcd"}}),
            node("vless", name="upgrade", tags=["tls"], fingerprint=PIN, network="ws",
                 **{"ws-opts": {"path": "/up", "headers": {"Host": "up.example"}, "v2ray-http-upgrade": True}}),
            node("trojan", name="ws", fingerprint=PIN, network="ws",
                 **{"ws-opts": {"path": "/a+b?x=1&z=2", "headers": {"Host": "ws.example"}}}),
            node("anytls", name="any", tags=["tls"], password="a@b:# +?%/", fingerprint=PIN),
        ])
        reality, upgrade, trojan, anytls = load(body, "--pkg-type", "full")
        self.assertEqual(reality["name"], "【home】【香港】 香港/备线 #1 + 2%")
        self.assertEqual((reality["xray_network_security"], reality["xray_publickey"], reality["xray_shortid"],
                          reality["xray_fingerprint"], reality["xray_flow"], reality["xray_uuid"]),
                         ("reality", PUBLIC, "abcd", "chrome", "xtls-rprx-vision", UUID))
        self.assertEqual((upgrade["xray_network"], upgrade["xray_network_path"], upgrade["xray_network_host"],
                          upgrade["xray_pcs"]), ("httpupgrade", "/up", "up.example", PIN))
        self.assertEqual((trojan["server"], trojan["trojan_uuid"], trojan["trojan_pcs"], trojan["trojan_obfs"],
                          trojan["trojan_obfsuri"], trojan["trojan_obfshost"]),
                         ("2001:db8::42", "personal-credential_1", PIN, "websocket", "/a+b?x=1&z=2", "ws.example"))
        self.assertEqual((anytls["type"], anytls["anytls_pass"], anytls["anytls_sni"]),
                         ("9", "a@b:# +?%/", "tls.example"))
        self.assertNotEqual(anytls.get("anytls_ai"), "1")
        self.assertEqual(anytls["anytls_pcs"], PIN)
        self.assertEqual([row["type"] for row in load(body, "--pkg-type", "lite")], ["4", "4", "5"])
        self.assertEqual([row["name"] for row in load(body, "--pkg-type", "full", "--include-pattern", "【tls】")],
                         ["【tls】 upgrade", "【tls】 any"])


if __name__ == "__main__":
    unittest.main()
