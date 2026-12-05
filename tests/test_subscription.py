"""Local three-machine subscription regression. No network, root, or installed core required."""

import contextlib
import datetime as dt
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[1]
MODULES = REPO / "src/subscription"
sys.path.insert(0, str(MODULES))

import agent
import hub
import node
import rotation
import signed_registry


HOSTS = ("local", "east", "west")
PROTOCOLS = ("vless", "anytls", "trojan")


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def executable(path, body):
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def timestamp(iso):
    return dt.datetime.fromisoformat(iso).timestamp()


def inbound_config(protocol, host, port):
    key = "uuid" if protocol == "vless" else "password"
    value = "89d4e677-cfa1-49ea-b449-95527c2c7c42" if protocol == "vless" else "local-admin-password"
    admin = {key: value}
    inbound = {"type": protocol, "listen_port": port, "users": [admin]}
    config = {"inbounds": [inbound]}
    if protocol == "vless":
        admin["flow"] = "xtls-rprx-vision"
        inbound["tls"] = {"enabled": True, "server_name": "example.org",
                          "reality": {"enabled": True, "private_key": "node-private-key", "short_id": ["aabb"]}}
        config["outbounds"] = [{"type": "direct", "tag": "public_key_test-key"}]
    elif protocol == "anytls":
        inbound["tls"] = {"enabled": True, "certificate_provider": {"type": "acme", "domain": [host]}}
    else:
        inbound["transport"] = {"type": "ws", "headers": {"Host": host}, "path": "/test-ws"}
    return config


class ThreeMachines(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sb-three-machines-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        env = patch.dict(os.environ, {
            "SING_BOX_HOME": str(self.root / "local"),
            "SING_BOX_CADDY_DIR": str(self.root / "caddy"),
            "SUB_TEST_ROOT": str(self.root),
            "SUB_TEST_PYTHON": sys.executable,
            "SUB_TEST_REPO": str(REPO),
            "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
        })
        env.start()
        self.addCleanup(env.stop)
        # Real stdin/stdout JSON and CLI entry on both simulated SSH machines.
        executable(self.bin / "ssh", """#!/bin/sh
set -eu
[ "$1" = "-T" ]
shift
strict=no
batch=no
while [ "$1" = "-o" ]; do
    case "$2" in StrictHostKeyChecking=yes) strict=yes;; BatchMode=yes) batch=yes;; esac
    shift 2
done
[ "$strict" = yes ] && [ "$batch" = yes ] || exit 1
case "$1" in east|west) ;; *) exit 1;; esac
[ "$#" = 2 ] && [ "$2" = "/usr/local/bin/sing-box sub apply" ] || exit 1
export SING_BOX_HOME="$SUB_TEST_ROOT/$1"
[ ! -e "$SING_BOX_HOME/offline" ] || exit 255
if [ -e "$SING_BOX_HOME/lose-reply" ]; then
    "$SUB_TEST_PYTHON" -B "$SUB_TEST_REPO/src/subscription/cli.py" apply >/dev/null
    exit 255
fi
exec "$SUB_TEST_PYTHON" -B "$SUB_TEST_REPO/src/subscription/cli.py" apply
""")
        service = self.bin / "rc-service"
        executable(service, "#!" + sys.executable + """
import json
import os
from pathlib import Path
import sys
home = Path(os.environ["SING_BOX_HOME"])
if "restart" in sys.argv[1:]:
    if (home / "fail-restart").exists():
        sys.exit(1)
    running = {p.stem: json.loads(p.read_text()) for p in (home / "conf").glob("*.json")}
    (home / "running.json").write_text(json.dumps(running))
    with (home / "restarts").open("a") as log:
        log.write("restart\\n")
elif not ("status" in sys.argv or "is-active" in sys.argv) or not (home / "running.json").exists():
    sys.exit(1)
""")
        (self.bin / "systemctl").symlink_to(service)
        for host in HOSTS:
            home = self.root / host
            (home / "conf").mkdir(parents=True)
            (home / "bin").mkdir()
            write_json(home / "config.json", {"outbounds": [{"type": "direct"}]})
            for index, protocol in enumerate(PROTOCOLS):
                config = inbound_config(protocol, host + ".example.net", 10443 + index)
                write_json(home / "conf" / (protocol + ".json"), config)
            write_json(home / "conf/manual.json", {"inbounds": [{"type": "socks", "users": [{"username": "admin"}]}]})
            write_json(home / "running.json", {p.stem: read(p) for p in (home / "conf").glob("*.json")})
            executable(home / "bin/sing-box", "#!" + sys.executable + """
import json
import os
from pathlib import Path
import sys
home = Path(os.environ["SING_BOX_HOME"])
assert sys.argv[1:4] == ["check", "-c", str(home / "config.json")]
assert sys.argv[4] == "-C"
files = list(Path(sys.argv[5]).glob("*.json"))
assert files and all(isinstance(json.loads(p.read_text()), dict) for p in files)
sys.exit((home / "reject-config").exists())
""")
        self.stderr = io.StringIO()
        redirect = contextlib.redirect_stderr(self.stderr)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        hub.initialize("sub.example.net", 18765)
        for host in HOSTS:
            hub.add_source(host, host + ".example.net", None if host == "local" else host)
        self.assertTrue(hub.reconcile())

    def cli(self, *args):
        return subprocess.run(["bash", str(REPO / "sing-box.sh"), "sub", *args],
                              text=True, capture_output=True, timeout=25)

    def grant(self, name, days=None):
        token = hub.grant(name, days).rsplit("/", 1)[1]
        self.assertTrue(hub.reconcile())
        return token

    def proxies(self, token):
        code, yaml = hub.profile(token)
        self.assertEqual(code, 200)
        proxies = yaml.decode().split("proxy-groups:", 1)[0]
        return [json.loads(line[4:]) for line in proxies.splitlines() if line.startswith("  - ")]

    def accepts(self, proxy):
        host, filename = proxy["name"].split("/", 1)
        running = read(self.root / host / "running.json")
        key = "uuid" if proxy["type"] == "vless" else "password"
        return any(user[key] == proxy[key] for user in running[filename]["inbounds"][0]["users"])

    def restarts(self):
        return [(self.root / h / "restarts").read_text().count("restart") for h in HOSTS]

    def test_enrolled_machine_pushes_local_add_edit_and_delete_into_an_existing_subscription(self):
        token = self.grant("Alice")
        hub.remove_source("east")
        self.assertTrue(hub.reconcile())
        east, center = self.root / "east", self.root / "local"
        # Use a wire-valid public key in this source's simulated REALITY configuration.
        vless = east / "conf/vless.json"
        data = read(vless)
        data["outbounds"][0]["tag"] = "public_key_" + "A" * 43
        write_json(vless, data)
        ip = "192.0.2.16"
        invite = signed_registry.invite(peer_ip=ip)
        def post(state, action, bearer, body):
            with patch.dict(os.environ, SING_BOX_HOME=str(center)):
                status, reply = signed_registry.route(action, bearer, body, ip)
            if status != 200:
                raise agent._HTTPStatus(status, action)
            return reply
        def published():
            with patch.dict(os.environ, SING_BOX_HOME=str(center)):
                return {p["name"]: p for p in self.proxies(token)}
        with patch.dict(os.environ, SING_BOX_HOME=str(east)), patch.object(agent, "_post", post):
            agent.join("https://center.example", "east", "east.example.net", invite)
            self.assertEqual(agent.once(), "applied")
            self.assertEqual(agent.once(), "idle")
            old = published()
            path = east / "conf/mobile.json"
            for port in (24123, 25123):
                config = inbound_config("anytls", "east.example.net", port)
                with patch.object(sys, "stdin", io.StringIO(json.dumps(config))):
                    node.legacy_file("write", path)
                self.assertEqual(agent.once(), "applied")
                view = published()
                self.assertEqual(view.pop("east/mobile")["port"], port)
                self.assertEqual(view, old)
            node.legacy_file("delete", path)
            self.assertEqual(agent.once(), "applied")
            self.assertEqual(published(), old)
            self.assertEqual(agent.once(), "idle")

    def test_each_source_publishes_only_installed_credentials_and_retires_them_after_its_grace(self):
        before = timestamp("2026-12-05T02:40:00+08:00")
        def tick(minutes):
            with patch("time.time", return_value=before + minutes * 60):
                return hub.reconcile()
        with patch("time.time", return_value=before):
            token = self.grant("Alice")
            hub.schedule("03:00", "Asia/Shanghai")
            with hub.edit() as state:
                rotation.configure(state, 1, 10, 30, before)
        url = hub.link_entries("Alice")[0]["url"]
        original = self.proxies(token)
        def login(proxy):
            return proxy["uuid" if proxy["type"] == "vless" else "password"]
        original_owner = read(self.root / "local/running.json")["vless"]["inbounds"][0]["users"][0]["uuid"]
        offline = self.root / "west/offline"
        offline.touch()
        self.assertTrue(tick(9))
        self.assertFalse(tick(10))
        self.assertEqual(self.proxies(token), original)
        restarts = self.restarts()
        self.assertFalse(tick(11))
        self.assertEqual(self.restarts(), restarts)
        self.assertFalse(tick(20))
        published = self.proxies(token)
        for old, new in zip(original, published):
            self.assertEqual({k: v for k, v in old.items() if k not in ("password", "uuid")},
                             {k: v for k, v in new.items() if k not in ("password", "uuid")})
            self.assertEqual(login(old) == login(new), old["name"].startswith("west/"))
            self.assertTrue(self.accepts(old) and self.accepts(new))
        active_owners = read(self.root / "local/running.json")["vless"]["inbounds"][0]["users"]
        self.assertNotEqual(active_owners[0]["uuid"], original_owner)
        self.assertIn(original_owner, [u["uuid"] for u in active_owners])
        self.assertFalse(tick(50))
        self.assertNotIn(original_owner, [u["uuid"] for u in read(self.root / "local/running.json")
                                          ["vless"]["inbounds"][0]["users"]])
        for proxy in original:
            self.assertEqual(self.accepts(proxy), proxy["name"].startswith("west/"))
        offline.unlink()
        self.assertTrue(tick(65))
        self.assertEqual(published, self.proxies(token))
        self.assertTrue(tick(66))
        for old, new in zip(original, self.proxies(token)):
            self.assertNotEqual(login(old), login(new))
            self.assertTrue(self.accepts(new))
        self.assertTrue(tick(95))
        self.assertTrue(all(self.accepts(p) for p in original if p["name"].startswith("west/")))
        self.assertTrue(tick(96))
        self.assertFalse(any(self.accepts(p) for p in original))
        self.assertEqual(hub.link_entries("Alice")[0]["url"], url)
        self.assertTrue(all("rotation" not in s for s in hub.snapshot()["sources"].values()))

    def test_hy2_is_opt_in_and_its_recipient_password_is_revocable(self):
        conf = self.root / "local/conf"
        admin = {"password": "original-local-password"}
        inbound = {"type": "hysteria2", "listen_port": 24123, "users": [admin],
                   "tls": {"enabled": True, "alpn": ["h3"], "certificate_provider":
                           {"type": "acme", "domain": ["local.example.net"]}}}
        for name, tag in (("owner", "legacy"), ("shared", "subscription/new")):
            write_json(conf / (name + ".json"), {"inbounds": [dict(inbound, tag=tag)]})
        token = self.grant("test-hy2")
        hy2, = [p for p in self.proxies(token) if p["type"] == "hysteria2"]
        self.assertEqual(hy2["name"], "local/shared")
        self.assertTrue(self.accepts(hy2))
        self.assertNotEqual(hy2["password"], admin["password"])
        self.assertEqual(read(conf / "owner.json")["inbounds"][0]["users"], [admin])
        hub.revoke("test-hy2")
        self.assertTrue(hub.reconcile())
        self.assertFalse(self.accepts(hy2))
        self.assertEqual(read(conf / "shared.json")["inbounds"][0]["users"], [admin])

    def test_hy2_script_add_and_port_change_preserve_sharing(self):
        conf = self.root / "local/conf"
        private = conf / "older.json"
        template = {"type": "hysteria2", "tag": "old", "users": [{"password": "test"}],
                    "listen_port": 24123, "tls": {"enabled": True}}
        write_json(private, {"inbounds": [template]})
        def save(dest, old=None):
            data = {"inbounds": [dict(template, tag=dest.name)]}
            with patch.object(sys, "stdin", io.StringIO(json.dumps(data))):
                node.legacy_file("write", dest, old)
            return read(dest)["inbounds"][0]["tag"]
        new = conf / "added.json"
        self.assertEqual(save(new), "subscription/added.json")
        self.assertEqual(save(conf / "updated.json", new), "subscription/updated.json")
        self.assertEqual(save(conf / "still-private.json", private), "still-private.json")

    def test_three_machines_revoke_and_offline_retry(self):
        added = self.cli("link", "add", "Alice")
        self.assertEqual(added.returncode, 0, added.stderr)
        alice_url = hub.link_entries("Alice")[0]["url"]
        self.assertIn(alice_url + "/fancyss", added.stdout)
        alice, bob = alice_url.rsplit("/", 1)[1], self.grant("Bob")
        self.assertNotEqual(alice, bob)
        saved, other = self.proxies(alice), self.proxies(bob)
        self.assertEqual(len(saved), 9)
        self.assertEqual({(p["name"].split("/")[0], p["type"]) for p in saved},
                         {(host, protocol) for host in HOSTS for protocol in PROTOCOLS})
        for protocol in PROTOCOLS:
            key = "uuid" if protocol == "vless" else "password"
            first = {p[key] for p in saved if p["type"] == protocol}
            second = {p[key] for p in other if p["type"] == protocol}
            self.assertEqual(len(first), 3)
            self.assertTrue(first.isdisjoint(second))
        self.assertTrue(all(self.accepts(p) for p in saved + other))
        for host in HOSTS:
            self.assertNotIn(alice, (self.root / host / "subscription-node/applied.json").read_text())
            self.assertEqual((self.root / host / "conf/vless.json").stat().st_mode & 0o077, 0)
        self.assertNotIn(alice, (self.root / "local/subscription/state.json").read_text())
        for private in (b"node-private-key", b"local-admin-password", b"89d4e677-cfa1-49ea"):
            self.assertNotIn(private, hub.profile(alice)[1])
        restarts = self.restarts()
        listing = self.cli("link")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertIn(alice, listing.stdout)
        self.assertIn(bob, listing.stdout)
        self.assertEqual(self.restarts(), restarts)
        offline = self.root / "west/offline"
        offline.touch()
        result = self.cli("link", "del", "Alice")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("west", result.stderr)
        self.assertIn("短暂", result.stderr)
        self.assertEqual(hub.profile(alice)[0], 404)
        self.assertEqual([self.accepts(p) for p in saved], [p["name"].startswith("west/") for p in saved])
        self.assertTrue(all(self.accepts(p) for p in other))
        self.assertEqual(self.cli("tick").returncode, 2)
        self.assertIn("west 待同步", self.cli("status").stdout)
        offline.unlink()
        self.assertEqual(self.cli("tick").returncode, 0)
        self.assertFalse(any(self.accepts(p) for p in saved))
        self.assertEqual(self.proxies(bob), other)
        self.assertTrue(all(self.accepts(p) for p in other))
        for host in HOSTS:
            runtime = read(self.root / host / "running.json")
            self.assertEqual(runtime["manual"]["inbounds"][0]["users"], [{"username": "admin"}])
            self.assertEqual(runtime["trojan"]["inbounds"][0]["users"][0], {"password": "local-admin-password"})

    def test_lost_ack_keeps_new_recipient_off_source_until_confirmed(self):
        lost = self.root / "east/lose-reply"
        lost.touch()
        token = hub.grant("Alice", None).rsplit("/", 1)[1]
        self.assertFalse(hub.reconcile())
        self.assertEqual(len(self.proxies(token)), 6)
        self.assertEqual(self.restarts(), [1, 1, 1])
        lost.unlink()
        self.assertTrue(hub.reconcile())
        self.assertEqual(len(self.proxies(token)), 9)
        self.assertEqual(self.restarts(), [1, 1, 1])

    def test_failed_check_or_restart_never_confirms_removal(self):
        token = self.grant("Alice")
        saved = self.proxies(token)
        bad_check, bad_restart = self.root / "east/reject-config", self.root / "west/fail-restart"
        bad_check.touch()
        bad_restart.touch()
        hub.revoke("Alice")
        self.assertFalse(hub.reconcile())
        for host, user_count in (("local", 1), ("east", 2), ("west", 1)):
            self.assertEqual(len(read(self.root / host / "conf/trojan.json")["inbounds"][0]["users"]), user_count)
        self.assertTrue(read(self.root / "west/subscription-node/applied.json")["restart"])
        self.assertEqual([self.accepts(p) for p in saved], [not p["name"].startswith("local/") for p in saved])
        bad_check.unlink()
        bad_restart.unlink()
        self.assertTrue(hub.reconcile())
        self.assertFalse(any(self.accepts(p) for p in saved))
        self.assertEqual(self.restarts(), [2, 2, 2])

    def test_expiry_at_deadline_and_regrant_with_same_name(self):
        start = timestamp("2026-06-01T08:00:00+08:00")
        with patch("hub.time.time", return_value=start):
            expiring, permanent = self.grant("Alice", 1), self.grant("Bob")
            saved = self.proxies(expiring)
        with patch("hub.time.time", return_value=start + 86399):
            self.assertEqual(hub.profile(expiring)[0], 200)
        offline = self.root / "east/offline"
        offline.touch()
        with patch("hub.time.time", return_value=start + 86400):
            self.assertEqual(hub.profile(expiring)[0], 404)
            self.assertFalse(hub.reconcile())
            self.assertNotIn("Alice", hub.snapshot()["shares"])
            self.assertEqual(hub.profile(permanent)[0], 200)
        offline.unlink()
        new = self.grant("Alice")
        self.assertNotEqual(new, expiring)
        self.assertFalse(any(self.accepts(p) for p in saved))
        self.assertTrue(all(self.accepts(p) for p in self.proxies(permanent) + self.proxies(new)))

    def shell_node(self, host, action, filename, port=0):
        # Exercise create()/del() with the script's ordinary file handling and service restart.
        # Supply the already-selected protocol and port so this needs neither prompts nor GeoIP.
        script = """
. "$SUB_TEST_REPO/src/core.sh"
is_core_dir=$SING_BOX_HOME
is_sh_dir=$SUB_TEST_REPO
is_conf_dir=$is_core_dir/conf
is_config_file=$2
is_no_del_msg=1
get() { :; }
manage() { rc-service sing-box restart; }
if [[ $1 = delete ]]; then
    del "$is_config_file"
else
    [[ $is_config_file ]] && is_change=1
    is_protocol=anytls
    net=anytls
    port=$3
    json_str='users:[{password:"changed-admin"}],tls:{enabled:true,acme:{domain:["changed.example.net"]}}'
    create server AnyTLS
fi
wait
"""
        return subprocess.run(["bash", "-c", script, "test", action, filename, str(port)],
                              env=dict(os.environ, SING_BOX_HOME=str(self.root / host)),
                              check=True, text=True, capture_output=True, timeout=10)

    def test_daily_inventory_sees_ordinary_add_change_and_delete_without_rotating_accounts(self):
        start = timestamp("2026-06-01T03:14:00+08:00")
        with patch("hub.time.time", return_value=start):
            token = self.grant("Alice")
            hub.schedule("03:15", "Asia/Shanghai")
        original = self.proxies(token)
        credentials = {h: hub.account(hub.snapshot()["shares"]["Alice"], h) for h in HOSTS}
        self.shell_node("local", "write", "", 15443)
        self.shell_node("west", "write", "anytls.json", 16443)
        self.shell_node("west", "write", "AnyTLS-16443.json", 16443)
        self.shell_node("east", "delete", "trojan.json")
        self.assertFalse((self.root / "west/conf/anytls.json").exists())
        self.assertEqual(len(read(self.root / "west/conf/AnyTLS-16443.json")["inbounds"][0]["users"]), 2)
        restarts = self.restarts()
        manifests = [(self.root / host / "subscription-node/applied.json").read_bytes() for host in HOSTS]
        with patch("hub.deliver", wraps=hub.deliver) as delivered:
            with patch("hub.time.time", return_value=start + 59):
                self.assertTrue(hub.reconcile())
                delivered.assert_not_called()
                self.assertEqual(self.proxies(token), original)
            with patch("hub.time.time", return_value=start + 60):
                self.assertTrue(hub.reconcile())
                self.assertEqual(delivered.call_count, 3)
                for call in delivered.call_args_list:
                    self.assertEqual(call.args[1]["operation"], "inventory")
                    self.assertNotIn("accounts", call.args[1])
                self.assertTrue(hub.reconcile())
                self.assertEqual(delivered.call_count, 3)
            # Offline across an entire slot, returning the next morning before today's slot.
            with patch("hub.time.time", return_value=start + 2 * 86400):
                self.assertTrue(hub.reconcile())
                self.assertEqual(delivered.call_count, 6)
        updated = self.proxies(token)
        names = {p["name"] for p in updated}
        self.assertIn("west/AnyTLS-16443", names)
        self.assertIn("local/AnyTLS-15443", names)
        self.assertNotIn("west/anytls", names)
        self.assertNotIn("east/trojan", names)
        for proxy in updated:
            key = "uuid" if proxy["type"] == "vless" else "password"
            self.assertEqual(proxy[key], credentials[proxy["name"].split("/")[0]][key])
            self.assertTrue(self.accepts(proxy))
        self.assertEqual(restarts, self.restarts())
        self.assertEqual(manifests, [(self.root / h / "subscription-node/applied.json").read_bytes() for h in HOSTS])

    def test_schedule_validates_time_and_zone_and_handles_dst(self):
        for clock, zone in (("24:00", "UTC"), ("2:15", "UTC"), ("12:60", "UTC"), ("02:30", "Nowhere/Here")):
            with self.assertRaises(ValueError):
                hub.schedule(clock, zone)
        spring = {"time": "02:30", "zone": "America/New_York"}
        fall = {"time": "01:30", "zone": "America/New_York"}
        def slot(schedule, instant):
            return hub.due_day(schedule, timestamp(instant)).split("@")[0]
        self.assertEqual(slot(spring, "2026-03-08T01:59:59-05:00"), "2026-03-07")
        self.assertEqual(slot(spring, "2026-03-08T03:00:00-04:00"), "2026-03-08")
        for instant in ("2026-11-01T01:30:00-04:00", "2026-11-01T01:00:00-05:00", "2026-11-01T01:30:00-05:00"):
            self.assertEqual(slot(fall, instant), "2026-11-01")

    def test_failed_forced_sync_is_pending_without_a_schedule(self):
        self.grant("Alice")
        offline = self.root / "west/offline"
        offline.touch()
        self.assertFalse(hub.reconcile(force=True))
        self.assertIn("west 待同步", self.cli("status").stdout)
        offline.unlink()
        with patch("hub.deliver", wraps=hub.deliver) as delivered:
            self.assertTrue(hub.reconcile())
            self.assertEqual([c.args[0]["ssh"] for c in delivered.call_args_list], ["west"])
        self.assertEqual(self.restarts(), [1, 1, 1])

    def test_daily_ssh_outage_retries_inventory_without_sending_credentials(self):
        token = self.grant("Alice")
        before = self.proxies(token)
        offline = self.root / "east/offline"
        start = timestamp("2026-06-01T03:14:00+08:00")
        with patch("hub.time.time", return_value=start):
            hub.schedule("03:15", "Asia/Shanghai")
        with patch("hub.time.time", return_value=start + 60):
            offline.touch()
            self.assertFalse(hub.reconcile())
            offline.unlink()
            with patch("hub.deliver", wraps=hub.deliver) as delivered:
                self.assertTrue(hub.reconcile())
                delivered.assert_called_once()
                source, request = delivered.call_args.args
                self.assertEqual((source["ssh"], request["operation"]), ("east", "inventory"))
                self.assertNotIn("accounts", request)
        self.assertEqual(self.restarts(), [1, 1, 1])
        self.assertEqual(self.proxies(token), before)

    def test_legacy_public_paths_never_disclose_a_permanent_account(self):
        config = read(self.root / "east/conf/trojan.json")
        inbound = config["inbounds"][0]
        password = inbound["users"][0]["password"]
        inbound["transport"]["path"] = "/" + password
        write_json(self.root / "east/conf/trojan.json", config)
        token = self.grant("Alice")
        status, body = hub.profile(token)
        self.assertEqual(status, 200)
        self.assertNotIn(password.encode(), body)
        self.assertNotIn("east/trojan", {p["name"] for p in self.proxies(token)})
        self.assertIn("east 跳过 1 个", self.stderr.getvalue())
        self.assertEqual(read(self.root / "east/conf/trojan.json")["inbounds"][0]["users"], [{"password": password}])
        inbound["transport"]["path"] = "/independent-path"
        write_json(self.root / "east/conf/trojan.json", config)
        self.assertTrue(hub.reconcile(force=True))
        self.assertEqual(len(self.proxies(token)), 9)

    @unittest.skipUnless(subprocess.run(["bash", "-c", "(( BASH_VERSINFO[0] >= 4 ))"]).returncode == 0,
                         "the Linux core.sh protocol generator requires Bash 4+")
    def test_new_transport_path_is_independent_of_login(self):
        script = """
. "$SUB_TEST_REPO/src/core.sh"
host=example.net
uuid=89d4e677-cfa1-49ea-b449-95527c2c7c42
get_uuid() { tmp_uuid=847b51bf-8712-4256-badb-4921885efb06; }
get protocol VLESS-WS-TLS
echo "$path"
"""
        result = subprocess.run(["bash", "-c", script], text=True, capture_output=True, check=True)
        self.assertEqual(result.stdout.strip(), "/847b51bf-8712-4256-badb-4921885efb06")

    def test_wrong_receipt_is_not_accepted_as_a_revocation(self):
        self.grant("Alice")
        hub.revoke("Alice")
        send = hub.deliver
        def wrong_signature(source, request):
            response = send(source, request)
            if source["ssh"] == "east":
                response["signature"] = "0" * 64
            return response
        with patch("hub.deliver", side_effect=wrong_signature):
            self.assertFalse(hub.reconcile())
        self.assertEqual(hub.snapshot()["sources"]["east"]["applied"], 0)
        self.assertTrue(hub.reconcile())
        self.assertEqual(self.restarts(), [2, 2, 2])

    def test_retiring_source_keeps_retrying_and_rejects_replayed_accounts(self):
        token = self.grant("Alice")
        saved = [p for p in self.proxies(token) if p["name"].startswith("west/")]
        state = hub.snapshot()
        old = {"owner": state["owner"], "revision": state["revision"], "accounts": [hub.account(state["shares"]["Alice"], "west")]}
        west = self.root / "west"
        (west / "offline").touch()
        hub.remove_source("west")
        self.assertFalse(hub.reconcile())
        self.assertTrue(hub.snapshot()["sources"]["west"]["retiring"])
        self.assertEqual(len(self.proxies(token)), 6)
        self.assertTrue(all(self.accepts(p) for p in saved))
        (west / "offline").unlink()
        # Removal must complete even when there is no usable metadata to publish afterward.
        config = read(west / "conf/vless.json")
        del config["outbounds"]
        write_json(west / "conf/vless.json", config)
        self.assertTrue(hub.reconcile())
        self.assertNotIn("west", hub.snapshot()["sources"])
        self.assertFalse(any(self.accepts(p) for p in saved))
        with patch.dict(os.environ, {"SING_BOX_HOME": str(west)}):
            with self.assertRaises(ValueError):
                node.apply(old)
            with self.assertRaises(ValueError):
                node.apply(dict(old, owner="0" * 32, revision=old["revision"] + 100))

    def test_revision_changed_while_request_is_in_flight(self):
        token = self.grant("Alice")
        saved = self.proxies(token)
        deliver = hub.deliver
        def revoke_after_first_reply(source, request):
            response = deliver(source, request)
            if "Alice" in hub.snapshot()["shares"]:
                hub.revoke("Alice")
            return response
        with patch("hub.deliver", side_effect=revoke_after_first_reply):
            self.assertTrue(hub.reconcile(force=True))
        self.assertEqual(hub.profile(token)[0], 404)
        self.assertFalse(any(self.accepts(p) for p in saved))
        state = hub.snapshot()
        self.assertTrue(all(s["applied"] == state["revision"] for s in state["sources"].values()))

    def test_uninstall_drains_before_state_can_be_discarded(self):
        token = self.grant("Alice")
        saved = self.proxies(token)
        offline = self.root / "east/offline"
        offline.touch()
        self.assertFalse(hub.retire_all())
        self.assertEqual(hub.profile(token)[0], 404)
        self.assertEqual(set(hub.snapshot()["sources"]), {"east"})
        with self.assertRaises(ValueError):
            hub.grant("New", None)
        offline.unlink()
        self.assertTrue(hub.reconcile())
        self.assertTrue(hub.retire_all())
        self.assertFalse(any(self.accepts(p) for p in saved))


if __name__ == "__main__":
    unittest.main()
