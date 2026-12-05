"""Loopback test with real proxy cores. Add --caddy to exercise outbound HTTPS registration."""

import argparse
import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/subscription"))
import cli
import hub
import node


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        if self.path == "/hold":
            self.wfile.write(b"ready\n")
            self.wfile.flush()
            self.connection.settimeout(10)
            self.rfile.readline()
            return
        self.wfile.write(b"subscription-test-origin")


@contextlib.contextmanager
def serving(handler=Origin, tls=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as httpd:
        if tls:
            httpd.socket = tls.wrap_socket(httpd.socket, server_side=True)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield httpd.server_port
        finally:
            httpd.shutdown()
            thread.join()


def stop(proc):
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def launch(command, listen_port, directory, logfile, env=None):
    with logfile.open("ab") as log:
        proc = subprocess.Popen(command, cwd=directory, stdout=log, stderr=log, env=env)
    for _ in range(100):
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", listen_port), timeout=.1):
                return proc
        except OSError:
            time.sleep(.05)
    stop(proc)
    raise RuntimeError("测试进程未能启动 " + Path(command[0]).name)


def download(port_number, token):
    req = urllib.request.Request(f"http://127.0.0.1:{port_number}/s/{token}")
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3) as res:
        assert "no-store" in res.headers["Cache-Control"]
        return res.read()


@contextlib.contextmanager
def client(binary, body, folder):
    folder.mkdir()
    socks, api = port(), port()
    path = folder / "config.yaml"
    path.write_bytes(f"socks-port: {socks}\nexternal-controller: 127.0.0.1:{api}\n".encode() + body)
    args = [str(binary), "-d", str(folder), "-f", str(path)]
    subprocess.run(args + ["-t"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc = launch(args, socks, folder, folder / "client.log")
    try:
        yield socks, api
    finally:
        stop(proc)


def select_node(api, name):
    req = urllib.request.Request(f"http://127.0.0.1:{api}/proxies/PROXY", method="PUT",
                                 data=json.dumps({"name": name}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3):
        pass


def probe(socks, api, name, target):
    select_node(api, name)
    result = subprocess.run(["curl", "-fsS", "--noproxy", "", "--max-time", "4",
                             "--socks5-hostname", f"127.0.0.1:{socks}",
                             f"http://127.0.0.1:{target}/test"], capture_output=True)
    return result.returncode == 0 and result.stdout == b"subscription-test-origin"


@contextlib.contextmanager
def held_connection(socks, api, name, target):
    select_node(api, name)
    with socket.create_connection(("127.0.0.1", socks), timeout=4) as sock, sock.makefile("rb") as stream:
        sock.sendall(bytes([5, 1, 0]))
        assert stream.read(2) == bytes([5, 0])
        sock.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + target.to_bytes(2, "big"))
        ver, reply, _, addrtype = stream.read(4)
        assert (ver, reply) == (5, 0)
        size = {1: 4, 4: 16}.get(addrtype)
        if size is None:
            assert addrtype == 3
            size = stream.read(1)[0]
        stream.read(size + 2)
        sock.sendall(b"GET /hold HTTP/1.0\r\nHost: localhost\r\n\r\n")
        assert b"200" in stream.readline()
        while stream.readline() not in (b"\r\n", b""):
            pass
        assert stream.readline() == b"ready\n"
        yield stream


@contextlib.contextmanager
def registration_center(root, caddy, cert, key):
    import agent
    import enrollment
    home = root / "center"
    home.mkdir()
    env = dict(os.environ, SING_BOX_HOME=str(home), XDG_CONFIG_HOME=str(home), XDG_DATA_HOME=str(home))
    sub = ["bash", str(Path(cli.__file__).resolve().parents[2] / "sing-box.sh"), "sub"]
    def manage(*args, accepted=(0,)):
        result = subprocess.run(sub + list(args), env=env, capture_output=True, text=True, timeout=8)
        assert result.returncode in accepted, (args[0], result.returncode)
        return result.stdout.strip()

    http_port, https_port = port(), port()
    base = f"https://localhost:{https_port}"
    manage("init", "localhost", "--port", str(http_port), "--https-port", str(https_port))
    site = manage("caddy").replace(f"localhost:{https_port} {{", f"localhost:{https_port} {{\n bind 127.0.0.1\n tls {cert} {key}\n log")
    cfg = home / "Caddyfile"
    cfg.write_text("{\n admin off\n auto_https disable_redirects\n}\n" + site + "\n")
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))

    def fetch(token):
        with client.open(base + "/s/" + token, timeout=3) as response:
            assert "no-store" in response.headers["Cache-Control"]
            return response.read()

    def status_code(request):
        try:
            with client.open(request, timeout=3) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code

    with contextlib.ExitStack() as stack:
        stack.callback(stop, launch(sub + ["serve"], http_port, home, home / "publisher.log", env))
        log = home / "caddy.log"
        stack.callback(stop, launch([str(caddy), "run", "--config", str(cfg), "--adapter", "caddyfile"],
                                    https_port, home, log, env))
        alice, bob = [manage("grant", name).rsplit("/", 1)[1] for name in ("Alice", "Bob")]
        assert status_code(base + "/s/" + alice) == 503
        join_token = manage("token", "--ca-file", str(cert))
        invite = enrollment.unpack(join_token)[0]
        spoofed = urllib.request.Request(base + "/agent/v1/challenge", method="POST", data=b'{"name":"test","action":"register"}',
            headers={"Authorization": "Bearer " + invite, "X-Sing-Box-Peer": "8.8.8.8", "Content-Type": "application/json"})
        with client.open(spoofed, timeout=3) as verified:
            assert json.load(verified)["peer_ip"] == "127.0.0.1"
        enrolled = subprocess.run(sub + ["join", "127.0.0.1", "--name", "test", "--address", "127.0.0.1", "--no-enable"],
                                  input=join_token + "\n", text=True, capture_output=True, timeout=8)
        assert enrolled.returncode == 0 and invite not in enrolled.stdout + enrolled.stderr
        machine_key = json.loads((Path(os.environ["SING_BOX_HOME"]) / "subscription-agent/state.json").read_text())["key"]
        agent.once()
        assert "test" in manage("nodes") and "已同步" in manage("status")
        assert agent.once() == "idle"
        assert status_code(urllib.request.Request(base + "/s/" + bob, data=b"{}")) == 404
        assert status_code(urllib.request.Request(base + "/agent/v1/poll", data=b"{}",
            headers={"Authorization": "Bearer " + bob, "Content-Type": "application/json"})) in (400, 401, 403)
        assert status_code(urllib.request.Request(base + "/agent/v1/poll", data=b'{"name":"test"}',
            headers={"Authorization": "Bearer " + machine_key, "Content-Type": "application/json"})) in (400, 401, 403)
        manage("rebind", "test", "192.0.2.8")
        try:
            agent.once()
            raise AssertionError("出口 IP 不匹配仍可领取机器任务")
        except ValueError:
            pass
        manage("rebind", "test", "127.0.0.1")
        assert agent.once() == "idle"
        print("新机经 HTTPS 验签加入已有订阅。单用机器令牌、出口 IP 不匹配均被拒绝，重新绑定后原机恢复。", flush=True)

        def revoke():
            manage("revoke", "Alice", accepted=(2,))
            assert status_code(base + "/s/" + alice) == 404 and "待同步" in manage("status")
            agent.once()
            assert "已同步" in manage("status")

        yield alice, bob, fetch, revoke
        for _ in range(14):
            if status_code(base + "/s/" + "z" * 43) == 429:
                break
        else:
            raise AssertionError("无效订阅反复请求未触发限流")
        assert agent.once() == "idle", "订阅失败额度影响了已认证的节点轮询"
        assert not any(value in log.read_text() for value in (join_token, invite, machine_key, alice, bob))


def run(sing, mihomo, root, caddy=None):
    home = root / "node"
    conf, bin_dir = home / "conf", home / "bin"
    conf.mkdir(parents=True)
    bin_dir.mkdir()
    (bin_dir / "sing-box").symlink_to(sing)
    (home / "config.json").write_text('{"log":{"level":"error"}}')
    cert, key = bin_dir / "tls.cer", bin_dir / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    keys = subprocess.check_output([str(sing), "generate", "reality-keypair"], text=True).splitlines()
    private, public = [line.split(":", 1)[1].strip() for line in keys]
    target_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    target_tls.load_cert_chain(cert, key)
    target_tls.set_alpn_protocols(["h2", "http/1.1"])
    with contextlib.ExitStack() as stack:
        target = stack.enter_context(serving())
        handshake = stack.enter_context(serving(tls=target_tls))
        ports = {}
        for proto in ["anytls", "trojan", "vless"]:
            ports[proto] = port()
            inbound = {"type": proto, "tag": proto, "listen": "127.0.0.1", "listen_port": ports[proto]}
            data = {"inbounds": [inbound]}
            if proto == "vless":
                inbound["users"] = [{"uuid": str(uuid.uuid4()), "flow": "xtls-rprx-vision"}]
                inbound["tls"] = {"enabled": True, "server_name": "localhost", "reality": {
                    "enabled": True, "private_key": private, "short_id": [""],
                    "handshake": {"server": "127.0.0.1", "server_port": handshake}}}
                data["outbounds"] = [{"type": "direct", "tag": "public_key_" + public}]
            else:
                inbound["users"] = [{"password": str(uuid.uuid4())}]
                inbound["tls"] = {"enabled": True, "certificate_path": str(cert), "key_path": str(key)}
            (conf / (proto + ".json")).write_text(json.dumps(data))
        process = None
        def restart():
            nonlocal process
            stop(process)
            process = launch([str(sing), "run", "-c", str(home / "config.json"), "-C", str(conf)],
                             ports["trojan"], home, root / "server.log")
        stack.callback(lambda: stop(process))
        stack.enter_context(patch.dict(os.environ, SING_BOX_HOME=str(home)))
        stack.enter_context(patch.object(node, "restart", restart))
        if caddy:
            alice, bob, fetch, revoke = stack.enter_context(registration_center(root, caddy, cert, key))
        else:
            hub.initialize("sub.example.test", 18765)
            hub.add_source("test", "127.0.0.1", None)
            alice = hub.grant("Alice", None).rsplit("/", 1)[-1]
            bob = hub.grant("Bob", None).rsplit("/", 1)[-1]
            assert hub.reconcile()
            publisher = stack.enter_context(serving(cli.SubscriptionHandler))
            def fetch(token):
                return download(publisher, token)
            def revoke():
                hub.revoke("Alice")
                assert hub.reconcile()
        alice_yaml, bob_yaml = fetch(alice), fetch(bob)
        a = stack.enter_context(client(mihomo, alice_yaml, root / "alice"))
        b = stack.enter_context(client(mihomo, bob_yaml, root / "bob"))
        for proto in ports:
            assert probe(*a, "test/" + proto, target), f"Alice 初始 {proto} 连接失败"
            assert probe(*b, "test/" + proto, target), f"Bob 初始 {proto} 连接失败"
        print("三个协议均已通过两份独立订阅转发真实 HTTP 请求。", flush=True)
        with held_connection(*a, "test/anytls", target) as stream:
            revoke()
            assert stream.read(1) == b"", "已建立的旧连接仍未关闭"
        try:
            fetch(alice)
            raise AssertionError("撤销后的链接仍可下载")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        assert bob_yaml == fetch(bob)
        for proto in ports:
            assert not probe(*a, "test/" + proto, target), f"Alice 的旧 {proto} 凭据仍然有效"
            assert probe(*b, "test/" + proto, target), f"Bob 的 {proto} 连接受影响"
        print("撤销后旧链接返回 404，存量连接关闭，三个协议均拒绝旧账号，另一人仍可连接。", flush=True)
        pin = node.certificate_pin(cert).encode()
        assert pin in bob_yaml
        wrong = stack.enter_context(client(mihomo, bob_yaml.replace(pin, b"0" * 64), root / "wrong-pin"))
        for proto in ["anytls", "trojan"]:
            assert not probe(*wrong, "test/" + proto, target), f"{proto} 接受错误证书指纹"
        print("AnyTLS 和 Trojan 均拒绝错误的完整证书指纹。", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sing-box", required=True, type=Path)
    parser.add_argument("--mihomo", required=True, type=Path)
    parser.add_argument("--caddy", type=Path, help="使用真实 HTTPS 配置中心与主动注册服务")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.sing_box.resolve(), args.mihomo.resolve(), Path(tmp), args.caddy.resolve() if args.caddy else None)
