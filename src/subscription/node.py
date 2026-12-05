"""Apply one publisher's recipient accounts and export only public node metadata."""

import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import unquote

from storage import core_dir, lock, private_dir, read_json, write_json
import node_rotation


PROTOCOLS = node_rotation.PROTOCOLS
HEX_ID = re.compile(r"[0-9a-f]{32}")


def subscription_enabled(inbound):
    if inbound.get("type") != "hysteria2":
        return inbound.get("type") in PROTOCOLS
    # Older HY2 listeners were private. Only explicitly marked, plain HY2
    # inbounds can be represented without sharing a server-wide obfs secret.
    tls = inbound.get("tls", {})
    return (inbound.get("tag", "").startswith("subscription/")
            and tls.get("enabled") is True and tls.get("alpn") in (None, [], ["h3"])
            and not any(inbound.get(k) for k in ("obfs", "realm", "transport"))
            and not tls.get("client_authentication"))


def certificate_pin(path):
    pem = path.read_text(encoding="ascii")
    end = "-----END CERTIFICATE-----"
    first, sep, _ = pem.partition(end)
    if not sep:
        raise ValueError("证书没有 PEM 证书块")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(first + end)).hexdigest()


def frontend_port(host):
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ValueError("无效的 TLS 站点名")
    caddy = Path(os.environ.get("SING_BOX_CADDY_DIR", "/etc/caddy"))
    site = caddy / "233boy" / (host + ".conf")
    if site.is_file():
        match = re.search(r"(?m)^\s*" + re.escape(host) + r":(\d+)\s*\{", site.read_text())
        if match:
            return int(match[1])
    main = caddy / "Caddyfile"
    if main.is_file():
        match = re.search(r"(?m)^\s*https_port\s+(\d+)", main.read_text())
        if match:
            return int(match[1])
    return 443


def describe(config, inbound, name, home):
    proto = inbound["type"]
    tls = inbound.get("tls", {})
    transport = inbound.get("transport", {})
    network = transport.get("type", "tcp")
    reality = tls.get("reality", {})
    headers = transport.get("headers", {})
    front = next((v for k, v in headers.items() if k.lower() == "host"), "")
    if isinstance(front, list):
        front = front[0] if front else ""
    acme = tls.get("certificate_provider") or tls.get("acme") or {}
    domains = acme.get("domain", []) if isinstance(acme, dict) else []
    domain = domains[0] if isinstance(domains, list) and domains else ""
    proxy = {"name": name, "type": proto, "port": inbound["listen_port"], "udp": True,
             "skip-cert-verify": False}
    if proto == "vless":
        proxy["tls"] = True
        if inbound["users"][0].get("flow"):
            proxy["flow"] = inbound["users"][0]["flow"]
    if front:
        proxy.update(server=front, port=frontend_port(front))
    elif domain:
        proxy["server"] = domain
    servername = tls.get("server_name") or front or domain
    if servername:
        proxy["servername" if proto == "vless" else "sni"] = servername
    if reality.get("enabled"):
        tags = [o.get("tag", "") for o in config.get("outbounds", [])]
        public = next((t[len("public_key_"):] for t in tags if t.startswith("public_key_")), "")
        if not public:
            raise ValueError("REALITY 配置缺少脚本保存的公钥")
        short_ids = reality.get("short_id") or [""]
        proxy["reality-opts"] = {"public-key": public, "short-id": short_ids[0]}
        proxy["client-fingerprint"] = "chrome"
    elif not (front or domain):
        cert = tls.get("certificate_path")
        if not cert:
            raise ValueError("直连 TLS 节点缺少 certificate_path")
        proxy["fingerprint"] = certificate_pin(home / cert)
    if network in ("ws", "httpupgrade"):
        opts = {"path": transport.get("path", "/")}
        if front:
            opts["headers"] = {"Host": front}
        if network == "httpupgrade":
            opts["v2ray-http-upgrade"] = True
        proxy.update(network="ws")
        proxy["ws-opts"] = opts
    elif network == "http":
        proxy["network"] = "h2"
        opts = {"path": transport.get("path", "/")}
        if front:
            opts["host"] = [front]
        proxy["h2-opts"] = opts
    elif network != "tcp":
        raise ValueError("无法导出传输类型 " + network)
    return proxy


def credential_in_path(inbound, users):
    # Older script versions used the original UUID (also the default Trojan password)
    # as the public WS/H2/HTTPUpgrade path. Publishing it would expose a permanent login.
    path = unquote(inbound.get("transport", {}).get("path", ""))
    parts = path.split("/")
    for user in users:
        credential = user.get("uuid") or user.get("password")
        if credential and (credential in parts or (len(credential) >= 8 and credential in path)):
            return True
    return False


def apply_users(config, owner, accounts):
    changed = False
    prefix = "sbsub-" + owner + "-"
    for inbound in config.get("inbounds", []):
        proto = inbound.get("type")
        if proto not in PROTOCOLS:
            continue
        previous = inbound.get("users", [])
        users = [u for u in previous if not u.get("name", "").startswith(prefix)]
        enabled = subscription_enabled(inbound)
        if enabled and not users:
            raise ValueError("缺少原始节点用户")
        key = "uuid" if proto == "vless" else "password"
        for account in (accounts if enabled and not credential_in_path(inbound, users) else []):
            user = {"name": prefix + account["id"], key: account[key]}
            if proto == "vless" and users[0].get("flow"):
                user["flow"] = users[0]["flow"]
            users.append(user)
        if users != previous:
            inbound["users"] = users
            changed = True
    return changed


def inventory(configs, home):
    nodes = []
    skipped = 0
    for path, config in configs.items():
        if path.name.startswith("dynamic-port-") and "-link" in path.name:
            continue
        inbounds = config.get("inbounds", [])
        for index, inbound in enumerate(inbounds):
            if subscription_enabled(inbound):
                if credential_in_path(inbound, inbound.get("users", [])):
                    skipped += 1
                    continue
                name = path.stem if len(inbounds) == 1 else f"{path.stem}-{index + 1}"
                nodes.append(describe(config, inbound, name, home))
    return {"nodes": nodes, "skipped_private_paths": skipped}


def account_signature(accounts):
    return hashlib.sha256(json.dumps(accounts, sort_keys=True).encode()).hexdigest()


def validate_request(request):
    owner = request["owner"]
    revision = request["revision"]
    if not isinstance(owner, str) or not HEX_ID.fullmatch(owner) or type(revision) is not int or revision < 1:
        raise ValueError("无效的订阅主机或配置版本")
    operation = request.get("operation", "apply")
    if "protocol_rotation" in request:
        if operation != "apply":
            raise ValueError("协议轮换需要完整账号清单")
        node_rotation.validate(request["protocol_rotation"])
    if operation == "inventory":
        return
    if operation not in ("apply", "retire"):
        raise ValueError("无效的同步操作")
    accounts = request["accounts"]
    if not isinstance(accounts, list) or (operation == "retire" and accounts):
        raise ValueError("无效的账号清单")
    ids = set()
    for account in accounts:
        uid = account["id"]
        if (not isinstance(uid, str) or not HEX_ID.fullmatch(uid) or uid in ids
                or not isinstance(account["uuid"], str) or str(uuid.UUID(account["uuid"])) != account["uuid"]):
            raise ValueError("无效的订阅账号")
        if not re.fullmatch(r"[A-Za-z0-9_-]{40,64}", account["password"]):
            raise ValueError("无效的节点密码")
        ids.add(uid)


def restart():
    if Path("/run/systemd/system").is_dir():
        commands = [["systemctl", "restart", "sing-box.service"],
                    ["systemctl", "is-active", "--quiet", "sing-box.service"]]
    else:
        commands = [["rc-service", "sing-box", "restart"], ["rc-service", "sing-box", "status"]]
    for command in commands:
        subprocess.run(command, check=True, timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def apply(request):
    validate_request(request)
    home = core_dir()
    owner, revision = request["owner"], request["revision"]
    operation = request.get("operation", "apply")
    conf = home / "conf"
    if not conf.is_dir() or not (home / "config.json").is_file():
        raise ValueError("找不到已安装的 sing-box 配置")
    state = private_dir(home / "subscription-node")
    with lock(state / "lock"):
        path = state / "applied.json"
        previous = read_json(path) if path.exists() else {}
        if previous and previous["owner"] != owner:
            raise ValueError("此节点已经由另一台订阅主机管理")
        configs = {file: read_json(file) for file in sorted(conf.glob("*.json"))}
        if operation == "inventory":
            if (previous.get("revision") != revision or previous.get("restart")
                    or any(apply_users(data, owner, previous["accounts"]) for data in configs.values())):
                raise ValueError("节点授权需要重新同步")
            return {"owner": owner, "revision": revision, "signature": previous["signature"],
                    "restarted": False, **inventory(configs, home)}

        accounts = request["accounts"]
        signature = account_signature(accounts)
        if revision < previous.get("revision", 0) or (
                revision == previous.get("revision") and signature != previous["signature"]):
            raise ValueError("拒绝过期或冲突的账号清单")
        plan = request.get("protocol_rotation")
        prior_plan = previous.get("protocol_rotation")
        if revision == previous.get("revision") and prior_plan and plan != prior_plan and (
                plan or prior_plan["phase"] != "clean"):
            raise ValueError("相同配置版本的协议轮换任务冲突")
        salt = previous.get("rotation_salt")
        if plan and not salt:
            salt = secrets.token_hex(32)
        changes = {}
        for file, data in configs.items():
            rotated = node_rotation.update(data, owner, plan, salt) if plan or operation == "retire" else False
            if apply_users(data, owner, accounts) or rotated:
                changes[file] = data
        # A local alias of a managed JSON file already sees the atomic replacement.
        for file in list(changes):
            if file.is_symlink():
                if file.resolve() not in changes:
                    raise ValueError("请使用配置目录内的真实文件保存受管节点")
                del changes[file]
        # A locally deleted file might still be active in the running process.
        by_id = {a["id"]: a for a in accounts}
        withdrawn = any(by_id.get(a["id"]) != a for a in previous.get("accounts", []))
        must_restart = bool(changes or previous.get("restart") or withdrawn
                            or (plan and plan["phase"] == "clean" and prior_plan != plan))
        record = {"owner": owner, "revision": revision, "signature": signature,
                  "accounts": accounts, "restart": must_restart}
        if salt:
            record["rotation_salt"] = salt
        if plan:
            record["protocol_rotation"] = plan
        if changes:
            with tempfile.TemporaryDirectory(dir=state) as tmp:
                stage = Path(tmp) / "conf"
                shutil.copytree(conf, stage, symlinks=True)
                for file, data in changes.items():
                    write_json(stage / file.name, data)
                subprocess.run([str(home / "bin/sing-box"), "check", "-c", str(home / "config.json"),
                                "-C", str(stage)], cwd=home, check=True, timeout=30,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if record != previous:
            write_json(path, record)
        for file, data in changes.items():
            write_json(file, data, file.stat())
        if must_restart:
            restart()
            record["restart"] = False
            write_json(path, record)
        # Retirement only requires confirmed removal, even if old public metadata is broken.
        public = {"nodes": []} if operation == "retire" else inventory(configs, home)
        receipt = {"owner": owner, "revision": revision, "signature": signature,
                   "restarted": must_restart, **public}
        if plan:
            receipt["protocol_rotation"] = plan
        return receipt


def legacy_file(action, path, old=None):
    """Coordinate ordinary add/change/del with SSH reconciliation on enrolled machines."""
    home = core_dir()
    state = home / "subscription-node"
    with lock(state / "lock"):
        for file in (path, old):
            if file is not None and (file.parent != home / "conf" or file.suffix != ".json" or file.is_symlink()):
                raise ValueError("配置文件路径有误")
        if action == "delete":
            path.unlink(missing_ok=True)
            return
        data = json.load(sys.stdin)
        # The management script regenerates a single inbound and its tag on each
        # edit. Enroll new HY2 nodes, and keep the sharing choice of existing ones.
        inbounds = data.get("inbounds", [])
        if len(inbounds) == 1 and inbounds[0].get("type") == "hysteria2":
            original = old or path
            if not original.exists() or any(
                ib.get("type") == "hysteria2" and ib.get("tag", "").startswith("subscription/")
                for ib in read_json(original).get("inbounds", [])
            ):
                tag = inbounds[0].get("tag") or path.name
                if not tag.startswith("subscription/"):
                    inbounds[0]["tag"] = "subscription/" + tag
        record = state / "applied.json"
        if record.exists():
            prior = read_json(record)
            plan = prior.get("protocol_rotation")
            if plan and len(inbounds) == 1 and inbounds[0].get("type") in PROTOCOLS:
                original = old or path
                if original.exists():
                    prior_inbounds = read_json(original).get("inbounds", [])
                    if len(prior_inbounds) == 1 and prior_inbounds[0].get("type") == inbounds[0]["type"]:
                        markers = node_rotation.prefix(prior["owner"])
                        inbounds[0].setdefault("users", []).extend(
                            u for u in prior_inbounds[0].get("users", []) if u.get("name", "").startswith(markers))
                node_rotation.update(data, prior["owner"], plan, prior["rotation_salt"])
            apply_users(data, prior["owner"], prior["accounts"])
        rename = old is not None and old != path
        if rename:
            if path.exists():
                raise ValueError("更改后的配置文件名已被其他节点使用")
            old.rename(path)
        try:
            write_json(path, data, path.stat() if path.exists() else None)
        except OSError:
            if rename:
                path.rename(old)
            raise


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in {"write", "delete"}:
        sys.exit(2)
    legacy_file(sys.argv[1], *map(Path, sys.argv[2:]))
