"""Manage shares, reconcile node accounts, and render recipient profiles."""

import base64
import copy
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from zoneinfo import ZoneInfo

import link_tokens
import node
import node_rotation
import rotation
from storage import core_dir, lock, private_dir, read_json, write_json


DEFAULT_PUBLIC_HTTPS_PORT = 58473
LOCAL_DIRECT_RULES = (
    "DOMAIN-SUFFIX,local,DIRECT",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
)


def state_dir():
    return core_dir() / "subscription"


def snapshot():
    return read_json(state_dir() / "state.json")


@contextmanager
def edit():
    directory = state_dir()
    with lock(directory / "state.lock"):
        state = snapshot()
        before = copy.deepcopy(state)
        yield state
        if state != before:
            write_json(directory / "state.json", state)


def hostname(value):
    if value.startswith("[") and value.endswith("]") and ":" in value:
        value = value[1:-1]
    if "%" in value:
        raise ValueError("请输入不带接口标识的公共 IP 地址")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if len(value) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                       for label in value.split(".")):
            raise ValueError("请输入有效的主机名或 IP 地址") from None
        return value


def initialize(domain, port, https_port=DEFAULT_PUBLIC_HTTPS_PORT):
    domain = hostname(domain)
    if ":" in domain:
        domain = "[" + domain + "]"
    if not 1 <= port <= 65535:
        raise ValueError("无效的本地端口")
    if not 1 <= https_port <= 65535 or port == https_port:
        raise ValueError("请为公网 HTTPS 和回环 HTTP 选择不同的有效端口")
    if https_port != 443:
        domain += ":" + str(https_port)
    folder = private_dir(state_dir())
    with lock(folder / "state.lock"):
        path = folder / "state.json"
        if path.exists():
            raise ValueError("订阅主机已经初始化")
        write_json(path, {"owner": uuid.uuid4().hex, "revision": 1, "domain": domain,
                          "port": port, "schedule": None, "sources": {}, "shares": {}})


def check_source_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        raise ValueError("来源名可使用字母、数字、短横线和下划线")


def new_source(address, ssh=None):
    return {"address": address, "ssh": ssh, "applied": 0, "day": "",
            "nodes": [], "members": [], "retiring": False}


def add_source(name, address, ssh):
    check_source_name(name)
    if ssh is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]*", ssh):
        raise ValueError("请使用 SSH 配置中的主机别名或 user@host")
    address = hostname(address)
    with edit() as state:
        if state.get("draining"):
            raise ValueError("发布机正在卸载，请先完成卸载")
        if name in state["sources"] or any(s.get("mode") != "agent" and s["ssh"] == ssh
                                           for s in state["sources"].values()):
            raise ValueError("来源名或 SSH 目标已登记")
        state["sources"][name] = new_source(address, ssh)
        state["revision"] += 1


def remove_source(name):
    with edit() as state:
        source = state["sources"][name]
        if not source["retiring"]:
            source["retiring"] = True
            state["revision"] += 1


def _encrypt_token(state, token):
    # A state backup with encrypted links needs its original key.
    create_key = not any("token_ciphertext" in share for share in state["shares"].values())
    return link_tokens.encrypt(state_dir(), token, create_key=create_key)


def _link_url(state, token):
    return f"https://{state['domain']}/s/{token}"


def grant(name, days):
    if not name or not name.isprintable() or len(name) > 80 or (days is not None and days < 1):
        raise ValueError("请提供有效的接收者名称和有效天数")
    token = secrets.token_urlsafe(32)
    with edit() as state:
        if state.get("draining"):
            raise ValueError("发布机正在卸载，请先完成卸载")
        if name in state["shares"] and active(state["shares"][name], time.time()):
            raise ValueError("此接收者已有授权，请先撤销旧授权")
        state["shares"][name] = {"id": uuid.uuid4().hex, "secret": secrets.token_hex(32),
                                 "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                                 "token_ciphertext": _encrypt_token(state, token),
                                 "expires": int(time.time()) + days * 86400 if days else 0}
        state["revision"] += 1
        return _link_url(state, token)


def link_entries(name=None):
    """Return active grants, including legacy grants awaiting their next successful download."""
    state = snapshot()
    shares = state["shares"]
    now = time.time()
    entries = []
    recipients = sorted(shares) if name is None else (name,)
    for recipient in recipients:
        share = shares.get(recipient)
        if share is None or not active(share, now):
            if name is not None:
                raise ValueError("该接收者没有有效的订阅授权")
            continue
        url = None
        if "token_ciphertext" in share:
            token = link_tokens.decrypt(state_dir(), share["token_ciphertext"], share["token_hash"])
            url = _link_url(state, token)
        entries.append({"name": recipient, "expires": share["expires"], "url": url})
    return entries


def normalize_direct_domain(domain):
    domain = domain.lower()
    if re.fullmatch(r"\*[a-z0-9][a-z0-9.-]{0,252}\*", domain):
        return domain
    domain = domain.removesuffix(".")
    if not 1 <= len(domain) <= 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in domain.split(".")
    ) or re.fullmatch(r"[0-9.]+", domain):
        raise ValueError("请输入有效的域名或 *关键词*")
    return domain


def direct_domains(name, domains=None, *, expected_id=None):
    """Read or replace a recipient's rules without changing their link or node accounts."""
    if domains is not None:
        domains = list(dict.fromkeys(normalize_direct_domain(domain) for domain in domains))
    with edit() as state:
        share = state["shares"].get(name)
        if share is None or not active(share, time.time()):
            raise ValueError("该接收者没有有效的订阅授权")
        if expected_id is not None and share["id"] != expected_id:
            raise ValueError("所选订阅已重新签发，请重新选择接收者")
        if domains is None:
            return share.get("direct_domains", [])
        if domains:
            share["direct_domains"] = domains
        else:
            share.pop("direct_domains", None)
        return domains


def revoke_many(names, *, expected_ids=None):
    if isinstance(names, str):
        names = [names]
    names = tuple(dict.fromkeys(names))
    if not names:
        raise ValueError("请至少提供一个要撤销的接收者名称")
    with edit() as state:
        shares = state["shares"]
        for name in names:
            if name not in shares:
                raise KeyError(name)
            if expected_ids is not None and shares[name]["id"] != expected_ids[name]:
                raise ValueError("所选订阅已重新签发，请重新选择接收者")
        for name in names:
            del shares[name]
        state["revision"] += 1


def revoke(name):
    revoke_many([name])


def schedule(clock, timezone):
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", clock):
        raise ValueError("请使用 24 小时制 HH:MM")
    try:
        zone = ZoneInfo(timezone)
    except (KeyError, ValueError):
        raise ValueError("请输入已安装的 IANA 时区，并确认系统已安装 tzdata") from None
    new = {"time": clock, "zone": timezone}
    with edit() as state:
        if state["schedule"] == new:
            return
        state["schedule"] = new
        now = time.time()
        rotation.reset_next(state, now)
        day = due_day(new, now)
        if not day.startswith(dt.datetime.fromtimestamp(now, zone).date().isoformat() + "@"):
            # The first scheduled time is still ahead. Do not backfill yesterday on setup.
            for source in state["sources"].values():
                source["day"] = day


def due_day(schedule_value, now):
    if not schedule_value:
        return ""
    local = dt.datetime.fromtimestamp(now, ZoneInfo(schedule_value["zone"]))
    clock = schedule_value["time"]
    hour, minute = map(int, clock.split(":"))
    first = local.replace(hour=hour, minute=minute, second=0, microsecond=0, fold=0)
    day = local.date()
    # A skipped wall time becomes due at the end of the DST gap. A repeated time is due once.
    if local.strftime("%H:%M") < clock and now < first.timestamp():
        day -= dt.timedelta(days=1)
    return f"{day}@{clock}@{schedule_value['zone']}"


def active(share, now):
    return not share["expires"] or share["expires"] > now


def expire_shares(state, now):
    expired = [name for name, share in state["shares"].items() if not active(share, now)]
    for name in expired:
        del state["shares"][name]
    if expired:
        state["revision"] += 1


def account(share, source, epoch=0):
    secret = bytes.fromhex(share["secret"])
    uid = share["id"]
    if epoch:
        secret = hmac.digest(secret, f"sing-box/protocol-rotation/v1/{epoch}".encode(), "sha256")
        uid = hmac.digest(secret, (source + "/id").encode(), "sha256")[:16].hex()
    def derive(purpose):
        return hmac.digest(secret, (source + "/" + purpose).encode(), "sha256")
    return {"id": uid, "uuid": str(uuid.UUID(bytes=derive("uuid")[:16], version=4)),
            "password": base64.urlsafe_b64encode(derive("password")).rstrip(b"=").decode()}


def source_accounts(state, label, source):
    if source["retiring"]:
        return []
    shares = sorted(state["shares"].values(), key=lambda s: s["id"])
    return [account(s, source.get("credential_scope", label), epoch)
            for s in shares for epoch in rotation.epochs(source)]


def confirmed_members(state):
    return [s["id"] for s in state["shares"].values()]


def deliver(source, request):
    if not source["ssh"]:
        return node.apply(request)
    command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
               source["ssh"], "/usr/local/bin/sing-box sub apply"]
    result = subprocess.run(command, input=json.dumps(request), capture_output=True, text=True,
                            timeout=180, check=True)
    return json.loads(result.stdout)


def validate_nodes(response, request):
    if "protocol_rotation" in response:
        node_rotation.validate(response["protocol_rotation"])
    if response.get("protocol_rotation") != request.get("protocol_rotation"):
        raise ValueError("节点尚未确认协议凭据轮换，请核对节点脚本版本")
    expected = (request["signature"] if request.get("operation") == "inventory"
                else node.account_signature(request["accounts"]))
    if (response["owner"] != request["owner"] or type(response["revision"]) is not int
            or response["revision"] != request["revision"] or response["signature"] != expected):
        raise ValueError("节点未确认当前授权清单")
    nodes = response["nodes"]
    skipped = response.get("skipped_private_paths", 0)
    if (not isinstance(nodes, list) or type(skipped) is not int or skipped < 0
            or type(response.get("restarted", False)) is not bool):
        raise ValueError("无效的节点清单")
    names = set()
    for proxy in nodes:
        if (not isinstance(proxy["name"], str) or not proxy["name"] or not proxy["name"].isprintable() or proxy["name"] in names
                or proxy["type"] not in node.PROTOCOLS or type(proxy["port"]) is not int
                or not 1 <= proxy["port"] <= 65535 or {"users", "uuid", "password", "private-key"}.intersection(proxy)
                or proxy.get("skip-cert-verify") is not False):
            raise ValueError("节点名称、类型、端口或证书校验设置有误")
        names.add(proxy["name"])
    return nodes


def sync_source(state, label, source, day, force):
    revision = state["revision"]
    retry_inventory = source.get("inventory_retry") == revision
    apply = force or source["retiring"] or (source["applied"] != revision and not retry_inventory)
    if not apply and not retry_inventory and (not day or source["day"] == day):
        return True
    accounts = source_accounts(state, label, source)
    request = {"owner": state["owner"], "revision": revision}
    if apply:
        request.update(operation="retire" if source["retiring"] else "apply", accounts=accounts)
        plan = rotation.plan(source)
        if plan:
            request["protocol_rotation"] = plan
    else:
        request.update(operation="inventory", signature=node.account_signature(accounts))
    try:
        response = deliver(source, request)
        nodes = validate_nodes(response, request)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        # Keep the last confirmed inventory. A failed manual refresh also needs a durable retry.
        with edit() as current:
            pending = current["sources"][label]
            pending["applied"] = 0
            transport_failure = isinstance(exc, (OSError, subprocess.TimeoutExpired)) or (
                isinstance(exc, subprocess.CalledProcessError) and exc.returncode == 255)
            if not apply and transport_failure:
                pending["inventory_retry"] = revision
            else:
                pending.pop("inventory_retry", None)
        if isinstance(exc, subprocess.CalledProcessError):
            step = "SSH" if source["ssh"] else "节点配置检查或服务重启"
            reason = f"{step} 退出码 {exc.returncode}"
        elif isinstance(exc, subprocess.TimeoutExpired):
            reason = "等待来源回执超时"
        else:
            reason = type(exc).__name__
        print(f"{label} 未确认，待重试 ({reason})", file=sys.stderr)
        return False
    if response.get("restarted"):
        print(f"{label} 已重启 sing-box 使授权生效，该机其他会话会短暂断开并需重连。", file=sys.stderr)
    if response.get("skipped_private_paths"):
        print(f"{label} 跳过 {response['skipped_private_paths']} 个路径含账号凭据的节点。"
              "请在来源上用 sing-box change <配置> path auto 设置独立路径后重新同步。", file=sys.stderr)
    with edit() as current:
        if current["revision"] != revision:
            return True  # A newer request will be sent before returning to the caller.
        if source["retiring"]:
            del current["sources"][label]
        else:
            receipt = current["sources"][label]
            receipt.update(applied=revision, nodes=nodes, members=confirmed_members(state))
            rotation.confirm(receipt, request)
            receipt.pop("inventory_retry", None)
            if state["schedule"] == current["schedule"]:
                receipt["day"] = day
    return True


def reconcile(force=False):
    import registry
    with lock(state_dir() / "sync.lock"):
        if force:
            with edit() as state:
                for source in state["sources"].values():
                    if source.get("mode") == "agent":
                        source["refresh"] = True
        while True:
            now = time.time()
            state = snapshot()
            if (state.get("credential_schedule") or any(s.get("rotation") for s in state["sources"].values())
                    or any(not active(s, now) for s in state["shares"].values())):
                with edit() as current:
                    expire_shares(current, now)
                    rotation.advance(current, now)
                state = snapshot()
            day = due_day(state["schedule"], now)
            results = []
            expiry = min((s["expires"] for s in state["shares"].values() if s["expires"]), default=float("inf"))
            for label, source in state["sources"].items():
                if time.time() >= expiry or snapshot()["revision"] != state["revision"]:
                    break
                if source.get("mode") != "agent":
                    results.append(sync_source(state, label, source, day, force))
            latest = snapshot()
            if latest["revision"] == state["revision"] and time.time() < expiry:
                waiting = [name for name, source in latest["sources"].items()
                           if source.get("mode") == "agent" and registry.pending(latest, source)]
                if waiting:
                    print("等待主动节点回执：" + "、".join(waiting), file=sys.stderr)
                return all(results) and not waiting
            force = False


def retire_all():
    """Invalidate links first, retain state and the retry scheduler until every source confirms."""
    with edit() as state:
        state.pop("invites", None)
        if not state.get("draining"):
            state["draining"] = True
            state["shares"].clear()
            for source in state["sources"].values():
                source["retiring"] = True
            state["revision"] += 1
    return reconcile() and not snapshot()["sources"]


def check_tag(tag):
    if not (1 <= len(tag) <= 48 and all(c.isalnum() or c in "-_." for c in tag)):
        raise ValueError("标签可使用文字、数字、短横线、点和下划线，最长 48 个字符")
    return tag


def set_tags(source, name, tags):
    tags = sorted({check_tag(tag) for tag in tags})
    with edit() as state:
        item = state["sources"][source]
        if name != "*" and name not in {p["name"] for p in item["nodes"]}:
            raise ValueError("来源中找不到节点，可运行 sing-box sub nodes 查看名称")
        rules = item.setdefault("tags", {})
        if tags:
            rules[name] = tags
        else:
            rules.pop(name, None)


def node_tags(source, name):
    rules = source.get("tags", {})
    return sorted(set(rules.get("*", [])) | set(rules.get(name, [])))


def _backfill_link(name, share, token):
    """Return False if the grant changed while its legacy profile was being rendered."""
    try:
        with edit() as state:
            current = state["shares"].get(name)
            if (current is None or current["id"] != share["id"] or not active(current, time.time())
                    or not hmac.compare_digest(current["token_hash"], share["token_hash"])):
                return False
            if "token_ciphertext" not in current:
                ciphertext = _encrypt_token(state, token)
                # Generating the publisher's first RSA key can cross the expiry deadline.
                if not active(current, time.time()):
                    return False
                current["token_ciphertext"] = ciphertext
    except (OSError, ValueError):
        # Keep serving the authenticated download. The next success will retry the write.
        pass
    return True


def profile(token, output="clash", tag=None):
    state = snapshot()
    digest = hashlib.sha256(token.encode()).hexdigest()
    for name, share in state["shares"].items():
        if hmac.compare_digest(share["token_hash"], digest) and active(share, time.time()):
            break
    else:
        return 404, b""
    proxies = []
    grouped = {}
    provisioned = False
    for label, source in state["sources"].items():
        if source["retiring"] or share["id"] not in source["members"]:
            continue
        provisioned = True
        credentials = account(share, source.get("credential_scope", label), source.get("credential_epoch", 0))
        for item in source["nodes"]:
            tags = node_tags(source, item["name"])
            if tag and tag not in tags:
                continue
            key = "uuid" if item["type"] == "vless" else "password"
            proxy = dict(item)
            proxy.update(name=f"{label}/{item['name']}", server=item.get("server", source["address"]))
            proxy[key] = credentials[key]
            if output == "fancyss":
                proxy["tags"] = tags
            proxies.append(proxy)
            for group in tags:
                grouped.setdefault(group, []).append(proxy["name"])
    if not provisioned:
        return 503, b""
    if tag and not proxies:
        return 404, b""
    if output == "fancyss":
        import fancyss
        try:
            content = fancyss.render(proxies)
        except ValueError:
            return 422, b""
    else:
        content = clash_yaml(proxies, grouped, tag, share.get("direct_domains", ()))
    if "token_ciphertext" not in share and not _backfill_link(name, share, token):
        return 404, b""
    return 200, content


def clash_yaml(proxies, grouped, tag, domains=()):
    names = [p["name"] for p in proxies]
    auto_groups = []
    for group, members in grouped.items():
        if tag and group != tag:
            continue
        for kind, prefix in [("fallback", "容灾"), ("url-test", "优选")]:
            auto_groups.append({"name": f"{prefix}·{group}", "type": kind, "proxies": members,
                                "url": "https://www.gstatic.com/generate_204", "interval": 300})
    auto_names = [g["name"] for g in auto_groups]
    choices = auto_names + names if tag else names + auto_names
    groups = [{"name": "PROXY", "type": "select", "proxies": choices or ["REJECT"]}] + auto_groups
    # JSON flow mappings are valid YAML. Quoting every string also handles IPv6 and punctuation.
    lines = ["proxies:" if proxies else "proxies: []"]
    lines.extend("  - " + json.dumps(p, ensure_ascii=False) for p in proxies)
    lines.append("proxy-groups:")
    lines.extend("  - " + json.dumps(g, ensure_ascii=False) for g in groups)
    rules = []
    if proxies:
        rules.extend(LOCAL_DIRECT_RULES)
        for domain in domains:
            if domain.startswith("*"):
                rules.append(f"DOMAIN-KEYWORD,{domain[1:-1]},DIRECT")
            else:
                rules.append(f"DOMAIN-SUFFIX,{domain},DIRECT")
    rules.append("MATCH,PROXY")
    lines.append("rules:")
    lines.extend("  - " + json.dumps(rule) for rule in rules)
    return ("\n".join(lines) + "\n").encode()
