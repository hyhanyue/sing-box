#!/usr/bin/env python3
import argparse
import datetime as dt
import getpass
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

if sys.version_info < (3, 9):
    sys.exit("订阅功能需要 Python 3.9 或以上版本")

import hub
import node
import rotation


def subscription_target(target):
    url = urlsplit(target)
    if url.scheme or url.netloc or url.fragment:
        return None
    match = re.fullmatch(r"/s/([A-Za-z0-9_-]{43})(/fancyss)?", url.path)
    if not match:
        return None
    fields = parse_qs(url.query, keep_blank_values=True, strict_parsing=True, max_num_fields=1) if url.query else {}
    if fields and set(fields) != {"tag"}:
        return None
    tag = hub.check_tag(fields["tag"][0]) if fields else None
    return match[1], "fancyss" if match[2] else "clash", tag


def connection_ip(client_address, headers):
    peer = ipaddress.ip_address(client_address[0])
    forwarded = headers.get_all("X-Sing-Box-Peer", [])
    if peer.is_loopback and len(forwarded) == 1:
        peer = ipaddress.ip_address(forwarded[0])
    return str(peer.ipv4_mapped or peer) if peer.version == 6 else str(peer)


class SubscriptionHandler(BaseHTTPRequestHandler):
    timeout = 20

    def log_message(self, *args):
        # A share URL is a bearer credential. Never log the request target.
        pass

    def do_HEAD(self):
        self.respond(False)

    def do_GET(self):
        self.respond(True)

    def do_POST(self):
        match = re.fullmatch(r"/agent/v1/(challenge|register|poll|ack)", self.path)
        if not match:
            return self.agent_response(404, {})
        action = match[1]
        try:
            peer = connection_ip(self.client_address, self.headers)
        except ValueError:
            return self.agent_response(400, {})
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,10}", lengths[0])):
            return self.agent_response(400, {})
        length = int(lengths[0])
        if length > (1024 * 1024 if action == "ack" else 8192):
            return self.agent_response(413, {})
        if self.headers.get_content_type() != "application/json":
            return self.agent_response(415, {})
        try:
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                return self.agent_response(400, {})
        except (ValueError, UnicodeError, RecursionError):
            return self.agent_response(400, {})
        scope = "register" if action == "register" or (action == "challenge" and data.get("action") == "register") else "node"
        if self.throttled(scope, peer):
            return
        auth = self.headers.get_all("Authorization", [])
        token = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})", auth[0], re.IGNORECASE) if len(auth) == 1 else None
        if not token:
            self.failed(scope, peer)
            return self.agent_response(401, {})
        import signed_registry
        try:
            status, result = signed_registry.route(action, token[1], data, peer)
        except OSError:
            status, result = 503, {}
        except (KeyError, TypeError, ValueError, RecursionError):
            status, result = 400, {}
        if status in (400, 401, 403):
            self.failed(scope, peer)
        self.agent_response(status, result)

    def throttled(self, scope, peer):
        limiter = getattr(self.server, "failures", None)
        retry = limiter.retry_after(scope, peer) if limiter is not None else 0
        if retry:
            self.agent_response(429, {}, retry)
        return bool(retry)

    def failed(self, scope, peer):
        limiter = getattr(self.server, "failures", None)
        if limiter is not None:
            limiter.record(scope, peer)

    def agent_response(self, status, result, retry=0):
        body = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        if retry:
            self.send_header("Retry-After", str(retry))
        self.end_headers()
        try:
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def respond(self, body):
        route = None
        status, content = 404, b""
        try:
            peer = connection_ip(self.client_address, self.headers)
        except ValueError:
            return self.agent_response(400, {})
        if self.throttled("subscription", peer):
            return
        try:
            route = subscription_target(self.path)
        except ValueError:
            status = 400
        if route:
            try:
                status, content = hub.profile(*route)
            except (OSError, TypeError, KeyError, ValueError):
                status, content = 503, b""
        if status in (400, 404) and self.path.startswith("/s/"):
            self.failed("subscription", peer)
        self.send_response(status)
        content_type = "text/plain" if route and route[1] == "fancyss" else "text/yaml"
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        if status == 503:
            self.send_header("Retry-After", "60")
        self.end_headers()
        if body and content:
            try:
                self.wfile.write(content)
            except (BrokenPipeError, ConnectionResetError):
                pass


def parser():
    root = argparse.ArgumentParser(prog="sing-box sub", description="管理小火箭、FlClash 与 FancySS 的共享订阅")
    commands = root.add_subparsers(dest="cmd", required=True)
    init = commands.add_parser("init", help="初始化订阅发布主机")
    init.add_argument("domain")
    init.add_argument("--port", default=18765, type=int, help="本机回环 HTTP 端口")
    init.add_argument("--https-port", default=hub.DEFAULT_PUBLIC_HTTPS_PORT, type=int,
                      help="公网 HTTPS 端口，默认 %(default)s")
    token = commands.add_parser("token", help="签发供新机凭主 IP 加入的短时 Token")
    token.add_argument("--minutes", type=int, default=10, help="首次注册有效分钟数，默认 10，范围 1 到 60")
    token.add_argument("--ip", help="可选，只允许指定的从机出口 IP 认领")
    token.add_argument("--ca-file", help="使用私有 CA 时随 Token 附带该 CA 公共证书")
    invite = commands.add_parser("invite", help="为新接入的节点签发一次性注册码")
    invite.add_argument("--minutes", type=int, default=30, help="注册码有效分钟数，默认 30")
    invite.add_argument("--ip", help="只有从该 IP 连接的机器可以认领此注册码")
    commands.add_parser("invite-clear", help="作废中心当前尚未使用的注册码")
    rebind = commands.add_parser("rebind", help="授权已登记机器使用新的连接 IP，保留公钥")
    rebind.add_argument("name")
    rebind.add_argument("ip")
    join = commands.add_parser("join", help="在新机上通过 HTTPS 主动加入配置中心")
    join.add_argument("center", help="主服务器 IP 或配置中心的 HTTPS 地址")
    join.add_argument("--name", help="自定义来源名。用主 IP 加入时默认自动命名")
    join.add_argument("--address", help="客户端连接节点使用的地址，默认由中心读取注册连接的公网 IP")
    join.add_argument("--ca-file", help="私有中心的 PEM 根证书，默认使用系统信任库")
    join.add_argument("--interval", type=int, default=15, help="轮询秒数，默认 15")
    join.add_argument("--enable", action=argparse.BooleanOptionalAction, default=None,
                      help="注册后启动并启用常驻服务。填写主 IP 时默认启用")
    commands.add_parser("agent-run", help="运行从节点的主动连接服务")
    commands.add_parser("agent-once", help="从本机主动领取任务、应用并回执一次")
    source = commands.add_parser("source-add", help="登记本机或远端节点服务器")
    source.add_argument("name")
    source.add_argument("address", help="客户端连接该服务器使用的 IP 或域名")
    source.add_argument("--ssh", help="从发布机访问此机器的 SSH 别名，省略表示本机")
    commands.add_parser("source-remove", help="从该机清除共享账号后移除来源").add_argument("name")
    grant = commands.add_parser("grant", help="为一人创建独立分享链接和节点账号")
    grant.add_argument("name")
    grant.add_argument("--days", type=int, help="可选有效天数")
    commands.add_parser("revoke", help="撤销链接并从所有来源移除该人的账号").add_argument("name")
    link = commands.add_parser("link", help="在主服务器管理个人订阅链接与直连规则",
                               description="默认按接收者列出全部有效授权的通用和 FancySS 订阅地址。")
    link.add_argument("--name", dest="filter_name", metavar="名称", help="只查看指定接收者的订阅链接")
    link.add_argument("--tag", metavar="标签", help="让列出的订阅链接只包含指定标签的节点")
    link.add_argument("--menu", action="store_true", help="打开主服务器的交互式订阅链接菜单")
    actions = link.add_subparsers(dest="link_action", metavar="[{add,del,direct}]")
    add = actions.add_parser("add", help="为一人创建独立订阅链接和节点账号")
    add.add_argument("name", metavar="名称")
    add.add_argument("--days", type=int, metavar="天数", help="有效天数，须为正整数，省略表示长期")
    delete = actions.add_parser("del", help="一次撤销一个或多个接收者的订阅链接和节点账号")
    delete.add_argument("names", nargs="+", metavar="名称")
    direct = actions.add_parser("direct", help="查看、替换或清空接收者的自定义直连域名")
    direct.add_argument("name", metavar="名称")
    direct.add_argument("domains", nargs="*", metavar="域名", help="多个域名或带引号的 *关键词*，省略则查看")
    direct.add_argument("--clear", action="store_true", help="清空自定义直连域名")
    schedule = commands.add_parser("schedule", help="设置每天同步节点清单的时间和 IANA 时区")
    schedule.add_argument("time", metavar="HH:MM")
    schedule.add_argument("zone", metavar="AREA/CITY")
    rotate = commands.add_parser("rotate", prog="sb rotate", help="查看或配置节点协议密码和 UUID 的轮换")
    rotate.add_argument("days", nargs="?", metavar="天数|off", help="每 N 天轮换，off 关闭今后的轮换")
    rotate.add_argument("--lead", type=int, metavar="分钟", help="在发布前多久准备，默认 10 分钟")
    rotate.add_argument("--grace", type=int, metavar="分钟", help="发布后原凭据的过渡时间，默认 30 分钟")
    rotate.add_argument("--menu", action="store_true", help="交互配置")
    commands.add_parser("sync", help="立即同步全部节点")
    commands.add_parser("tick", help="处理日程、已到期授权和未完成的同步")
    commands.add_parser("status", help="查看来源状态、接收者和日程")
    commands.add_parser("nodes", help="列出来源、节点名和有效标签")
    tag = commands.add_parser("tag", help="为节点设置标签，节点名 * 表示整台服务器")
    tag.add_argument("source")
    tag.add_argument("node")
    tag.add_argument("tags", nargs="*", help="省略标签可清除此节点的显式标签")
    commands.add_parser("serve", help="启动回环订阅与机器认证接口")
    commands.add_parser("caddy", help="输出 HTTPS 订阅站点的 Caddy 配置")
    commands.add_parser("apply", help="SSH 受限命令，从标准输入接收该机的授权清单")
    return root


def expiry_text(expires):
    if not expires:
        return "长期"
    return dt.datetime.fromtimestamp(expires, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def print_link_urls(url, query=""):
    print("通用（小火箭 / FlClash）", url + query, sep="\n")
    print("FancySS", url + "/fancyss" + query, sep="\n", flush=True)


def list_links(name, tag):
    query = "?" + urlencode({"tag": hub.check_tag(tag)}) if tag is not None else ""
    entries = hub.link_entries(name)
    if not entries:
        print("没有符合条件的有效授权。")
    for entry in entries:
        expires = entry["expires"]
        try:
            expiry = expiry_text(expires)
        except (OverflowError, OSError, ValueError):
            expiry = f"{expires}（Unix 秒）"
        print("接收者", entry["name"], "有效期", expiry)
        if entry["url"] is None:
            print("旧版链接等待原客户端刷新订阅。")
        else:
            print_link_urls(entry["url"], query)


def change_links(action, names, days=None, expected_ids=None):
    if action == "add":
        url = hub.grant(names[0], days)
        print("接收者", names[0])
        print_link_urls(url)
    else:
        try:
            hub.revoke_many(names, expected_ids=expected_ids)
        except KeyError:
            raise ValueError("撤销名单中有未登记的名称，请用 sb sub link 核对接收者") from None
        print("已撤销所选接收者的订阅链接，正在移除节点账号。", flush=True)
    return sync_result(revoked=action == "del")


def show_direct_domains(name, domains=None, *, expected_id=None):
    configured = hub.direct_domains(name, domains, expected_id=expected_id)
    print("接收者", name)
    print("自定义直连域名", "、".join(configured) if configured else "未设置")


def sync_result(force=False, revoked=False):
    if hub.reconcile(force=force):
        if revoked:
            print("已从所有登记来源移除所选接收者的节点账号。")
        return 0
    print("仍有来源未确认。主动注册节点会轮询领取并回执，可用 sing-box sub status 查看进度。", file=sys.stderr)
    return 2


def show_rotation(state):
    settings = state.get("credential_schedule")
    schedule = rotation.clock(state)
    zone = rotation.ZoneInfo(schedule["zone"])
    def display(stamp):
        return dt.datetime.fromtimestamp(stamp, zone).strftime("%Y-%m-%d %H:%M")
    if settings:
        publish = settings["next_at"]
        print(f"协议凭据每 {settings['days']} 天轮换，时区 {zone}，旧凭据过渡 {settings['grace']} 分钟")
        print("下次准备", display(publish - settings["lead"] * 60), "发布", display(publish))
    else:
        print("定时轮换已关闭")
    stages = {"prepare": "准备新凭据", "activate": "切换主凭据", "clean": "移除旧凭据"}
    for name, source in state["sources"].items():
        turn = source.get("rotation")
        if turn:
            print(name, stages[turn["phase"]], "已确认" if turn.get("ready") else "待节点确认")


def manage_rotation(args):
    if not (hub.state_dir() / "state.json").is_file():
        raise ValueError("请在已初始化的订阅主服务器上设置节点凭据轮换")
    state = hub.snapshot()
    days, lead, grace = args.days, args.lead, args.grace
    if args.menu:
        if days is not None or lead is not None or grace is not None:
            raise ValueError("--menu 请单独使用")
        show_rotation(state)
        current = state.get("credential_schedule", {})
        try:
            days = input("每隔几天轮换？输入 off 关闭，回车返回主菜单：").strip()
            if not days:
                return
            if days != "off":
                before = current.get("lead", rotation.DEFAULT_LEAD)
                overlap = current.get("grace", rotation.DEFAULT_GRACE)
                lead = int(input(f"提前几分钟准备？[默认 {before}] ").strip() or before)
                grace = int(input(f"旧凭据保留多少分钟？[默认 {overlap}] ").strip() or overlap)
        except (EOFError, KeyboardInterrupt):
            return
    if days is not None:
        if days == "off" and (lead is not None or grace is not None):
            raise ValueError("关闭轮换请使用 sb rotate off")
        if days != "off" and (not days.isascii() or not days.isdecimal() or int(days) < 1):
            raise ValueError("请输入正整数天数，或使用 off 关闭轮换")
        with hub.edit() as state:
            current = state.get("credential_schedule", {})
            rotation.configure(state, 0 if days == "off" else int(days),
                               current.get("lead", rotation.DEFAULT_LEAD) if lead is None else lead,
                               current.get("grace", rotation.DEFAULT_GRACE) if grace is None else grace,
                               time.time())
    elif lead is not None or grace is not None:
        raise ValueError("设置提前或过渡时间时请指定轮换天数")
    show_rotation(state)


def enable_agent_service():
    name = "sing-box-subscription-agent"
    templates = Path(__file__).resolve().parents[2] / "deploy/subscription"
    if Path("/run/systemd/system").is_dir():
        unit = name + ".service"
        commands = [["install", "-m", "0644", str(templates / "systemd" / unit), "/etc/systemd/system/" + unit],
                    ["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", unit]]
    elif shutil.which("rc-service") and shutil.which("rc-update"):
        commands = [["install", "-m", "0755", str(templates / "openrc" / name), "/etc/init.d/" + name],
                    ["rc-update", "add", name, "default"], ["rc-service", name, "start"]]
    else:
        raise ValueError("已保存注册信息，未检测到 systemd/OpenRC，可使用 sing-box sub agent-run")
    for command in commands:
        subprocess.run(command, check=True)


def main():
    os.umask(0o077)
    args = parser().parse_args()
    if args.cmd == "rotate":
        manage_rotation(args)
        return 0
    if args.cmd == "apply":
        print(json.dumps(node.apply(json.load(sys.stdin))))
        return 0
    if args.cmd == "init":
        hub.initialize(args.domain, args.port, args.https_port)
        return 0
    if args.cmd == "token":
        import enrollment
        print(enrollment.issue(args.minutes, args.ip, args.ca_file))
        return 0
    if args.cmd in ("invite", "invite-clear", "rebind"):
        import signed_registry
        if args.cmd == "invite":
            print(signed_registry.invite(args.minutes, args.ip))
        elif args.cmd == "invite-clear":
            print("已作废注册码数量", signed_registry.cancel_invites())
        else:
            signed_registry.rebind(args.name, args.ip)
            print("已更新该机的连接 IP。")
        return 0
    if args.cmd in ("join", "agent-once", "agent-run"):
        import agent
        if args.cmd == "join":
            from enrollment import MAX_CODE
            invitation = (getpass.getpass("一次性注册 Token：") if sys.stdin.isatty()
                          else sys.stdin.readline(MAX_CODE + 2)).strip()
            agent.join(args.center, args.name, args.address, invitation, args.ca_file, args.interval)
            if args.enable or (args.enable is None and "://" not in args.center):
                enable_agent_service()
            print("本机已注册到配置中心。")
            return 0
        if args.cmd == "agent-run":
            agent.run()
            return 0
        print(agent.once())
        return 0
    if args.cmd == "source-add":
        hub.add_source(args.name, args.address, args.ssh)
    elif args.cmd == "source-remove":
        hub.remove_source(args.name)
    elif args.cmd == "grant":
        print(hub.grant(args.name, args.days), flush=True)
    elif args.cmd == "revoke":
        hub.revoke(args.name)
        print("已撤销订阅链接，正在移除节点账号。", flush=True)
    elif args.cmd == "link":
        if args.menu:
            if args.link_action or args.filter_name is not None or args.tag is not None:
                raise ValueError("--menu 请单独使用")
            from link_menu import run_menu
            return run_menu(list_links, change_links, show_direct_domains)
        if args.link_action is None:
            list_links(args.filter_name, args.tag)
            return 0
        if args.filter_name is not None or args.tag is not None:
            raise ValueError("--name 和 --tag 仅用于查询订阅链接")
        if args.link_action == "add":
            return change_links("add", [args.name], args.days)
        if args.link_action == "direct":
            if args.clear and args.domains:
                raise ValueError("--clear 不能与直连域名同时使用")
            show_direct_domains(args.name, [] if args.clear else args.domains or None)
            return 0
        return change_links("del", args.names)
    elif args.cmd == "schedule":
        hub.schedule(args.time, args.zone)
        return 0
    elif args.cmd == "tag":
        hub.set_tags(args.source, args.node, args.tags)
        return 0
    elif args.cmd == "nodes":
        for label, source in hub.snapshot()["sources"].items():
            for item in source["nodes"]:
                name = item["name"]
                print(label, name, " ".join(hub.node_tags(source, name)), sep="\t")
        return 0
    elif args.cmd == "status":
        state = hub.snapshot()
        print("配置中心公网地址", "https://" + state["domain"])
        schedule = state["schedule"]
        print("每日同步", f"{schedule['time']} ({schedule['zone']})" if schedule else "尚未设置")
        for name, share in state["shares"].items():
            print("接收者", name, "有效期", expiry_text(share["expires"]))
        for name, source in state["sources"].items():
            status = "已同步" if source["applied"] == state["revision"] else "待同步"
            details = []
            if source.get("mode") == "agent":
                import registry
                if registry.pending(state, source):
                    status = "待同步"
                seen = source.get("last_seen")
                details = ["主动注册", source["address"], f"{max(0, int(time.time() - seen))} 秒前联系" if seen else "等待首次联系"]
                if source.get("peer_ip"):
                    details.extend(["认证 IP", source["peer_ip"]])
                if source.get("last_error"):
                    details.append("上次应用失败")
                if source.get("skipped_private_paths"):
                    details.append(f"跳过 {source['skipped_private_paths']} 个含旧凭据的路径")
            print("来源", name, "待移除" if source["retiring"] else status, "节点数", len(source["nodes"]), *details)
        return 0
    elif args.cmd == "serve":
        from perimeter import PublicServer
        with PublicServer(("127.0.0.1", hub.snapshot()["port"]), SubscriptionHandler) as server:
            server.serve_forever()
    elif args.cmd == "caddy":
        state = hub.snapshot()
        print(f"""https://{state["domain"]} {{
	log_skip
	@subscription {{
		method GET HEAD
		path /s/*
	}}
	handle @subscription {{
		reverse_proxy 127.0.0.1:{state["port"]} {{
			header_up X-Sing-Box-Peer {{http.request.remote.host}}
		}}
	}}
	@agent {{
		method POST
		path /agent/v1/challenge /agent/v1/register /agent/v1/poll /agent/v1/ack
	}}
	handle @agent {{
		request_body {{
			max_size 1MiB
		}}
		reverse_proxy 127.0.0.1:{state["port"]} {{
			header_up X-Sing-Box-Peer {{http.request.remote.host}}
		}}
	}}
	handle {{
		respond 404
	}}
	handle_errors {{
		@too_large expression {{err.status_code}} == 413
		respond @too_large 413
		respond 503
	}}
}}""")
        return 0
    result = sync_result(force=args.cmd == "sync")
    if result == 0 and args.cmd == "revoke":
        print("已从所有登记来源移除该接收者的节点账号。")
    return result


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, ValueError, OSError, TypeError, subprocess.SubprocessError) as exc:
        # Parser and child-process errors may contain fragments of input. Never print request bodies.
        message = str(exc) if type(exc) is ValueError else type(exc).__name__
        print(f"订阅操作失败 ({message})", file=sys.stderr)
        sys.exit(1)
