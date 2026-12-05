"""Render the hub's recipient-specific nodes as a FancySS URI subscription."""

import base64
import ipaddress
import logging
import re
from collections import Counter
from urllib.parse import quote, urlencode


COMMON = {"type", "name", "tags", "server", "port", "udp", "network", "tls",
          "skip-cert-verify", "fingerprint", "sni", "servername"}
FIELDS = {
    "vless": COMMON | {"uuid", "client-fingerprint", "reality-opts", "flow", "ws-opts"},
    "trojan": COMMON | {"password", "ws-opts"},
    "anytls": COMMON | {"password"},
    "hysteria2": COMMON | {"password"},
}


def _text(value):
    if not isinstance(value, str) or not value or any(ord(ch) < 32 for ch in value):
        raise ValueError("节点字段缺失或含控制字符")
    return value


def _hostport(proxy):
    server = _text(proxy.get("server"))
    port = proxy.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("节点端口无效")
    if ":" in server:
        if server.startswith("[") and server.endswith("]"):
            server = server[1:-1]
        try:
            host = ipaddress.IPv6Address(server)
        except ValueError:
            raise ValueError("IPv6 节点地址无效") from None
        if host.scope_id:
            raise ValueError("订阅不支持带接口名的 IPv6 地址")
        return f"[{host}]:{port}"
    if not re.fullmatch(r"[A-Za-z0-9.-]+", server):
        raise ValueError("节点主机名无效")
    return f"{server}:{port}"


def _pin(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})", value
    ):
        raise ValueError("证书指纹须为完整 DER 证书的 SHA-256 十六进制摘要")
    return value.replace(":", "").lower()


def _transport(proxy, kind):
    network = _text(proxy.get("network", "tcp"))
    if network == "h2":
        raise ValueError("发行包的 Xray 已移除旧 H2 传输")
    if network == "tcp" and "ws-opts" not in proxy:
        return {"type": "tcp"}
    if network != "ws" or kind == "anytls":
        raise ValueError("FancySS 无法还原此节点传输")
    opts = proxy.get("ws-opts", {})
    if not isinstance(opts, dict) or opts.keys() - {"path", "headers", "v2ray-http-upgrade"}:
        raise ValueError("FancySS 无法还原此 WebSocket 选项")
    upgrade = opts.get("v2ray-http-upgrade", False)
    if type(upgrade) is not bool or (upgrade and kind != "vless"):
        raise ValueError("FancySS 仅能为 VLESS 导入 HTTPUpgrade")
    params = {"type": "httpupgrade" if upgrade else "ws", "path": _text(opts.get("path", "/"))}
    headers = opts.get("headers", {})
    if not isinstance(headers, dict) or len(headers) > 1:
        raise ValueError("FancySS 的 WebSocket 订阅只支持 Host 请求头")
    for key, value in headers.items():
        if not isinstance(key, str) or key.lower() != "host":
            raise ValueError("FancySS 的 WebSocket 订阅只支持 Host 请求头")
        params["host"] = _text(value)
    return params


def _vless(proxy, params):
    credential = _text(proxy.get("uuid"))
    if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", credential):
        raise ValueError("VLESS 的接收者 UUID 无效")
    params["encryption"] = "none"
    if "client-fingerprint" in proxy:
        params["fp"] = _text(proxy["client-fingerprint"])
    if proxy.get("flow"):
        if params["type"] != "tcp" or proxy["flow"] not in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
            raise ValueError("FancySS 无法还原此 VLESS flow")
        params["flow"] = proxy["flow"]
    if "reality-opts" in proxy:
        opts = proxy["reality-opts"]
        if params["type"] != "tcp" or not params.get("sni") or "pcs" in params:
            raise ValueError("此 REALITY 配置需要 TCP、SNI 及独立的 REALITY 公钥校验")
        if not isinstance(opts, dict) or opts.keys() - {"public-key", "short-id"}:
            raise ValueError("FancySS 无法还原此 REALITY 选项")
        public = opts.get("public-key")
        short = opts.get("short-id", "")
        if not isinstance(public, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", public):
            raise ValueError("REALITY 的 X25519 公钥无效")
        if not isinstance(short, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", short):
            raise ValueError("REALITY 的 short ID 无效")
        params.update(security="reality", pbk=public, sid=short)
        params.setdefault("fp", "chrome")
    return credential


def _uri(proxy):
    if not isinstance(proxy, dict):
        raise ValueError("节点格式无效")
    kind = _text(proxy.get("type"))
    if kind not in FIELDS:
        raise ValueError("不支持的节点协议")
    if proxy.get("skip-cert-verify", False) is not False or proxy.get("tls", kind != "vless") is not True:
        raise ValueError("节点必须启用 TLS 或 REALITY 并保持证书校验")

    if proxy.keys() - FIELDS[kind]:
        raise ValueError("存在此协议无法保留的节点选项")
    if kind == "hysteria2":
        if "network" in proxy:
            raise ValueError("HY2 节点需要原生 QUIC 传输")
        params = {"insecure": "0"}
    else:
        params = _transport(proxy, kind)
        if kind == "anytls":
            params = {"insecure": "0"}
        else:
            params.update(security="tls", allowInsecure="0")
    if "fingerprint" in proxy:
        params["pinSHA256" if kind == "hysteria2" else "pcs"] = _pin(proxy["fingerprint"])
    sni = proxy.get("servername") or proxy.get("sni")
    if sni:
        params["sni"] = _text(sni)
    if kind == "vless":
        credential = _vless(proxy, params)
    else:
        credential = quote(_text(proxy.get("password")), safe="")
        # The native Trojan parser keeps userinfo verbatim. Hub passwords are base64url.
        if kind == "trojan" and credential != proxy["password"]:
            raise ValueError("FancySS Trojan 无法还原需要转义的密码")

    name = _text(proxy.get("name"))
    tags = proxy.get("tags", [])
    if not isinstance(tags, (list, tuple)):
        raise ValueError("节点标签格式无效")
    prefix = "".join(f"【{tag}】" for tag in sorted({_text(value) for value in tags}))
    title = f"{prefix} {name}" if prefix else name
    query = urlencode(params, quote_via=quote)
    return f"{kind}://{credential}@{_hostport(proxy)}?{query}#{quote(title, safe='')}"


def render(proxies):
    """Return Base64-encoded URI lines. Omit nodes whose settings cannot be preserved."""
    uris = []
    skipped = Counter()
    for proxy in proxies:
        try:
            uris.append(_uri(proxy))
        except UnicodeError:
            skipped["节点字段不是有效的 Unicode 文本"] += 1
        except ValueError as exc:
            skipped[str(exc)] += 1
    detail = "、".join(f"{reason}（{count} 个）" for reason, count in skipped.items())
    if skipped:
        # Diagnostics never include subscription URLs, credentials or node dictionaries.
        logging.getLogger(__name__).warning("FancySS 跳过节点，%s", detail)
    if not uris:
        raise ValueError("没有 FancySS 可用节点，" + (detail or "候选列表为空"))
    return base64.b64encode(("\n".join(uris) + "\n").encode("ascii"))
