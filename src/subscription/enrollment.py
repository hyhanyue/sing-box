"""Carry the center's TLS identity alongside its single-use registration secret."""

import base64
import binascii
import re
import ssl
from pathlib import Path
from urllib.parse import urlsplit

import hub
import identity
import signed_registry


MAX_CODE = 65536
RAW_INVITE = re.compile(r"[A-Za-z0-9_-]{16,160}")
_CERTIFICATE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")


def https_origin(value):
    if not isinstance(value, str) or any(c.isspace() or not c.isprintable() for c in value):
        raise ValueError("请输入配置中心的 HTTPS 地址")
    try:
        target = urlsplit(value)
        if (target.scheme != "https" or target.path not in ("", "/") or "?" in value or "#" in value
                or not re.fullmatch(r"(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?", target.netloc)):
            raise ValueError()
        host = hub.hostname(target.hostname)
        port = target.port
        if port == 0:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError("请输入仅含主机和可选端口的 HTTPS 地址") from None
    authority = "[" + host + "]" if ":" in host else host
    return "https://" + authority + (":" + str(port) if port and port != 443 else "")


def _public_ca(pem):
    if not isinstance(pem, str) or "PRIVATE KEY-----" in pem:
        raise ValueError("CA 文件须为有效的 PEM 格式公有证书")
    # Only public certificate blocks are ever included in a registration code.
    certificates = "\n".join(_CERTIFICATE.findall(pem)) + "\n"
    try:
        ssl.create_default_context(cadata=certificates)
    except (ValueError, OSError):
        raise ValueError("CA 文件须为有效的 PEM 格式公有证书") from None
    return certificates


def read_ca(path):
    try:
        return _public_ca(Path(path).read_text(encoding="ascii"))
    except (OSError, UnicodeError):
        raise ValueError("无法读取 PEM 格式的 CA 公共证书") from None


def _encode(value):
    return base64.urlsafe_b64encode(value.encode("ascii")).rstrip(b"=").decode("ascii")


def _decode(value):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError()
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True).decode("ascii")


def issue(minutes=10, peer_ip=None, ca_file=None):
    if type(minutes) is not int or not 1 <= minutes <= 60:
        raise ValueError("首次注册 Token 的有效期可设置为 1 到 60 分钟")
    authority = urlsplit(https_origin("https://" + hub.snapshot()["domain"])).netloc
    fields = ["sb1", _encode(authority)]
    if ca_file is not None:
        fields.append(_encode(read_ca(ca_file)))
    if sum(map(len, fields)) + len(fields) + 43 > MAX_CODE:
        raise ValueError("CA 证书包过大，请选择签发该中心证书的根 CA")
    fields.append(signed_registry.invite(minutes, peer_ip))
    return ".".join(fields)


def unpack(code):
    """Return the raw wire secret, expected HTTPS origin and optional private CA."""
    if isinstance(code, str) and RAW_INVITE.fullmatch(code):
        return code, None, None
    try:
        if not isinstance(code, str) or len(code) > MAX_CODE:
            raise ValueError()
        fields = code.split(".")
        if (len(fields) not in (3, 4) or fields[0] != "sb1"
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", fields[-1])):
            raise ValueError()
        authority = _decode(fields[1])
        origin = https_origin("https://" + authority)
        if urlsplit(origin).netloc != authority:
            raise ValueError()
        ca = _public_ca(_decode(fields[2])) if len(fields) == 4 else None
        return fields[-1], origin, ca
    except (ValueError, binascii.Error):
        raise ValueError("请输入主服务器签发的完整一次性注册 Token") from None


def target(value, expected):
    """Return a verified HTTPS origin and, for an IP join, its numeric dial address."""
    if isinstance(value, str) and "://" in value:
        origin = https_origin(value)
        if expected and origin != expected:
            raise ValueError("中心 HTTPS 地址与注册 Token 中的证书名称或端口不一致")
        return origin, None
    try:
        ip = identity.normalize_ip(value)
        port = None
    except ValueError:
        if not isinstance(value, str) or "/" in value:
            raise ValueError("请输入主服务器 IP 或 HTTPS 地址") from None
        parsed = urlsplit(https_origin("https://" + value))
        ip = identity.normalize_ip(parsed.hostname)
        port = urlsplit("https://" + value).port
    if expected:
        if port is not None and port != (urlsplit(expected).port or 443):
            raise ValueError("主服务器端口与注册 Token 中的端口不一致")
        return expected, ip
    authority = "[" + ip + "]" if ":" in ip else ip
    dial_port = hub.DEFAULT_PUBLIC_HTTPS_PORT if port is None else port
    return https_origin(f"https://{authority}:{dial_port}"), ip
