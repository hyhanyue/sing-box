"""Ed25519 identities and signed request transcripts for the subscription agent protocol."""

import base64
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path


# RFC 8410 SubjectPublicKeyInfo for Ed25519, followed by exactly 32 key bytes.
_ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def normalize_ip(value):
    """Return a bare IP literal, folding IPv4-mapped IPv6 into IPv4."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("无效的来源 IP 地址")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("无效的来源 IP 地址") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(value, size):
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise ValueError("无效的签名编码")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) != size or _encode(raw) != value:
        raise ValueError("无效的签名编码")
    return raw


def _openssl(*args, stdout=subprocess.PIPE):
    try:
        return subprocess.run(["openssl", *args], stdin=subprocess.DEVNULL, stdout=stdout,
                              stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("无法执行 OpenSSL，请检查本机 OpenSSL 3 或以上版本") from None


@lru_cache(maxsize=1)
def _require_openssl3():
    result = _openssl("version")
    version = re.match(rb"OpenSSL ([0-9]+)\.", result.stdout)
    if result.returncode or not version or int(version[1]) < 3:
        raise ValueError("从节点签名认证需要 OpenSSL 3 或以上版本")


def public_key(key_path):
    """Read the unpadded base64url public key from an owned, private Ed25519 key file."""
    path = Path(key_path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("从节点私钥须由当前用户独占，请检查文件及其 0600 权限")
    _require_openssl3()
    result = _openssl("pkey", "-in", str(path), "-passin", "pass:", "-pubout", "-outform", "DER")
    der = result.stdout
    if result.returncode or len(der) != len(_ED25519_SPKI) + 32 or not der.startswith(_ED25519_SPKI):
        raise ValueError("从节点私钥不是有效的 Ed25519 私钥，请联系管理员")
    return _encode(der[len(_ED25519_SPKI):])


def ensure_key(key_path):
    """Atomically create a private key if absent. Return the public key of the winning file."""
    path = Path(key_path)
    try:
        return public_key(path)
    except FileNotFoundError:
        pass
    _require_openssl3()
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ed25519-") as key:
        if _openssl("genpkey", "-algorithm", "ED25519", stdout=key).returncode:
            raise ValueError("OpenSSL 无法生成 Ed25519 私钥")
        os.fsync(key.fileno())
        public = public_key(key.name)
        try:
            os.link(key.name, path)
        except FileExistsError:
            return public_key(path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return public


def _transcript(action, name, nonce, peer_ip, payload):
    if (action not in ("register", "poll", "ack") or not isinstance(name, str)
            or not isinstance(nonce, str) or not nonce or not isinstance(payload, dict)):
        raise ValueError("无效的签名上下文")
    body = {k: v for k, v in payload.items() if k != "proof"}
    fields = ["sing-box/agent/v1", action, name, nonce, normalize_ip(peer_ip), body]
    return json.dumps(fields, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


@contextmanager
def _input_file(data):
    with tempfile.NamedTemporaryFile() as stream:
        stream.write(data)
        stream.flush()
        yield stream.name


def _pkeyutl(message, *args, stdout=subprocess.PIPE):
    # OpenSSL 3.0's one-shot EdDSA operation needs a file with a known length.
    with _input_file(message) as path:
        return _openssl("pkeyutl", "-rawin", "-in", path, *args, stdout=stdout)


def sign(key_path, action, name, nonce, peer_ip, payload):
    """Return a detached Ed25519 signature over the context and entire unsigned JSON body."""
    message = _transcript(action, name, nonce, peer_ip, payload)
    public_key(key_path)  # pkeyutl also accepts other key algorithms.
    result = _pkeyutl(message, "-sign", "-inkey", str(key_path), "-passin", "pass:")
    if result.returncode or len(result.stdout) != 64:
        raise ValueError("OpenSSL 无法生成 Ed25519 签名")
    return _encode(result.stdout)


def verify(public_key, signature, action, name, nonce, peer_ip, payload):
    """Return True only for a canonical wire encoding and matching Ed25519 signature."""
    try:
        key = _decode(public_key, 32)
        sig = _decode(signature, 64)
        message = _transcript(action, name, nonce, peer_ip, payload)
    except (ValueError, TypeError, RecursionError):
        return False
    _require_openssl3()
    with _input_file(_ED25519_SPKI + key) as pubfile, _input_file(sig) as sigfile:
        result = _pkeyutl(message, "-verify", "-pubin", "-keyform", "DER", "-inkey", pubfile,
                          "-sigfile", sigfile, stdout=subprocess.DEVNULL)
    return result.returncode == 0
