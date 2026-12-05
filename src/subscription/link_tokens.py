"""Recover subscription bearers using a private RSA key on the publisher."""

import base64
import hashlib
import hmac
import os
import re
import stat
import subprocess
import tempfile


def _openssl(*args, data=b"", stdout=subprocess.PIPE):
    try:
        return subprocess.run(["openssl", *args], input=data, stdout=stdout, stderr=subprocess.DEVNULL,
                              check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError("OpenSSL 无法处理订阅链接，请检查 OpenSSL 和发布机的链接私钥") from None


def _private_key(directory, create=False):
    path = directory / "link-key.pem"
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not create:
            raise ValueError("缺少订阅链接私钥，请恢复与授权状态配套的 link-key.pem") from None
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".link-key-") as key:
            os.fchmod(key.fileno(), 0o600)
            _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", stdout=key)
            os.fsync(key.fileno())
            try:
                os.link(key.name, path)
            except FileExistsError:
                pass  # Another writer published its complete key first.
            else:
                parent = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
        info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("订阅链接私钥须为当前用户所有的普通文件，权限为 0600")
    return path


def _oaep(operation, key, data):
    return _openssl("pkeyutl", operation, "-inkey", str(key), "-passin", "pass:",
                    "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                    "-pkeyopt", "rsa_mgf1_md:sha256", data=data)


def encrypt(directory, token, *, create_key):
    key = _private_key(directory, create=create_key)
    ciphertext = _oaep("-encrypt", key, token.encode("ascii"))
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt(directory, ciphertext, token_hash):
    try:
        data = base64.b64decode(ciphertext, validate=True)
    except (TypeError, ValueError):
        raise ValueError("订阅链接密文编码无效") from None
    token = _oaep("-decrypt", _private_key(directory), data)
    if (not re.fullmatch(rb"[A-Za-z0-9_-]{43}", token)
            or not hmac.compare_digest(hashlib.sha256(token).hexdigest(), token_hash)):
        raise ValueError("订阅链接密文与授权摘要不匹配")
    return token.decode("ascii")
