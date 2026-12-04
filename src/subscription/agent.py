"""Outbound HTTPS enrollment, desired-state polling, and durable node acknowledgements."""

import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import identity
import node
from hub import hostname
from storage import core_dir, lock, read_json, write_json


DEFAULT_INTERVAL = 15
MAX_RESPONSE = 2 * 1024 * 1024
KEY_FILE = "identity.pem"
INVITE = re.compile(r"[A-Za-z0-9_-]{16,160}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
IDENTITY_ERROR = "本机注册身份无法核验，请联系管理员核对注册状态和原有私钥"


def _origin(center):
    if not isinstance(center, str) or any(c.isspace() or not c.isprintable() for c in center):
        raise ValueError("请输入配置中心的 HTTPS 地址")
    try:
        target = urlsplit(center)
        if (target.scheme != "https" or target.path not in ("", "/") or "?" in center or "#" in center
                or not re.fullmatch(r"(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?", target.netloc)):
            raise ValueError()
        host = hostname(target.hostname)
        port = target.port
        if port == 0:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError("请输入仅含主机和可选端口的 HTTPS 地址") from None
    authority = "[" + host + "]" if ":" in host else host
    return "https://" + authority + (":" + str(port) if port and port != 443 else "")


def _check_private(path, directory=False):
    info = path.lstat()
    correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not correct_type or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("从节点状态须由当前用户独占，目录权限设置为 0700，文件为 0600")


@contextmanager
def _locked_state():
    folder = core_dir() / "subscription-agent"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check_private(folder, directory=True)
    path = folder / "state.json"
    with lock(folder / "lock"):
        try:
            _check_private(path)
        except FileNotFoundError:
            state = None
        else:
            state = read_json(path)
            if not isinstance(state, dict) or not all(isinstance(state.get(k), str)
                                                      for k in ("center", "name", "address")):
                raise ValueError(IDENTITY_ERROR)
            if "retired" in state and (state["retired"] is not True or "key" in state or "invite" in state):
                raise ValueError(IDENTITY_ERROR)
        try:
            yield path, state
        except _HTTPStatus as error:
            raise ValueError(f"配置中心返回 HTTP {error.status}，请核对注册状态和中心地址") from None


class _HTTPStatus(Exception):
    def __init__(self, status, action):
        self.status = status
        self.action = action


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("配置中心的 JSON 含有重复字段")
    return obj


def _post(state, action, bearer, payload):
    center = urlsplit(_origin(state["center"]))
    context = ssl.create_default_context(cadata=state.get("ca_pem"))
    connection = http.client.HTTPSConnection(center.hostname, center.port or 443, timeout=20, context=context)
    try:
        # HTTPSConnection only talks to this origin and never follows redirects.
        connection.request("POST", "/agent/v1/" + action, body=json.dumps(payload).encode(),
                           headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json",
                                    "Accept": "application/json", "Cache-Control": "no-store"})
        response = connection.getresponse()
        try:
            if response.status != 200:
                raise _HTTPStatus(response.status, action)
            body = response.read(MAX_RESPONSE + 1)
        finally:
            response.close()
    except ssl.SSLCertVerificationError:
        raise ValueError("配置中心的 TLS 证书未通过验证，请核对域名和 CA") from None
    except (OSError, http.client.HTTPException):
        raise ValueError("无法通过 HTTPS 联系配置中心，保留本地状态以便重试") from None
    finally:
        connection.close()
    if len(body) > MAX_RESPONSE:
        raise ValueError("配置中心响应过大")
    try:
        result = json.loads(body, object_pairs_hook=_unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("配置中心未返回有效 JSON") from None
    if not isinstance(result, dict):
        raise ValueError("配置中心响应格式有误")
    return result


def _load_identity(path, state):
    """Finish an interrupted first key creation or check the key pinned by this enrollment."""
    key = state.get("key")
    if not isinstance(key, str) or not TOKEN.fullmatch(key):
        raise ValueError(IDENTITY_ERROR)
    if "invite" in state and (not isinstance(state["invite"], str) or not INVITE.fullmatch(state["invite"])):
        raise ValueError(IDENTITY_ERROR)
    key_path = path.with_name(KEY_FILE)
    if "creating_key" in state:
        if state["creating_key"] is not True or "public_key" in state or "invite" not in state:
            raise ValueError(IDENTITY_ERROR)
        state["public_key"] = identity.ensure_key(key_path)
        del state["creating_key"]
        write_json(path, state)
        return
    if not isinstance(state.get("public_key"), str):
        raise ValueError(IDENTITY_ERROR)
    try:
        public_key = identity.public_key(key_path)
    except FileNotFoundError:
        raise ValueError(IDENTITY_ERROR) from None
    if public_key != state["public_key"]:
        raise ValueError(IDENTITY_ERROR)


def _signed_post(path, state, action, bearer, payload):
    name = state["name"]
    challenge = _post(state, "challenge", bearer, {"name": name, "action": action})
    if (not isinstance(challenge, dict) or challenge.keys() != {"nonce", "peer_ip"}
            or not isinstance(challenge["nonce"], str) or not TOKEN.fullmatch(challenge["nonce"])):
        raise ValueError("配置中心返回了无效的签名挑战")
    nonce = challenge["nonce"]
    peer_ip = identity.normalize_ip(challenge["peer_ip"])
    signature = identity.sign(path.with_name(KEY_FILE), action, name, nonce, peer_ip, payload)
    return _post(state, action, bearer, dict(payload, proof={"nonce": nonce, "signature": signature}))


def _register(path, state, *, retry):
    payload = {"name": state["name"], "address": state["address"], "public_key": state["public_key"],
               "key_hash": hashlib.sha256(state["key"].encode("ascii")).hexdigest()}
    try:
        result = _signed_post(path, state, "register", state["invite"], payload)
        if result.get("registered") is not True:
            raise ValueError("配置中心未确认从节点注册")
    except _HTTPStatus as error:
        if not retry or error.status not in (401, 403, 409, 410):
            raise
        # A previous registration may have succeeded even if its reply was lost.
        # A signed poll proves the center already recognizes both local credentials.
        try:
            proof = _signed_post(path, state, "poll", state["key"], {"name": state["name"]})
        except _HTTPStatus:
            raise error from None
        if "job" not in proof:
            raise ValueError("配置中心未确认从节点身份")
    del state["invite"]
    write_json(path, state)


def join(center, name, address, invite, ca_file=None, interval=DEFAULT_INTERVAL):
    center = _origin(center)
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        raise ValueError("来源名可使用字母、数字、短横线和下划线")
    address = hostname(address) if address else ""
    if type(interval) is not int or interval < 1 or interval > 86400:
        raise ValueError("请使用 1 到 86400 秒的轮询间隔")
    if not isinstance(invite, str) or not INVITE.fullmatch(invite):
        raise ValueError("请输入配置中心签发的一次性注册码")
    ca_pem = None
    if ca_file is not None:
        try:
            ca_pem = Path(ca_file).read_text(encoding="ascii")
            if "PRIVATE KEY-----" in ca_pem:
                raise ValueError()
            ssl.create_default_context(cadata=ca_pem)
        except (ValueError, OSError, UnicodeError):
            raise ValueError("CA 文件须为有效的 PEM 格式公有证书") from None
    with _locked_state() as (path, state):
        key_path = path.with_name(KEY_FILE)
        previous_public = None
        if state is None or state.get("retired"):
            if os.path.lexists(key_path):
                # Only the private key identified by a completed retirement can be replaced.
                if state is None or identity.public_key(key_path) != state.get("public_key"):
                    raise ValueError(IDENTITY_ERROR)
                key_path.unlink()
            state = None
        else:
            _load_identity(path, state)
            if (center, name, address) != (state["center"], state["name"], state["address"]):
                if "invite" not in state:
                    raise ValueError("本机已有生效的注册，请先在原配置中心移除来源并等待退役")
                previous_public = state["public_key"]
                state = None
        fresh = state is None
        if fresh:
            state = {"center": center, "name": name, "address": address,
                     "key": secrets.token_urlsafe(32), "invite": invite}
            if previous_public is None:
                # This marker authorizes first creation after a crash. Legacy state has no such marker.
                state["creating_key"] = True
            else:
                state["public_key"] = previous_public
        if ca_pem is not None:
            state["ca_pem"] = ca_pem
        state["interval"] = interval
        if "invite" in state:
            state["invite"] = invite
        # Save identity and pending enrollment before any network I/O.
        write_json(path, state)
        if "creating_key" in state:
            _load_identity(path, state)
        if "invite" in state:
            _register(path, state, retry=not fresh)


def _retire(state):
    state.pop("key", None)
    state["retired"] = True


def _ack(path, state):
    pending = state["pending_ack"]
    data = {"name": state["name"], "id": pending["id"], "receipt": pending["receipt"]}
    try:
        result = _signed_post(path, state, "ack", state["key"], data)
        if result.get("accepted") is not True:
            raise ValueError("配置中心未确认节点回执")
    except _HTTPStatus as error:
        if error.action != "ack":
            raise
        if error.status in (400, 413):
            # A corrected local configuration can produce a valid fresh inventory.
            # Retrying the very same rejected payload would never allow recovery.
            del state["pending_ack"]
            write_json(path, state)
            raise ValueError("配置中心拒绝了节点清单，下次轮询将重新读取本机配置") from None
        if error.status not in (409, 410):
            raise
        # The center may supersede a job while this node is restarting.
        outcome = "superseded"
    else:
        outcome = "applied"
        if pending["retire"]:
            _retire(state)
            outcome = "retired"
    del state["pending_ack"]
    write_json(path, state)
    return outcome


def once():
    """Make one round trip for outstanding work; return idle, applied or retired."""
    with _locked_state() as (path, state):
        if state is None:
            raise ValueError("从节点尚未注册，请先执行 sing-box sub join")
        if state.get("retired"):
            return "retired"
        _load_identity(path, state)
        if "invite" in state:
            _register(path, state, retry=True)
        if "pending_ack" in state:
            outcome = _ack(path, state)
            if outcome != "superseded":
                return outcome
        try:
            response = _signed_post(path, state, "poll", state["key"], {"name": state["name"]})
        except _HTTPStatus as error:
            if error.action != "poll" or error.status != 410:
                raise
            # This authenticated status is only returned for a confirmed retired source.
            _retire(state)
            write_json(path, state)
            return "retired"
        if "job" not in response:
            raise ValueError("配置中心响应缺少任务字段")
        job = response["job"]
        if job is None:
            return "idle"
        if (not isinstance(job, dict) or not isinstance(job.get("request"), dict)
                or not isinstance(job.get("id"), str) or not 1 <= len(job["id"]) <= 256):
            raise ValueError("配置中心返回了无效的任务")
        try:
            receipt = node.apply(job["request"])
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            _signed_post(path, state, "ack", state["key"],
                         {"name": state["name"], "id": job["id"], "error": "apply-failed"})
            raise ValueError("从节点未能应用任务，请检查本机配置与 sing-box 服务") from None
        # Persist only the public receipt; the node's own journal has fenced the operation.
        state["pending_ack"] = {"id": job["id"], "receipt": receipt,
                                "retire": job["request"].get("operation") == "retire"}
        write_json(path, state)
        outcome = _ack(path, state)
        return "idle" if outcome == "superseded" else outcome


def run():
    previous_error = None
    while True:
        try:
            # A retired node only checks local state. Keeping the service alive lets
            # OpenRC supervise it normally and allows a later explicit re-enrollment.
            once()
            previous_error = None
        except (OSError, ValueError, KeyError, TypeError) as error:
            message = str(error) if type(error) is ValueError else "从节点状态异常，请检查本机文件"
            if message != previous_error:
                print(message, file=sys.stderr, flush=True)
            previous_error = message
        try:
            with _locked_state() as (_, state):
                interval = state["interval"] if state else DEFAULT_INTERVAL
        except (OSError, ValueError, KeyError, TypeError):
            interval = DEFAULT_INTERVAL
        time.sleep(interval)
