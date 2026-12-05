"""Authenticated enrollment and per-machine pull reconciliation for the configuration center."""

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from urllib.parse import unquote

import hub
import node
import rotation


TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def invite_expiry(invitation):
    # Older center state stores only the Unix expiry.
    return invitation["expires"] if isinstance(invitation, dict) else invitation


def valid_invite(state, proof, now, peer_ip):
    invitation = state.get("invites", {}).get(proof, 0)
    if isinstance(invitation, dict):
        if peer_ip is None or invitation["peer_ip"] not in (None, peer_ip):
            return False
    return invite_expiry(invitation) > now


def invite(ttl_minutes=30, *, signed=False, peer_ip=None):
    if type(ttl_minutes) is not int or ttl_minutes < 1:
        raise ValueError("注册码有效期应为正整数分钟")
    token = secrets.token_urlsafe(32)
    with hub.edit() as state:
        if state.get("draining"):
            raise ValueError("中心正在卸载")
        now = time.time()
        invites = {key: invitation for key, invitation in state.get("invites", {}).items()
                   if invite_expiry(invitation) > now}
        expiry = int(now) + ttl_minutes * 60
        if signed or peer_ip is not None:
            invites[digest(token)] = {"expires": expiry, "peer_ip": peer_ip}
        else:
            invites[digest(token)] = expiry
        state["invites"] = invites
    return token


def cancel_invites():
    """Invalidate all unclaimed invitation tokens without touching enrolled machines."""
    with hub.edit() as state:
        invitations = state.pop("invites", {})
        now = time.time()
        return sum(1 for invitation in invitations.values() if invite_expiry(invitation) > now)


def enrollment_retry_allowed(source, proof, now):
    # A v1.25 enrollment has no recorded deadline. Its existing machine identity
    # still works, but a short-lived invitation cannot be used as proof again.
    expiry = source.get("enrollment_expires")
    return (source.get("enrollment_hash") == proof and type(expiry) in (int, float) and now < expiry
            and not source.get("retiring") and source.get("binding_version", 0) == 0)


def enrollment_matches(source, proof, verifier, address, now, *, public_key=None, peer_ip=None, address_auto=False):
    return (enrollment_retry_allowed(source, proof, now) and source.get("agent_key_hash") == verifier
            and source.get("address") == address and source.get("public_key") == public_key
            and source.get("peer_ip") == peer_ip and source.get("address_auto", False) == address_auto)


def register(state, proof, body, now, *, peer_ip=None):
    name, verifier = body["name"], body["key_hash"]
    if not isinstance(verifier, str) or not DIGEST.fullmatch(verifier) or verifier == proof:
        return 400, {"error": "invalid-registration"}
    requested = body.get("address", "")
    if not isinstance(requested, str):
        return 400, {"error": "invalid-address"}
    # The public caller has verified the signature over the original body by this point.
    address_auto = requested == "" and peer_ip is not None
    try:
        address = peer_ip if address_auto else hub.hostname(requested)
    except ValueError:
        return 400, {"error": "invalid-address"}
    sources = state["sources"]
    existing = sources.get(name)
    public_key = body.get("public_key") if peer_ip is not None else None
    if existing and enrollment_matches(existing, proof, verifier, address, now, public_key=public_key,
                                       peer_ip=peer_ip, address_auto=address_auto):
        return 200, {"registered": True}
    if address_auto and not ipaddress.ip_address(peer_ip).is_global:
        return 400, {"error": "address-required"}
    invites = state.get("invites", {})
    if not valid_invite(state, proof, now, peer_ip):
        return 403, {"error": "invalid-invite"}
    if state.get("draining"):
        return 409, {"error": "center-retiring"}
    if (existing or verifier in state.get("retired_agents", {}) or verifier in invites
            or any(s.get("agent_key_hash") == verifier or s.get("enrollment_hash") == verifier
                   for s in sources.values())
            or any(share["token_hash"] == verifier for share in state["shares"].values())):
        return 409, {"error": "registration-conflict"}
    entry = hub.new_source(address)
    entry.update(mode="agent", agent_key_hash=verifier, enrollment_hash=proof,
                 enrollment_expires=invite_expiry(invites[proof]),
                 credential_scope="agent/" + secrets.token_hex(16), last_seen=int(now))
    if peer_ip is not None:
        entry.update(public_key=public_key, peer_ip=peer_ip, address_auto=address_auto)
    del invites[proof]
    sources[name] = entry
    state["revision"] += 1
    return 200, {"registered": True}


def operation(state, source, day):
    if source["retiring"]:
        return "retire"
    if source["applied"] != state["revision"] or source.get("repair"):
        return "apply"
    if source.get("refresh") or (day and source["day"] != day):
        return "inventory"
    return None


def pending(state, source, now=None):
    day = hub.due_day(state["schedule"], time.time() if now is None else now)
    return operation(state, source, day) is not None


def request_for(state, source, name, job):
    request = {"owner": state["owner"], "revision": job["revision"], "operation": job["operation"]}
    accounts = hub.source_accounts(state, name, source)
    if job["operation"] == "inventory":
        request["signature"] = node.account_signature(accounts)
    else:
        request["accounts"] = accounts
        plan = rotation.plan(source)
        if plan:
            request["protocol_rotation"] = plan
    return request


def poll(state, source, name, now, notice=None):
    if notice is not None and notice != source.get("reported_inventory"):
        source["inventory_notice"] = notice
        source["refresh"] = True
    day = hub.due_day(state["schedule"], now)
    kind = operation(state, source, day)
    if not kind:
        response = {"job": None}
        if notice is not None and notice == source.get("reported_inventory"):
            response["inventory_notice"] = notice
        return 200, response
    job = source.get("agent_job", {})
    pending_notice = source.get("inventory_notice")
    if (job.get("revision") != state["revision"] or job.get("operation") != kind or job.get("day") != day
            or job.get("inventory_notice") != pending_notice):
        job = {"id": secrets.token_urlsafe(24), "operation": kind, "revision": state["revision"], "day": day}
        if pending_notice:
            job["inventory_notice"] = pending_notice
        source["agent_job"] = job
    work = {"id": job["id"], "request": request_for(state, source, name, job)}
    if pending_notice:
        work["inventory_notice"] = pending_notice
    return 200, {"job": work}


def public_nodes(receipt, request):
    """Accept only the public fields and nested objects actually emitted by node.describe."""
    if not isinstance(receipt, dict) or receipt.keys() - {
            "owner", "revision", "signature", "nodes", "restarted", "skipped_private_paths", "protocol_rotation"}:
        raise ValueError("无效的节点回执")
    nodes = hub.validate_nodes(receipt, request)
    if request["operation"] == "retire" and nodes:
        raise ValueError("退役的节点清单应为空")

    fields = {"name", "type", "port", "udp", "skip-cert-verify", "tls", "flow", "server", "sni",
              "servername", "fingerprint", "client-fingerprint", "reality-opts", "network", "ws-opts", "h2-opts"}
    for item in nodes:
        if item.keys() - fields or len(item["name"]) > 255:
            raise ValueError("无效的节点字段")
        if item["type"] == "vless":
            if item.get("tls") is not True or "sni" in item:
                raise ValueError("无效的 VLESS TLS 配置")
        elif {"tls", "servername", "flow", "reality-opts", "client-fingerprint"} & item.keys():
            raise ValueError("无效的节点协议字段")
        if "udp" in item and item["udp"] is not True:
            raise ValueError("无效的 UDP 设置")
        if "flow" in item and item["flow"] != "xtls-rprx-vision":
            raise ValueError("无效的 VLESS flow")
        for field in ("server", "servername", "sni"):
            if field in item and (not isinstance(item[field], str) or not hub.hostname(item[field])):
                raise ValueError("无效的节点主机名")
        if "fingerprint" in item and not DIGEST.fullmatch(item["fingerprint"]):
            raise ValueError("无效的证书指纹")
        if "reality-opts" in item:
            reality = item["reality-opts"]
            if ({"public-key", "short-id"} != reality.keys() or not TOKEN.fullmatch(reality["public-key"])
                    or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", reality["short-id"])
                    or item.get("client-fingerprint") != "chrome" or "fingerprint" in item):
                raise ValueError("无效的 REALITY 配置")
        elif "client-fingerprint" in item:
            raise ValueError("无效的 ClientHello 配置")

        network = item.get("network")
        if item["type"] == "hysteria2" and network is not None:
            raise ValueError("HY2 节点需要原生 QUIC 传输")
        if (network not in (None, "ws", "h2") or ("ws-opts" in item) != (network == "ws")
                or ("h2-opts" in item) != (network == "h2")):
            raise ValueError("无效的传输配置")
        if network:
            transport = item[network + "-opts"]
            path = transport["path"]
            if not isinstance(path, str) or (path and not path.isprintable()):
                raise ValueError("无效的传输路径")
            if network == "ws":
                if (transport.keys() - {"path", "headers", "v2ray-http-upgrade"}
                        or transport.get("v2ray-http-upgrade", True) is not True):
                    raise ValueError("无效的 WS 配置")
                if "headers" in transport:
                    headers = transport["headers"]
                    if headers.keys() != {"Host"} or not hub.hostname(headers["Host"]):
                        raise ValueError("无效的 WS Host")
            elif transport.keys() - {"path", "host"} or ("host" in transport and (
                    not isinstance(transport["host"], list) or len(transport["host"]) != 1
                    or not hub.hostname(transport["host"][0]))):
                raise ValueError("无效的 H2 配置")
    return nodes


def ack_hash(body):
    return digest(json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def acknowledge(state, source, body, machine_token):
    name, job_id = body["name"], body["id"]
    if job_id == source.get("last_ack"):
        if source["last_ack_hash"] == ack_hash(body):
            return 200, {"accepted": True}
        return 409, {"error": "conflicting-receipt"}
    job = source.get("agent_job", {})
    if job_id != job.get("id") or job.get("revision") != state["revision"]:
        return 409, {"error": "superseded-job"}
    if "error" in body:
        if body["error"] != "apply-failed":
            return 400, {"error": "invalid-receipt"}
        source["last_error"] = "apply-failed"
        if job["operation"] == "inventory":
            source["repair"] = True
    else:
        request = request_for(state, source, name, job)
        receipt = body["receipt"]
        accounts = hub.source_accounts(state, name, source)
        try:
            nodes = public_nodes(receipt, request)
        except (AttributeError, KeyError, TypeError, ValueError):
            return 400, {"error": "invalid-receipt"}
        if job["operation"] == "retire":
            # If this reply is lost, allow just the same final receipt to be retried.
            retired = {"name": name, "id": job_id, "ack_hash": ack_hash(body)}
            for field in ("public_key", "peer_ip", "binding_version"):
                if field in source:
                    retired[field] = source[field]
            state.setdefault("retired_agents", {})[source["agent_key_hash"]] = retired
            del state["sources"][name]
            return 200, {"accepted": True}
        # Every recipient sees this metadata. Paths and display names must never disclose
        # the reporting machine's identity or another recipient's generated login.
        public = unquote(json.dumps(nodes, ensure_ascii=False))
        folded = public.lower()
        if machine_token in public or any(a["uuid"] in folded or a["password"] in public for a in accounts):
            return 400, {"error": "invalid-receipt"}
        source.update(applied=job["revision"], day=job["day"], nodes=nodes, members=hub.confirmed_members(state),
                      skipped_private_paths=receipt.get("skipped_private_paths", 0))
        rotation.confirm(source, request)
        if job.get("inventory_notice"):
            source["reported_inventory"] = job["inventory_notice"]
            source.pop("inventory_notice", None)
        for field in ("repair", "refresh", "last_error"):
            source.pop(field, None)
    source.pop("agent_job")
    source["last_ack"] = job_id
    source["last_ack_hash"] = ack_hash(body)
    return 200, {"accepted": True}


def request_error(action, payload, *, signed=False):
    if not isinstance(payload, dict) or not isinstance(payload.get("name"), str):
        return 400, {"error": "invalid-request"}
    try:
        hub.check_source_name(payload["name"])
    except ValueError:
        return 400, {"error": "invalid-name"}
    fields = payload.keys()
    if action == "register":
        if signed:
            required = {"name", "public_key", "key_hash"}
            if fields not in (required, required | {"address"}):
                return 400, {"error": "invalid-request"}
        elif fields != {"name", "address", "key_hash"}:
            return 400, {"error": "invalid-request"}
    if ((action == "challenge" and (fields != {"name", "action"} or payload["action"] not in ("register", "poll", "ack")))
            or (action == "poll" and fields != {"name"} and not (
                signed and fields == {"name", "inventory_notice"} and isinstance(payload["inventory_notice"], str)
                and DIGEST.fullmatch(payload["inventory_notice"])))
            or (action == "ack" and (fields not in ({"name", "id", "receipt"}, {"name", "id", "error"})
                                     or not isinstance(payload["id"], str) or not payload["id"]
                                     or ("receipt" in fields and not isinstance(payload["receipt"], dict))
                                     or ("error" in fields and payload["error"] != "apply-failed")))):
        return 400, {"error": "invalid-request"}
    return None


def machine_identity(state, proof, name):
    source = state["sources"].get(name)
    if source and hmac.compare_digest(source.get("agent_key_hash", ""), proof):
        return source
    retired = state.get("retired_agents", {}).get(proof)
    if retired and retired["name"] == name:
        return retired
    return None


def machine_request(state, record, action, bearer, payload, now):
    """Run a request under the state lock using its already authenticated machine record."""
    name = payload["name"]
    if record is not state["sources"].get(name):
        return terminal_response(state, digest(bearer), name, action, payload)
    if now - record["last_seen"] >= 30:
        record["last_seen"] = int(now)
    hub.expire_shares(state, now)
    rotation.advance(state, now)
    if action == "poll":
        return poll(state, record, name, now, payload.get("inventory_notice"))
    return acknowledge(state, record, payload, bearer)


def route(action, bearer, payload):
    """In-process compatibility adapter for legacy records. HTTP uses signed_registry.route."""
    if action not in ("register", "poll", "ack"):
        return 404, {"error": "unknown-route"}
    if not isinstance(bearer, str) or not TOKEN.fullmatch(bearer):
        return 403, {"error": "authentication-failed"}
    error = request_error(action, payload)
    if error:
        return error
    proof = digest(bearer)
    name = payload["name"]
    # Anonymous requests must not queue for the writer lock used by revocation.
    snapshot = hub.snapshot()
    candidate = snapshot["sources"].get(name, {})
    if action == "register":
        if not valid_invite(snapshot, proof, time.time(), None):
            # An exact replay after a lost registration response is read-only. Expired
            # and consumed invites have no reason to acquire the authorization writer lock.
            try:
                address = hub.hostname(payload["address"]) if isinstance(payload["address"], str) else None
            except ValueError:
                address = None
            if enrollment_matches(candidate, proof, payload["key_hash"], address, time.time()):
                return 200, {"registered": True}
            return 403, {"error": "invalid-invite"}
    else:
        record = machine_identity(snapshot, proof, name)
        if not record or "public_key" in record:
            return 403, {"error": "authentication-failed"}
    with hub.edit() as state:
        now = time.time()
        if action == "register":
            return register(state, proof, payload, now)
        record = machine_identity(state, proof, name)
        if not record or "public_key" in record:
            return 403, {"error": "authentication-failed"}
        return machine_request(state, record, action, bearer, payload, now)


def terminal_response(state, proof, name, action, payload):
    retired = state.get("retired_agents", {}).get(proof)
    if not retired or retired["name"] != name:
        return 403, {"error": "authentication-failed"}
    if (action == "ack" and payload["id"] == retired["id"] and "receipt" in payload
            and retired["ack_hash"] == ack_hash(payload)):
        return 200, {"accepted": True}
    return 410, {"error": "retired"}
