"""Authenticate machine registration, polling and receipts at the center."""

import secrets
import threading
import time
from collections import Counter, OrderedDict
from typing import NamedTuple

import hub
import identity
import registry


CHALLENGE_TTL = 60
MAX_CHALLENGES = 4096
MAX_PER_BEARER = 32


class _Binding(NamedTuple):
    owner: str
    action: str
    name: str
    token_hash: str
    peer_ip: str
    version: int

# Only this HTTP process issues challenges. Restarting it invalidates outstanding
# nonces; the durable invitation, identity and job records allow a fresh attempt.
_challenges = OrderedDict()
_counts = Counter()
_challenge_lock = threading.Lock()


def invite(ttl_minutes=30, peer_ip=None):
    if peer_ip is not None:
        peer_ip = identity.normalize_ip(peer_ip)
    return registry.invite(ttl_minutes, signed=True, peer_ip=peer_ip)


def cancel_invites():
    return registry.cancel_invites()


def rebind(name, new_ip):
    peer_ip = identity.normalize_ip(new_ip)
    with hub.edit() as state:
        source = state["sources"].get(name)
        if not source or not source.get("public_key") or not source.get("peer_ip"):
            raise ValueError("未找到已绑定机器身份的来源")
        if source["peer_ip"] == peer_ip:
            return
        if source.get("address_auto"):
            source["address"] = peer_ip
        source["peer_ip"] = peer_ip
        # Fence challenges issued before a move, including a round trip to the same IP.
        source["binding_version"] = source.get("binding_version", 0) + 1


def _authorized(state, action, name, token_hash, peer_ip, now):
    """Return the bound record, an empty record for first enrollment, or None."""
    if action == "register":
        record = state["sources"].get(name)
        if record is None:
            if not state.get("draining") and registry.valid_invite(state, token_hash, now, peer_ip):
                return {}
            return None
        if not registry.enrollment_retry_allowed(record, token_hash, now):
            return None
    else:
        record = registry.machine_identity(state, token_hash, name)
    if record and record.get("public_key") and record.get("peer_ip") == peer_ip:
        return record
    return None


def _discard(nonce):
    deadline, binding = _challenges.pop(nonce)
    _counts[binding.token_hash] -= 1
    if not _counts[binding.token_hash]:
        del _counts[binding.token_hash]
    return deadline


def _issue(binding):
    with _challenge_lock:
        now = time.monotonic()
        while _challenges:
            first = next(iter(_challenges))
            if _challenges[first][0] > now:
                break
            _discard(first)
        if len(_challenges) >= MAX_CHALLENGES or _counts[binding.token_hash] >= MAX_PER_BEARER:
            return 429, {"error": "too-many-challenges"}
        nonce = secrets.token_urlsafe(32)
        _challenges[nonce] = (now + CHALLENGE_TTL, binding)
        _counts[binding.token_hash] += 1
    return 200, {"nonce": nonce, "peer_ip": binding.peer_ip}


def _consume(nonce, binding):
    with _challenge_lock:
        outstanding = _challenges.get(nonce)
        if outstanding is None or outstanding[1] != binding:
            return None
        deadline = _discard(nonce)
        if time.monotonic() < deadline:
            return deadline
        return None


def route(action, bearer, payload, peer_ip):
    if action not in ("challenge", "register", "poll", "ack"):
        return 404, {"error": "unknown-route"}
    if not isinstance(bearer, str) or not registry.TOKEN.fullmatch(bearer):
        return 403, {"error": "authentication-failed"}
    try:
        peer_ip = identity.normalize_ip(peer_ip)
    except (TypeError, ValueError):
        return 403, {"error": "authentication-failed"}
    if not isinstance(payload, dict):
        return 400, {"error": "invalid-request"}
    body = payload.copy()
    proof = body.pop("proof", None) if action != "challenge" else None
    error = registry.request_error(action, body, signed=True)
    if error:
        return error
    if action != "challenge" and (not isinstance(proof, dict) or proof.keys() != {"nonce", "signature"}
                                  or not isinstance(proof["nonce"], str) or not registry.TOKEN.fullmatch(proof["nonce"])):
        return 403, {"error": "invalid-proof"}

    operation = body["action"] if action == "challenge" else action
    name = body["name"]
    token_hash = registry.digest(bearer)
    state = hub.snapshot()
    record = _authorized(state, operation, name, token_hash, peer_ip, time.time())
    if record is None:
        return 403, {"error": "authentication-failed"}
    version = record.get("binding_version", 0)
    binding = _Binding(state["owner"], operation, name, token_hash, peer_ip, version)
    if action == "challenge":
        return _issue(binding)

    nonce = proof["nonce"]
    deadline = _consume(nonce, binding)
    if deadline is None:
        return 403, {"error": "invalid-challenge"}
    public_key = record.get("public_key") or body["public_key"]
    if action == "register" and body["public_key"] != public_key:
        return 403, {"error": "authentication-failed"}
    try:
        verified = identity.verify(public_key, proof["signature"], action, name, nonce, peer_ip, body)
    except (OSError, ValueError):
        # Backend unavailability is retryable, including for an agent's pending final receipt.
        return 503, {"error": "verification-unavailable"}
    if not verified:
        return 403, {"error": "invalid-proof"}

    # Local CLI processes use this same lock. Credentials, invitation expiry and
    # IP bindings can change while a signature is being verified or a writer waits.
    with hub.edit() as current:
        now = time.time()
        record = _authorized(current, action, name, token_hash, peer_ip, now)
        if (record is None or current["owner"] != state["owner"] or time.monotonic() >= deadline
                or record.get("binding_version", 0) != version or record.get("public_key", public_key) != public_key):
            return 403, {"error": "authentication-failed"}
        if action == "register":
            return registry.register(current, token_hash, body, now, peer_ip=peer_ip)
        return registry.machine_request(current, record, action, bearer, body, now)
