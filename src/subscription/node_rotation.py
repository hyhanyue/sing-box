"""Roll native inbound logins locally. Only generation numbers go back to the hub."""

import hashlib
import hmac
import secrets
import uuid


PROTOCOLS = {"vless", "anytls", "trojan", "hysteria2"}


def validate(plan):
    if (not isinstance(plan, dict) or plan.keys() != {"from", "to", "phase"}
            or type(plan["from"]) is not int or type(plan["to"]) is not int
            or not 0 <= plan["from"] < plan["to"] or plan["phase"] not in ("prepare", "activate", "clean")):
        raise ValueError("无效的协议凭据轮换任务")


def prefix(owner):
    return f"sbrot-{owner}-"


def new_login(proto):
    return str(uuid.uuid4()) if proto == "vless" else secrets.token_urlsafe(32)


def alias_name(marker, generation, label, salt, proto, login):
    # Remains associated with the same login when unnamed users change position.
    digest = hmac.digest(salt, (proto + "/" + login).encode(), hashlib.sha256)
    return f"{marker}{generation}-{label}-{digest.hex()[:32]}"


def update(config, owner, plan, salt):
    changed = False
    marker = prefix(owner)
    secret = bytes.fromhex(salt) if plan else None
    for inbound in config.get("inbounds", []):
        proto = inbound.get("type")
        if proto not in PROTOCOLS or not inbound.get("users"):
            continue
        previous = inbound["users"]
        shadows = {u["name"]: u for u in previous if u.get("name", "").startswith(marker)}
        original = [u for u in previous if u.get("name") not in shadows]
        if plan is None:  # Source retirement: drop this publisher's temporary logins.
            users = original
        else:
            key = "uuid" if proto == "vless" else "password"
            base = [dict(u) for u in original if not u.get("name", "").startswith(("sbsub-", "sbrot-"))]
            shared = [u for u in original if u.get("name", "").startswith(("sbsub-", "sbrot-"))]
            aliases = []
            for user in base:
                value = user.get(key)
                if not isinstance(value, str) or not value:
                    raise ValueError("协议账号缺少有效的 UUID 或密码")
                next_name = alias_name(marker, plan["to"], "next", secret, proto, value)
                staged = shadows.get(next_name)
                phase = plan["phase"]
                if phase == "prepare":
                    if not staged:
                        staged = dict(user, name=next_name, **{key: new_login(proto)})
                    aliases.append(staged)
                elif phase == "activate" or staged:
                    retained = shadows.get(alias_name(marker, plan["to"], "old", secret, proto, value))
                    if not retained:
                        new = staged[key] if staged else new_login(proto)
                        retained = dict(user, name=alias_name(marker, plan["to"], "old", secret, proto, new))
                        user[key] = new
                    if phase != "clean":
                        aliases.append(retained)
            users = base + aliases + shared
        if users != previous:
            inbound["users"] = users
            changed = True
    return changed
