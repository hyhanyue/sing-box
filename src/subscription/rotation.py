"""Wall-clock scheduling and acknowledged, per-source protocol credential handovers."""

import datetime as dt
from zoneinfo import ZoneInfo


DEFAULT_SCHEDULE = {"time": "03:00", "zone": "Asia/Shanghai"}
DEFAULT_LEAD = 10
DEFAULT_GRACE = 30


def clock(state):
    return state.get("schedule") or DEFAULT_SCHEDULE


def deadline(schedule, day):
    wall = dt.time.fromisoformat(schedule["time"])
    return int(dt.datetime.combine(day, wall, ZoneInfo(schedule["zone"])).timestamp())


def local_day(schedule, stamp):
    return dt.datetime.fromtimestamp(stamp, ZoneInfo(schedule["zone"])).date()


def reset_next(state, now):
    settings = state.get("credential_schedule")
    if settings:
        schedule = clock(state)
        day = local_day(schedule, now)
        if deadline(schedule, day) <= now:
            day += dt.timedelta(days=1)
        settings["next_at"] = deadline(schedule, day)


def configure(state, days, lead, grace, now):
    if days == 0:
        state.pop("credential_schedule", None)
        return
    if type(days) is not int or not 1 <= days <= 3650:
        raise ValueError("轮换周期须为 1 到 3650 天")
    if (type(lead) is not int or type(grace) is not int or not 0 <= lead < 1440 or not 0 <= grace < 1440
            or lead + grace >= days * 1440):
        raise ValueError("提前和过渡时间须为 0 到 1439 分钟，合计须短于轮换周期")
    if state.get("draining"):
        raise ValueError("中心正在卸载")
    old = state.get("credential_schedule", {})
    if (days, lead, grace) == (old.get("days"), old.get("lead"), old.get("grace")):
        return
    state["credential_schedule"] = {"days": days, "lead": lead, "grace": grace}
    reset_next(state, now)


def due_window(state, now):
    settings = state.get("credential_schedule")
    if not settings or now < settings["next_at"] - 60 * settings["lead"]:
        return None
    schedule = clock(state)
    first = local_day(schedule, settings["next_at"])
    period = dt.timedelta(days=settings["days"])
    # Catch up to the latest scheduled preparation, including preparations before midnight.
    today = local_day(schedule, now + 60 * settings["lead"])
    day = first + max(0, (today - first) // period) * period
    if day > first and deadline(schedule, day) - 60 * settings["lead"] > now:
        day -= period
    settings["next_at"] = deadline(schedule, day + period)
    state["credential_generation"] = generation = state.get("credential_generation", 0) + 1
    return {"to": generation, "publish_at": deadline(schedule, day), "grace": settings["grace"]}


def advance(state, now):
    if state.get("draining"):
        return
    window = due_window(state, now)
    changed = False
    for source in state["sources"].values():
        if source["retiring"]:
            continue
        turn = source.get("rotation")
        if turn and turn.get("ready"):
            if turn["phase"] == "prepare" and now >= turn["publish_at"]:
                # The node has confirmed both generations. It is safe to publish the new one.
                source["credential_epoch"] = turn["to"]
                turn.update(phase="activate", ready=False, retire_at=int(now) + turn["grace"] * 60)
                changed = True
            elif turn["phase"] == "activate" and now >= turn["retire_at"]:
                turn.update(phase="clean", ready=False)
                changed = True
        if window and (not turn or (turn["phase"] == "prepare" and not turn.get("ready"))):
            source["rotation"] = dict(window, phase="prepare", **{"from": source.get("credential_epoch", 0)})
            changed = True
    if changed:
        state["revision"] += 1


def plan(source):
    turn = source.get("rotation")
    if turn and not source["retiring"]:
        return {k: turn[k] for k in ("phase", "from", "to")}
    return None


def epochs(source):
    turn = source.get("rotation")
    if turn and turn["phase"] != "clean":
        return (turn["from"], turn["to"])
    return (source.get("credential_epoch", 0),)


def confirm(source, request):
    if "protocol_rotation" in request and plan(source) == request["protocol_rotation"]:
        if source["rotation"]["phase"] == "clean":
            del source["rotation"]
        else:
            source["rotation"]["ready"] = True
