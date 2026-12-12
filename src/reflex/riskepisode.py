"""Episodes instead of repeated alerts (risk-design 1.6), in observe mode: a pure state machine. Given an entity's observations and its current episode (or
none), it says what the score is now and which events to send. It stores nothing and sends nothing.

Open: any window reaches `open` (with at least TWO live observations: one ordinary observation never opens an episode, whatever the thresholds), or an
"alone" signal is present. Escalate: any window reaches `escalate`. Update: a new tactic with real points, at most one per episode per 15 minutes. Close: every
window below 60% of `open` for 24 hours. One episode per entity. Nothing here proposes or blocks anything.

EVERY NUMBER IS A STARTING VALUE, UNCALIBRATED."""
import hashlib
from datetime import timedelta

from . import attack, riskdata, riskscore
from .riskscore import epoch

FMT = riskscore.FMT


def _iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime(FMT)


def episode_id(entity, opened):
    return "ep-" + hashlib.sha256(f"{entity}|{opened}".encode()).hexdigest()[:16]


ALONE_FRESH_SECONDS = 3600          # an `alone` signal opens an episode only if it was seen this recently (the long windows keep it for days; that is for scores, not for opening)


def _fired(results, th, observations=(), now=None):
    """(window that fired, why): the first window, in order, at or above `open`, else the first with a FRESH alone signal (last seen within ALONE_FRESH_SECONDS)."""
    for w in riskdata.WINDOWS:
        r = results[w]
        if r["score"] >= th["open"] and r["count"] >= 2:
            return w, "threshold"
    fresh = {(o["rule"], o["evidence"]) for o in observations if now is None or epoch(now) - epoch(o["last"]) <= ALONE_FRESH_SECONDS}
    for w in riskdata.WINDOWS:
        if any(a in fresh for a in results[w]["alone"]):
            return w, "alone"
    return None, None


def _tactics(result):
    return sorted(result["stages"])


def _late_minutes(obs, now):
    """The longest time between an observation's own time and when REFLEX first wrote it, if it is past the 10-minute primary window."""
    worst = 0
    for o in obs:
        try:
            worst = max(worst, epoch(o["seen"]) - epoch(o["last"]))
        except (KeyError, ValueError, TypeError):
            continue
    return int(worst // 60) if worst > 600 else 0


def evaluate_entity(entity, observations, now, settings, episode=None, habits=frozenset(), link=None):
    """Returns {scores, results, episode, events, fired}. `episode` is the entity's current (not closed) episode dict or None; the returned `episode` is the
    new one (or the same, updated, or a closed one) or None when nothing is open. `events` is a list of event records (see events.finding_risk).
    `link` ({"incident", "linked": [episode ids]}) joins this episode to another entity's (design 3.4): both carry the incident id from their first event after the join,
    and the join escalates (a new episode opens and escalates in the same evaluation; an open one escalates, or sends an update if it already had)."""
    results = riskscore.score_all(observations, now, settings, habits)
    scores = {w: results[w]["score"] for w in results}
    th = settings["thresholds"]
    w, why = _fired(results, th, observations, now)
    events = []
    t_now = epoch(now)

    def record(activity, ep, severity, window, extra=None):
        r = results[window or "10m"]
        live = [o for o in observations if o["rule"] in riskdata.RULES]
        return {"episode": ep["id"], "entity": entity, "activity": activity, "time": now, "severity": severity, "window": window or "10m",
                "score": r["score"], "scores": scores, "alone": bool(r["alone"]), "receipt": r["receipt"], "threshold": dict(th),
                "incident": ep.get("incident"), "linked": list(ep.get("linked") or []), "late_minutes": _late_minutes(live, now), "first_seen": min((o["first"] for o in live), default=now),
                "last_seen": max((o["last"] for o in live), default=now), "calibrated": False, **(extra or {})}

    if episode is None:
        if w is None:
            return {"scores": scores, "results": results, "episode": None, "events": [], "fired": None}
        sev = "high" if (results[w]["alone"] or any(o["class"] == "deception" for o in observations)) else "medium"
        ep = {"id": episode_id(entity, now), "entity": entity, "state": "open", "severity": sev, "opened": now, "updated": now, "last_update_event": None,
              "quiet_since": None, "scores": scores, "window": w, "alone": bool(results[w]["alone"]), "receipt": {"tactics_seen": _tactics(results[w]), "why": why, "deception": any(o["class"] == "deception" for o in observations)},
              "linked": [], "incident": None, "events": 1, "calibrated": False}
        if link:
            ep["incident"], ep["linked"] = link["incident"], list(link["linked"])
        events.append(record("open", ep, sev, w))
        if link or max(scores.values()) >= th["escalate"]:               # "escalates in that same evaluation"
            ep["state"], ep["severity"], ep["events"] = "escalated", "high", 2
            events.append(record("escalate", ep, "high", w))
        return {"scores": scores, "results": results, "episode": ep, "events": events, "fired": w}

    ep = dict(episode, scores=scores, updated=now)
    live_hot = max(scores.values()) >= th["open"] * riskdata.CLOSE_SHARE
    if not live_hot:
        if ep["quiet_since"] is None:
            ep["quiet_since"] = now
        elif t_now - epoch(ep["quiet_since"]) >= riskdata.CLOSE_AFTER_HOURS * 3600:
            ep["state"], ep["severity"], ep["events"] = "closed", "info", ep["events"] + 1
            events.append(record("close", ep, "info", ep["window"]))
        return {"scores": scores, "results": results, "episode": ep, "events": events, "fired": None}
    ep["quiet_since"] = None
    win = w or ep["window"] or "10m"
    if link and ep.get("incident") != link["incident"]:
        ep["incident"], ep["linked"] = link["incident"], sorted(set(ep.get("linked") or []) | set(link["linked"]))
        act = "update" if ep["state"] == "escalated" else "escalate"
        if act == "escalate":
            ep["state"], ep["severity"], ep["window"] = "escalated", "high", win
        ep["events"] += 1
        events.append(record(act, ep, ep["severity"], win))
        return {"scores": scores, "results": results, "episode": ep, "events": events, "fired": win}
    if ep["state"] == "open" and max(scores.values()) >= th["escalate"]:
        ep["state"], ep["severity"], ep["window"], ep["events"] = "escalated", "high", win, ep["events"] + 1
        events.append(record("escalate", ep, "high", win))
        return {"scores": scores, "results": results, "episode": ep, "events": events, "fired": win}
    seen_tactics = set((ep.get("receipt") or {}).get("tactics_seen") or [])
    now_tactics = set(_tactics(results[win]))
    last_u = ep["last_update_event"]
    if (now_tactics - seen_tactics) and (last_u is None or t_now - epoch(last_u) >= riskdata.UPDATE_MINUTES * 60):
        ep["receipt"] = dict(ep.get("receipt") or {}, tactics_seen=sorted(seen_tactics | now_tactics))
        ep["last_update_event"], ep["events"] = now, ep["events"] + 1
        events.append(record("update", ep, ep["severity"], win))
    elif now_tactics - seen_tactics:
        pass                         # a new tactic inside the 15-minute spacing: remembered at the next update, not lost
    return {"scores": scores, "results": results, "episode": ep, "events": events, "fired": win}


def select_openings(candidates, open_count, opened_this_hour, limits):
    """Flood order for episodes: at most `max_open_episodes` open and `opens_per_hour` opened an hour; past that the highest scores are kept and the rest
    are counted. `candidates` is a list of (score, entity). Returns (kept entities, dropped count)."""
    room = max(0, min(limits["max_open_episodes"] - open_count, limits["opens_per_hour"] - opened_this_hour))
    ordered = sorted(candidates, key=lambda c: (-c[0], c[1]))
    return [e for _, e in ordered[:room]], max(0, len(ordered) - room)


RESERVE_SHARE = 0.25            # of the open-episode cap, and of the hourly opening budget, held for the episodes that matter most
FLOOD_MIN = 10                  # this many plain candidates of one rule in one run are a flood
FLOOD_KEEP = 3                  # of a flood, the best few still open an episode of their own; the rest are one flood event


def is_reserved(entity, ep):
    """An episode that matters most and must never be crowded out by cheap ones: an instance's, one with a deception signal (a decoy, a honeytoken), an escalated one."""
    return entity.startswith("inst:") or ep.get("state") == "escalated" or bool((ep.get("receipt") or {}).get("deception"))


def plan_openings(candidates, open_eps, limits):
    """Flood order for episodes (0.4.0). `candidates`: [{entity, score, reserved, rule}] to open; `open_eps`: [{entity, score, reserved}] already open.
    A quarter of both caps is held for the reserved kind (instance, deception, escalated). Reserved candidates go first, highest score first; when the cap is full a candidate
    may EVICT the lowest-scoring plain open episode (a reserved one always may; a plain one only if its score is higher). More than FLOOD_MIN plain candidates of one rule
    are a flood: the best FLOOD_KEEP compete, the rest are returned in `flooded` for one event. Returns {keep: [{entity, victim|None, reserved}], dropped: [entity],
    flooded: {rule: [entity]}}. The caller applies the hourly budget to `keep` in order and evicts only the victims of what it granted."""
    mx = limits["max_open_episodes"]
    plain_cap = mx - int(mx * RESERVE_SHARE)
    plain_open = sorted((e for e in open_eps if not e["reserved"]), key=lambda e: (e["score"], e["entity"]))
    total = len(open_eps)
    plain_n = len(plain_open)
    keep, dropped, flooded = [], [], {}
    groups = {}
    for c in candidates:
        if not c["reserved"]:
            groups.setdefault(c["rule"], []).append(c)
    flood_ids = set()
    for rule, g in sorted(groups.items()):
        if len(g) > FLOOD_MIN:
            g.sort(key=lambda c: (-c["score"], c["entity"]))
            flooded[rule] = [c["entity"] for c in g[FLOOD_KEEP:]]
            flood_ids |= set(flooded[rule])
    order = sorted((c for c in candidates if c["entity"] not in flood_ids), key=lambda c: (not c["reserved"], -c["score"], c["entity"]))
    for c in order:
        victim = None
        if total >= mx or (not c["reserved"] and plain_n >= plain_cap):
            if plain_open and (c["reserved"] or plain_open[0]["score"] < c["score"]) and (total >= mx or plain_n >= plain_cap):
                victim = plain_open.pop(0)["entity"]
                total, plain_n = total - 1, plain_n - 1
            else:
                dropped.append(c["entity"])
                continue
        keep.append({"entity": c["entity"], "victim": victim, "reserved": c["reserved"]})
        total += 1
        plain_n += 0 if c["reserved"] else 1
    return {"keep": keep, "dropped": dropped, "flooded": flooded}


def evict_record(ep, now, th):
    """The close event of an episode a higher-scoring one pushed out (the entity may open again when there is room)."""
    scores = ep.get("scores") or {}
    return {"episode": ep["id"], "entity": ep["entity"], "activity": "close", "time": now, "severity": "info", "window": ep.get("window") or "10m", "score": max(scores.values(), default=0),
            "scores": scores, "alone": bool(ep.get("alone")), "receipt": ep.get("receipt") or {}, "threshold": dict(th), "incident": ep.get("incident"), "linked": list(ep.get("linked") or []),
            "late_minutes": 0, "first_seen": ep["opened"], "last_seen": now, "calibrated": False, "evicted": True}


def state_row(entity, results, scores, ep, prev, now):
    """The entity's state row: a cache. `peaks` keep each day's highest score per window for 15 days (the baseline job reads them later)."""
    peaks = dict((prev or {}).get("peaks") or {})
    day = now[:10]
    d = dict(peaks.get(day) or {})
    for w, sc in scores.items():
        d[w] = max(d.get(w, 0), sc)
    peaks[day] = d
    cutoff = _iso(epoch(now) - 15 * 86400)[:10]
    peaks = {k: v for k, v in sorted(peaks.items()) if k > cutoff}
    return {"entity": entity, "scores": scores, "episode": (ep["id"] if ep and ep["state"] != "closed" else None), "flags": list((prev or {}).get("flags") or []),
            "cluster": (prev or {}).get("cluster"), "peaks": peaks, "updated": now, "calibrated": False}
