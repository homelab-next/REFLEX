"""The contracts of the risk scorer (risk-design section 13, step 2): an observation, an entity's state, an episode, and the two parameters a
person writes (the signals pack and the approved baseline). Each checker returns a list of error strings; an empty list means valid. Every value
that came from a log is cut and cleaned before it reaches one of these, and a checker still refuses what is out of shape."""
import re

from . import attack, riskdata
from .contracts import TS_RE

ENTITY_TYPES = ("addr", "fp", "cl", "inst")
ENTITY_RE = re.compile(r"^(addr|fp|cl|inst):[A-Za-z0-9_.:/#%-]{1,100}$")
EPISODE_RE = re.compile(r"^ep-[0-9a-f]{16}$")
DATE_RE = re.compile(r"^\d{4}-\d\d-\d\d$")
WINDOW_NAMES = tuple(riskdata.WINDOWS)
SEVERITIES = ("info", "medium", "high")
EPISODE_STATES = ("open", "escalated", "closed")
CONF = (None,) + tuple(attack.CONFIDENCE)
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _ts(v):
    return isinstance(v, str) and bool(TS_RE.match(v))


def entity_key(kind, ident):
    """`addr:203.0.113.5`. The identifier is cut to 100 characters; a caller passes an address, an instance id or a hash, never free text."""
    return f"{kind}:{str(ident)[:100]}"


def check_observation(o):
    """An observation: one fact about one entity (design 1.1). Times are the log record's own time, never when REFLEX read it."""
    if not isinstance(o, dict):
        return ["observation must be an object"]
    want = {"entity", "rule", "evidence", "tactic", "tactic_conf", "technique", "technique_conf", "class", "points", "first", "last", "days", "seen"}
    if set(o) != want:
        return [f"observation keys must be {sorted(want)}, got {sorted(o)}"]
    e = []
    if not (isinstance(o["entity"], str) and ENTITY_RE.match(o["entity"])):
        e.append("entity must look like addr:<address>, inst:<id>, fp:<ja4> or cl:<hash>")
    if o["rule"] not in riskdata.RULES:
        e.append("rule must be a rule of the registry")
    if not (isinstance(o["evidence"], str) and 1 <= len(o["evidence"]) <= riskdata.MAX_EVIDENCE and not _CTRL.search(o["evidence"])):
        e.append(f"evidence must be 1..{riskdata.MAX_EVIDENCE} characters with no control characters")
    if o["tactic"] is not None and o["tactic"] not in attack.TACTICS:
        e.append("tactic must be a tactic of the ATT&CK table or null")
    if o["technique"] is not None and o["technique"] not in attack.TECHNIQUES:
        e.append("technique must be a technique of the ATT&CK table or null")
    for k in ("tactic_conf", "technique_conf"):
        if o[k] not in CONF:
            e.append(f"{k} must be low, medium, high or null")
    if (o["tactic"] is None) != (o["tactic_conf"] is None) or (o["technique"] is None) != (o["technique_conf"] is None):
        e.append("a tactic or technique and its confidence go together")
    if o["class"] not in riskdata.CLASSES:
        e.append(f"class must be one of {riskdata.CLASSES}")
    if not (isinstance(o["points"], (int, float)) and not isinstance(o["points"], bool) and 0 <= o["points"] <= 100):
        e.append("points must be 0..100")
    for k in ("first", "last", "seen"):
        if not _ts(o[k]):
            e.append(f"{k} must be an ISO-8601 UTC time ending in Z")
    if _ts(o["first"]) and _ts(o["last"]) and o["first"] > o["last"]:
        e.append("first must not be after last")
    d = o["days"]
    if not (isinstance(d, list) and 1 <= len(d) <= 400 and all(isinstance(x, str) and DATE_RE.match(x) for x in d) and d == sorted(set(d))):
        e.append("days must be a sorted list of distinct dates")
    return e


def check_state(s):
    """An entity's state row: only a cache and a receipt. A lost or emptied row changes no score (scores are computed from the observations)."""
    if not isinstance(s, dict):
        return ["entity state must be an object"]
    want = {"entity", "scores", "episode", "flags", "cluster", "peaks", "updated", "calibrated"}
    if set(s) != want:
        return [f"entity state keys must be {sorted(want)}, got {sorted(s)}"]
    e = []
    if not (isinstance(s["entity"], str) and ENTITY_RE.match(s["entity"])):
        e.append("entity must be a valid entity key")
    sc = s["scores"]
    if not (isinstance(sc, dict) and set(sc) <= set(WINDOW_NAMES) and all(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 for v in sc.values())):
        e.append(f"scores must map {WINDOW_NAMES} to numbers")
    if s["episode"] is not None and not (isinstance(s["episode"], str) and EPISODE_RE.match(s["episode"])):
        e.append("episode must be an episode id or null")
    if not (isinstance(s["flags"], list) and len(s["flags"]) <= 10 and all(f in ("shared", "frozen") for f in s["flags"])):
        e.append("flags must be a short list of shared or frozen")
    if s["cluster"] is not None and not (isinstance(s["cluster"], str) and ENTITY_RE.match(s["cluster"])):
        e.append("cluster must be a cluster entity key or null")
    pk = s["peaks"]
    if not (isinstance(pk, dict) and len(pk) <= 15 and all(DATE_RE.match(str(d)) and isinstance(m, dict) and set(m) <= set(WINDOW_NAMES) for d, m in pk.items())):
        e.append("peaks must be at most 15 days, each a map of window to the day's highest score")
    if not _ts(s["updated"]):
        e.append("updated must be an ISO-8601 UTC time")
    if not isinstance(s["calibrated"], bool):
        e.append("calibrated must be true or false")
    return e


def check_episode(ep):
    """An episode: one per entity, stable from open to close (design 1.6). `incident` and `linked` stay empty until entities are joined (a later step)."""
    if not isinstance(ep, dict):
        return ["episode must be an object"]
    want = {"id", "entity", "state", "severity", "opened", "updated", "last_update_event", "quiet_since", "scores", "window", "alone", "receipt",
            "linked", "incident", "events", "calibrated"}
    if set(ep) != want:
        return [f"episode keys must be {sorted(want)}, got {sorted(ep)}"]
    e = []
    if not (isinstance(ep["id"], str) and EPISODE_RE.match(ep["id"])):
        e.append("id must be ep- and 16 hex digits")
    if not (isinstance(ep["entity"], str) and ENTITY_RE.match(ep["entity"])):
        e.append("entity must be a valid entity key")
    if ep["state"] not in EPISODE_STATES:
        e.append(f"state must be one of {EPISODE_STATES}")
    if ep["severity"] not in SEVERITIES:
        e.append(f"severity must be one of {SEVERITIES}")
    for k in ("opened", "updated"):
        if not _ts(ep[k]):
            e.append(f"{k} must be an ISO-8601 UTC time")
    for k in ("last_update_event", "quiet_since"):
        if ep[k] is not None and not _ts(ep[k]):
            e.append(f"{k} must be a time or null")
    if not (isinstance(ep["scores"], dict) and set(ep["scores"]) <= set(WINDOW_NAMES)):
        e.append("scores must map window names to numbers")
    if ep["window"] is not None and ep["window"] not in WINDOW_NAMES:
        e.append("window must be the window that fired, or null")
    if not isinstance(ep["alone"], bool):
        e.append("alone must be true or false")
    if not isinstance(ep["receipt"], dict):
        e.append("receipt must be an object")
    if not (isinstance(ep["linked"], list) and len(ep["linked"]) <= 20 and all(isinstance(x, str) and EPISODE_RE.match(x) for x in ep["linked"])):
        e.append("linked must be a short list of episode ids")
    if ep["incident"] is not None and not (isinstance(ep["incident"], str) and re.fullmatch(r"inc-[0-9a-f]{16}", ep["incident"])):
        e.append("incident must be an incident id or null")
    if not (isinstance(ep["events"], int) and not isinstance(ep["events"], bool) and ep["events"] >= 0):
        e.append("events must be a count")
    if not isinstance(ep["calibrated"], bool):
        e.append("calibrated must be true or false")
    return e


def check_signals_parameter(doc):
    """The `/<prefix>/signals` parameter: a customer's replacement of the shipped pack. Only a person can write it."""
    return riskdata.check_signals(doc)


HASH_RE = re.compile(r"^[0-9a-f]{64}$")
ENTITY_CLASSES = ("external", "instance")


def check_baseline_parameter(doc):
    """The `/<prefix>/risk-baseline` parameter (design 1.5): the hash of an approved baseline file and the numbers, per entity class and window.
    Thresholds are clamped: open 40..120, escalate open+20..200 (the floor means a quiet baseline cannot make two weak signals an episode; the ceiling
    means a noisy or poisoned baseline cannot push a threshold out of reach). Only a person writes it. Nothing in this version reads it to act."""
    if not isinstance(doc, dict):
        return ["baseline parameter must be an object"]
    e = []
    if set(doc) != {"hash", "thresholds"}:
        return [f"baseline parameter keys must be hash and thresholds, got {sorted(doc)}"]
    if not (isinstance(doc["hash"], str) and HASH_RE.match(doc["hash"])):
        e.append("hash must be the SHA-256 (64 hex digits) of the baseline file")
    t = doc["thresholds"]
    if not (isinstance(t, dict) and set(t) <= set(ENTITY_CLASSES) and t):
        return e + [f"thresholds must map {ENTITY_CLASSES} to windows"]
    for cls, wins in t.items():
        if not (isinstance(wins, dict) and set(wins) <= set(WINDOW_NAMES) and wins):
            e.append(f"thresholds.{cls} must map {WINDOW_NAMES} to a pair of open and escalate")
            continue
        for w, v in wins.items():
            ok = isinstance(v, dict) and set(v) == {"open", "escalate"} and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in v.values())
            if not ok:
                e.append(f"thresholds.{cls}.{w} must hold open and escalate numbers")
            elif not (40 <= v["open"] <= 120):
                e.append(f"thresholds.{cls}.{w}.open must be 40..120")
            elif not (v["open"] + 20 <= v["escalate"] <= 200):
                e.append(f"thresholds.{cls}.{w}.escalate must be open + 20 .. 200")
    return e


def check_baseline_file(doc):
    """The baseline file in the work bucket, whose hash a person writes into the parameter: the proposed numbers, the entities that set them, and at most
    50 habit rows (design 1.4). A habit is a row a person approved, never learned live; it carries its approval date and a suggested review date."""
    if not isinstance(doc, dict):
        return ["baseline file must be an object"]
    e = []
    if set(doc) != {"version", "created", "days", "thresholds", "habits", "setters"}:
        return [f"baseline file keys are wrong: {sorted(doc)}"]
    if not _ts(doc["created"]):
        e.append("created must be an ISO-8601 UTC time")
    if not (isinstance(doc["days"], int) and not isinstance(doc["days"], bool) and 7 <= doc["days"] <= 60):
        e.append("days must be 7..60 (at least 7 days of peaks; 14 suggested)")
    habits = doc["habits"]
    if not (isinstance(habits, list) and len(habits) <= 50):
        e.append("habits must be a list of at most 50 rows")
    else:
        for h in habits:
            ok = (isinstance(h, dict) and set(h) == {"entity", "rule", "evidence", "approved", "review_after"} and isinstance(h["entity"], str)
                  and ENTITY_RE.match(h["entity"]) and h["rule"] in riskdata.RULES and riskdata.RULES[h["rule"]]["class"] == "normal"
                  and isinstance(h["evidence"], str) and 1 <= len(h["evidence"]) <= riskdata.MAX_EVIDENCE and DATE_RE.match(str(h["approved"]))
                  and DATE_RE.match(str(h["review_after"])))
            if not ok:
                e.append("each habit must be {entity, rule (a normal rule), evidence, approved, review_after}: a deception or heavy signal can never be a habit")
                break
    if not isinstance(doc["setters"], list) or len(doc["setters"]) > 50:
        e.append("setters must be a short list: the entities whose peaks set the threshold")
    return e
