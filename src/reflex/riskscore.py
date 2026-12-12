"""The pure scorer (risk-design 1.3 and 1.4): observations in, score and receipt out. No storage, no clock, no AWS: the same observations and the same
`now` give the same score whatever order they arrived in, and a repeat adds nothing because the caller folds repeats before it gets here.

EVERY NUMBER IS A STARTING VALUE, UNCALIBRATED (riskdata.STARTING_VALUES_NOTE); the receipt says so.

Two readings where the design is silent or cannot be kept (both listed in the README's resolved list):
  * The rule and technique caps "never cut a single observation below its own points": a capped group is never worth less than its largest member
    (the cap is max(cap, largest value before any cap)); the others are scaled in proportion. The value before ANY cap is used so that adding an
    observation can never lower a score (found by the property test once a single observation could be worth 60 and be scaled by the rule cap).
  * The chain bonus is taken over observation pairs, not over the first sighting of a whole stage, so that adding an observation can never lower a
    score (a late record that moves a stage's first sighting earlier must not break a step it used to make). With one observation per stage the two
    readings are the same."""
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, timezone

from . import attack, riskdata

FMT = "%Y-%m-%dT%H:%M:%SZ"
RECEIPT_ROWS = 20


def epoch(iso):
    return datetime.strptime(iso, FMT).replace(tzinfo=timezone.utc).timestamp()


def _key(o):
    return (o["entity"], o["rule"], o["evidence"])


def follows(a, b, techs_a=(), techs_b=()):
    """May stage `b` follow stage `a`? The technique-level table is checked first, then the tactic table."""
    for x in techs_a:
        for y in techs_b:
            if riskdata.TECHNIQUE_FOLLOWS.get((x, y)):
                return True
    return b in riskdata.FOLLOWS.get(a, ())


def _cap(items, keyfn, cap, keep_largest, level, bits):
    groups = defaultdict(list)
    for it in items:
        k = keyfn(it)
        if k is not None:
            groups[k].append(it)
    for k in sorted(groups, key=str):
        g = groups[k]
        total = sum(i["value"] for i in g)
        eff = max(cap, max(i["raw"] for i in g)) if keep_largest else cap     # the largest value BEFORE any cap: a lower level's scaling must not lower a higher level's allowance
        if total > eff + 1e-9:
            f = eff / total
            for i in g:
                i["value"] *= f
            bits.append({"level": level, "key": str(k), "from": round(total, 2), "to": round(eff, 2)})


def score_window(observations, now, window, settings=None, habits=frozenset()):
    """The score of one entity's observations in one window at time `now` (ISO). Returns {score, sum, breadth, chain, alone, receipt, count}."""
    settings = settings or riskdata.settings_of()
    caps = settings["caps"]
    win = riskdata.WINDOWS[window]
    t_now = epoch(now)
    lo = t_now - win["seconds"]
    half = settings["half_life_hours"].get(window)
    items = []
    for o in sorted(observations, key=_key):
        last = epoch(o["last"])
        if not (lo <= last <= t_now):
            continue
        rule = riskdata.RULES.get(o["rule"])
        if rule is None:
            continue                                   # an unknown rule is never scored
        over = settings["points"].get(o["rule"])
        base = min(over, rule["max"]) if isinstance(over, (int, float)) and not isinstance(over, bool) and over >= 0 else o["points"]
        habit = riskdata.HABIT_FACTOR if (o["class"] == "normal" and rule["class"] == "normal" and _key(o) in habits) else 1.0
        decay = 0.5 ** ((t_now - last) / 3600.0 / half) if half else 1.0
        items.append({"o": o, "rule": o["rule"], "technique": o["technique"], "tactic": o["tactic"], "base": base, "habit": habit, "decay": decay,
                      "value": base * habit * decay, "raw": base * habit * decay, "first": epoch(o["first"]),
                      "stage": o["tactic"] if o["tactic"] and attack.counts_for_chain(o["tactic_conf"]) else None})
    bits = []
    _cap(items, lambda i: i["rule"], caps["rule"], True, "rule", bits)
    _cap(items, lambda i: i["technique"], caps["technique"], True, "technique", bits)
    _cap(items, lambda i: i["tactic"] or "(untagged)", caps["tactic"], False, "tactic", bits)
    total = sum(i["value"] for i in items)

    # breadth: tactics that hold at least STAGE_MIN_POINTS after caps and are at least medium confidence
    per_stage = defaultdict(float)
    for i in items:
        if i["stage"]:
            per_stage[i["stage"]] += i["value"]
    stages = sorted(t for t, v in per_stage.items() if v >= riskdata.STAGE_MIN_POINTS)
    breadth = riskdata.BREADTH[min(len(stages), 4)] if stages else 1.0

    # chain: for each stage, the best step into it from a stage that may precede it, over observation pairs (see the module note)
    firsts = {t: sorted(i["first"] for i in items if i["stage"] == t) for t in stages}
    techs = {t: {i["technique"] for i in items if i["stage"] == t and i["technique"]} for t in stages}
    steps = []
    for j in stages:
        best = None
        for a in stages:
            if a == j:
                continue
            fw = follows(a, j, techs[a], techs[j])
            tie_ok = follows(j, a, techs[j], techs[a])
            if not (fw or tie_ok):
                continue
            gap = None
            for fj in firsts[j]:
                k = bisect_right(firsts[a], fj)        # the latest sighting of `a` at or before this sighting of `j`
                if not k:
                    continue
                g = fj - firsts[a][k - 1]
                if not (fw or (tie_ok and g == 0)):    # inside one aggregation interval there is no order: either order that is allowed counts
                    continue
                if gap is None or g < gap:
                    gap = g
            if gap is None:
                continue
            fast = gap <= riskdata.CHAIN_FAST_SECONDS
            pts = riskdata.CHAIN_FAST_STEP if fast else riskdata.CHAIN_STEP
            cand = {"from": a, "to": j, "gap_seconds": int(gap), "fast": fast, "points": pts, "order_unknown": gap == 0}
            if best is None or (cand["points"], -cand["gap_seconds"], cand["from"]) > (best["points"], -best["gap_seconds"], best["from"]):
                best = cand
        if best:
            steps.append(best)
    chain = min(sum(s["points"] for s in steps), caps["chain"])
    score = round(total * breadth + chain, 2)

    alone = sorted({(i["rule"], i["o"]["evidence"]) for i in items if riskdata.RULES[i["rule"]]["alone"]})
    top = sorted(items, key=lambda i: (-i["value"], i["rule"], i["o"]["evidence"], i["o"]["entity"]))
    receipt = {
        "window": window, "at": now, "score": score, "sum": round(total, 2), "multiplier": breadth, "stages": stages,
        "chain": {"steps": steps, "bonus": chain, "cap": caps["chain"]}, "caps_applied": bits, "calibrated": False, "note": riskdata.STARTING_VALUES_NOTE,
        "observations": [{"entity": i["o"]["entity"], "rule": i["rule"], "evidence": i["o"]["evidence"], "tactic": i["tactic"], "tactic_conf": i["o"]["tactic_conf"],
                          "technique": i["technique"], "technique_conf": i["o"]["technique_conf"], "base_points": i["base"], "habit_factor": i["habit"],
                          "decay": round(i["decay"], 4), "value": round(i["value"], 2), "first": i["o"]["first"], "last": i["o"]["last"]}
                         for i in top[:RECEIPT_ROWS]],
        "observations_omitted": max(0, len(items) - RECEIPT_ROWS),
    }
    return {"score": score, "sum": round(total, 2), "multiplier": breadth, "stages": stages, "chain": chain, "alone": alone, "count": len(items), "receipt": receipt}


def score_all(observations, now, settings=None, habits=frozenset()):
    """All four windows from the same observations in one pass: {window: result}."""
    return {w: score_window(observations, now, w, settings, habits) for w in riskdata.WINDOWS}
