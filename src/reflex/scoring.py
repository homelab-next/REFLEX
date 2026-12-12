"""Scoring without ground truth: four proxies computed from stored logs by fixed code.
(Step 4 uses established_clients for the decoy pre-check; step 5 adds the rest.)"""
import ipaddress
from datetime import datetime, timedelta, timezone

from .untrusted import overlaps_any, parse_network


def _day(ts_ms):
    return datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc).date()


def established_clients(records, min_days=3):
    """Addresses seen on at least min_days earlier days (before the day of the latest
    record), on requests that no rule matched: allowed, nothing counted."""
    recs = [r for r in records if r is not None]
    if not recs:
        return set()
    last_day = max(_day(r["ts"]) for r in recs)
    days = {}
    for r in recs:
        if r["action"] == "ALLOW" and not r["counted_rules"] and _day(r["ts"]) < last_day:
            days.setdefault(r["ip"], set()).add(_day(r["ts"]))
    return {ip for ip, d in days.items() if len(d) >= min_days}


# ---- the four proxies, replay and the shadow score ---------------------------
def matches(proposal, rec):
    """Would this rule have matched this request? The rule kinds are simple enough that
    the evaluation is a few lines each."""
    f = proposal["fields"]
    if proposal["kind"] == "decoy_path":
        return rec["uri"] == f["path"]
    if proposal["kind"] == "watch_address":
        net = parse_network(f["address"])
        return net is not None and ipaddress.ip_address(rec["ip"]) in net
    return False


def rate_hits(proposal, recs):
    """Requests a rate-based rule would have matched: those past the limit, per key, per window.
    The key is the address, or the TLS fingerprint the rule counts by."""
    f = proposal["fields"]
    win = f["window_s"] * 1000
    counts, hit = {}, []
    for r in sorted((x for x in recs if x["uri"].startswith(f["path_prefix"])), key=lambda x: x["ts"]):
        key = r["ip"] if f["count_by"] == "address" else r["ja4" if f["count_by"] == "ja4_path" else "ja3"]
        if key is None:
            continue
        k = (key, r["ts"] // win)
        counts[k] = counts.get(k, 0) + 1
        if counts[k] > f["limit"]:
            hit.append(r)
    return hit


def rule_hits(proposal, recs):
    if proposal["kind"] == "rate_limit":
        return rate_hits(proposal, recs)
    return [r for r in recs if matches(proposal, r)]


def _under(path, prefixes):
    return any(path == q or path.startswith(q.rstrip("/") + "/") for q in prefixes)


def evaluate(proposal, records, policy, require_matches=True, since_ms=None):
    """Score one proposal against stored records. Returns the proxies and a verdict:
    pass, fail or discard (it matched nothing, which proves nothing). With since_ms only
    requests from then on are counted; earlier ones still say who is an established client."""
    all_recs = [r for r in records if r is not None]
    est = established_clients(all_recs, policy["scoring"]["established_days"])
    if (proposal["kind"] == "watch_address" and str(proposal.get("source", {}).get("name", "")).startswith(("decoy_hit", "fast_decoy", "fast_honeytoken"))
            and not policy["scoring"]["immunity_applies_to_decoy_hits"]):
        est = set()        # three days of quiet traffic must not buy an attacker a free walk through a decoy
    recs = [r for r in all_recs if since_ms is None or r["ts"] >= since_ms]
    sc = policy["scoring"]
    hit = rule_hits(proposal, recs)
    clients = {r["ip"] for r in recs}
    hit_clients = {r["ip"] for r in hit}
    est_hits = [r for r in hit if r["ip"] in est]
    good = list(policy["never_block"]) + list(policy["known_good"]) + list(policy["proxy_list"])
    good_hits = [r for r in hit if overlaps_any(ipaddress.ip_network(r["ip"]), good)]
    prot_clients = {r["ip"] for r in hit if _under(r["uri"], policy["protected_paths"])}
    single_address = proposal["kind"] == "watch_address" and len(hit_clients) <= 1
    proxies = {
        "established_hit": {"requests": len(est_hits), "share": round(len(est_hits) / len(hit), 4) if hit else 0.0},
        "known_good_hit": {"requests": len(good_hits)},
        "breadth": {"request_share": round(len(hit) / len(recs), 4) if recs else 0.0,
                    "clients": len(hit_clients), "client_share": round(len(hit_clients) / len(clients), 4) if clients else 0.0},
        "protected_paths": {"clients": len(prot_clients)},
    }
    failures = []
    max_est = 0.0 if proposal["kind"] == "watch_address" else sc["pattern_established_max_share"]
    if est_hits and proxies["established_hit"]["share"] > max_est:
        failures.append("established clients hit")
    if good_hits:
        failures.append("customer's known-good or never-block addresses hit")
    if not single_address:     # one address is the narrowest rule there is (design unclear for small sites)
        if proxies["breadth"]["request_share"] > sc["breadth_requests_max_share"]:
            failures.append("breadth: too large a share of requests")
        if len(hit_clients) > max(1, sc["breadth_clients_max_share"] * len(clients)):
            failures.append("breadth: too large a share of clients")
    if len(prot_clients) > sc["protected_path_max_clients"]:
        failures.append("protected paths hit by more than a handful of clients")
    if require_matches and len(hit) < 1:
        return {"verdict": "discard", "matches": 0, "failures": ["matched nothing, which proves nothing"], "proxies": proxies}
    return {"verdict": "fail" if failures else "pass", "matches": len(hit), "failures": failures, "proxies": proxies}


def replay(proposal, stored_records, policy):
    """Before shadow: the proposed rule against the last stored logs. A rule that would
    have matched a large share of yesterday's traffic never reaches the firewall."""
    return evaluate(proposal, stored_records, policy, require_matches=False)


def shadow_period_elapsed(proposal, shadow_since, now, policy):
    """shadow_since and now are datetimes. 15 min for one address, 24 h for a pattern."""
    sh = policy["shadow"]
    need = timedelta(minutes=sh["min_minutes_address"]) if proposal["kind"] == "watch_address" \
        else timedelta(hours=sh["min_hours_pattern"])
    return now - shadow_since >= need


def score(proposal, records, shadow_since, now, policy):
    """The post-shadow score: wait until the shadow period is over, then evaluate what the
    rule matched since it went into shadow."""
    if not shadow_period_elapsed(proposal, shadow_since, now, policy):
        return {"verdict": "wait", "matches": 0, "failures": [], "proxies": {}}
    out = evaluate(proposal, records, policy, since_ms=int(shadow_since.timestamp() * 1000))
    if out["verdict"] == "pass" and out["matches"] < policy["shadow"]["min_matches"]:
        out["verdict"], out["failures"] = "discard", ["fewer matches than the minimum"]
    return out
