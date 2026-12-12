"""Level 0: the heuristics. Fixed code, summary in, proposals out. Reasons are built
from fixed templates and numbers; no text from a log is ever copied into a reason."""
import hashlib
import json

from .contracts import check_proposal


def proposal_id(kind, fields):
    h = hashlib.sha256(json.dumps([kind, fields], sort_keys=True).encode()).hexdigest()
    return "p-" + h[:16]


def _host(ip):
    return ip + ("/128" if ":" in ip else "/32")


def make(kind, fields, reason, name, evidence, now):
    p = {"id": proposal_id(kind, fields), "kind": kind, "fields": fields, "reason": reason,
         "source": {"type": "heuristic", "name": name}, "evidence": evidence, "created": now}
    assert check_proposal(p) == [], check_proposal(p)     # a heuristic bug must not escape
    return p


def loud_address(summary, policy, now):
    n = policy["thresholds"]["loud_address_requests"]
    out = []
    for a in summary["addresses"]:
        if a["requests"] >= n:
            out.append(make("watch_address", {"address": _host(a["ip"])},
                            f"This address sent {a['requests']} requests in one window (threshold {n}).",
                            "loud_address", [{"table": "addresses", "key": a["ip"]}], now))
    return out


def probing(summary, policy, now):
    n = policy["thresholds"]["probing_distinct_paths"]
    out = []
    for a in summary["addresses"]:
        d, u = a["distinct_paths"], a["unique_paths"]
        if d >= n and u >= 0.8 * d:
            out.append(make("watch_address", {"address": _host(a["ip"])},
                            f"This address asked for {d} distinct paths, {u} of which no other client asked for (scanner behaviour).",
                            "probing", [{"table": "addresses", "key": a["ip"]}], now))
    return out


def decoy_hit(summary, policy, now):
    confirmed = set(policy["decoy_paths"]["confirmed"])
    out, seen_paths = [], set()
    for h in summary["decoy_hits"]:
        if h["path"] not in confirmed:
            continue            # a suggested but unconfirmed decoy is not a decoy
        ev = [{"table": "decoy_hits", "key": f"{h['ip']} {h['path']}"}]
        out.append(make("watch_address", {"address": _host(h["ip"])},
                        "This address requested a decoy path that no honest client has a reason to request.",
                        "decoy_hit", ev, now))
        if h["path"] not in seen_paths:
            seen_paths.add(h["path"])
            out.append(make("decoy_path", {"path": h["path"], "mode": "count"},
                            "A confirmed decoy path was requested; count further requests to it in shadow.",
                            "decoy_hit", ev, now))
    return out


def _fast_mutation(row, t):
    """A fast, irregular run of requests that are each a small edit of the one before."""
    return (row["requests"] >= t["mutation_min_requests"] and row["mutation_score"] >= t["mutation_min_score"]
            and row["gap_cv"] >= t["mutation_min_gap_cv"] and row["median_gap_ms"] is not None
            and row["median_gap_ms"] <= t["mutation_max_median_gap_ms"]
            and row["distinct_requests"] >= t["mutation_min_requests"])


def _rate(prefix, count_by, t):
    return {"path_prefix": prefix, "limit": t["rate_limit_requests"], "window_s": t["rate_limit_window_s"],
            "count_by": count_by}


def path_mutation(summary, policy, now):
    """Probing by feedback: each request a small edit of the last, quicker than a person, less
    regular than a word list. Proposes the address for the watch set and a rate limit on the path
    prefix the run shares. The summary has no answer codes, so this is the WAF-only version."""
    t = policy["thresholds"]
    out = []
    for a in summary["addresses"]:
        if _fast_mutation(a, t):
            ev = [{"table": "addresses", "key": a["ip"]}]
            out.append(make("watch_address", {"address": _host(a["ip"])},
                            f"This address sent {a['requests']} requests, each a small edit of the one before, "
                            f"at a median gap of {a['median_gap_ms']} ms (path mutation).", "path_mutation", ev, now))
            if a.get("top_prefix"):
                out.append(make("rate_limit", _rate(a["top_prefix"], "address", t),
                                "Requests under one path prefix are being mutated quickly; limit them per address.",
                                "path_mutation", ev, now))
    for a in summary["actors"]:
        if _fast_mutation(a, t):
            for ip in a.get("address_list", []):
                out.append(make("watch_address", {"address": _host(ip)},
                                f"This address belongs to a client fingerprint that made {a['requests']} quick, mutated requests.",
                                "path_mutation", [{"table": "addresses", "key": ip}, {"table": "actors", "key": a["key"]}], now))
            if a.get("top_prefix"):
                out.append(make("rate_limit", _rate(a["top_prefix"], "address", t),
                                "Requests under one path prefix are being mutated quickly; limit them per address.",
                                "path_mutation", [{"table": "actors", "key": a["key"]}], now))
    return out


def rotating_actor(summary, policy, now):
    """One TLS fingerprint with the same path order from many addresses and many user-agent
    strings. Proposes a rate limit counted by the fingerprint and scoped to a path prefix, never
    a block on the fingerprint; it always waits for a person (a fingerprint is not an identity)."""
    t = policy["thresholds"]
    out = []
    for a in summary["actors"]:
        if (a["addresses"] >= t["rotation_min_addresses"] and a["user_agents"] >= t["rotation_min_user_agents"]
                and a["requests"] >= t["rotation_min_requests"] and a.get("path_overlap", 0) >= t["rotation_min_path_overlap"]
                and a.get("top_prefix")):
            out.append(make("rate_limit", _rate(a["top_prefix"], a["key_type"] + "_path", t),
                            f"One client fingerprint used {a['addresses']} addresses and {a['user_agents']} user-agent strings "
                            "for the same paths (rotating actor); limit it by fingerprint, not by address.",
                            "rotating_actor", [{"table": "actors", "key": a["key"]}], now))
    return out


HEURISTICS = (decoy_hit, loud_address, probing, path_mutation, rotating_actor)


def propose(summary, policy, now):
    """All level-0 proposals for one summary, deduplicated by id, stable order."""
    seen, out = set(), []
    for h in HEURISTICS:
        for p in h(summary, policy, now):
            if p["id"] not in seen:
                seen.add(p["id"])
                out.append(p)
    return out
