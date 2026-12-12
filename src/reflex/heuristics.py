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


HEURISTICS = (decoy_hit, loud_address, probing)


def propose(summary, policy, now):
    """All level-0 proposals for one summary, deduplicated by id, stable order."""
    seen, out = set(), []
    for h in HEURISTICS:
        for p in h(summary, policy, now):
            if p["id"] not in seen:
                seen.add(p["id"])
                out.append(p)
    return out
