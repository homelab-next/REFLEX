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
    """A confirmed decoy path was requested. The address is named `decoy_hit` (the one source that may be blocked with no
    person) only if at least one of its hits does not look like a browser's: no Referer, no Sec-Fetch headers, not an image or
    style-sheet fetch. Otherwise the planted-decoy trick (a link or image on a page a visitor opens) would get an innocent
    visitor blocked, so the address is named `decoy_hit_browser`, which always waits for a person."""
    confirmed = set(policy["decoy_paths"]["confirmed"])
    out, seen_paths, hits = [], set(), {}
    for h in summary["decoy_hits"]:
        if h["path"] in confirmed:                  # a suggested but unconfirmed decoy is not a decoy
            hits.setdefault(h["ip"], []).append(h)
    for ip in sorted(hits):
        mine = hits[ip]
        non_browser = any(h["requests"] - h.get("browser_like", h["requests"]) > 0 for h in mine)
        h0 = mine[0]
        out.append(make("watch_address", {"address": _host(ip)},
                        "This address requested a decoy path that no honest client has a reason to request."
                        + ("" if non_browser else " Every such request looked like a browser's, so a person decides."),
                        "decoy_hit" if non_browser else "decoy_hit_browser",
                        [{"table": "decoy_hits", "key": f"{ip} {h0['path']}"}], now))
        for h in mine:
            if h["path"] not in seen_paths:
                seen_paths.add(h["path"])
                out.append(make("decoy_path", {"path": h["path"], "mode": "count"},
                                "A confirmed decoy path was requested; count further requests to it in shadow.",
                                "decoy_hit", [{"table": "decoy_hits", "key": f"{ip} {h['path']}"}], now))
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


def guardduty_says_so(summary, policy, now, records=()):
    """A GuardDuty finding of a listed type names a remote address that attacked this account (an INBOUND
    connection), and that address also appears in the firewall logs: propose it for the watch set. The
    summary's own row is the evidence; GuardDuty is the reason, a second opinion."""
    listed = set(policy["guardduty"]["types"])
    in_logs = {a["ip"] for a in summary["addresses"]}
    out = []
    for r in records:
        if r["type"] in listed and r.get("direction") == "INBOUND" and r.get("remote_ip") in in_logs:
            out.append(make("watch_address", {"address": _host(r["remote_ip"])},
                            f"GuardDuty reported {r['type']} from this address, and it also appears in the firewall logs.",
                            "guardduty", [{"table": "addresses", "key": r["remote_ip"]}], now))
    return out


def tune_limit(honest_max, ceiling, floor=10):
    """A limit from the observed spread of honest clients: half as much again as the busiest honest client,
    never below the firewall's lowest limit and never above the level that counts as pressure."""
    return min(ceiling, max(floor, -(-int(honest_max * 3) // 2)))


def login_pressure(summary, policy, now):
    """Requests to a customer-named login path from one address exceed N per 5 minutes: a rate limit on that
    path, counted per address, with the limit tuned to the busiest honest client of the same path."""
    n = policy["login"]["requests_per_5min"]
    rows = summary.get("login", [])
    out = []
    for path in policy["login_paths"]:
        mine = [r for r in rows if r["path"] == path]
        bad = sorted((r for r in mine if r["max_5min"] > n), key=lambda r: (-r["max_5min"], r["ip"]))
        if not bad:
            continue
        honest = max([r["max_5min"] for r in mine if r["max_5min"] <= n], default=0)
        limit = tune_limit(honest, n)
        top = bad[0]
        out.append(make("rate_limit", {"path_prefix": path, "limit": limit, "window_s": 300, "count_by": "address"},
                        f"{len(bad)} address(es) sent more than {n} requests in 5 minutes to the login path; "
                        f"the busiest honest client sent {honest}, so the limit is {limit}.",
                        "login_pressure", [{"table": "login", "key": f"{top['ip']} {path}"}], now))
    return out


def feedback_probing(summary, policy, now):
    """Answer-driven probing (needs the access-log join): after answers that said no (403, 404, 500...), the very next request was a different
    one and a small edit of the failed one, again and again, quickly. A word-list scanner moves on to an unrelated word; a client that reads the
    answers edits what it just sent. The address goes in the watch set."""
    t = policy["thresholds"]
    out = []
    for a in (summary.get("access") or {}).get("addresses", []):
        if a["errors"] >= t["feedback_min_errors"] and a["followups"] >= t["feedback_min_followups"] and a["followup_share"] >= t["feedback_min_share"]:
            out.append(make("watch_address", {"address": _host(a["ip"])},
                            f"After {a['errors']} answers that said no, this address followed {a['followups']} of them straight away with a small edit "
                            "of the request that had failed (answer-driven probing).", "feedback_probing", [{"table": "access", "key": a["ip"]}], now))
    return out


def failed_logins(summary, policy, now):
    """One address failed to log in (the login answers the customer listed as failures: 401 and 403 by default) more than N times in the window."""
    n = policy["thresholds"]["failed_logins_per_address"]
    out = []
    for a in (summary.get("access") or {}).get("addresses", []):
        if a["failed_logins"] >= n:
            out.append(make("watch_address", {"address": _host(a["ip"])},
                            f"This address failed to log in {a['failed_logins']} times in one window (threshold {n}).", "failed_logins",
                            [{"table": "access", "key": a["ip"]}], now))
    return out


def stuffing_paths(summary, policy):
    """Login paths with many addresses failing a few times each: (login row, covered actor or None)."""
    t = policy["thresholds"]
    out = []
    for r in (summary.get("access") or {}).get("login", []):
        if r["quiet_addresses"] >= t["stuffing_min_addresses"] and r["quiet_failures"] >= t["stuffing_min_failures"]:
            mine = set(r["address_list"])
            actor = next((a for a in summary["actors"] if a.get("top_prefix") == r["path"] and a["requests"] >= policy["thresholds"]["evidence_floor_requests"]
                          and len(mine & set(a.get("address_list", []))) * 2 >= len(mine)), None)
            out.append((r, actor))
    return out


def credential_stuffing(summary, policy, now):
    """Many addresses, one login path, a few failures each. No address is loud, so none is proposed. If one TLS fingerprint accounts for the
    failing addresses (and is concentrated on that path), a rate limit counted by the fingerprint and the path is proposed (it waits for a person,
    like every fingerprint limit); otherwise it is an alert only (access_alerts)."""
    t = policy["thresholds"]
    out = []
    for r, actor in stuffing_paths(summary, policy):
        if actor:
            out.append(make("rate_limit", _rate(r["path"], actor["key_type"] + "_path", t),
                            f"{r['quiet_addresses']} addresses failed to log in {r['quiet_failures']} times together, at most {t['stuffing_max_per_address']} each, and one client fingerprint "
                            "is behind them (credential stuffing); limit it by fingerprint and path.", "credential_stuffing",
                            [{"table": "actors", "key": actor["key"]}], now))
    return out


def access_alerts(summary, policy, now):
    """Alerts (findings, no rule) for credential stuffing that has no fingerprint to limit by. Built from fixed words and numbers."""
    t = policy["thresholds"]
    out = []
    for r, actor in stuffing_paths(summary, policy):
        if not actor:
            out.append({"key": f"credential-stuffing|{r['path']}|{now[:13]}", "time": now, "severity": "medium",
                        "title": "Possible credential stuffing on a login path",
                        "desc": f"{r['quiet_addresses']} addresses failed to log in {r['quiet_failures']} times in one window, at most {t['stuffing_max_per_address']} each. No one client fingerprint "
                                "explains them, so no rule is proposed.", "type": "credential_stuffing", "category": "detection",
                        "data": {"addresses": str(r["quiet_addresses"]), "failures": str(r["quiet_failures"])}})
    return out


HEURISTICS = (decoy_hit, loud_address, probing, path_mutation, rotating_actor, login_pressure, feedback_probing, failed_logins, credential_stuffing)


def propose(summary, policy, now, guardduty=()):
    """All level-0 proposals for one summary, deduplicated by id, stable order."""
    return level0_proposals(summary, policy, now, guardduty)


def level0_proposals(summary, policy, now, guardduty=()):
    """The same, under a name of its own (the risk function reads the heuristics through it; a name shared with the propose stage would make the static
    scan of what each function may call read the stage's model and ledger calls into it)."""
    seen, out = set(), []
    for h in HEURISTICS + (lambda s, p, n: guardduty_says_so(s, p, n, guardduty),):
        for p in h(summary, policy, now):
            if p["id"] not in seen:
                seen.add(p["id"])
                out.append(p)
    return out
