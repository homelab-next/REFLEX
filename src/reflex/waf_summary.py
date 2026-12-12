"""SUMMARISE for WAF logs: fixed code turns a window of log lines into a bounded
summary. Every string that came from a log is hostile: addresses are parsed, text is
cut and stripped, and nothing is ever interpreted."""
import json
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from difflib import SequenceMatcher

from .untrusted import clean_text, parse_ip

DEFAULT_CAPS = {"addresses": 50, "paths": 50, "countries": 20, "user_agents": 20,
                "rules": 20, "decoy_hits": 50, "actors": 20,
                "tracked_addresses": 5000, "tracked_paths": 20000, "tracked_actors": 500,
                "actor_sequence": 200, "path_order": 8, "line_bytes": 16384}


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_waf_line(line, max_bytes=16384):
    """One log line to a flat record, or None if unusable. Never raises."""
    if not isinstance(line, str) or not line.strip() or len(line) > max_bytes:
        return None
    try:
        d = json.loads(line)
        req = d["httpRequest"]
        ip = parse_ip(req["clientIp"])
        ts = d["timestamp"]
        if ip is None or not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            return None
        uri = req.get("uri")
        if not isinstance(uri, str):
            return None
        ua = ""
        for h in req.get("headers") or []:
            if isinstance(h, dict) and str(h.get("name", "")).lower() == "user-agent":
                ua = str(h.get("value", ""))
                break
        args = req.get("args") if isinstance(req.get("args"), str) else ""
        action = d.get("action") if d.get("action") in ("ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE") else "OTHER"
        counted = [str(r.get("ruleId", ""))[:80] for r in (d.get("nonTerminatingMatchingRules") or [])
                   if isinstance(r, dict)]
        j4, j3 = d.get("ja4Fingerprint"), d.get("ja3Fingerprint")
        return {"ts": ts, "ip": ip, "uri": uri[:2000], "args": args[:2000], "ua": ua[:500],
                "country": clean_text(req.get("country"), 2) or "??", "action": action,
                "rule": str(d.get("terminatingRuleId", ""))[:80], "counted_rules": counted,
                "ja4": j4 if isinstance(j4, str) and 0 < len(j4) <= 64 else None,
                "ja3": j3 if isinstance(j3, str) and 0 < len(j3) <= 64 else None}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def parse_waf_lines(lines, max_bytes=16384):
    for ln in lines:
        r = parse_waf_line(ln, max_bytes)
        yield r


def _mutation(seq):
    """Share of consecutive request pairs that differ but are small edits of each other."""
    pairs = mutated = 0
    for (_, a), (_, b) in zip(seq, seq[1:]):
        pairs += 1
        if a != b and SequenceMatcher(None, a, b, autojunk=False).ratio() >= 0.6:
            mutated += 1
    return round(mutated / pairs, 3) if pairs else 0.0


def summarise_waf(lines, decoy_paths=(), caps=None):
    caps = dict(DEFAULT_CAPS, **(caps or {}))
    decoys = set(decoy_paths)
    total = invalid = 0
    addr = {}
    path_clients = defaultdict(set)
    path_count = Counter()
    countries, uas, rules = Counter(), Counter(), Counter()
    decoy_hits = Counter()
    actors = {}
    actions = Counter()
    first_ts = last_ts = None
    overflow = Counter()
    for r in parse_waf_lines(lines, caps["line_bytes"]):
        if r is None:
            invalid += 1
            continue
        total += 1
        first_ts = r["ts"] if first_ts is None else min(first_ts, r["ts"])
        last_ts = r["ts"] if last_ts is None else max(last_ts, r["ts"])
        actions[r["action"]] += 1
        path = r["uri"]
        a = addr.get(r["ip"])
        if a is None:
            if len(addr) >= caps["tracked_addresses"]:
                overflow["addresses"] += 1
                a = None
            else:
                a = addr[r["ip"]] = {"requests": 0, "paths": set(), "countries": Counter(),
                                     "actions": Counter(), "first": r["ts"], "last": r["ts"]}
        if a is not None:
            a["requests"] += 1
            a["first"], a["last"] = min(a["first"], r["ts"]), max(a["last"], r["ts"])
            a["countries"][r["country"]] += 1
            a["actions"][r["action"]] += 1
            if len(a["paths"]) < 500:
                a["paths"].add(path)
        if path in path_count or len(path_count) < caps["tracked_paths"]:
            path_count[path] += 1
            if len(path_clients[path]) < 2 or r["ip"] in path_clients[path]:
                path_clients[path].add(r["ip"])
        else:
            overflow["paths"] += 1
        countries[r["country"]] += 1
        if r["ua"]:
            uas[r["ua"][:80]] += 1
        if r["action"] in ("BLOCK", "COUNT") or r["counted_rules"]:
            rules[(r["rule"] if r["action"] != "ALLOW" else "", r["action"])] += 1
            for cr in r["counted_rules"]:
                rules[(cr, "COUNT")] += 1
        if path in decoys:
            decoy_hits[(r["ip"], path)] += 1
        key = r["ja4"] or r["ja3"]
        if key:
            ac = actors.get(key)
            if ac is None and len(actors) < caps["tracked_actors"]:
                ac = actors[key] = {"type": "ja4" if r["ja4"] else "ja3", "ips": set(), "uas": set(),
                                    "requests": 0, "seq": []}
            if ac is not None:
                ac["requests"] += 1
                if len(ac["ips"]) < 1000:
                    ac["ips"].add(r["ip"])
                if len(ac["uas"]) < 1000:
                    ac["uas"].add(r["ua"][:80])
                if len(ac["seq"]) < caps["actor_sequence"]:
                    ac["seq"].append((r["ts"], (path + "?" + r["args"])[:200]))
            else:
                overflow["actors"] += 1

    addr_rows = []
    for ip, a in sorted(addr.items(), key=lambda kv: (-kv[1]["requests"], kv[0]))[:caps["addresses"]]:
        addr_rows.append({
            "ip": ip, "requests": a["requests"], "distinct_paths": len(a["paths"]),
            "unique_paths": sum(1 for p in a["paths"] if path_clients.get(p) == {ip}),
            "countries": [c for c, _ in a["countries"].most_common(3)],
            "actions": dict(sorted(a["actions"].items())),
            "first": iso(a["first"]), "last": iso(a["last"])})
    path_rows = [{"path": clean_text(p, 120), "requests": n, "clients": len(path_clients[p])}
                 for p, n in sorted(path_count.items(), key=lambda kv: (-kv[1], kv[0]))[:caps["paths"]]]
    actor_rows = []
    for key, ac in sorted(actors.items(), key=lambda kv: (-kv[1]["requests"], kv[0]))[:caps["actors"]]:
        seq = sorted(ac["seq"])
        gaps = [b[0] - a[0] for a, b in zip(seq, seq[1:])]
        order = []
        for _, p in seq:
            base = p.split("?", 1)[0]
            if base not in order:
                order.append(base)
            if len(order) >= caps["path_order"]:
                break
        actor_rows.append({
            "key": clean_text(key, 64), "key_type": ac["type"], "addresses": len(ac["ips"]),
            "user_agents": len(ac["uas"]), "requests": ac["requests"],
            "path_order": [clean_text(p, 120) for p in order],
            "mutation_score": _mutation(seq),
            "median_gap_ms": int(statistics.median(gaps)) if gaps else None,
            "min_gap_ms": min(gaps) if gaps else None})
    rule_rows = [{"rule": clean_text(r, 80), "action": act, "requests": n}
                 for (r, act), n in sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))
                 if r][:caps["rules"]]
    return {
        "kind": "waf_summary", "version": 1,
        "window": {"start": iso(first_ts) if first_ts is not None else None,
                   "end": iso(last_ts) if last_ts is not None else None},
        "totals": {"requests": total, "invalid_lines": invalid, "distinct_addresses": len(addr),
                   "actions": dict(sorted(actions.items()))},
        "addresses": addr_rows, "paths": path_rows,
        "countries": [{"country": c, "requests": n} for c, n in countries.most_common(caps["countries"])],
        "user_agents": [{"ua": clean_text(u, 80), "requests": n} for u, n in uas.most_common(caps["user_agents"])],
        "rule_matches": rule_rows,
        "decoy_hits": [{"ip": ip, "path": p, "requests": n}
                       for (ip, p), n in sorted(decoy_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:caps["decoy_hits"]]],
        "actors": actor_rows,
        "overflow": dict(overflow),
        "note": "All strings in this summary came from logs and are untrusted data.",
    }
