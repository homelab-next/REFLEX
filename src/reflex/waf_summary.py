"""SUMMARISE for WAF logs: fixed code turns a window of log lines into a bounded
summary. Every string that came from a log is hostile: addresses are parsed, text is
cut and stripped, and nothing is ever interpreted."""
import json
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from difflib import SequenceMatcher

from .untrusted import clean_text, parse_ip

DEFAULT_CAPS = {"addresses": 50, "paths": 50, "countries": 20, "user_agents": 20,
                "rules": 20, "decoy_hits": 50, "actors": 20,
                "tracked_addresses": 5000, "tracked_paths": 20000, "tracked_actors": 500,
                "actor_sequence": 200, "path_order": 8, "line_bytes": 16384,
                "address_sequence": 60, "actor_addresses": 10, "login_rows": 50, "login_tracked": 2000,
                "tracked_uas": 5000, "tracked_rules": 2000, "tracked_decoy": 5000}


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


HARD_LINE_BYTES = 1_000_000          # past this a line is not parsed as JSON; its address, time and action are read by pattern
_RAW = {"ip": re.compile(r'"clientIp"\s*:\s*"([0-9a-fA-F:.]{2,45})"'), "ts": re.compile(r'"timestamp"\s*:\s*(\d{1,15})\b'),
        "action": re.compile(r'"action"\s*:\s*"([A-Z]{3,9})"'), "uri": re.compile(r'"uri"\s*:\s*"((?:[^"\\]|\\.){0,2000})"')}


def _raw_record(line):
    """An enormous line (a request padded past a megabyte): what an attacker cannot hide is who sent it and when."""
    m = {k: rx.search(line) for k, rx in _RAW.items()}
    ip = parse_ip(m["ip"].group(1)) if m["ip"] else None
    if ip is None or m["ts"] is None:
        return None
    action = m["action"].group(1) if m["action"] and m["action"].group(1) in ("ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE") else "OTHER"
    return {"ts": int(m["ts"].group(1)), "ip": ip, "uri": (m["uri"].group(1) if m["uri"] else "/")[:2000], "args": "", "ua": "",
            "country": "??", "action": action, "rule": "", "rule_ids": [""], "counted_rules": [], "ja4": None, "ja3": None,
            "browserish": False, "oversized": True}


def parse_waf_line(line, max_bytes=16384):
    """One log line to a flat record, or None if unusable. Never raises. A line over `max_bytes` is NOT dropped (a request
    padded past the limit must stay visible): it is parsed, every field is cut as usual, and the record says `oversized`."""
    if not isinstance(line, str) or not line.strip():
        return None
    if len(line) > HARD_LINE_BYTES:
        return _raw_record(line)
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
        ua, browserish = "", False
        for h in (req.get("headers") or [])[:200]:
            if not isinstance(h, dict):
                continue
            name, value = str(h.get("name", "")).lower(), str(h.get("value", ""))[:500]
            if name == "user-agent" and not ua:
                ua = value
            elif name == "referer" and value.strip():
                browserish = True                  # a page sent this request on a person's behalf (internal or not)
            elif name.startswith("sec-fetch-"):
                browserish = True                  # only a browser sets these (a fetch of an image, script, frame, link)
            elif name == "accept" and re.match(r"(?i)\s*(image/|text/css)", value):
                browserish = True                  # what a browser asks for when a page embeds an image or a style sheet
        args = req.get("args") if isinstance(req.get("args"), str) else ""
        action = d.get("action") if d.get("action") in ("ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE") else "OTHER"
        counted = [str(r.get("ruleId", ""))[:80] for r in (d.get("nonTerminatingMatchingRules") or [])
                   if isinstance(r, dict)]
        ids = [str(d.get("terminatingRuleId", ""))[:80]]
        for g in (d.get("ruleGroupList") or [])[:5]:
            if isinstance(g, dict):
                ids.append(str(g.get("ruleGroupId", ""))[:80])
                tr = g.get("terminatingRule")
                if isinstance(tr, dict):
                    ids.append(str(tr.get("ruleId", ""))[:80])
        j4, j3 = d.get("ja4Fingerprint"), d.get("ja3Fingerprint")
        return {"ts": ts, "ip": ip, "uri": uri[:2000], "args": args[:2000], "ua": ua[:500],
                "country": clean_text(req.get("country"), 2) or "??", "action": action,
                "rule": str(d.get("terminatingRuleId", ""))[:80], "rule_ids": ids, "counted_rules": counted,
                "ja4": j4 if isinstance(j4, str) and 0 < len(j4) <= 64 else None,
                "ja3": j3 if isinstance(j3, str) and 0 < len(j3) <= 64 else None,
                "browserish": browserish, "oversized": len(line) > max_bytes}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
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


def _path_overlap(by_ip):
    """How alike the path sets of the actor's addresses are: the mean Jaccard of each
    address's set with the set of paths that at least half of the addresses asked for."""
    sets = [p for p in by_ip.values() if p]
    if len(sets) < 2:
        return 0.0
    count = Counter(p for s in sets for p in s)
    common = {p for p, n in count.items() if n * 2 >= len(sets)}
    if not common:
        return 0.0
    return round(statistics.fmean(len(s & common) / len(s | common) for s in sets), 3)


def _gap_stats(seq):
    """Gaps between consecutive requests (ms): median, minimum and the coefficient of
    variation. A word-list scanner is regular (low variation); a feedback-driven one is not."""
    gaps = [b[0] - a[0] for a, b in zip(seq, seq[1:])]
    if not gaps:
        return {"median_gap_ms": None, "min_gap_ms": None, "gap_cv": 0.0}
    mean = statistics.fmean(gaps)
    cv = round(statistics.pstdev(gaps) / mean, 3) if mean > 0 else 0.0
    return {"median_gap_ms": int(statistics.median(gaps)), "min_gap_ms": min(gaps), "gap_cv": cv}


def common_dir(paths, share=0.8):
    """The leading whole path segments that at least `share` of the paths agree on, or ''.
    A stray decoy request in a long run does not hide the prefix the run shares. Fixed code on
    cleaned strings; the result is data and VALIDATE checks it again."""
    segs = [p.split("?", 1)[0].split("/")[1:] for p in paths if isinstance(p, str) and p.startswith("/")]
    common, depth = [], 0
    while segs:
        top, n = Counter(x[depth] for x in segs if len(x) > depth and x[depth]).most_common(1)[0] if any(
            len(x) > depth and x[depth] for x in segs) else (None, 0)
        if top is None or n < share * len(segs):
            break
        common.append(top)
        segs = [x for x in segs if len(x) > depth and x[depth] == top]
        depth += 1
    out = "/" + "/".join(common) if common else ""
    return clean_text(out, 120) if len(out) > 1 else ""


def _max_in_window(times, span_ms=300000):
    """The most requests in any span_ms window (times sorted)."""
    best = lo = 0
    for hi, t in enumerate(times):
        while t - times[lo] >= span_ms:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


def summarise_waf(lines, decoy_paths=(), caps=None, login_paths=()):
    caps = dict(DEFAULT_CAPS, **(caps or {}))
    decoys = set(decoy_paths)
    logins = set(login_paths)
    login_times = defaultdict(list)
    total = invalid = oversized = 0
    addr = {}
    path_clients = defaultdict(set)
    path_count = Counter()
    countries, uas, rules = Counter(), Counter(), Counter()
    decoy_hits, decoy_browser = Counter(), Counter()
    actors = {}
    actions = Counter()
    first_ts = last_ts = None
    overflow = Counter()
    for r in parse_waf_lines(lines, caps["line_bytes"]):
        if r is None:
            invalid += 1
            continue
        total += 1
        oversized += bool(r.get("oversized"))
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
                                     "actions": Counter(), "first": r["ts"], "last": r["ts"], "seq": []}
        if a is not None:
            a["requests"] += 1
            a["first"], a["last"] = min(a["first"], r["ts"]), max(a["last"], r["ts"])
            a["countries"][r["country"]] += 1
            a["actions"][r["action"]] += 1
            if len(a["paths"]) < 500:
                a["paths"].add(path)
            if len(a["seq"]) < caps["address_sequence"]:
                a["seq"].append((r["ts"], (path + "?" + r["args"])[:200]))
        if path in path_count or len(path_count) < caps["tracked_paths"]:
            path_count[path] += 1
            if len(path_clients[path]) < 2 or r["ip"] in path_clients[path]:
                path_clients[path].add(r["ip"])
        else:
            overflow["paths"] += 1
        countries[r["country"]] += 1
        if r["ua"]:                                  # every table that a flood could fill with distinct values is bounded (memory is the limit)
            k = r["ua"][:80]
            if k in uas or len(uas) < caps["tracked_uas"]:
                uas[k] += 1
            else:
                overflow["user_agents"] += 1
        if r["action"] in ("BLOCK", "COUNT") or r["counted_rules"]:
            for k in [(r["rule"] if r["action"] != "ALLOW" else "", r["action"])] + [(cr, "COUNT") for cr in r["counted_rules"]]:
                if k in rules or len(rules) < caps["tracked_rules"]:
                    rules[k] += 1
                else:
                    overflow["rules"] += 1
        if path in decoys:
            k = (r["ip"], path)
            if k in decoy_hits or len(decoy_hits) < caps["tracked_decoy"]:
                decoy_hits[k] += 1
                decoy_browser[k] += bool(r.get("browserish"))
            else:
                overflow["decoy_hits"] += 1
        if path in logins and (len(login_times[(r["ip"], path)]) < 2000 and (len(login_times) <= caps["login_tracked"])):
            login_times[(r["ip"], path)].append(r["ts"])
        key = r["ja4"] or r["ja3"]
        if key:
            ac = actors.get(key)
            if ac is None and len(actors) < caps["tracked_actors"]:
                ac = actors[key] = {"type": "ja4" if r["ja4"] else "ja3", "ips": Counter(), "uas": set(),
                                    "requests": 0, "seq": [], "by_ip": {}}
            if ac is not None:
                ac["requests"] += 1
                if len(ac["ips"]) < 1000 or r["ip"] in ac["ips"]:
                    ac["ips"][r["ip"]] += 1
                    if len(ac["by_ip"].setdefault(r["ip"], set())) < 20:
                        ac["by_ip"][r["ip"]].add(path)
                if len(ac["uas"]) < 1000:
                    ac["uas"].add(r["ua"][:80])
                if len(ac["seq"]) < caps["actor_sequence"]:
                    ac["seq"].append((r["ts"], (path + "?" + r["args"])[:200]))
            else:
                overflow["actors"] += 1

    addr_rows = []
    for ip, a in sorted(addr.items(), key=lambda kv: (-kv[1]["requests"], kv[0]))[:caps["addresses"]]:
        seq = sorted(a["seq"])
        addr_rows.append({
            **_gap_stats(seq), "mutation_score": _mutation(seq), "distinct_requests": len({q for _, q in seq}),
            "top_prefix": common_dir(a["paths"]) if len(a["paths"]) > 1 else "",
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
            "mutation_score": _mutation(seq), **_gap_stats(seq),
            "distinct_requests": len({q for _, q in seq}),
            "top_prefix": common_dir([p for _, p in seq]),
            "address_list": [ip for ip, _ in sorted(ac["ips"].items(), key=lambda kv: (-kv[1], kv[0]))[:caps["actor_addresses"]]],
            "path_overlap": _path_overlap(ac["by_ip"])})
    rule_rows = [{"rule": clean_text(r, 80), "action": act, "requests": n}
                 for (r, act), n in sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))
                 if r][:caps["rules"]]
    return {
        "kind": "waf_summary", "version": 1,
        "window": {"start": iso(first_ts) if first_ts is not None else None,
                   "end": iso(last_ts) if last_ts is not None else None},
        "totals": {"requests": total, "invalid_lines": invalid, "oversized_lines": oversized, "distinct_addresses": len(addr),
                   "actions": dict(sorted(actions.items()))},
        "addresses": addr_rows, "paths": path_rows,
        "countries": [{"country": c, "requests": n} for c, n in countries.most_common(caps["countries"])],
        "user_agents": [{"ua": clean_text(u, 80), "requests": n} for u, n in uas.most_common(caps["user_agents"])],
        "rule_matches": rule_rows,
        "decoy_hits": [{"ip": ip, "path": p, "requests": n, "browser_like": decoy_browser[(ip, p)]}
                       for (ip, p), n in sorted(decoy_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:caps["decoy_hits"]]],
        "actors": actor_rows,
        "login": [{"ip": ip, "path": clean_text(p, 120), "requests": len(ts), "max_5min": _max_in_window(sorted(ts))}
                  for (ip, p), ts in sorted(login_times.items(), key=lambda kv: (-_max_in_window(sorted(kv[1])), kv[0]))[:caps["login_rows"]]],
        "overflow": dict(overflow),
        "note": "All strings in this summary came from logs and are untrusted data.",
    }
