"""The join with ALB or CloudFront access logs (design section 3: WAF logs do not hold the answer the application gave; these do).

Two things become possible that WAF logs alone cannot give:
  * answer-driven probing: a request that is a small edit of the one before it, straight after an answer that said "no" (403, 404, 500...),
    quickly. That is the tell of a client that reads each answer and changes the next request to suit it (design section 4, trait 1);
  * failed-login counting on the customer's login paths, per address and per path, which shows credential stuffing (many addresses, one login
    path, a few failures each) that no per-address rate shows.
The result is a bounded `access` table added to the WAF summary (that is the join), made by fixed code from lines that are all hostile data:
addresses are parsed, status codes range-checked, paths cut and stripped, nothing interpreted. No model reads it.

ALB lines are space-separated with quoted fields, under AWSLogs/<account>/elasticloadbalancing/ in the log bucket; CloudFront standard logs are
tab-separated with a `#Fields:` header, under the `cloudfront/` prefix of the log bucket."""
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlsplit

from .untrusted import LINE_ERRORS, clean_text, is_digits, parse_ip

ALB_MARKER = "/elasticloadbalancing/"
CLOUDFRONT_PREFIX = "cloudfront/"
CAPS = {"addresses": 50, "tracked_addresses": 5000, "sequence": 200, "login_rows": 50, "login_addresses": 10, "tracked_login": 5000}
_TOKEN = re.compile(r'"[^"]*"|\S+')
ALB_TYPES = {"http", "https", "h2", "grpcs", "ws", "wss"}


def classify(key):
    """'alb', 'cloudfront' or None, from the object's name alone."""
    if ALB_MARKER in key and key.startswith("AWSLogs/"):
        return "alb"
    if key.startswith(CLOUDFRONT_PREFIX):
        return "cloudfront"
    return None


def _status(v):
    if is_digits(v, 3):
        n = int(v)
        if 100 <= n <= 599:
            return n
    return None


def _ts_iso(s):
    if not isinstance(s, str) or len(s) > 40:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp() * 1000)
        except ValueError:
            continue
    return None


def parse_alb(line):
    """One ALB access-log line to {ts_ms, ip, method, path, status} or None. Never raises: a hostile line is a counted bad line."""
    try:
        return _parse_alb(line)
    except LINE_ERRORS:
        return None


def _parse_alb(line):
    if not isinstance(line, str) or len(line) > 20000:
        return None
    t = _TOKEN.findall(line)
    if len(t) < 14 or t[0] not in ALB_TYPES:
        return None
    ip = parse_ip(t[3].rsplit(":", 1)[0].strip("[]")) if ":" in t[3] else None
    status, ts = _status(t[8]), _ts_iso(t[1])
    req = t[12].strip('"').split(" ")
    if ip is None or status is None or ts is None or len(req) < 2:
        return None
    u = urlsplit(req[1])
    path, query = u.path or "/", u.query
    return {"ts": ts, "ip": ip, "method": clean_text(req[0], 10), "path": clean_text(path, 200), "query": clean_text(query, 200), "status": status}


def parse_cloudfront(lines):
    """Yield a record (or None) per data line of a CloudFront standard log; the `#Fields:` line names the columns."""
    header = None
    for ln in lines:
        if not isinstance(ln, str):
            yield None
            continue
        if ln.startswith("#"):
            if ln.startswith("#Fields:"):
                toks = ln[len("#Fields:"):].split()
                header = toks if {"date", "time", "c-ip", "cs-method", "cs-uri-stem", "sc-status"} <= set(toks) and len(toks) < 80 else None
            continue
        if not ln.strip():
            continue
        v = ln.split("\t")
        if header is None or len(v) != len(header) or len(ln) > 20000:
            yield None
            continue
        try:
            rec = _cloudfront_record(header, v)
        except LINE_ERRORS:
            rec = None
        yield rec


def _cloudfront_record(header, v):
    d = dict(zip(header, v))
    ip, status = parse_ip(d["c-ip"]), _status(d["sc-status"])
    try:
        ts = int(datetime.strptime(d["date"] + " " + d["time"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() * 1000)
    except ValueError:
        ts = None
    if ip is None or status is None or ts is None or not d["cs-uri-stem"].startswith("/"):
        return None
    q = d.get("cs-uri-query", "-")
    return {"ts": ts, "ip": ip, "method": clean_text(d["cs-method"], 10), "path": clean_text(d["cs-uri-stem"], 200),
            "query": "" if q == "-" else clean_text(q, 200), "status": status}


def records(kind, lines):
    if kind == "alb":
        for ln in lines:
            yield parse_alb(ln)
    else:
        yield from parse_cloudfront(iter(lines))


def answer_driven(seq, error_statuses, similarity, max_gap_ms):
    """seq: [(ts_ms, "path?query", status)] in time order. Returns (errors, followups): how many answers said no, and after how many of them the
    very next request was a different one that is a small edit of the failed one (a similar path, within the gap)."""
    errors = follow = 0
    for (t1, p1, s1), (t2, p2, _) in zip(seq, seq[1:]):
        if s1 in error_statuses:
            errors += 1
            if p1 != p2 and t2 - t1 <= max_gap_ms and SequenceMatcher(None, p1, p2).ratio() >= similarity:
                follow += 1
    if seq and seq[-1][2] in error_statuses:
        errors += 1
    return errors, follow


def _iso_ms(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def summarise_access(recs, policy, login_paths=()):
    """recs: records (or None). Returns the bounded `access` table that is added to the WAF summary."""
    a = policy["access"]
    th = policy["thresholds"]
    errs = set(a["error_statuses"])
    failed = set(a["failed_statuses"])
    logins = set(login_paths)
    addr = {}
    login = defaultdict(Counter)          # login path -> {ip: failed logins}
    login_total = Counter()
    total = invalid = overflow = 0
    for r in recs:
        if r is None:
            invalid += 1
            continue
        total += 1
        e = addr.get(r["ip"])
        if e is None:
            if len(addr) >= CAPS["tracked_addresses"]:
                overflow += 1
                continue
            e = addr[r["ip"]] = {"requests": 0, "status": Counter(), "seq": [], "first": r["ts"], "last": r["ts"]}
        e["first"], e["last"] = min(e["first"], r["ts"]), max(e["last"], r["ts"])
        e["requests"] += 1
        e["status"][r["status"] // 100] += 1
        if len(e["seq"]) < CAPS["sequence"]:
            e["seq"].append((r["ts"], r["path"] + ("?" + r["query"] if r["query"] else ""), r["status"]))
        if r["path"] in logins:
            login_total[r["path"]] += 1
            if r["status"] in failed and (r["ip"] in login[r["path"]] or len(login[r["path"]]) < CAPS["tracked_login"]):
                login[r["path"]][r["ip"]] += 1
    rows = []
    for ip, e in addr.items():
        seq = sorted(e["seq"])
        errors, follow = answer_driven(seq, errs, th["feedback_similarity"], int(th["feedback_max_gap_s"] * 1000))
        failed_logins = sum(c.get(ip, 0) for c in login.values())
        rows.append({"ip": ip, "requests": e["requests"], "errors": errors, "followups": follow,
                     "followup_share": round(follow / errors, 3) if errors else 0.0,
                     "status": {f"{k}xx": n for k, n in sorted(e["status"].items())}, "failed_logins": failed_logins,
                     "first": _iso_ms(e["first"]), "last": _iso_ms(e["last"])})
    rows.sort(key=lambda x: (-x["followups"], -x["failed_logins"], -x["requests"], x["ip"]))
    login_rows = []
    for path in sorted(login):
        c = login[path]
        quiet = {ip: n for ip, n in c.items() if n <= th["stuffing_max_per_address"]}      # the addresses that stay below any per-address mark
        top = [ip for ip, _ in sorted(quiet.items(), key=lambda kv: (-kv[1], kv[0]))[:CAPS["login_addresses"]]]
        login_rows.append({"path": clean_text(path, 120), "requests": login_total[path], "failed": sum(c.values()), "addresses": len(c),
                           "max_per_address": max(c.values(), default=0), "quiet_addresses": len(quiet), "quiet_failures": sum(quiet.values()),
                           "address_list": top})
    return {"kind": "access_summary", "version": 1, "totals": {"requests": total, "invalid_lines": invalid},
            "addresses": rows[:CAPS["addresses"]], "login": login_rows[:CAPS["login_rows"]], "overflow": overflow,
            "note": "All values came from access logs; addresses were parsed, status codes range-checked, paths cut and stripped."}
