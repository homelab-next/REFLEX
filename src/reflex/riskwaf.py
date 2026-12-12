"""A WAF log line read for the risk scorer: the fields the burst rules need and the summary does not keep (method, content type, host, label names,
header names, the Authorization header's start). Every value is hostile text: cut, stripped, never interpreted. Never raises; a line it cannot read is None.
It is separate from `waf_summary` on purpose (that file is shared with the lab sensor work) and parses only lines the caller hands it, one by one."""
import json
import re
from urllib.parse import unquote

from .untrusted import clean_text, parse_ip

MAX_LINE = 16384                 # a longer line is read by `waf_summary` only (its oversized record); the burst rules need what fits
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
BROWSER_FAMILY = re.compile(r"(?i)\b(chrome|chromium|firefox|safari|edg|edge|opr|opera|crios|fxios)/")
NOT_BROWSER = re.compile(r"(?i)(bot|spider|crawl|slurp|fetch|monitor|check|scan|curl|wget|python|go-http|java/|okhttp|axios|httpclient|libwww|node)")
PLATFORMS = (("windows", "windows"), ("macintosh", "mac"), ("mac os x", "mac"), ("iphone", "ios"), ("ipad", "ios"), ("android", "android"), ("linux", "linux"), ("x11", "linux"))


def parse(line):
    if not isinstance(line, str) or not line.strip() or len(line) > MAX_LINE:
        return None
    try:
        d = json.loads(line)
        req = d["httpRequest"]
        ip = parse_ip(req["clientIp"])
        ts = d["timestamp"]
        if ip is None or not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            return None
        uri, args = req.get("uri"), req.get("args")
        if not isinstance(uri, str):
            return None
        hdr, names = {}, set()
        for h in (req.get("headers") or [])[:200]:
            if not isinstance(h, dict):
                continue
            n = str(h.get("name", "")).lower()[:60]
            if _NAME_RE.match(n):
                names.add(n)
                hdr.setdefault(n, str(h.get("value", ""))[:500])
        labels = []
        for lb in (d.get("labels") or [])[:30]:
            if isinstance(lb, dict) and isinstance(lb.get("name"), str):
                labels.append(clean_text(lb["name"], 120))
        action = d.get("action") if d.get("action") in ("ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE") else "OTHER"
        j4, j3 = d.get("ja4Fingerprint"), d.get("ja3Fingerprint")
        return {"ts": ts // 1000, "ip": ip, "uri": uri[:2000], "args": args[:2000] if isinstance(args, str) else "", "method": clean_text(req.get("httpMethod"), 10).upper(),
                "host": clean_text(hdr.get("host", ""), 100).lower(), "ua": hdr.get("user-agent", ""), "ctype": clean_text(hdr.get("content-type", ""), 60).lower().split(";")[0],
                "action": action, "ja4": j4 if isinstance(j4, str) and 0 < len(j4) <= 64 else None, "ja3": j3 if isinstance(j3, str) and 0 < len(j3) <= 64 else None, "labels": labels, "headers": names,
                "auth": hdr.get("authorization", "")[:300], "browser_headers": any(n.startswith(("sec-fetch-", "sec-ch-ua")) or n in ("accept-language", "referer") for n in names)}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def arg_names(args, limit=30):
    """The sorted names of a query string's parameters (cut, at most `limit`): the shape the block-then-change rule compares. Values are never kept."""
    out = set()
    for part in (args or "").split("&")[:100]:
        n = part.split("=", 1)[0]
        n = clean_text(unquote(n), 40) if n else ""
        if n:
            out.add(n)
        if len(out) >= limit:
            break
    return tuple(sorted(out))


def path_of(uri):
    """The path with digits and long hex runs replaced by placeholders (a route, not a request)."""
    p = clean_text(uri.split("?", 1)[0], 120)
    p = re.sub(r"[0-9a-fA-F]{16,}", "{h}", p)
    return re.sub(r"\d+", "{n}", p)


def browser_claim(ua):
    return bool(isinstance(ua, str) and ua.startswith("Mozilla/") and BROWSER_FAMILY.search(ua) and not NOT_BROWSER.search(ua))


def platform_of(ua):
    low = (ua or "").lower()
    for needle, name in PLATFORMS:
        if needle in low:
            return name
    return None


def page_like(uri):
    """A path a browser would ask for as a page (no baseline yet, so a fixed reading): the root, or a name with no extension or an html one, not under an API-looking prefix."""
    p = uri.split("?", 1)[0].lower()
    if p.startswith(("/api/", "/v1/", "/v2/", "/graphql", "/static/", "/assets/", "/.well-known/", "/health")):
        return False
    last = p.rsplit("/", 1)[-1]
    return "." not in last or last.endswith((".html", ".htm"))
