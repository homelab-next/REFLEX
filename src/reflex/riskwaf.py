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


MAX_UA = 4096                    # the user agent is scanned this far (a name pushed past 500 characters by padding is still found)
MAX_URI = 8192                   # the path, and the query, likewise (was 2000)
MAX_HEADERS = 1000               # headers whose NAMES are read (was 200: a marker header put after 200 others was missed)
MAX_BIG = 1_000_000              # the reader cuts a line here
_RE_IP = re.compile(r'"clientIp"\s*:\s*"([0-9a-fA-F:.]{2,45})"')
_RE_TS = re.compile(r'"timestamp"\s*:\s*(\d{1,16})')
_RE_ACTION = re.compile(r'"action"\s*:\s*"([A-Z]{3,12})"')
_RE_UA = re.compile(r'"name"\s*:\s*"(?i:user-agent)"\s*,\s*"value"\s*:\s*"((?:[^"\\]|\\.){0,%d})' % MAX_UA)
_RE_URI = re.compile(r'"uri"\s*:\s*"((?:[^"\\]|\\.){0,%d})' % MAX_URI)
_RE_ARGS = re.compile(r'"args"\s*:\s*"((?:[^"\\]|\\.){0,%d})' % MAX_URI)
_RE_LABEL = re.compile(r'"name"\s*:\s*"(awswaf:[^"\\]{1,120})"')
_RE_HDRNAME = re.compile(r'"name"\s*:\s*"([A-Za-z0-9_.-]{1,40})"')
_RE_METHOD = re.compile(r'"httpMethod"\s*:\s*"([A-Za-z]{1,10})"')
_RE_HOST = re.compile(r'"name"\s*:\s*"(?i:host)"\s*,\s*"value"\s*:\s*"([^"\\]{0,100})"')


def _unesc(v):
    try:
        return json.loads('"' + v + '"')
    except ValueError:
        return v


def _salvage(line):
    """A line that is over the limit and cannot be parsed whole (cut by the reader, or too many of them already read): the fields that can still be found by pattern, in the
    bounded prefix that holds them. It yields the address, the action, the user agent, the path and query, the managed-rule labels and the header names that occur: enough for the
    token and marker checks. Never raises."""
    m = _RE_IP.search(line)
    ip = parse_ip(m.group(1)) if m else None
    if ip is None:
        return None
    t = _RE_TS.search(line)
    ts = int(t.group(1)) if t else None
    if ts is None:
        return None
    a = _RE_ACTION.search(line)
    ua, uri, args = _RE_UA.search(line), _RE_URI.search(line), _RE_ARGS.search(line)
    labels = [clean_text(x, 120) for x in dict.fromkeys(_RE_LABEL.findall(line))][:30]
    names = {n.lower() for n in _RE_HDRNAME.findall(line[:MAX_BIG])[:MAX_HEADERS]}
    host, meth = _RE_HOST.search(line), _RE_METHOD.search(line)
    return _shape(ts // 1000 if ts > 10 ** 11 else ts, ip, _unesc(uri.group(1)) if uri else "/", _unesc(args.group(1)) if args else "", meth.group(1) if meth else "",
                  host.group(1) if host else "", _unesc(ua.group(1)) if ua else "", "", a.group(1) if a else None, None, None, labels, names, "", True, True)


def _shape(ts, ip, uri, args, method, host, ua, ctype, action, j4, j3, labels, names, auth, oversized, salvaged=False):
    action = action if action in ("ALLOW", "BLOCK", "COUNT", "CAPTCHA", "CHALLENGE") else "OTHER"
    return {"ts": ts, "ip": ip, "uri": uri[:MAX_URI], "args": args[:MAX_URI] if isinstance(args, str) else "", "method": clean_text(method, 10).upper(),
            "host": clean_text(host, 100).lower(), "ua": ua[:MAX_UA], "ctype": clean_text(ctype, 60).lower().split(";")[0], "action": action,
            "ja4": j4 if isinstance(j4, str) and 0 < len(j4) <= 64 else None, "ja3": j3 if isinstance(j3, str) and 0 < len(j3) <= 64 else None, "labels": labels, "headers": names,
            "auth": auth[:300], "browser_headers": any(n.startswith(("sec-fetch-", "sec-ch-ua")) or n in ("accept-language", "referer") for n in names),
            "oversized": oversized, "salvaged": salvaged}


def parse(line, allow_big=True):
    """One WAF line as the fields the burst rules need, or None. A line over MAX_LINE is not thrown away (padding must not hide a name): it is parsed whole while `allow_big`
    (the collector bounds how many), else, or when it cannot be parsed (the reader cut it), the fields are found by pattern (`_salvage`). `oversized` says it was over the limit."""
    if not isinstance(line, str) or not line.strip():
        return None
    big = len(line) > MAX_LINE
    if big and not allow_big:
        return _salvage(line[:MAX_BIG])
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
        for h in (req.get("headers") or [])[:MAX_HEADERS]:
            if not isinstance(h, dict):
                continue
            n = str(h.get("name", "")).lower()[:60]
            if _NAME_RE.match(n):
                names.add(n)
                hdr.setdefault(n, str(h.get("value", ""))[:MAX_UA if n == "user-agent" else 500])
        labels = []
        for lb in (d.get("labels") or [])[:30]:
            if isinstance(lb, dict) and isinstance(lb.get("name"), str):
                labels.append(clean_text(lb["name"], 120))
        return _shape(ts // 1000, ip, uri, args if isinstance(args, str) else "", req.get("httpMethod"), hdr.get("host", ""), hdr.get("user-agent", ""), hdr.get("content-type", ""),
                      d.get("action"), d.get("ja4Fingerprint"), d.get("ja3Fingerprint"), labels, names, hdr.get("authorization", ""), big)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return _salvage(line) if big else None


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
