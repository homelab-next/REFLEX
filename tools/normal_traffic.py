#!/usr/bin/env python3
"""Browses ONE web site you own, like an ordinary visitor, slowly, so that REFLEX's shadow rules have a
known-good baseline to be judged against. Standard library only.

    python3 tools/normal_traffic.py --url https://test-alb.example.com --i-own-this-target

What it does: one GET at a time to a fixed list of ordinary pages, a pause between requests that is never
shorter than --interval (default 5 seconds, the floor is 1), a browser-like User-Agent, the previous page as
Referer. It sends no body, follows no redirect, reads at most 64 KiB of any answer, and stops after
--max-requests (default 500), after --minutes (default 60), after 10 failures in a row, or the moment the
stop file exists (default ./normal_traffic.stop; create it with `touch` from another terminal).

What it will not do: run without an explicit --url and the --i-own-this-target flag; send to any address
but the one URL's host; send anything but GET. It is a polite visitor, not a load tool. Point it only at a
site you own, and only the test site: AWS has rules about stress testing (check them before going faster)."""
import argparse
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PATHS = ("/", "/index.html", "/about", "/contact", "/products", "/pricing", "/blog", "/faq", "/help",
         "/search?q=shoes", "/search?q=gift", "/news", "/careers", "/terms", "/privacy", "/sitemap.xml", "/robots.txt")
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
MIN_INTERVAL = 1.0
DEFAULT_INTERVAL = 5.0
MAX_BODY = 64 * 1024
MAX_FAILURES_IN_A_ROW = 10
TICK = 0.5                   # how often a sleep looks at the stop file


class Refused(SystemExit):
    pass


def check_url(url):
    """The one thing it may talk to: http or https, a host, no credentials, no query, and a bare path."""
    u = urllib.parse.urlsplit(url or "")
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise Refused("refused: --url must look like https://host or http://host:port (no path, query or credentials)")
    return f"{u.scheme}://{u.netloc}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def default_fetch(url, referer):
    """One GET. Returns the status code, or raises OSError on a network failure. Reads little, follows nothing."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8",
                                               "Accept-Language": "en", **({"Referer": referer} if referer else {})}, method="GET")
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=10) as r:
            r.read(MAX_BODY)
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except urllib.error.URLError as e:
        raise OSError(type(e.reason).__name__) from e


def run(base, interval=DEFAULT_INTERVAL, max_requests=500, minutes=60.0, stop_file="normal_traffic.stop", seed=None,
        fetch=default_fetch, sleep=time.sleep, clock=time.monotonic, out=print):
    """Returns the number of requests sent and why it stopped."""
    if interval < MIN_INTERVAL:
        raise Refused(f"refused: --interval below {MIN_INTERVAL} second(s) is not a visitor")
    rng = random.Random(seed)
    stop = Path(stop_file)
    if stop.exists():
        out(f"the stop file {stop} exists; remove it to start")
        return 0, "stop file present at start"
    t_end = clock() + minutes * 60
    sent = failures = 0
    last = ""
    while True:
        if stop.exists():
            return sent, "stop file"
        if sent >= max_requests:
            return sent, "request limit"
        if clock() >= t_end:
            return sent, "time limit"
        path = rng.choice(PATHS)
        try:
            status = fetch(base + path, (base + last) if last else "")
            failures = 0
            out(f"{sent + 1:4d} GET {path} -> {status}")
        except OSError as e:
            failures += 1
            out(f"{sent + 1:4d} GET {path} -> failed ({e})")
            if failures >= MAX_FAILURES_IN_A_ROW:
                return sent + 1, "too many failures in a row"
        sent += 1
        last = path
        wait = interval + rng.uniform(0, interval * 0.5)        # never faster than the interval
        while wait > 0:
            if stop.exists():
                return sent, "stop file"
            step = min(TICK, wait)
            sleep(step)
            wait -= step


def main(argv=None, **kw):
    ap = argparse.ArgumentParser(description="Browse a site you own like an ordinary visitor, slowly.")
    ap.add_argument("--url", help="the site, like https://host (required)")
    ap.add_argument("--i-own-this-target", action="store_true", help="you confirm you own this site and may send traffic to it (required)")
    ap.add_argument("--interval", type=float, default=DEFAULT_INTERVAL, help=f"seconds between requests, at least {MIN_INTERVAL} (default {DEFAULT_INTERVAL})")
    ap.add_argument("--max-requests", type=int, default=500)
    ap.add_argument("--minutes", type=float, default=60.0)
    ap.add_argument("--stop-file", default="normal_traffic.stop")
    ap.add_argument("--seed", type=int, default=None, help="fix the order of pages (for a repeatable baseline)")
    a = ap.parse_args(argv)
    if not a.url:
        raise Refused("refused: --url is required")
    if not a.i_own_this_target:
        raise Refused("refused: pass --i-own-this-target to confirm you own the site")
    if a.max_requests < 1 or a.minutes <= 0:
        raise Refused("refused: --max-requests and --minutes must be positive")
    base = check_url(a.url)
    sent, why = run(base, a.interval, a.max_requests, a.minutes, a.stop_file, a.seed, **kw)
    print(f"done: {sent} request(s); stopped by {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
