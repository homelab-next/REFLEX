#!/usr/bin/env python3
"""Measures how long REFLEX takes to react to a decoy hit, on a real account, from the customer's own side.

It sends ONE request to a decoy path of a site YOU OWN, then polls an ordinary page of the same site from the same machine until the answer
changes to "blocked" (HTTP 403 unless you say otherwise), and prints the seconds from the decoy request. That is what the attacker would see:
it includes every delay (log delivery, the function, WAF's own propagation). Whether the lane that acted was WAF's inline rule, the fast lane
or the slow lane is told by the size of the number (docs/timing.md) and by REFLEX's own ledger.

It refuses to run without BOTH `--url` and `--i-own-this-target`. It never scans, never sends more than one decoy request, and polls at most
`--interval` seconds apart (not faster than 0.5 s) for at most `--timeout` seconds (not more than 3600). Standard library only. The tests never
open a connection: they call `measure` with a fake sender and clock.

    python3 tools/measure_reaction.py --url https://www.example.com/.env --i-own-this-target
    python3 tools/measure_reaction.py --url https://www.example.com/.env --probe-url https://www.example.com/ --timeout 600 --i-own-this-target

Two cautions. The address you measure from becomes blocked (that is the point): put it on the never-block list afterwards, or wait for the
expiry (24 hours by default), or ask the slow lane's review to release it. And the decoy path must be on your confirmed decoy list, with the
fast lane (or the slow lane) switched on, or nothing will happen and the tool will say so."""
import argparse
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

MIN_INTERVAL, MAX_TIMEOUT = 0.5, 3600.0
AGENT = "reflex-measure/0.3 (a person measuring their own site)"


def default_send(url, timeout=10.0):
    """One GET; returns the HTTP status, or 0 if the connection failed or timed out (a dropped connection can also be a block)."""
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:        # noqa: S310 - the URL is the person's own, given on the command line
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError, ValueError):
        return 0


def measure(decoy_url, probe_url, send, clock, sleep, timeout=120.0, interval=1.0, blocked=(403,)):
    """Returns {"outcome": ..., "seconds": float or None, "decoy_status": int, "polls": int}.
    outcome: "already_blocked" (nothing can be measured), "blocked" (seconds = from the decoy request to the first blocked answer),
    "not_blocked" (nothing changed within the timeout)."""
    interval = max(MIN_INTERVAL, float(interval))
    timeout = min(MAX_TIMEOUT, float(timeout))
    if send(probe_url) in blocked:
        return {"outcome": "already_blocked", "seconds": None, "decoy_status": 0, "polls": 1}
    t0 = clock()
    decoy_status = send(decoy_url)
    polls = 0
    while clock() - t0 < timeout:
        sleep(interval)
        polls += 1
        if send(probe_url) in blocked:
            return {"outcome": "blocked", "seconds": round(clock() - t0, 2), "decoy_status": decoy_status, "polls": polls}
    return {"outcome": "not_blocked", "seconds": None, "decoy_status": decoy_status, "polls": polls}


def report(r, interval):
    if r["outcome"] == "already_blocked":
        return "The probe page already answers as blocked: this address is blocked now. Wait for the expiry or release it, then measure again."
    if r["outcome"] == "not_blocked":
        return (f"Not blocked within the timeout ({r['polls']} polls). The decoy answered {r['decoy_status']}. Is the path on your confirmed decoy list, is the lane "
                "switched on (policy fast_lane.mode, and mode enforce), and does your web ACL send the shadow and enforce groups?")
    return (f"Blocked {r['seconds']} seconds after the decoy request (the decoy answered {r['decoy_status']}; resolution about {interval} s). "
            "Compare with docs/timing.md: a few seconds to a minute is a WAF inline rule or the fast lane; tens of minutes is the slow lane.")


def main(argv=None, send=None, clock=time.monotonic, sleep=time.sleep, out=sys.stdout):
    ap = argparse.ArgumentParser(description="Measure how long REFLEX takes to block you after one decoy request, on a site you own.")
    ap.add_argument("--url", help="the full URL of a confirmed decoy path on YOUR site, for example https://www.example.com/.env")
    ap.add_argument("--probe-url", help="an ordinary page of the same site to poll (default: the site's root)")
    ap.add_argument("--i-own-this-target", action="store_true", help="required: you own this site and are allowed to trigger its defences")
    ap.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for the block (at most 3600; default 120)")
    ap.add_argument("--interval", type=float, default=1.0, help="seconds between polls (at least 0.5; default 1)")
    ap.add_argument("--blocked-status", type=int, action="append", help="HTTP status that means blocked (default 403; repeatable)")
    a = ap.parse_args(argv)
    if not a.url or not a.i_own_this_target:
        print("Refusing: this tool needs both --url and --i-own-this-target. It sends one request to a decoy path and then polls a page of the same site; "
              "run it only against a site you own.", file=sys.stderr)
        return 2
    parts = urlsplit(a.url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        print("Refusing: --url must be an http or https address without a user name or password.", file=sys.stderr)
        return 2
    probe = a.probe_url or f"{parts.scheme}://{parts.netloc}/"
    if urlsplit(probe).netloc != parts.netloc:
        print("Refusing: --probe-url must be on the same host as --url.", file=sys.stderr)
        return 2
    r = measure(a.url, probe, send or default_send, clock, sleep, a.timeout, a.interval, tuple(a.blocked_status or (403,)))
    print(report(r, max(MIN_INTERVAL, a.interval)), file=out)
    return {"blocked": 0, "not_blocked": 1, "already_blocked": 3}[r["outcome"]]


if __name__ == "__main__":
    sys.exit(main())
