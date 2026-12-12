"""Load and hostile-input run (outside the test suite; the suite has a tiny version). Builds 100,000 or more log lines, with garbage, huge,
deeply nested and duplicate lines mixed into normal and attacker traffic, puts them in moto S3 as gzip objects, runs the REAL summarise stage,
and the fast-lane function on hostile payloads, then reports throughput, peak memory and whether the budgets and caps held.

    python -m lab.load --lines 120000 --report /path/report.json

Peak memory is this process's own high-water mark (it includes moto, which holds the objects in memory too), so it is an upper bound for REFLEX."""
import argparse
import base64
import gzip
import json
import random
import resource
import time
import zlib

from .env import lab_account, put_policy, sync_never_block, fake_credentials
from .simclock import START, iso


PUBLIC_FIRST_OCTET = 45          # synthetic: the load run needs more distinct public addresses than the documentation ranges hold


def waf_line(ts_ms, ip, uri, ua="Mozilla/5.0 Firefox/130.0", args="", action="ALLOW", extra_headers=()):
    return json.dumps({"timestamp": ts_ms, "formatVersion": 1, "action": action, "terminatingRuleId": "Default_Action", "labels": [],
                       "httpRequest": {"clientIp": ip, "country": "ZZ", "uri": uri, "args": args, "httpMethod": "GET", "requestId": f"r-{ts_ms}-{ip}",
                                       "headers": [{"name": "User-Agent", "value": ua}, *extra_headers]}}, separators=(",", ":"))


def make_lines(n, ts0, seed=7, heavy=True):
    """n lines: ~55% normal, ~20% one scanner's word list, ~10% many distinct addresses (cap test), ~6% duplicates of one line, ~4% garbage, ~3% nested, a few huge."""
    r = random.Random(seed)
    out = []
    dup = waf_line(ts0, "203.0.113.200", "/dup")
    for i in range(n):
        ts = ts0 + (i * 600_000 // n)
        k = r.random()
        if k < 0.55:
            out.append(waf_line(ts, f"203.0.113.{r.randint(1, 60)}", r.choice(["/", "/about", "/products", "/search", "/blog"]), args=f"q={i % 97}"))
        elif k < 0.75:
            out.append(waf_line(ts, "198.51.100.9", f"/probe/{i}", ua="python-requests/2.31.0"))
        elif k < 0.85:
            out.append(waf_line(ts, f"{PUBLIC_FIRST_OCTET}.{(i >> 8) & 255}.{i & 255}.{r.randint(1, 250)}", f"/p/{i}"))     # many distinct public-looking addresses and paths
        elif k < 0.91:
            out.append(dup)
        elif k < 0.95:
            out.append(r.choice(["", "{", "not json at all", "\x00\x01\x02", '{"timestamp": "x"}', '{"httpRequest": 5}', "[" * 50, json.dumps({"a": [1, 2]}), "\ud800 bad".encode("utf-8", "replace").decode()]))
        elif k < (0.98 if heavy else 0.97):
            d = r.choice([5000, 100000] if heavy else [2000])
            out.append('{"timestamp":%d,"httpRequest":{"clientIp":"198.51.100.5","uri":"/n","x":%s%s}}' % (ts, "[" * d, "]" * d))
        elif heavy or k > 0.995:
            out.append(waf_line(ts, "198.51.100.6", "/huge", ua="A" * r.choice([20_000, 200_000] if heavy else [20_000])))
        else:
            out.append(waf_line(ts, f"203.0.113.{r.randint(1, 60)}", "/"))
    for j in range(3):
        out.append(waf_line(ts0, "198.51.100.7", "/enormous", ua="B" * 1_500_000))              # past the hard line limit
    return out


def put(s3, bucket, key, lines, mtimes, when):
    s3.put_object(Bucket=bucket, Key=key, Body=gzip.compress(("\n".join(lines) + "\n").encode("utf-8", "replace")))
    mtimes[key] = when


def run(n_lines, small_budget=False, heavy=True):
    import boto3
    from reflex import fastlane, logread, stages
    from reflex.aws_io import Aws
    fake_credentials()
    mtimes = {}
    res = {"lines_requested": n_lines, "profile": "heavy (about 2% of lines are 20 kB to 200 kB, 3% deeply nested)" if heavy else "moderate (0.5% of lines 20 kB, 2% nested 2000 deep)"}
    t_base = START.timestamp() + 600
    with lab_account(mtimes) as (aws, cfg):
        policy = {"version": 1, "mode": "observe", "model": "off", "decoy_paths": {"confirmed": ["/.env"]}, "fast_lane": {"mode": "observe"}}
        put_policy(cfg, policy)
        s3 = boto3.client("s3")
        lines = make_lines(n_lines, int(t_base * 1000), heavy=heavy)
        res["lines_written"] = len(lines)
        chunk = 25_000
        t0 = time.perf_counter()
        for i in range(0, len(lines), chunk):
            put(s3, cfg.log_bucket, f"AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/{i // chunk:02d}/load{i}.log.gz", lines[i:i + chunk], mtimes, t_base + 300)
        flow = ["version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status instance-id flow-direction tcp-flags pkt-srcaddr pkt-dstaddr"]
        flow += [f"2 111122223333 eni-0aaa1111bbbb2222c 10.0.1.10 {PUBLIC_FIRST_OCTET}.{(i >> 8) & 255}.{i & 255}.9 49152 {1024 + i % 5000} 6 1 60 {int(t_base)} {int(t_base) + 60} ACCEPT OK i-0123456789abcdef0 egress 2 10.0.1.10 {PUBLIC_FIRST_OCTET}.0.0.1"
                 for i in range(20_000)] + ["garbage line", "", "2 x"] * 200
        put(s3, cfg.log_bucket, "AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/load_flow.log.gz", flow, mtimes, t_base + 300)
        res["flow_lines"] = len(flow)
        res["build_s"] = round(time.perf_counter() - t0, 2)
        if small_budget:
            logread.DEFAULT_BYTES = 8 * 1024 * 1024
        now = iso(t_base + 900)
        w = time.perf_counter()
        out = stages.summarise(aws, cfg, now)
        el = time.perf_counter() - w
        res["summarise_s"] = round(el, 2)
        res["summarise_out"] = out
        total = len(lines) + len(flow)
        res["throughput_lines_per_s"] = round(total / el)
        waf = aws.get_json(cfg.work_bucket, f"summaries/waf/{now}.json")
        fl = aws.get_json(cfg.work_bucket, f"summaries/flow/{now}.json")
        from reflex.waf_summary import DEFAULT_CAPS as C
        tabs = {k: len(waf[k]) for k in ("addresses", "paths", "countries", "user_agents", "rules", "decoy_hits", "actors") if k in waf and isinstance(waf[k], list)}
        res["summary_table_sizes"] = tabs
        res["summary_caps_held"] = all(tabs[k] <= C[k] for k in tabs if k in C)
        res["flow_rows"] = len(fl["outbound"])
        res["flow_rows_cap_held"] = len(fl["outbound"]) <= 500
        res["summary_bytes"] = {"waf": len(json.dumps(waf)), "flow": len(json.dumps(fl))}
        res["waf_totals"] = waf["totals"]
        res["budget_alerts"] = [k for k, _ in aws.list_keys(cfg.work_bucket, "findings/", None, 100)]
        res["budget_hit"] = {"waf": out["waf_budget_hit"], "flow": out["flow_budget_hit"]}
        # the stages after it, on the same summaries
        w = time.perf_counter()
        for name in ("first_seen", "propose", "validate"):
            getattr(stages, name)(aws, cfg, iso(t_base + 960))
        res["later_stages_s"] = round(time.perf_counter() - w, 2)
        # fast lane: a decompression bomb, 5000 events, a message of 300 kB, and garbage; none may crash or write
        bomb = base64.b64encode(zlib.compress(b"\0" * (200 * 1024 * 1024), 9)).decode()
        gz = lambda raw: base64.b64encode(gzip.compress(raw)).decode()           # noqa: E731
        evs = {"bomb": {"awslogs": {"data": base64.b64encode(gzip.compress(b"\0" * (50 * 1024 * 1024)) ).decode()}},
               "events_5000": {"awslogs": {"data": gz(json.dumps({"messageType": "DATA_MESSAGE", "logEvents": [{"id": str(i), "timestamp": 1, "message": lines[i % 50]} for i in range(5000)]}).encode())}},
               "huge_message": {"awslogs": {"data": gz(json.dumps({"messageType": "DATA_MESSAGE", "logEvents": [{"id": "1", "timestamp": 1, "message": "x" * 300000}]}).encode())}},
               "garbage": {"awslogs": {"data": "not base64 !!"}}, "none": None, "list": [1, 2, 3]}
        fres = {}
        for k, ev in evs.items():
            w = time.perf_counter()
            try:
                o = fastlane.fast_handle(aws, cfg, ev)
                fres[k] = {"ok": True, "triggers": o["triggers"], "blocked": o["blocked"], "s": round(time.perf_counter() - w, 3)}
            except Exception as e:           # noqa: BLE001 - the lab reports every failure
                fres[k] = {"ok": False, "error": type(e).__name__ + ": " + str(e)[:120]}
        res["fast_lane_hostile"] = fres
    res["peak_rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lines", type=int, default=120_000)
    ap.add_argument("--report", required=True)
    ap.add_argument("--profile", choices=("heavy", "moderate"), default="moderate")
    a = ap.parse_args()
    out = {a.profile: run(a.lines, heavy=a.profile == "heavy")}
    print(json.dumps(out[a.profile], indent=1))
    with open(a.report, "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
