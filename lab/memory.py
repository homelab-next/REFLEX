"""Memory and time of the REAL stages alone: each stage runs in its own child process with no moto and no data generator in it. The logs are
gzip files on disk that a small stand-in for the S3 wrapper streams (through the real `Aws.stream_lines`, so chunking and line cutting are the
real code). Reports the child's peak resident memory (what Lambda's memory limit is compared with; the Python runtime itself is in it) and its
CPU time. Lambda gives CPU in proportion to memory (about one vCPU at 1769 MB, so about 0.29 at 512 MB), so the report also says what the CPU
time would be at the function's memory (an estimate, marked check).

    python -m lab.memory --dir WORKDIR --profile heavy --report FILE.json     (makes the data in WORKDIR if it is not there, runs every stage)
"""
import argparse
import gzip
import json
import os
import random
import resource
import subprocess
import sys
import time
from pathlib import Path

from .load import waf_line, PUBLIC_FIRST_OCTET
from .simclock import START, iso

FUNCS = ("summarise_waf_flow", "summarise_all", "access", "sensor", "breaker", "score", "risk")
LAMBDA_MB = 512                 # template.yaml Globals.Function.MemorySize unless a function says otherwise (the lab reads it from the template)
CHUNK = 25_000


def sizes(profile):
    return {"moderate": 120_000, "heavy": 120_000, "flood": 700_000, "fat": 120_000}[profile]


def _write(root, key, lines):
    p = Path(root) / key
    p.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(p, "wb", compresslevel=1) as f:
        for ln in lines:
            f.write(ln.encode("utf-8", "replace") + b"\n")


def waf_lines(n, ts0, profile, seed=7):
    r = random.Random(seed)
    if profile == "flood":                     # every line has its own address, path, user agent and rule id: the worst case for every table
        for i in range(n):
            yield json.dumps({"timestamp": ts0 + i // 50, "formatVersion": 1, "action": "COUNT", "terminatingRuleId": f"rule-{i}",
                              "nonTerminatingMatchingRules": [{"ruleId": f"c-{i}", "action": "COUNT"}],
                              "httpRequest": {"clientIp": f"{PUBLIC_FIRST_OCTET + (i >> 24)}.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "country": "ZZ",
                                              "uri": f"/p/{i}", "args": f"a={i}", "httpMethod": "GET", "requestId": f"r{i}",
                                              "headers": [{"name": "User-Agent", "value": f"ua-{i}-" + "x" * 60}]}}, separators=(",", ":"))
        return
    if profile == "fat":                       # every field padded to what the parser keeps (uri 2000, args 2000, user agent 500): the biggest record per line
        for i in range(n):
            yield json.dumps({"timestamp": ts0 + i // 50, "formatVersion": 1, "action": "ALLOW", "terminatingRuleId": "Default_Action",
                              "httpRequest": {"clientIp": f"{PUBLIC_FIRST_OCTET + (i >> 24)}.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "country": "ZZ",
                                              "uri": f"/p/{i}/" + "u" * 1900, "args": f"a={i}&" + "q" * 1900, "httpMethod": "GET", "requestId": f"r{i}",
                                              "headers": [{"name": "User-Agent", "value": f"ua-{i}-" + "x" * 440}]}}, separators=(",", ":"))
        return
    from .load import make_lines
    yield from make_lines(n, ts0, seed, heavy=profile == "heavy")


def flow_lines(n):
    yield ("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status instance-id "
           "flow-direction tcp-flags pkt-srcaddr pkt-dstaddr")
    t = int(START.timestamp())
    for i in range(n):
        yield (f"2 111122223333 eni-0aaa1111bbbb2222c 10.0.1.10 {PUBLIC_FIRST_OCTET}.{(i >> 8) & 255}.{i & 255}.9 {32768 + i % 20000} {1024 + i % 5000} 6 1 60 {t} {t + 60} "
               "ACCEPT OK i-0123456789abcdef0 egress 2 10.0.1.10 192.0.2.1")


def alb_lines(n, ts):
    for i in range(n):
        ip = f"{PUBLIC_FIRST_OCTET}.{(i >> 8) & 255}.{i & 255}.7"
        yield (f'https {iso(ts)[:-1]}.000000Z app/example-alb/50dc6c495c0c9188 {ip}:4{i % 9999:04d} 10.0.1.10:80 0.000 0.001 0.000 {404 if i % 3 else 200} 404 120 310 '
               f'"GET https://example.test:443/api/v1/items/{i} HTTP/1.1" "python-requests/2.31" - - arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/example-tg/73e2d6bc24d8a067 '
               f'"Root=1-67891233-abcdef012345678912345678" "example.test" "-" 0 {iso(ts)[:-1]}.000000Z "forward" "-" "-" "10.0.1.10:80" "404" "-" "-"')


def sensor_lines(n, ts):
    for i in range(n):
        if i % 4 == 0:
            yield json.dumps({"timestamp": f"{iso(ts)[:-1]}.000000+0000", "event_type": "alert", "src_ip": f"{PUBLIC_FIRST_OCTET}.1.{(i >> 8) & 255}.{i & 255}", "src_port": 1000 + i % 60000,
                              "dest_ip": "10.0.1.10", "dest_port": 80, "proto": "TCP", "alert": {"signature_id": i, "signature": f"lab signature {i} " + "z" * 80, "severity": 1 + i % 3, "category": f"c{i}"}})
        else:
            yield json.dumps({"timestamp": f"{iso(ts)[:-1]}.000000+0000", "event_type": "flow", "src_ip": "10.0.1.10", "src_port": 32768 + i % 20000,
                              "dest_ip": f"{PUBLIC_FIRST_OCTET}.2.{(i >> 8) & 255}.{i & 255}", "dest_port": 443, "proto": "TCP", "tcp": {"syn": True}})


def make_dataset(root, profile):
    n = sizes(profile)
    ts0 = int((START.timestamp() + 600) * 1000)
    it = waf_lines(n, ts0, profile)
    i = 0
    while True:
        chunk = []
        for _ in range(CHUNK):
            try:
                chunk.append(next(it))
            except StopIteration:
                break
        if not chunk:
            break
        _write(root, f"AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/{i:03d}/w{i}.log.gz", chunk)
        i += 1
    _write(root, "AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/f.log.gz", flow_lines(min(n, 200_000)))
    _write(root, "AWSLogs/111122223333/elasticloadbalancing/us-east-1/2026/12/12/a.log.gz", alb_lines(n, ts0 // 1000))
    _write(root, "sensors/eve.json.gz", sensor_lines(n, ts0 // 1000))


# ---- the child --------------------------------------------------------------------------------------------
def peak_mb():
    """This process's own high-water mark of resident memory (VmHWM; ru_maxrss would carry over the parent's peak through fork and exec)."""
    for ln in Path("/proc/self/status").read_text().splitlines():
        if ln.startswith("VmHWM:"):
            return int(ln.split()[1]) / 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def _stub(root):
    from reflex.aws_io import Aws

    class Body:
        def __init__(self, p):
            self.f = open(p, "rb")

        def read(self, n=-1):
            return self.f.read(n)

        def close(self):
            self.f.close()

    class S3:
        def get_object(self, Bucket, Key):
            return {"Body": Body(Path(root) / Key)}

    class DiskAws(Aws):
        def __init__(self):
            self.puts = 0

        def c(self, name):
            return S3()

        def list_keys(self, bucket, prefix, since=None, limit=500):
            out = sorted(str(p.relative_to(root)) for p in Path(root).rglob("*") if p.is_file() and str(p.relative_to(root)).startswith(prefix))
            return [(k, (Path(root) / k).stat().st_size) for k in out[-limit:]]

        def get_parameter(self, name):
            return json.dumps({"version": 1, "mode": "observe", "model": "off", "decoy_paths": {"confirmed": ["/.env"]},
                               "access": {"enabled": True}, "sensors": {"enabled": True},
                               "risk": {"mode": "observe", "assets": [{"name": "shop", "hosts": ["example.test"], "path_prefixes": [], "instances": ["i-0123456789abcdef0"]}]}})

        def get_item(self, table, pk, sk):
            return None                                   # the first-seen table: no row, no learning start

        def put_object(self, bucket, key, body, **k):
            self.puts += 1

        def invoke_function(self, *a, **k):
            return None
    return DiskAws()


def child(func, root):
    from reflex import breaker, stages
    from reflex.config import Config
    from reflex.contracts import load_policy
    from reflex.names import Names
    from . import env
    env.fake_credentials()
    aws = _stub(root)
    cfg = Config(names=Names(), log_bucket="b", work_bucket="w", policy_param="p", max_log_objects=200)
    now = iso(START.timestamp() + 900)
    policy = load_policy(aws.get_parameter("p"))
    base = peak_mb()
    t0, c0 = time.perf_counter(), time.process_time()
    if func == "summarise_waf_flow":
        p0 = aws.get_parameter
        aws.get_parameter = lambda n: json.dumps({"version": 1, "mode": "observe", "model": "off", "decoy_paths": {"confirmed": ["/.env"]}})
        out = stages.summarise(aws, cfg, now)
    elif func == "summarise_all":
        out = stages.summarise(aws, cfg, now)
    elif func == "access":
        from reflex import logread
        out = stages.summarise_access_logs(aws, cfg, None, logread.Budget(), policy)["totals"]
    elif func == "sensor":
        from reflex import logread
        out = stages.summarise_sensors(aws, cfg, None, logread.Budget(), policy)["totals"]
    elif func == "breaker":
        out = breaker.check(aws, cfg, now)
    elif func == "risk":
        # one invocation of the risk function at its template settings (512 MB, 120 s, batch of 10): eight WAF objects, the flow object and the access-log object, in memory
        # tables (the lab has no DynamoDB; the stored state is small next to the log lines, which is what this measures)
        import dataclasses
        from reflex import risk, riskstore
        rcfg = dataclasses.replace(cfg, risk_enabled=True, risk_table="t", first_seen_table="fs", normalise_function="")
        keys = [str(p.relative_to(root)) for p in sorted(Path(root).rglob("*.log.gz"))]
        waf = [k for k in keys if "/WAFLogs/" in k][:8]
        rest = [k for k in keys if "/vpcflowlogs/" in k or "/elasticloadbalancing/" in k]
        recs = [{"messageId": f"m{i}", "eventSource": "aws:sqs", "body": json.dumps({"Records": [{"eventSource": "aws:s3", "eventTime": now[:-1] + ".000Z",
                "s3": {"bucket": {"name": "b"}, "object": {"key": k}}}]})} for i, k in enumerate(waf + rest)]
        out = risk.risk_run(aws, rcfg, {"Records": recs}, now, store=riskstore.MemoryStore())
    elif func == "score":
        from reflex import heuristics
        from reflex.scoring import replay
        recs = stages._records(aws, cfg, now)
        p = heuristics.make("watch_address", {"address": "198.51.100.9/32"}, "x", "heuristic", [{"table": "addresses", "key": "198.51.100.9"}], now)
        out = {"records": len(recs), "replay": replay(p, recs, policy)["verdict"]}
    else:
        raise SystemExit(func)
    wall, cpu = time.perf_counter() - t0, time.process_time() - c0
    peak = peak_mb()
    return {"func": func, "baseline_mb": round(base), "peak_mb": round(peak), "wall_s": round(wall, 2), "cpu_s": round(cpu, 2),
            "out": {k: v for k, v in (out or {}).items() if isinstance(v, (int, str))}}


def lambda_mb(func):
    return LAMBDA_MB


def run_all(root, profile, funcs=FUNCS):
    res = []
    for f in funcs:
        cp = subprocess.run([sys.executable, "-m", "lab.memory", "--child", f, "--dir", str(root)], capture_output=True, text=True,
                            env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "") + ":" + str(Path(__file__).resolve().parent.parent)}, cwd=str(Path(__file__).resolve().parent.parent), timeout=900)
        if cp.returncode:
            res.append({"func": f, "error": cp.stderr[-400:]})
            continue
        r = json.loads(cp.stdout.strip().splitlines()[-1])
        r["lambda_mb"] = lambda_mb(f)
        r["headroom_pct"] = round(100 * (1 - r["peak_mb"] / r["lambda_mb"]))
        r["est_lambda_s"] = round(r["cpu_s"] / min(1.0, r["lambda_mb"] / 1769), 1)       # check: Lambda gives about one vCPU at 1769 MB
        res.append(r)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--profile", choices=("moderate", "heavy", "flood", "fat"), default="heavy")
    ap.add_argument("--child")
    ap.add_argument("--report")
    a = ap.parse_args()
    if a.child:
        print(json.dumps(child(a.child, a.dir)))
        return
    root = Path(a.dir)
    if not (root / "sensors").exists():
        make_dataset(root, a.profile)
    res = run_all(root, a.profile)
    out = {"profile": a.profile, "results": res}
    print(json.dumps(out, indent=1))
    if a.report:
        Path(a.report).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
