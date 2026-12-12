"""The simulated AWS delivery of logs: WAF logs to S3 in 5-minute files, ALB access logs in 5-minute files, VPC Flow Logs aggregated per minute
and published in files with a delay, each at a simulated delivery time, under the documented key layout. All delays are parameters, and
every one of them is an estimate (the numbers AWS publishes are loose; see docs/timing.md): the lab says what it assumed in its report."""
import gzip
from dataclasses import dataclass

from . import addrs
from .simclock import iso

import boto3


@dataclass
class Delays:
    waf_file_s: int = 300           # WAF delivers to S3 about every 5 minutes (AWS documents)
    waf_lag_s: int = 30             # ... and the file lands a little after its window closes (assumed)
    alb_file_s: int = 300           # ALB access logs every 5 minutes (AWS documents)
    alb_lag_s: int = 60
    flow_file_s: int = 300          # flow logs: aggregation 60 s; published about 5 to 10 minutes later (check)
    flow_lag_s: int = 300
    cwl_s: float = 3.0              # WAF -> CloudWatch Logs -> subscription -> function (check: 1 to 5 s + 1 to 3 s)
    cold_start_s: float = 1.0       # function start (check)
    propagation_s: float = 5.0      # WAF applies an IP set update at its edge (check: seconds to about a minute)
    slow_propagation_s: float = 30.0


FLOW_HEADER = ("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status instance-id "
               "flow-direction tcp-flags pkt-srcaddr pkt-dstaddr")


def flow_lines(requests, journal, lo, hi):
    """Flow records for [lo, hi): per minute the ALB-to-instance connection both ways (the instance sees the load balancer's address,
    not the client's), and one record per implant connection from the instance."""
    rows, minutes = [], {}
    for r in requests:
        if lo <= r["t"] < hi and r["action"] != "BLOCK":
            m = int(r["t"] // 60 * 60)
            n, b = minutes.get(m, (0, 0))
            minutes[m] = (n + 1, b + r["bytes"] + 300)
    for m, (n, b) in sorted(minutes.items()):
        sp = 40000 + (m // 60) % 20000
        base = f"2 {addrs.ACCOUNT} {addrs.ENI_ID}"
        rows.append(f"{base} {addrs.ALB_PRIVATE} {addrs.TARGET_PRIVATE} {sp} 80 6 {n * 4} {n * 400} {m} {m + 60} ACCEPT OK {addrs.INSTANCE_ID} ingress 27 {addrs.ALB_PRIVATE} {addrs.TARGET_PRIVATE}")
        rows.append(f"{base} {addrs.TARGET_PRIVATE} {addrs.ALB_PRIVATE} 80 {sp} 6 {n * 4} {b} {m} {m + 60} ACCEPT OK {addrs.INSTANCE_ID} egress 27 {addrs.TARGET_PRIVATE} {addrs.ALB_PRIVATE}")
    for j in journal:
        if lo <= j["t"] < hi:
            s = int(j["t"])
            sp = 49152 + (s * 7) % 16000
            rows.append(f"2 {addrs.ACCOUNT} {addrs.ENI_ID} {addrs.TARGET_PRIVATE} {j['dst']} {sp} {j['dport']} 6 {max(1, j['bytes'] // 1400)} {j['bytes']} {s} {s + 60} {j.get('action', 'ACCEPT')} OK "
                        f"{addrs.INSTANCE_ID} egress {j['flags']} {addrs.TARGET_PRIVATE} {j['dst']}")
    return rows


class Deliverer:
    """`deliver(upto)` writes every file whose simulated delivery time is at or before `upto` and has not been written yet."""

    def __init__(self, cfg, target, driver_journal, mtimes, delays, t0):
        self.cfg, self.target, self.journal, self.mtimes, self.d = cfg, target, driver_journal, mtimes, delays
        self.next = {"waf": t0, "alb": t0, "flow": t0}          # start of the next window of each kind
        self.s3 = boto3.client("s3")
        self.written = {"waf": 0, "alb": 0, "flow": 0}
        self.new = []                   # (key, delivery time) of files written and not yet handed to the risk function

    def _put(self, key, text, when):
        self.s3.put_object(Bucket=self.cfg.log_bucket, Key=key, Body=gzip.compress(text.encode()))
        self.mtimes[key] = when

    def deliver(self, upto):
        n = 0
        d = self.d
        for kind, size, lag in (("waf", d.waf_file_s, d.waf_lag_s), ("alb", d.alb_file_s, d.alb_lag_s), ("flow", d.flow_file_s, d.flow_lag_s)):
            while self.next[kind] + size + lag <= upto:
                lo, hi = self.next[kind], self.next[kind] + size
                when = hi + lag
                stamp = iso(lo)
                day, hh, mm = stamp[:10].replace("-", "/"), stamp[11:13], stamp[14:16]
                if kind == "waf":
                    lines = [__import__("json").dumps(r, separators=(",", ":")) for t, r in self.target.waf_log if lo <= t < hi]
                    key = f"AWSLogs/{addrs.ACCOUNT}/WAFLogs/us-east-1/example-fw-test/{day}/{hh}/{mm}/{addrs.ACCOUNT}_waflogs_us-east-1_example-fw-test_{stamp.replace('-', '').replace(':', '')}_{lo:.0f}.log.gz"
                elif kind == "alb":
                    lines = [x for t, x in self.target.alb_log if lo <= t < hi]
                    key = f"AWSLogs/{addrs.ACCOUNT}/elasticloadbalancing/us-east-1/{day}/{addrs.ACCOUNT}_elasticloadbalancing_us-east-1_app.example-alb.50dc6c495c0c9188_{stamp.replace('-', '').replace(':', '')}_198.51.100.1_{lo:.0f}.log.gz"
                else:
                    lines = flow_lines(self.target.requests, self.journal, lo, hi)
                    if lines:
                        lines = [FLOW_HEADER] + lines
                    key = f"AWSLogs/{addrs.ACCOUNT}/vpcflowlogs/us-east-1/{day}/{addrs.ACCOUNT}_vpcflowlogs_us-east-1_fl-0123456789abcdef0_{stamp.replace('-', '').replace(':', '')}_{lo:.0f}.log.gz"
                if lines:
                    self._put(key, "\n".join(lines) + "\n", when)
                    self.written[kind] += 1
                    self.new.append((key, when))
                    n += 1
                self.next[kind] = hi
        return n
