"""A small seeded generator of WAF log lines in the exact shape of the fixtures, and a delivery harness with SIMULATED DELAYS (risk-design 12): the time budget is
tested, not assumed. Everything is invented (documentation addresses, example names). No AWS: the harness writes into moto and calls the risk function with a
fixed clock, so a run is the same every time."""
import gzip
import json
import random
from datetime import datetime, timedelta, timezone

import boto3

from reflex import risk

BASE_T = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)
WEBACL = "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/example-fw-test/11111111-2222-3333-4444-555555555555"
FMT = "%Y-%m-%dT%H:%M:%SZ"


def at(sec):
    return (BASE_T + timedelta(seconds=sec)).strftime(FMT)


def waf_line(sec, ip, uri, ua="curl/8.5.0", action="ALLOW", args="", rid=0):
    """One WAF log line `sec` seconds after BASE_T."""
    ms = int((BASE_T + timedelta(seconds=sec)).timestamp() * 1000)
    return json.dumps({
        "timestamp": ms, "formatVersion": 1, "webaclId": WEBACL, "terminatingRuleId": "Default_Action", "terminatingRuleType": "REGULAR", "action": action,
        "terminatingRuleMatchDetails": [], "httpSourceName": "ALB", "httpSourceId": "111122223333-app/example-alb/50dc6c495c0c9188", "ruleGroupList": [],
        "rateBasedRuleList": [], "nonTerminatingMatchingRules": [], "requestHeadersInserted": None, "responseCodeSent": None,
        "httpRequest": {"clientIp": ip, "country": "NL", "headers": [{"name": "Host", "value": "www.example.com"}, {"name": "User-Agent", "value": ua}],
                        "uri": uri, "args": args, "httpVersion": "HTTP/1.1", "httpMethod": "GET", "requestId": f"req-{rid:08d}"}})


def background(rng, start, end, n, prefix="198.51.100."):
    """Ordinary traffic: `n` requests from a handful of ordinary clients, seeded."""
    return [(rng.randint(start, end), f"{prefix}{rng.randint(10, 20)}", rng.choice(["/", "/index.html", "/about", "/static/app.js"])) for _ in range(n)]


class Delivery:
    """Delivers requests as log objects after a simulated delay and runs the risk function at each delivery. A file holds one minute of requests (Firehose
    buffers about a minute) and arrives `delay` seconds after the END of that minute."""

    def __init__(self, aws, cfg, delay_s, bucket=None):
        self.aws, self.cfg, self.delay, self.runs, self.n = aws, cfg, delay_s, [], 0
        self.bucket = bucket or cfg.log_bucket

    def deliver(self, requests, now_hook=None):
        """requests: [(sec, ip, uri)]. Returns the list of (deliver_second, result) in delivery order."""
        by_min = {}
        for sec, ip, uri in sorted(requests):
            by_min.setdefault(sec // 60, []).append((sec, ip, uri))
        out = []
        for minute in sorted(by_min):
            t = (minute + 1) * 60 + self.delay
            lines = "\n".join(waf_line(s, ip, uri, rid=self.n + i) for i, (s, ip, uri) in enumerate(by_min[minute]))
            key = f"AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/{minute:04d}-{self.n}.log.gz"
            self.n += 1
            boto3.client("s3").put_object(Bucket=self.bucket, Key=key, Body=gzip.compress(lines.encode()))
            body = json.dumps({"Records": [{"eventSource": "aws:s3", "eventTime": at(t)[:-1] + ".000Z", "s3": {"bucket": {"name": self.bucket}, "object": {"key": key}}}]})
            ev = {"Records": [{"messageId": f"m{self.n}", "eventSource": "aws:sqs", "body": body}]}
            res = risk.risk_run(self.aws, self.cfg, ev, at(t))
            out.append((t, res))
            self.runs.append((t, res))
        return out
