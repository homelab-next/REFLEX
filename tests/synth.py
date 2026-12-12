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


BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.58 Safari/537.36"
BROWSER_HEADERS = (("Accept-Language", "en-GB"), ("Sec-Fetch-Mode", "navigate"))


def waf_line(sec, ip, uri, ua="curl/8.5.0", action="ALLOW", args="", rid=0, ja4=None, method="GET", ctype=None, labels=(), headers=(), host="www.example.com"):
    """One WAF log line `sec` seconds after BASE_T."""
    ms = int((BASE_T + timedelta(seconds=sec)).timestamp() * 1000)
    hdrs = [{"name": "Host", "value": host}, {"name": "User-Agent", "value": ua}] + ([{"name": "Content-Type", "value": ctype}] if ctype else []) \
        + [{"name": n, "value": v} for n, v in headers]
    d = json.dumps({
        "timestamp": ms, "formatVersion": 1, "webaclId": WEBACL, "terminatingRuleId": "Default_Action", "terminatingRuleType": "REGULAR", "action": action,
        "terminatingRuleMatchDetails": [], "httpSourceName": "ALB", "httpSourceId": "111122223333-app/example-alb/50dc6c495c0c9188", "ruleGroupList": [],
        "rateBasedRuleList": [], "nonTerminatingMatchingRules": [], "requestHeadersInserted": None, "responseCodeSent": None,
        "httpRequest": {"clientIp": ip, "country": "NL", "headers": hdrs,
                        "uri": uri, "args": args, "httpVersion": "HTTP/1.1", "httpMethod": method, "requestId": f"req-{rid:08d}"},
        **({"ja4Fingerprint": ja4} if ja4 else {}), **({"labels": [{"name": n} for n in labels]} if labels else {})})
    return d


def background(rng, start, end, n, prefix="198.51.100."):
    """Ordinary traffic: `n` requests from a handful of ordinary clients (browsers), seeded."""
    return [(rng.randint(start, end), f"{prefix}{rng.randint(10, 20)}", rng.choice(["/", "/index.html", "/about", "/static/app.js"]), {"ua": BROWSER_UA, "headers": BROWSER_HEADERS})
            for _ in range(n)]


FLOW_HEADER = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status instance-id flow-direction tcp-flags pkt-srcaddr pkt-dstaddr"
INST = "i-0abc1234567890def"


def flow_line(sec, dst, dport, src="10.0.1.10", sport=49152, byts=3000, action="ACCEPT", flags=2, inst=INST, direction="egress", dur=60, eni="eni-0aaa1111bbbb2222c"):
    """One VPC Flow Log line (fixed format) for a connection started `sec` seconds after BASE_T. Default: an opener (SYN) from an instance to `dst`:`dport`."""
    t = int(BASE_T.timestamp()) + sec
    return f"2 111122223333 {eni} {src} {dst} {sport} {dport} 6 20 {byts} {t} {t + dur} {action} OK {inst} {direction} {flags} {src} {dst}"


def alb_line(sec, client, path, sent, status=200):
    """One ALB access-log line (https): `sent` bytes to the client."""
    t = (BASE_T + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return (f'https {t} app/example-alb/50dc6c495c0c9188 {client}:51000 10.0.1.10:80 0.001 0.002 0.000 {status} {status} 100 {sent} '
            f'"GET https://www.example.com:443{path} HTTP/1.1" "Mozilla/5.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/t/1 "Root=1-67891233-abcdef012345678912345678" "-" "-" 0 {t} "forward" "-" "-" "10.0.1.10:80" "200" "-" "-"')


class Delivery:
    """Delivers requests as log objects after a simulated delay and runs the risk function at each delivery. A file holds one minute of requests (Firehose
    buffers about a minute) and arrives `delay` seconds after the END of that minute."""

    def __init__(self, aws, cfg, delay_s, bucket=None):
        self.aws, self.cfg, self.delay, self.runs, self.n = aws, cfg, delay_s, [], 0
        self.bucket = bucket or cfg.log_bucket

    def deliver(self, requests, now_hook=None):
        """requests: [(sec, ip, uri)] or [(sec, ip, uri, {waf_line options})]. Returns the list of (deliver_second, result) in delivery order."""
        by_min = {}
        for r in sorted(requests, key=lambda r: r[:3]):
            by_min.setdefault(r[0] // 60, []).append(r)
        out = []
        for minute in sorted(by_min):
            t = (minute + 1) * 60 + self.delay
            lines = "\n".join(waf_line(r[0], r[1], r[2], rid=self.n + i, **(r[3] if len(r) > 3 else {})) for i, r in enumerate(by_min[minute]))
            key = f"AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/{minute:04d}-{self.n}.log.gz"
            self.n += 1
            boto3.client("s3").put_object(Bucket=self.bucket, Key=key, Body=gzip.compress(lines.encode()))
            body = json.dumps({"Records": [{"eventSource": "aws:s3", "eventTime": at(t)[:-1] + ".000Z", "s3": {"bucket": {"name": self.bucket}, "object": {"key": key}}}]})
            ev = {"Records": [{"messageId": f"m{self.n}", "eventSource": "aws:sqs", "body": body}]}
            res = risk.risk_run(self.aws, self.cfg, ev, at(t))
            out.append((t, res))
            self.runs.append((t, res))
        return out
