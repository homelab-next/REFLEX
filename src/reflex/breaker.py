"""THE CIRCUIT BREAKER (design section 6): if the product's own rules block more than a set share of
requests over a set window, pull the kill switch. It reads the WAF logs and nothing else, and it can do
one thing: invoke the kill function. It has no firewall permission. Every log value is hostile data: a
record counts as 'blocked by the product' only by comparing its rule ids to the product's own names."""
from datetime import datetime, timedelta, timezone

from . import alerts
from .aws_io import Aws
from .config import Config
from .contracts import load_policy
from .waf_summary import parse_waf_line

FMT = "%Y-%m-%dT%H:%M:%SZ"
MAX_OBJECT_BYTES = 50 * 1024 * 1024


def blocked_by_product(rec, cfg: Config):
    """A request WAF blocked, by a rule or group that carries the product's names."""
    if rec["action"] != "BLOCK":
        return False
    return any(i.startswith("reflex-") or cfg.names.enforce_group in i for i in rec["rule_ids"] if i)


def measure(lines, cfg: Config):
    total = blocked = 0
    for ln in lines:
        r = parse_waf_line(ln)
        if r is None:
            continue
        total += 1
        blocked += blocked_by_product(r, cfg)
    return total, blocked


def check(aws: Aws, cfg: Config, now):
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    br = policy["breaker"]
    if not br["enabled"]:
        return {"tripped": 0, "total": 0, "blocked": 0}
    since = datetime.strptime(now, FMT).replace(tzinfo=timezone.utc) - timedelta(minutes=br["window_minutes"])

    def lines():
        for k, size in aws.list_keys(cfg.log_bucket, "AWSLogs/", since, cfg.max_log_objects):
            if "/WAFLogs/" in k and size <= MAX_OBJECT_BYTES:
                yield from aws.get_text(cfg.log_bucket, k).splitlines()
    total, blocked = measure(lines(), cfg)
    if total < br["min_requests"] or blocked <= br["threshold_share"] * total:
        return {"tripped": 0, "total": total, "blocked": blocked}
    alerts.emit(aws, cfg, [alerts.alert(
        f"breaker|{now}", "critical", "Circuit breaker tripped",
        f"The product's own rules blocked {blocked} of {total} requests in {br['window_minutes']} minutes, more than the "
        f"{round(br['threshold_share'] * 100, 1)}% limit. The kill switch was pulled.", now, "breaker",
        {"blocked": blocked, "total": total})], now)
    aws.invoke_function(cfg.kill_function, {"reason": "the circuit breaker tripped"})
    return {"tripped": 1, "total": total, "blocked": blocked}
