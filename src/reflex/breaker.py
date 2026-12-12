"""THE CIRCUIT BREAKER (design section 6): if the product's own rules block more than a set share of
requests over a set window, pull the kill switch. It reads the WAF logs and nothing else, and it can do
one thing: invoke the kill function. It has no firewall permission. Every log value is hostile data: a
record counts as 'blocked by the product' only by comparing its rule ids to the product's own names."""
from datetime import datetime, timedelta, timezone

from . import alerts
from . import logread
from . import rulebuilder as rb
from .aws_io import Aws
from .config import Config
from .contracts import load_policy
from .waf_summary import parse_waf_line

FMT = "%Y-%m-%dT%H:%M:%SZ"
MAX_TRACKED = 100000          # addresses held at once; a flood of distinct addresses must not exhaust the function's memory (lab/memory.py)


def blocked_by_product(rec, cfg: Config):
    """A request WAF blocked, by a rule or group that carries the product's names."""
    if rec["action"] != "BLOCK":
        return False
    return any(i.startswith("reflex-") or cfg.names.enforce_group in i for i in rec["rule_ids"] if i)


def measure(lines, cfg: Config, decoys=()):
    """(total, blocked, excluded) over would-be-legitimate traffic. Left out, on both sides of the share:
    every request from an address the block-set rule blocked in this window (an attacker already stopped; the block
    set is capped and each entry was judged on its own), and every request that hit a decoy path or was answered by a
    decoy rule (nothing honest asks for those). What is left is traffic a person might have sent; the product's other
    rules (a rate rule, say) blocking much of it is the one thing the breaker exists to catch."""
    per_ip = {}
    stopped = set()
    excluded = o_total = o_blocked = 0
    decoys = set(decoys)
    for ln in lines:
        r = parse_waf_line(ln)
        if r is None:
            continue
        ids = [i for i in r["rule_ids"] if i]
        if r["uri"] in decoys or any(i.startswith(rb.ANSWER_PREFIX) for i in ids):
            excluded += 1
            continue
        e = per_ip.get(r["ip"])
        if e is None and len(per_ip) >= MAX_TRACKED:
            # beyond the table: judged one request at a time. A hit on the block-set rule is an attacker already stopped (left out of both
            # sides, as above); anything else counts as it would for a tracked address.
            if rb.BLOCK_RULE in ids:
                excluded += 1
            else:
                o_total += 1
                o_blocked += blocked_by_product(r, cfg)
            continue
        e = per_ip.setdefault(r["ip"], [0, 0])
        e[0] += 1
        if blocked_by_product(r, cfg):
            if rb.BLOCK_RULE in ids:
                stopped.add(r["ip"])
            else:
                e[1] += 1
    total, blocked = o_total, o_blocked
    for ip, (t, b) in per_ip.items():
        if ip in stopped:
            excluded += t
        else:
            total += t
            blocked += b
    return total, blocked, excluded


def check(aws: Aws, cfg: Config, now):
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    br = policy["breaker"]
    if not br["enabled"]:
        return {"tripped": 0, "total": 0, "blocked": 0, "excluded": 0}
    since = datetime.strptime(now, FMT).replace(tzinfo=timezone.utc) - timedelta(minutes=br["window_minutes"])

    keys = [k for k, size in aws.list_keys(cfg.log_bucket, "AWSLogs/", since, cfg.max_log_objects) if "/WAFLogs/" in k]
    budget = logread.Budget()
    lines = logread.read_lines(aws, cfg.log_bucket, keys, budget)
    total, blocked, excluded = measure(lines, cfg, policy["decoy_paths"]["confirmed"])
    ev_ = logread.budget_event(budget, "circuit breaker", now)
    if ev_:                                      # it could not read the whole window: say so, then judge what it read
        alerts.emit(aws, cfg, [ev_], now)
    if total < br["min_requests"] or blocked <= br["threshold_share"] * total:
        return {"tripped": 0, "total": total, "blocked": blocked, "excluded": excluded}
    alerts.emit(aws, cfg, [alerts.alert(
        f"breaker|{now}", "critical", "Circuit breaker tripped",
        f"The product's own rules blocked {blocked} of {total} requests in {br['window_minutes']} minutes (not counting {excluded} from "
        f"addresses already blocked or aimed at decoys), more than the {round(br['threshold_share'] * 100, 1)}% limit. The kill switch was pulled.", now, "breaker",
        {"blocked": blocked, "total": total, "excluded": excluded})], now)
    aws.invoke_function(cfg.kill_function, {"reason": "the circuit breaker tripped"})
    return {"tripped": 1, "total": total, "blocked": blocked, "excluded": excluded}
