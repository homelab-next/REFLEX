"""Builds the real WAF rule from a validated proposal's fields. The model never writes
rule text; this file is the only place rule JSON is made. First slice: every rule it
can build has the action Count, and every rule is 'the condition AND NOT in the
never-block IP set'. There is no code path here that builds a Block."""
import base64
import hashlib
import ipaddress
import json

from .names import Names

WATCH_RULE = "reflex-watch-set"
DECOY_PREFIX = "reflex-decoy-"
RULE_WCU_ESTIMATE = {"watch": 4, "decoy": 5, "rate": 10}      # approximate; WAF's CheckCapacity is the authority (check)


class RuleBuildError(ValueError):
    pass


def _vis(name):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name[:128]}


def _not_never(never_arn):
    return {"NotStatement": {"Statement": {"IPSetReferenceStatement": {"ARN": never_arn}}}}


def _wrap(condition, never_arn):
    return {"AndStatement": {"Statements": [condition, _not_never(never_arn)]}}


def decoy_rule_name(path):
    return DECOY_PREFIX + hashlib.sha256(path.encode()).hexdigest()[:12]


def build_watch_rule(watch_arn, never_arn, priority=0):
    return {"Name": WATCH_RULE, "Priority": priority,
            "Statement": _wrap({"IPSetReferenceStatement": {"ARN": watch_arn}}, never_arn),
            "Action": {"Count": {}}, "VisibilityConfig": _vis(WATCH_RULE)}


def build_decoy_rule(path, never_arn, priority=0):
    name = decoy_rule_name(path)
    cond = {"ByteMatchStatement": {
        "SearchString": path.encode("utf-8"), "FieldToMatch": {"UriPath": {}},
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        "PositionalConstraint": "EXACTLY"}}
    return {"Name": name, "Priority": priority, "Statement": _wrap(cond, never_arn),
            "Action": {"Count": {}}, "VisibilityConfig": _vis(name)}


RATE_PREFIX = "reflex-rate-"
MIN_RATE_LIMIT = 10          # WAF's lowest accepted limit as I know it (check)
FINGERPRINT_KEY = {"ja4_path": "JA4Fingerprint", "ja3_path": "JA3Fingerprint"}


def rate_rule_name(f):
    h = hashlib.sha256(json.dumps([f["path_prefix"], f["count_by"], f["limit"], f["window_s"]]).encode()).hexdigest()
    return RATE_PREFIX + h[:12]


def build_rate_rule(f, never_arn, priority=0):
    """A rate-based rule: requests under a path prefix, counted per address or per TLS fingerprint
    (custom aggregation key), exempting the never-block set. Count only."""
    if f["count_by"] not in ("address", *FINGERPRINT_KEY) or f["limit"] < MIN_RATE_LIMIT:
        raise RuleBuildError("rate limit fields are out of bounds")
    scope = {"ByteMatchStatement": {
        "SearchString": f["path_prefix"].encode("utf-8"), "FieldToMatch": {"UriPath": {}},
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}], "PositionalConstraint": "STARTS_WITH"}}
    rate = {"Limit": f["limit"], "EvaluationWindowSec": f["window_s"], "ScopeDownStatement": scope}
    if f["count_by"] == "address":
        rate["AggregateKeyType"] = "IP"
    else:
        rate["AggregateKeyType"] = "CUSTOM_KEYS"
        rate["CustomKeys"] = [{FINGERPRINT_KEY[f["count_by"]]: {"FallbackBehavior": "NO_MATCH"}}]
    name = rate_rule_name(f)
    return {"Name": name, "Priority": priority, "Statement": _wrap({"RateBasedStatement": rate}, never_arn),
            "Action": {"Count": {}}, "VisibilityConfig": _vis(name)}


def build(proposal, ctx):
    """ctx needs .never_block_arn. Returns ('rule', rule) or ('watch_add', cidr)."""
    k, f = proposal["kind"], proposal["fields"]
    if k == "decoy_path":
        if f.get("mode") != "count":
            raise RuleBuildError("only counting decoys exist in this slice")
        return "rule", build_decoy_rule(f["path"], ctx.never_block_arn)
    if k == "rate_limit":
        try:
            return "rule", build_rate_rule(f, ctx.never_block_arn)
        except KeyError as e:
            raise RuleBuildError("rate limit fields are incomplete") from e
    if k == "watch_address":
        net = ipaddress.ip_network(f["address"], strict=True)
        if net.version != 4:
            raise RuleBuildError("IPv6 needs its own IP set; not in this slice")
        return "watch_add", str(net)
    raise RuleBuildError(f"kind {k!r} cannot be built in this slice")


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def rule_problems(rule, names: Names, watch_arn, never_arn):
    """The self-check: empty list if the rule is count-only, exempts the never-block
    set, and refers to nothing but the product's own IP sets."""
    p = []
    if rule.get("Action") != {"Count": {}}:
        p.append("action must be Count")
    if any("Block" in n or "Allow" in n or "Captcha" in n or "Challenge" in n for n in _walk(rule)):
        p.append("a Block/Allow/Captcha/Challenge appears in the rule")
    st = rule.get("Statement", {}).get("AndStatement", {}).get("Statements", [])
    if len(st) != 2 or st[1] != _not_never(never_arn):
        p.append("rule is not 'condition AND NOT never-block set'")
    refs = [n["IPSetReferenceStatement"]["ARN"] for n in _walk(rule) if "IPSetReferenceStatement" in n]
    for arn in refs:
        if arn not in (watch_arn, never_arn):
            p.append("rule names an IP set that is not the product's own")
    if refs.count(never_arn) != 1:
        p.append("never-block set must be referenced exactly once")
    return p


# JSON-safe form of a rule group (WAF takes bytes for search strings)
def to_jsonable(obj):
    if isinstance(obj, bytes):
        return {"__bytes__": base64.b64encode(obj).decode()}
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [to_jsonable(v) for v in obj]
    return obj


def from_jsonable(obj):
    if isinstance(obj, dict):
        if set(obj) == {"__bytes__"}:
            return base64.b64decode(obj["__bytes__"])
        return {k: from_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [from_jsonable(v) for v in obj]
    return obj


def canonical(obj):
    return json.dumps(to_jsonable(obj), sort_keys=True, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()
