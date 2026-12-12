"""Builds the real WAF rule from a validated proposal's fields. The model never writes
rule text; this file is the only place rule JSON is made. Every rule is 'the condition AND NOT in
the never-block IP set'. `build` makes only Count rules (the shadow group). The only Block rules
are the two made by `build_block_rule` and `build_answer_decoy_rule`, which only the promotion
code calls, for the enforce group; `enforce_rule_problems` is their self-check, and `to_count`
turns any rule back into a Count rule (the kill switch)."""
import copy
import base64
import hashlib
import ipaddress
import json

from .names import Names

WATCH_RULE = "reflex-watch-set"
BLOCK_RULE = "reflex-block-set"
ANSWER_PREFIX = "reflex-answer-"
# Fixed responses for an answering decoy (design Q8). Shipped text, never model-written, nothing in
# them looks like a credential. The size limit of a custom response body (4 KB as I know it) is a "check".
DECOY_RESPONSES = {
    "not_found": {"code": 404, "key": "reflex-decoy-404",
                  "body": {"ContentType": "TEXT_PLAIN", "Content": "Not Found"}},
    "inert_page": {"code": 200, "key": "reflex-decoy-page",
                   "body": {"ContentType": "TEXT_HTML",
                            "Content": "<!doctype html><html><head><title>Index</title></head><body><h1>Index</h1><p>Nothing to see here.</p></body></html>"}},
}
DECOY_PREFIX = "reflex-decoy-"
LABEL_DECOY = "reflex:decoy"                  # the fast lane's subscription filter matches records that carry one of these labels (design section 19)
LABEL_HONEY = "reflex:honeytoken"
HONEY_PREFIX = "reflex-honey-"
TOOL_PREFIX = "reflex-tool-"               # one standing rule per attack-tool token the customer wrote (design 4.0): drops the matching REQUEST, never the address
INLINE_RATE = "reflex-inline-rate"           # the standing, site-wide rate-based rule (WAF counts per address itself)
RULE_WCU_ESTIMATE = {"watch": 4, "decoy": 5, "rate": 10, "rate_fingerprint": 40}      # approximate; WAF's CheckCapacity is the authority (check)

# What a statement costs, from AWS's published capacity table as written in the task that fixed this (0.4.0). botocore's wafv2 data (1.44) says only that CheckCapacity is
# the authority and carries no per-statement figure, so every number here is marked CHECK until a real CheckCapacity has been compared with it:
#   an IP set match 1; AND, OR and NOT 1 plus what they hold; a string match: exactly, starts-with, ends-with 2, contains and contains-word 10; each text transformation
#   other than NONE adds 10; a rate-based statement 2 plus its scope-down, and a custom aggregation key (a fingerprint) 30 more; anything else 100 (it is not one of ours).
WCU_TABLE = {"EXACTLY": 2, "STARTS_WITH": 2, "ENDS_WITH": 2, "CONTAINS": 10, "CONTAINS_WORD": 10}
WCU_TRANSFORM, WCU_RATE, WCU_CUSTOM_KEY, WCU_UNKNOWN = 10, 2, 30, 100


def _wcu(node):
    if not isinstance(node, dict) or len(node) != 1:
        return WCU_UNKNOWN
    (k, v), = node.items()
    if k in ("AndStatement", "OrStatement"):
        return 1 + sum(_wcu(x) for x in v.get("Statements", []))
    if k == "NotStatement":
        return 1 + _wcu(v.get("Statement"))
    if k == "IPSetReferenceStatement":
        return 1
    if k == "ByteMatchStatement":
        return WCU_TABLE.get(v.get("PositionalConstraint"), WCU_UNKNOWN) + WCU_TRANSFORM * sum(1 for t in v.get("TextTransformations", []) if t.get("Type") != "NONE")
    if k == "RateBasedStatement":
        return WCU_RATE + (_wcu(v["ScopeDownStatement"]) if v.get("ScopeDownStatement") else 0) + WCU_CUSTOM_KEY * len(v.get("CustomKeys") or [])
    return WCU_UNKNOWN


def estimate_wcu(rule):
    """The capacity one rule needs, by the table above (CHECK): what the test stand-in for CheckCapacity answers, and what sizes the group."""
    return _wcu(rule.get("Statement"))


def rate_wcu(fields):
    """The capacity a rate rule proposal would need (an address-keyed one and a fingerprint-keyed one differ a great deal)."""
    return estimate_wcu(build_rate_rule(fields, "arn:never"))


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


def answer_rule_name(path):
    return ANSWER_PREFIX + hashlib.sha256(path.encode()).hexdigest()[:12]


def build_block_rule(block_arn, never_arn, priority=0):
    """Enforce group: block what the block IP set lists, except the never-block set."""
    return {"Name": BLOCK_RULE, "Priority": priority,
            "Statement": _wrap({"IPSetReferenceStatement": {"ARN": block_arn}}, never_arn),
            "Action": {"Block": {}}, "VisibilityConfig": _vis(BLOCK_RULE)}


def build_answer_decoy_rule(path, never_arn, response="not_found", priority=0):
    """Enforce group: the answering decoy. WAF's Block with a custom response of a fixed code and
    a fixed body, so the attacker spends its budget on a dead end."""
    r = DECOY_RESPONSES[response]
    name = answer_rule_name(path)
    cond = {"ByteMatchStatement": {
        "SearchString": path.encode("utf-8"), "FieldToMatch": {"UriPath": {}},
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}], "PositionalConstraint": "EXACTLY"}}
    return {"Name": name, "Priority": priority, "Statement": _wrap(cond, never_arn),
            "Action": {"Block": {"CustomResponse": {"ResponseCode": r["code"], "CustomResponseBodyKey": r["key"]}}},
            "RuleLabels": [{"Name": LABEL_DECOY}], "VisibilityConfig": _vis(name)}


def response_bodies(rules):
    """The custom response bodies the rules refer to (and nothing else), from the fixed table."""
    out = {}
    for r in rules:
        k = r.get("Action", {}).get("Block", {}).get("CustomResponse", {}).get("CustomResponseBodyKey")
        for d in DECOY_RESPONSES.values():
            if d["key"] == k:
                out[k] = dict(d["body"])
    return out


def to_count(rule):
    """The same rule as a Count rule (the kill switch's form)."""
    r = copy.deepcopy(rule)
    r["Action"] = {"Count": {}}
    return r


def build_decoy_rule(path, never_arn, priority=0):
    name = decoy_rule_name(path)
    cond = {"ByteMatchStatement": {
        "SearchString": path.encode("utf-8"), "FieldToMatch": {"UriPath": {}},
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        "PositionalConstraint": "EXACTLY"}}
    return {"Name": name, "Priority": priority, "Statement": _wrap(cond, never_arn),
            "Action": {"Count": {}}, "RuleLabels": [{"Name": LABEL_DECOY}], "VisibilityConfig": _vis(name)}


def honeytoken_rule_name(token):
    return HONEY_PREFIX + hashlib.sha256(json.dumps(token, sort_keys=True).encode()).hexdigest()[:12]


def build_honeytoken_rule(token, never_arn, priority=0):
    """A standing Count rule that only LABELS a request that carries a customer-listed honeytoken (an exact path, or an exact header value).
    The fast lane's filter matches the label; the function matches the token again from the policy, so the label alone blocks nothing."""
    if set(token) == {"path"}:
        field, needle = {"UriPath": {}}, token["path"]
    elif set(token) == {"header", "value"}:
        field, needle = {"SingleHeader": {"Name": token["header"]}}, token["value"]
    else:
        raise RuleBuildError("not a honeytoken")
    cond = {"ByteMatchStatement": {"SearchString": needle.encode("utf-8"), "FieldToMatch": field,
                                   "TextTransformations": [{"Priority": 0, "Type": "NONE"}], "PositionalConstraint": "EXACTLY"}}
    name = honeytoken_rule_name(token)
    return {"Name": name, "Priority": priority, "Statement": _wrap(cond, never_arn),
            "Action": {"Count": {}}, "RuleLabels": [{"Name": LABEL_HONEY}], "VisibilityConfig": _vis(name)}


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


def build_rate_block_rule(f, never_arn, priority=0):
    """Enforce group: the same rate rule as the shadow one, with the Block action. Only the promotion code
    calls this, and only for a rate limit a person approved."""
    r = build_rate_rule(f, never_arn, priority)
    r["Action"] = {"Block": {}}
    return r


def build_inline_rate_rule(prefix, limit, window_s, never_arn, block=False, priority=0):
    """The standing rate-based rule WAF evaluates itself: per address, over a path prefix, exempting the never-block set.
    Count in the shadow group; Block in the enforce group only when the customer wrote `inline.rate: block`."""
    r = build_rate_rule({"path_prefix": prefix, "limit": limit, "window_s": window_s, "count_by": "address"}, never_arn, priority)
    r["Name"], r["VisibilityConfig"] = INLINE_RATE, _vis(INLINE_RATE)
    if block:
        r["Action"] = {"Block": {}}
    return r


def tool_rule_name(entry):
    return TOOL_PREFIX + hashlib.sha256(f"{entry['match']}|{entry['case']}|{entry['token']}".encode()).hexdigest()[:12]


def build_tool_token_rule(entry, never_arn, block=False, priority=0):
    """The standing rule for one attack-tool token: the User-Agent header against the token, with the entry's own match kind and case (design 17.2), AND NOT the
    never-block set. Count in the shadow group; Block in the enforce group only for a token the customer wrote as `block`. It drops the request, nothing else."""
    sens = entry["case"] == "sensitive"
    needle = entry["token"] if sens else entry["token"].lower()
    constraint = {"exact": "EXACTLY", "starts_with": "STARTS_WITH", "contains": "CONTAINS", "word": "CONTAINS_WORD"}.get(entry["match"])
    if constraint is None or not 4 <= len(needle) <= 60:
        raise RuleBuildError("not a usable attack-tool token")
    cond = {"ByteMatchStatement": {"SearchString": needle.encode("utf-8"), "FieldToMatch": {"SingleHeader": {"Name": "user-agent"}},
                                   "TextTransformations": [{"Priority": 0, "Type": "NONE" if sens else "LOWERCASE"}], "PositionalConstraint": constraint}}
    name = tool_rule_name(entry)
    return {"Name": name, "Priority": priority, "Statement": _wrap(cond, never_arn), "Action": {"Block": {}} if block else {"Count": {}}, "VisibilityConfig": _vis(name)}


def touches_protected(prefix, protected):
    """A path-prefix rule overlaps a protected path if either is under the other."""
    pre = prefix.rstrip("/")
    return any(q.rstrip("/") == pre or q.startswith(pre + "/") or pre.startswith(q.rstrip("/") + "/") for q in protected) \
        or (prefix == "/" and bool(protected))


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


def enforce_rule_problems(rule, block_arn, never_arn):
    """The self-check for a rule in the enforce group: Block (with at most a fixed custom
    response), 'condition AND NOT never-block set', and no IP set but the product's own."""
    p = []
    act = rule.get("Action")
    if act == {"Block": {}}:
        pass
    elif isinstance(act, dict) and set(act) == {"Block"} and set(act["Block"]) == {"CustomResponse"}:
        cr = act["Block"]["CustomResponse"]
        if not [d for d in DECOY_RESPONSES.values() if cr == {"ResponseCode": d["code"], "CustomResponseBodyKey": d["key"]}]:
            p.append("custom response is not one of the fixed responses")
    else:
        p.append("action must be Block")
    if any(k in n for n in _walk(rule) for k in ("Allow", "Captcha", "Challenge")):
        p.append("an Allow/Captcha/Challenge appears in the rule")
    st = rule.get("Statement", {}).get("AndStatement", {}).get("Statements", [])
    if len(st) != 2 or st[1] != _not_never(never_arn):
        p.append("rule is not 'condition AND NOT never-block set'")
    refs = [n["IPSetReferenceStatement"]["ARN"] for n in _walk(rule) if "IPSetReferenceStatement" in n]
    if any(a not in (block_arn, never_arn) for a in refs):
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
