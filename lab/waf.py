"""A local stand-in for AWS WAF that evaluates the rule JSON REFLEX really writes to (moto) WAF.

WHAT IT EVALUATES: rule groups in order (the shadow group, then the enforce group), rules by priority; AndStatement, OrStatement,
NotStatement, IPSetReferenceStatement (IPv4), ByteMatchStatement on UriPath, SingleHeader, UriPath and QueryString with the text
transformations NONE/LOWERCASE and the five positional constraints; RateBasedStatement per address (IP) over its window, with a
scope-down; the actions Count (non-terminating), Block (with a fixed custom response) and Allow; rule labels with WAF's namespace.

ONE EMULATED MANAGED RULE (lab only, said plainly): a request that carries the text `${jndi:` gets the label AWS's known-bad-inputs group attaches to such a request
(`awswaf:managed:aws:known-bad-inputs:Log4JRCE_QUERYSTRING`), as a Count, so that the 0.4.0 exploit signal has an input here. Nothing else of the managed groups is reproduced.

WHAT IT DOES NOT REPRODUCE (said plainly): managed rule groups, SQLi/XSS/regex/size/geo/label-match/ASN statements, body inspection,
Captcha and Challenge (they are treated as Count and flagged in the log), JA3/JA4 aggregation (a custom-key rate rule never matches here),
forwarded-IP configuration, IPv6, WCU limits, and above all WAF's timing: real WAF applies an IP set or rule update after a delay it does not
document (check) and counts rate-based rules approximately and not instantly; here an update is visible when `refresh()` is called, which the
runner does after a configurable simulated propagation delay, and a rate rule counts exactly over a sliding window of simulated time."""
import hashlib
import ipaddress
from collections import defaultdict, deque

ACCOUNT = "111122223333"
ACL_ID = "11111111-2222-3333-4444-555555555555"


def _cidrs(addresses):
    out = []
    for a in addresses:
        try:
            out.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            continue
    return out


def _transform(value, transforms):
    for t in sorted(transforms or [], key=lambda x: x.get("Priority", 0)):
        if t.get("Type") == "LOWERCASE":
            value = value.lower()
    return value


def _field(req, ftm):
    if "UriPath" in ftm:
        return req["uri"]
    if "QueryString" in ftm:
        return req["args"]
    if "SingleHeader" in ftm:
        want = ftm["SingleHeader"]["Name"].lower()
        for k, v in req["headers"]:
            if k.lower() == want:
                return v
        return None
    return None


class StandInWaf:
    """groups: list of (group name, rule group ARN); aws: reflex.aws_io.Aws on the moto account; logs go to `log` (a list)."""

    def __init__(self, aws, groups, region="us-east-1", acl_name="example-fw-test", account=ACCOUNT):
        self.aws, self.groups = aws, groups
        self.region, self.acl_name, self.account = region, acl_name, account
        self.compiled = []             # [(group name, [rules sorted by priority])]
        self.sets = {}                 # ARN -> [networks]
        self.rate = defaultdict(deque)  # (rule name, ip) -> request times
        self.refreshes = 0
        self.refresh()

    # ---- what the stand-in believes WAF holds right now -------------------------------------------------
    def refresh(self):
        """Read the rule groups and every IP set they name from (moto) WAF. Called after REFLEX writes and the simulated propagation delay."""
        compiled, sets = [], {}
        for name, arn in self.groups:
            group, _ = self.aws.get_rule_group(arn)
            rules = sorted(group.get("Rules", []), key=lambda r: r.get("Priority", 0))
            compiled.append((name, rules, {k: v for k, v in (group.get("CustomResponseBodies") or {}).items()}))
            for r in rules:
                for node in _walk(r.get("Statement", {})):
                    ref = node.get("IPSetReferenceStatement")
                    if ref and ref["ARN"] not in sets:
                        sets[ref["ARN"]] = _cidrs(self.aws.get_ip_set(ref["ARN"])[0]["Addresses"])
        self.compiled, self.sets = compiled, sets
        self.refreshes += 1

    # ---- statements --------------------------------------------------------------------------------------
    def _match(self, st, req, now, rule_name, count):
        if "AndStatement" in st:
            return all(self._match(s, req, now, rule_name, count) for s in st["AndStatement"]["Statements"])
        if "OrStatement" in st:
            return any(self._match(s, req, now, rule_name, count) for s in st["OrStatement"]["Statements"])
        if "NotStatement" in st:
            return not self._match(st["NotStatement"]["Statement"], req, now, rule_name, count)
        if "IPSetReferenceStatement" in st:
            try:
                ip = ipaddress.ip_address(req["ip"])
            except ValueError:
                return False
            return any(ip in n for n in self.sets.get(st["IPSetReferenceStatement"]["ARN"], []) if n.version == ip.version)
        if "ByteMatchStatement" in st:
            b = st["ByteMatchStatement"]
            hay = _field(req, b["FieldToMatch"])
            if hay is None:
                return False
            needle = b["SearchString"]
            needle = needle.decode("utf-8", "replace") if isinstance(needle, bytes) else str(needle)
            hay, needle = _transform(hay, b.get("TextTransformations")), _transform(needle, b.get("TextTransformations"))
            pc = b["PositionalConstraint"]
            return {"EXACTLY": hay == needle, "STARTS_WITH": hay.startswith(needle), "ENDS_WITH": hay.endswith(needle),
                    "CONTAINS": needle in hay, "CONTAINS_WORD": needle in hay.replace("/", " ").replace("_", " ").split()}.get(pc, False)
        if "RateBasedStatement" in st:
            rb = st["RateBasedStatement"]
            if rb.get("AggregateKeyType") != "IP":
                return False                                   # custom keys (JA3/JA4, headers) are not reproduced
            scope = rb.get("ScopeDownStatement")
            if scope is not None and not self._match(scope, req, now, rule_name, count):
                return False
            window = rb.get("EvaluationWindowSec", 300)
            q = self.rate[(rule_name, req["ip"])]
            if count:
                q.append(now)
            while q and q[0] <= now - window:
                q.popleft()
            return len(q) > rb["Limit"]
        return False                                           # an unsupported statement never matches (and the doc above says so)

    # ---- one request ------------------------------------------------------------------------------------
    def evaluate(self, req, now):
        """req: {ip, uri, args, headers [(k, v)], method}. Returns the decision: action, terminating rule, labels, response, and the log fields."""
        labels, nonterm, groups_log = [], [], []
        decision = {"action": "ALLOW", "rule": "Default_Action", "code": None, "body": None}
        for gname, rules, bodies in self.compiled:
            entry = {"ruleGroupId": gname, "terminatingRule": None, "nonTerminatingMatchingRules": [], "excludedRules": None}
            for r in rules:
                # rate statements count every request that reaches them (WAF counts the rule's scope), but not twice for one request
                inner = r["Statement"]
                if not self._match(inner, req, now, r["Name"], True):
                    continue
                act = r["Action"]
                for lab in r.get("RuleLabels", []):
                    labels.append(f"awswaf:{self.account}:rulegroup:{gname}:{lab['Name']}")
                if "Block" in act:
                    cr = act["Block"].get("CustomResponse") or {}
                    body = (bodies.get(cr.get("CustomResponseBodyKey")) or {}).get("Content") if cr else None
                    entry["terminatingRule"] = {"ruleId": r["Name"], "action": "BLOCK", "ruleMatchDetails": None}
                    groups_log.append(entry)
                    decision = {"action": "BLOCK", "rule": r["Name"], "group": gname, "code": cr.get("ResponseCode", 403), "body": body}
                    return self._log(req, now, decision, labels, nonterm, groups_log)
                if "Allow" in act:
                    decision = {"action": "ALLOW", "rule": r["Name"], "group": gname, "code": None, "body": None}
                    groups_log.append(entry)
                    return self._log(req, now, decision, labels, nonterm, groups_log)
                entry["nonTerminatingMatchingRules"].append({"ruleId": r["Name"], "action": "COUNT"})
                nonterm.append({"ruleId": r["Name"], "action": "COUNT"})
            groups_log.append(entry)
        return self._log(req, now, decision, labels, nonterm, groups_log)

    def _log(self, req, now, decision, labels, nonterm, groups_log):
        rid = hashlib.sha256(f"{now}|{req['ip']}|{req['uri']}|{req.get('seq', 0)}".encode()).hexdigest()[:24]
        rec = {"timestamp": int(now * 1000), "formatVersion": 1,
               "webaclId": f"arn:aws:wafv2:{self.region}:{self.account}:regional/webacl/{self.acl_name}/{ACL_ID}",
               "terminatingRuleId": decision["rule"], "terminatingRuleType": "REGULAR" if decision["rule"] != "Default_Action" else "REGULAR",
               "action": decision["action"], "terminatingRuleMatchDetails": [], "httpSourceName": "ALB",
               "httpSourceId": f"{self.account}-app/example-alb/50dc6c495c0c9188",
               "ruleGroupList": [g for g in groups_log if g["terminatingRule"] or g["nonTerminatingMatchingRules"]],
               "rateBasedRuleList": [], "nonTerminatingMatchingRules": nonterm, "requestHeadersInserted": None,
               "responseCodeSent": decision["code"] if decision["action"] == "BLOCK" else None,
               "httpRequest": {"clientIp": req["ip"], "country": "ZZ",
                               "headers": [{"name": k, "value": v} for k, v in req["headers"]],
                               "uri": req["uri"], "args": req["args"], "httpVersion": "HTTP/1.1", "httpMethod": req["method"], "requestId": "1-" + rid}}
        if MANAGED_EMULATION_MARK in _blob(req):          # the lab's emulation of one managed rule (see the module doc): the label AWS's own group would attach
            labels = labels + [MANAGED_EMULATION_LABEL]
        if labels:
            rec["labels"] = [{"name": n} for n in labels]
        return decision, rec


MANAGED_EMULATION_MARK = "${jndi:"
MANAGED_EMULATION_LABEL = "awswaf:managed:aws:known-bad-inputs:Log4JRCE_QUERYSTRING"


def _blob(req):
    return (req.get("uri") or "") + "?" + (req.get("args") or "") + " " + " ".join(f"{k}: {v}" for k, v in req.get("headers", []))


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)
