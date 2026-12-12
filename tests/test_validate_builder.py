import copy
import random
import string

import pytest

from helpers import lines
from reflex import rulebuilder as rb
from reflex.contracts import SLICE_KINDS, default_policy
from reflex.heuristics import make, propose
from reflex.names import Names
from reflex.validate import Context, validate_batch, validate_one
from reflex.waf_summary import parse_waf_line, summarise_waf

NOW = "2026-12-12T10:20:00Z"
NAMES = Names()
WATCH = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-watch/11111111-1111-1111-1111-111111111111"
NEVER = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-never-block/22222222-2222-2222-2222-222222222222"


class BCtx:
    never_block_arn = NEVER


def policy():
    p = default_policy()
    p["decoy_paths"]["confirmed"] = ["/.env", "/backup.zip", "/admin/debug"]
    return p


def ctx_for(name="waf_decoy_probe.jsonl", pol=None, records=False):
    pol = pol or policy()
    s = summarise_waf(lines(name), pol["decoy_paths"]["suggested"] + ["/admin/debug"])
    recs = [parse_waf_line(x) for x in lines("waf_history.jsonl")] if records else None
    return Context(policy=pol, summary=s, stored_records=recs), s


def test_good_proposals_pass():
    c, s = ctx_for()
    ps = propose(s, c.policy, NOW)
    vs = validate_batch(ps, c)
    assert ps and all(v["ok"] for v in vs), vs


def prop(kind, fields, ev, reason="Because."):
    return make(kind, fields, reason, "test", ev, NOW)


def test_evidence_is_looked_up_not_trusted():
    c, _ = ctx_for()
    # an address that is not attacking
    p = prop("watch_address", {"address": "203.0.113.200/32"}, [{"table": "addresses", "key": "203.0.113.200"}])
    assert "evidence check" in " ".join(validate_one(p, c))
    # a real address, but below the floor (one request)
    p = prop("watch_address", {"address": "198.51.100.10/32"}, [{"table": "addresses", "key": "198.51.100.10"}])
    c.policy["thresholds"]["evidence_floor_requests"] = 10 ** 6
    assert "evidence check" in " ".join(validate_one(p, c))
    # evidence naming a different address than the proposal
    c.policy["thresholds"]["evidence_floor_requests"] = 5
    p = prop("watch_address", {"address": "203.0.113.71/32"}, [{"table": "addresses", "key": "203.0.113.70"}])
    assert "evidence check" in " ".join(validate_one(p, c))


@pytest.mark.parametrize("addr,why", [
    ("203.0.113.0/24", "wider"), ("10.1.2.3/32", "private"), ("127.0.0.1/32", "private"),
    ("169.254.169.254/32", "private"), ("224.0.0.1/32", "private"), ("2001:db8::1/128", "IPv6"),
    ("0.0.0.0/0", "wider")])
def test_address_limits(addr, why):
    c, _ = ctx_for()
    key = addr.split("/")[0]
    p = prop("watch_address", {"address": addr}, [{"table": "addresses", "key": key}])
    assert why in " ".join(validate_one(p, c))


def test_never_block_and_proxy_lists():
    c, _ = ctx_for()
    c.policy["never_block"] = ["203.0.113.70/32"]
    p = prop("watch_address", {"address": "203.0.113.70/32"}, [{"table": "addresses", "key": "203.0.113.70"}])
    assert "never-block" in " ".join(validate_one(p, c))
    c.policy["never_block"] = []
    c.never_block = ["203.0.113.0/24"]            # from the IP set
    assert "never-block" in " ".join(validate_one(p, c))
    c.never_block = []
    c.policy["proxy_list"] = ["203.0.113.70"]
    assert "never-block" in " ".join(validate_one(p, c))


def test_decoy_rules():
    c, _ = ctx_for(records=True)
    ok = prop("decoy_path", {"path": "/.env", "mode": "count"}, [{"table": "decoy_hits", "key": "203.0.113.50 /.env"}])
    assert validate_one(ok, c) == []
    # no hit for this path in the summary
    nohit = prop("decoy_path", {"path": "/backup.zip", "mode": "count"}, [{"table": "decoy_hits", "key": "x /backup.zip"}])
    c2, _ = ctx_for("waf_normal.jsonl")
    assert "evidence check" in " ".join(validate_one(nohit, c2))
    # unconfirmed
    c.policy["decoy_paths"]["confirmed"] = []
    assert "confirmed" in " ".join(validate_one(ok, c))
    c.policy["decoy_paths"]["confirmed"] = ["/.env"]
    # protected
    c.policy["protected_paths"] = ["/.env"]
    assert "protected" in " ".join(validate_one(ok, c))
    c.policy["protected_paths"] = []
    # root and whitespace
    for bad in ("/", "/a b", "/a\tb"):
        q = prop("decoy_path", {"path": bad, "mode": "count"}, [{"table": "decoy_hits", "key": "x"}])
        assert validate_one(q, c)
    # capacity
    c.wcu_capacity = 3
    assert "capacity" in " ".join(validate_one(ok, c))


def test_decoy_precheck_refuses_path_an_established_client_uses():
    c, s = ctx_for("waf_history.jsonl", records=True)
    ps = [p for p in propose(s, c.policy, NOW) if p["kind"] == "decoy_path"]
    vs = {p["fields"]["path"]: validate_one(p, c) for p in ps}
    assert vs["/admin/debug"] and "established" in " ".join(vs["/admin/debug"])
    assert vs["/.env"] == []


def test_slice_refuses_other_kinds():
    c, _ = ctx_for()
    p = prop("path_match", {"path": "/x", "match": "exact"}, [{"table": "paths", "key": "/x"}])
    assert "not available in this slice" in validate_one(p, c)[0]


def test_reason_must_be_clean_and_schema_enforced():
    c, _ = ctx_for()
    p = prop("watch_address", {"address": "203.0.113.70/32"}, [{"table": "addresses", "key": "203.0.113.70"}],
             reason="see http://evil.example/ now")
    assert "reason" in " ".join(validate_one(p, c))
    assert validate_one({"kind": "watch_address", "fields": {"address": "203.0.113.70/32"}}, c)


def test_batch_cap_duplicates_and_non_objects():
    c, s = ctx_for()
    ps = propose(s, c.policy, NOW)
    c.policy["caps"]["proposals_per_run"] = 2
    vs = validate_batch(ps + ps[:1] + ["block everything"], c)
    assert sum(v["ok"] for v in vs) == 2
    assert any("cap: proposals per run" in " ".join(v["reasons"]) for v in vs)
    assert vs[-1]["ok"] is False


# ---- rule builder ---------------------------------------------------------
def test_decoy_rule_shape():
    kind, rule = rb.build(prop("decoy_path", {"path": "/.env", "mode": "count"}, [{"table": "decoy_hits", "key": "x"}]), BCtx)
    assert kind == "rule" and rb.rule_problems(rule, NAMES, WATCH, NEVER) == []
    assert rule["Action"] == {"Count": {}}
    bm = rule["Statement"]["AndStatement"]["Statements"][0]["ByteMatchStatement"]
    assert bm["SearchString"] == b"/.env" and bm["PositionalConstraint"] == "EXACTLY"


def test_watch_add_and_refusals():
    assert rb.build(prop("watch_address", {"address": "203.0.113.5"}, [{"table": "addresses", "key": "x"}]), BCtx) == ("watch_add", "203.0.113.5/32")
    with pytest.raises(rb.RuleBuildError):
        rb.build(prop("watch_address", {"address": "2001:db8::1"}, [{"table": "addresses", "key": "x"}]), BCtx)
    with pytest.raises(rb.RuleBuildError):
        rb.build({"kind": "rate_limit", "fields": {}}, BCtx)
    with pytest.raises(rb.RuleBuildError):
        rb.build({"kind": "decoy_path", "fields": {"path": "/x", "mode": "answer"}}, BCtx)


def test_self_check_catches_tampering():
    _, rule = rb.build(prop("decoy_path", {"path": "/.env", "mode": "count"}, [{"table": "decoy_hits", "key": "x"}]), BCtx)
    for mutate in (lambda r: r.update(Action={"Block": {}}),
                   lambda r: r["Statement"]["AndStatement"]["Statements"].pop(),
                   lambda r: r["Statement"]["AndStatement"]["Statements"].append(
                       {"IPSetReferenceStatement": {"ARN": "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/customer-list/x"}})):
        r = copy.deepcopy(rule)
        mutate(r)
        assert rb.rule_problems(r, NAMES, WATCH, NEVER)
    assert rb.rule_problems(rb.build_watch_rule(WATCH, NEVER), NAMES, WATCH, NEVER) == []


def test_property_every_built_rule_is_exempt_count_only_and_own_sets_only():
    rnd = random.Random(1234)
    alphabet = string.ascii_letters + string.digits + "/._-%~!$&'()*+,;=:@[]{}|\\^\"<>`#?"
    built = 0
    for _ in range(3000):
        path = "/" + "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 150)))
        p = {"id": "p-0000000000000000", "kind": "decoy_path", "fields": {"path": path, "mode": "count"},
             "reason": "r", "source": {"type": "heuristic", "name": "t"},
             "evidence": [{"table": "decoy_hits", "key": "k"}], "created": NOW}
        kind, rule = rb.build(p, BCtx)
        assert rb.rule_problems(rule, NAMES, WATCH, NEVER) == []
        assert rule["Statement"]["AndStatement"]["Statements"][0]["ByteMatchStatement"]["SearchString"] == path.encode()
        built += 1
    assert built == 3000


def test_jsonable_roundtrip():
    _, rule = rb.build(prop("decoy_path", {"path": "/.env", "mode": "count"}, [{"table": "decoy_hits", "key": "x"}]), BCtx)
    assert rb.from_jsonable(rb.to_jsonable(rule)) == rule
    assert rb.digest(rule) == rb.digest(copy.deepcopy(rule))
