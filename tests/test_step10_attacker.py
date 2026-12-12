"""Step 10: the three traits of an automated, model-driven attacker, as far as WAF logs alone allow."""
from helpers import lines
from reflex.contracts import check_proposal, default_policy
from reflex.heuristics import propose
from reflex.waf_summary import summarise_waf

NOW = "2026-12-12T10:20:00Z"


def pol():
    p = default_policy()
    p["decoy_paths"]["confirmed"] = ["/.env", "/backup.zip", "/admin/debug"]
    return p


def run(name):
    p = pol()
    return summarise_waf(lines(name), p["decoy_paths"]["suggested"]), propose(summarise_waf(lines(name), p["decoy_paths"]["suggested"]), p, NOW)


def names(ps):
    return {p["source"]["name"] for p in ps}


def test_automated_attacker_fires_all_three():
    s, ps = run("waf_automated_attacker.jsonl")
    assert all(check_proposal(p) == [] for p in ps)
    assert {"decoy_hit", "path_mutation", "rotating_actor"} <= names(ps)
    rot = [p for p in ps if p["source"]["name"] == "rotating_actor"]
    assert len(rot) == 1 and rot[0]["kind"] == "rate_limit"
    assert rot[0]["fields"]["count_by"] == "ja4_path" and rot[0]["fields"]["path_prefix"] == "/api"
    mut = [p for p in ps if p["source"]["name"] == "path_mutation"]
    assert {p["kind"] for p in mut} == {"watch_address", "rate_limit"}
    assert {p["fields"]["count_by"] for p in mut if p["kind"] == "rate_limit"} == {"address"}
    # the honest clients are never named
    assert not [p for p in ps if p["kind"] == "watch_address" and p["fields"]["address"].startswith("198.51.100.")]


def test_same_logs_without_rotation_do_not_fire_rotating_actor():
    s, ps = run("waf_attacker_norotation.jsonl")
    assert "rotating_actor" not in names(ps)
    assert {"decoy_hit", "path_mutation"} <= names(ps)         # the other two traits remain
    assert s["actors"][0]["addresses"] == 1


def test_honest_and_regular_scanners_do_not_look_like_mutation():
    for name in ("waf_normal.jsonl", "waf_history.jsonl", "waf_empty.jsonl", "waf_decoy_probe.jsonl"):
        _, ps = run(name)
        assert "path_mutation" not in names(ps) and "rotating_actor" not in names(ps), name


def test_regular_rotation_still_counts_as_rotating_but_not_as_mutation():
    # the older sample has an even two-second gap: a word-list rhythm, so not "feedback" mutation
    _, ps = run("waf_rotating.jsonl")
    assert "rotating_actor" in names(ps) and "path_mutation" not in names(ps)


def test_thresholds_come_from_policy_and_ids_are_stable():
    p = pol()
    p["thresholds"]["rotation_min_addresses"] = 50
    s = summarise_waf(lines("waf_automated_attacker.jsonl"), p["decoy_paths"]["suggested"])
    assert "rotating_actor" not in names(propose(s, p, NOW))
    a, b = run("waf_automated_attacker.jsonl")[1], run("waf_automated_attacker.jsonl")[1]
    assert a == b and len({x["id"] for x in a}) == len(a)


def test_hostile_text_never_reaches_these_proposals():
    _, ps = run("waf_hostile.jsonl")
    assert not (names(ps) & {"path_mutation", "rotating_actor"})


# ---- rate limits with custom keys, through validate, build, replay and the shadow group --------
import copy
import json

import pytest

from reflex import apply as ap
from reflex import rulebuilder as rb
from reflex import scoring
from reflex.heuristics import make
from reflex.validate import Context, validate_batch, validate_one
from reflex.waf_summary import parse_waf_line

NEVER = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-never-block/22222222-2222-2222-2222-222222222222"


class BCtx:
    never_block_arn = NEVER


def rate(count_by, prefix="/api", limit=30, ev=None):
    return make("rate_limit", {"path_prefix": prefix, "limit": limit, "window_s": 300, "count_by": count_by}, "r", "t",
                ev or [{"table": "actors", "key": FPA}], NOW)


FPA = "t13d1717h2_5b57614c22b0_f2748d6cd58d"


def ctx():
    p = pol()
    return Context(policy=p, summary=summarise_waf(lines("waf_automated_attacker.jsonl"), p["decoy_paths"]["suggested"]))


def test_fingerprint_rate_rule_uses_a_custom_key_and_the_never_block_exemption():
    kind, rule = rb.build(rate("ja4_path"), BCtx)
    assert kind == "rule" and rule["Action"] == {"Count": {}}
    rs = rule["Statement"]["AndStatement"]["Statements"][0]["RateBasedStatement"]
    assert rs["AggregateKeyType"] == "CUSTOM_KEYS" and rs["CustomKeys"] == [{"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}]
    assert rs["ScopeDownStatement"]["ByteMatchStatement"]["PositionalConstraint"] == "STARTS_WITH"
    assert rb.rule_problems(rule, None, "w", NEVER) == []
    _, ja3 = rb.build(rate("ja3_path"), BCtx)
    assert ja3["Statement"]["AndStatement"]["Statements"][0]["RateBasedStatement"]["CustomKeys"] == [{"JA3Fingerprint": {"FallbackBehavior": "NO_MATCH"}}]
    _, ip = rb.build(rate("address"), BCtx)
    assert ip["Statement"]["AndStatement"]["Statements"][0]["RateBasedStatement"]["AggregateKeyType"] == "IP"
    assert rb.rate_rule_name(rate("ja4_path")["fields"]) != rb.rate_rule_name(rate("address")["fields"])
    with pytest.raises(rb.RuleBuildError):
        rb.build(rate("address", limit=2), BCtx)


def test_rate_validation_looks_the_evidence_up():
    c = ctx()
    assert validate_one(rate("ja4_path"), c) == []
    assert validate_one(rate("address"), c) == []
    assert "evidence check" in " ".join(validate_one(rate("ja3_path"), c))              # wrong fingerprint type
    assert "evidence check" in " ".join(validate_one(rate("ja4_path", "/admin"), c))    # not the actor's prefix
    assert "evidence check" in " ".join(validate_one(rate("ja4_path", ev=[{"table": "actors", "key": "t13d0000h2_x_y"}]), c))
    assert "evidence check" in " ".join(validate_one(rate("ja4_path", ev=[{"table": "paths", "key": "/api"}]), c))
    assert "lowest" in " ".join(validate_one(rate("address", limit=5), c))
    assert validate_one(rate("address", prefix="/"), c)
    c.policy["caps"]["shadow_rate_rules_total"] = 0
    assert "cap" in " ".join(validate_one(rate("address"), c))
    c2 = ctx()
    c2.wcu_capacity = 3
    assert "capacity" in " ".join(validate_one(rate("address"), c2))


def test_everything_the_heuristics_propose_for_the_attacker_validates():
    c = ctx()
    ps = propose(c.summary, c.policy, NOW)
    c.stored_records = None
    vs = validate_batch(ps, c)
    assert all(v["ok"] for v in vs), [v for v in vs if not v["ok"]]


def test_replay_of_a_rate_rule_counts_only_what_is_past_the_limit():
    recs = [parse_waf_line(x) for x in lines("waf_automated_attacker.jsonl")]
    p = pol()
    p["scoring"]["breadth_requests_max_share"] = p["scoring"]["breadth_clients_max_share"] = 0.99
    r = scoring.replay(rate("ja4_path"), recs, p)
    assert r["verdict"] == "pass" and r["matches"] > 50
    # honest browsers share one fingerprint too: a limit counted by it would hit them, and the score says so
    honest = [parse_waf_line(x) for x in lines("waf_history.jsonl")]
    hp = make("rate_limit", {"path_prefix": "/p", "limit": 10, "window_s": 600, "count_by": "ja4_path"}, "r", "t",
              [{"table": "actors", "key": "x"}], NOW)
    out = scoring.replay(hp, honest, p)
    assert out["verdict"] == "fail" and "established clients hit" in out["failures"]
    # a limit nobody reaches matches nothing, which proves nothing
    assert scoring.replay(rate("address", limit=100000), recs, p)["matches"] == 0


def test_rate_rules_are_written_into_the_count_only_shadow_group(env):
    aws, cfg = env
    ps = [rate("ja4_path"), rate("address")]
    res = ap.apply_validated(aws, cfg, ps, NOW)
    assert {r["state"] for r in res} == {"shadow"}
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    rates = [r for r in group["Rules"] if r["Name"].startswith("reflex-rate-")]
    assert len(rates) == 2 and all(r["Action"] == {"Count": {}} for r in group["Rules"])
    assert "Block" not in json.dumps(rb.to_jsonable(group))
    for r in group["Rules"]:
        assert rb.rule_problems(r, cfg.names, cfg.watch_set_arn, cfg.never_block_arn) == []


def test_automated_attacker_through_the_chain_into_shadow_only(env, monkeypatch):
    import gzip

    import boto3

    from helpers import FIX
    from reflex import stages
    from reflex.aws_io import Aws
    aws, cfg = env
    monkeypatch.setattr(Aws, "list_keys", lambda self, b, p, since=None, limit=500: [
        (o["Key"], o["Size"]) for o in boto3.client("s3").list_objects_v2(Bucket=b, Prefix=p).get("Contents", [])][-limit:])
    policy = {"mode": "observe", "decoy_paths": {"confirmed": ["/.env"]},
              "scoring": {"breadth_requests_max_share": 0.9, "breadth_clients_max_share": 0.9}}
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy))
    base = "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/00/"
    for k, name in (("a", "waf_history.jsonl"), ("b", "waf_automated_attacker.jsonl")):
        boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=base + k + ".log.gz", Body=gzip.compress((FIX / name).read_bytes()))
    t = "2026-12-12T10:16:00Z"
    stages.summarise(aws, cfg, t)
    assert stages.propose(aws, cfg, t)["proposed"] >= 6
    stages.validate(aws, cfg, t)
    assert stages.score_stage(aws, cfg, t)["cleared"] >= 4
    stages.apply_stage(aws, cfg, "2026-12-12T10:20:00Z")
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    names_ = [r["Name"] for r in group["Rules"]]
    assert any(n.startswith("reflex-rate-") for n in names_)
    assert all(r["Action"] == {"Count": {}} for r in group["Rules"]) and "Block" not in json.dumps(rb.to_jsonable(group))
    assert "203.0.113.130/32" in aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"]
    kinds = {r["kind"] for r in aws.query_state(cfg.ledger_table, "shadow")}
    assert {"rate_limit", "watch_address", "decoy_path"} <= kinds
