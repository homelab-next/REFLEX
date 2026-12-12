"""Step 13: the kill switch, the circuit breaker, the drift check, the 'connected to the web ACL?'
check, and THE DRILL: promote, pull the switch, prove every enforce rule is Count."""
import json

import boto3
import pytest

import pipe
from pipe import T4
from reflex import apply as ap
from reflex import breaker, checks, enforce, handlers, kill, stages
from reflex import rulebuilder as rb
from reflex.aws_io import Aws, parse_waf_arn
from reflex.contracts import check_policy
from test_enforce import LOGS, enforce_state, policy, scored

T5 = "2026-12-13T10:50:00Z"
VIS = {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "x"}


def shadow_rules(aws, cfg):
    return aws.get_rule_group(cfg.shadow_group_arn)[0]["Rules"]


def blocking(aws, cfg):
    """Everything in the firewall objects that could block: any non-Count rule, any block-set entry."""
    out = []
    for arn in (cfg.shadow_group_arn, cfg.enforce_group_arn):
        out += [r["Name"] for r in aws.get_rule_group(arn)[0]["Rules"] if r["Action"] != {"Count": {}}]
    return out, aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]


# ---- THE DRILL ----------------------------------------------------------------------------------------
def test_the_drill_promote_pull_the_switch_every_enforce_rule_is_count(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    # 1. promote: the product really is blocking
    assert stages.apply_stage(aws, cfg, T4)["promoted"] >= 2
    g, block = enforce_state(aws, cfg)
    assert block and any("Block" in r["Action"] for r in g["Rules"])
    assert any(r["Name"].startswith(rb.ANSWER_PREFIX) for r in g["Rules"])
    watching_before = set(aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"])
    # 2. pull the switch (through the handler a person would invoke)
    for k, v in (("PREFIX", "example-fw"), ("WORK_BUCKET", cfg.work_bucket), ("SNAPSHOT_BUCKET", cfg.snapshot_bucket),
                 ("ENFORCE_GROUP_ARN", cfg.enforce_group_arn), ("SHADOW_GROUP_ARN", cfg.shadow_group_arn),
                 ("BLOCK_SET_ARN", cfg.block_set_arn), ("WATCH_SET_ARN", cfg.watch_set_arn), ("HALT_PARAM", cfg.halt_param)):
        monkeypatch.setenv(k, v)
    out = handlers.kill_handler({"reason": "drill"})
    # 3. everything is Count, within one run
    non_count, block_after = blocking(aws, cfg)
    assert non_count == [] and block_after == []
    g2, _ = enforce_state(aws, cfg)
    assert all(r["Action"] == {"Count": {}} for r in g2["Rules"])
    assert g2["Rules"] == [] and "CustomResponseBodies" not in g2 or not g2.get("CustomResponseBodies")
    assert "Block" not in json.dumps(rb.to_jsonable(g2)) and "CustomResponse" not in json.dumps(rb.to_jsonable(shadow_rules(aws, cfg)))
    assert set(block) <= set(aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"])          # addresses are watched again
    moved = [r for r in shadow_rules(aws, cfg) if r["Name"].startswith(rb.ANSWER_PREFIX)]
    assert moved and all(r["Action"] == {"Count": {}} for r in moved)                       # the answering decoy keeps counting
    assert out["addresses_moved"] == len(block) and out["rules_moved"] >= 1 and out["left_in_enforce"] == 0
    assert watching_before <= set(aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"])
    # 4. the halt flag is set and promotion is refused until a person changes it
    assert boto3.client("ssm").get_parameter(Name=cfg.halt_param)["Parameter"]["Value"] == "halted"
    assert stages.apply_stage(aws, cfg, T5)["promoted"] == 0
    assert blocking(aws, cfg) == ([], [])
    # 5. the alert is there, and 'resume as before' is a roll back of the snapshots taken first
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any(a["title"].startswith("Kill switch pulled") and a["severity"] == "critical" for a in alerts)
    snap = [k for k in out["snapshots"] if "example-fw-block/" in k][0]
    with pytest.raises(enforce.RollbackError, match="halted"):                       # v0.1.1: a restore cannot undo the kill while it is pulled
        enforce.rollback(aws, cfg, snap, "2026-12-13T11:00:00Z")
    assert blocking(aws, cfg) == ([], [])
    # 6. a person resumes by changing the flag, and only then can the snapshots be restored
    boto3.client("ssm").put_parameter(Name=cfg.halt_param, Type="String", Value="resumed", Overwrite=True)
    assert enforce.effective_mode(aws, cfg, {"mode": "enforce"}) == "enforce"
    enforce.rollback(aws, cfg, snap, "2026-12-13T11:00:00Z")
    assert enforce_state(aws, cfg)[1] == block


def test_the_drill_in_observe_mode_is_a_no_op_that_still_halts(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, {"decoy_paths": {"confirmed": ["/.env"]}})
    out = kill.kill(aws, cfg, T4)
    assert out["addresses_moved"] == 0 and out["rules_moved"] == 0 and blocking(aws, cfg) == ([], [])
    assert aws.get_parameter(cfg.halt_param) == "halted"


def test_kill_needs_no_ledger_no_queue_no_model_and_survives_a_hand_edit(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    boto3.client("dynamodb").delete_table(TableName=cfg.ledger_table)          # the agent's memory is gone
    p = parse_waf_arn(cfg.enforce_group_arn)
    orig = Aws.update_rule_group
    state = {"n": 0}

    def edited_once(self, arn, group, rules, token, bodies=None):
        if arn == cfg.enforce_group_arn and state["n"] == 0:                       # a person edits between our read and our write
            state["n"] += 1
            boto3.client("wafv2").update_rule_group(Name=p["name"], Scope="REGIONAL", Id=p["id"], Rules=group["Rules"],
                                                    VisibilityConfig=group["VisibilityConfig"], LockToken=token,
                                                    **({"CustomResponseBodies": group["CustomResponseBodies"]} if group.get("CustomResponseBodies") else {}))
        return orig(self, arn, group, rules, token, bodies)
    monkeypatch.setattr(Aws, "update_rule_group", edited_once)
    out = kill.kill(aws, cfg, T4)
    assert state["n"] == 1 and blocking(aws, cfg) == ([], []) and out["left_in_enforce"] == 0


def test_if_the_shadow_group_cannot_take_the_rules_they_stay_in_enforce_as_count(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    orig = Aws.update_rule_group

    def refuse_shadow(self, arn, *a, **k):
        if arn == cfg.shadow_group_arn:
            from botocore.exceptions import ClientError
            raise ClientError({"Error": {"Code": "WAFLimitsExceededException", "Message": "capacity"}}, "UpdateRuleGroup")
        return orig(self, arn, *a, **k)
    monkeypatch.setattr(Aws, "update_rule_group", refuse_shadow)
    out = kill.kill(aws, cfg, T4)
    g, block = enforce_state(aws, cfg)
    assert out["left_in_enforce"] >= 1 and block == []
    assert g["Rules"] and all(r["Action"] == {"Count": {}} for r in g["Rules"])       # still cannot block
    assert blocking(aws, cfg) == ([], [])


# ---- circuit breaker ----------------------------------------------------------------------------------------
def rec(ts, ip, action="ALLOW", rule="Default_Action", group=None):
    d = {"timestamp": ts, "action": action, "terminatingRuleId": rule, "ruleGroupList": [],
         "httpRequest": {"clientIp": ip, "uri": "/", "country": "US", "headers": []}}
    if group:
        d["ruleGroupList"] = [{"ruleGroupId": group, "terminatingRule": {"ruleId": rule, "action": "BLOCK"}}]
    return json.dumps(d)


def put(cfg, lines, i=0):
    import gzip
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=f"{pipe.BASE}b{i}.log.gz", Body=gzip.compress("\n".join(lines).encode()))


def breaker_env(env, monkeypatch, lines, **pol):
    aws, cfg = pipe.setup(env, monkeypatch, policy(**pol), [])
    import dataclasses
    cfg = dataclasses.replace(cfg, kill_function="example-fw-kill")
    calls = []
    monkeypatch.setattr(Aws, "invoke_function", lambda self, name, payload: calls.append((name, payload)) or kill.kill(aws, cfg, "2026-12-12T10:30:00Z", payload["reason"]))
    put(cfg, lines)
    return aws, cfg, calls


def test_breaker_trips_and_pulls_the_kill_switch(env, monkeypatch):
    lines = [rec(1797069600000 + i, f"198.51.100.{i % 9 + 1}") for i in range(80)] + \
            [rec(1797069700000 + i, "203.0.113.5", "BLOCK", "reflex-rate-0123456789ab", "example-fw-enforce") for i in range(20)]      # 20 percent
    aws, cfg, calls = breaker_env(env, monkeypatch, lines)
    out = breaker.check(aws, cfg, "2026-12-12T10:30:00Z")
    assert out == {"tripped": 1, "total": 100, "blocked": 20, "excluded": 0}
    assert calls == [("example-fw-kill", {"reason": "the circuit breaker tripped"})]
    assert aws.get_parameter(cfg.halt_param) == "halted"
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert {a["title"] for a in alerts} >= {"Circuit breaker tripped", "Kill switch pulled: everything is back to Count"}


def test_breaker_stays_quiet_below_the_threshold_with_few_requests_when_off_and_on_hostile_names(env, monkeypatch):
    base = [rec(1797069600000 + i, "198.51.100.1") for i in range(97)]
    cases = [
        (base + [rec(1797069700000, "203.0.113.5", "BLOCK", "reflex-x")] * 3, {}),                       # 3 percent
        ([rec(1797069700000, "203.0.113.5", "BLOCK", "reflex-x")] * 10, {}),                              # 100 percent, but only 10 requests
        (base + [rec(1797069700000, "203.0.113.5", "BLOCK", "reflex-x")] * 30, {"breaker": {"enabled": False}}),
        # a block by the customer's own rule, or an attacker-chosen string, is not 'the product's own rule'
        (base + [rec(1797069700000, "203.0.113.5", "BLOCK", "customer-rate-rule")] * 40, {}),
        (base + [rec(1797069700000, "203.0.113.5", "BLOCK", "AWSManagedRulesCommonRuleSet", "AWS#reflex-fake")] * 40, {}),
        (base + [rec(1797069700000, "203.0.113.5", "COUNT", "reflex-block-set")] * 40, {}),               # a Count is not a block
        (["not json", "{", "x" * 30000] * 40 + base, {})]
    for lines, pol in cases:
        aws, cfg, calls = breaker_env(env, monkeypatch, lines, **pol)
        assert breaker.check(aws, cfg, "2026-12-12T10:30:00Z")["tripped"] == 0 and calls == []
        boto3.client("s3").delete_object(Bucket=cfg.log_bucket, Key=f"{pipe.BASE}b0.log.gz")
    assert check_policy({"breaker": {"threshold_share": 0.1}}) == [] and check_policy({"breaker": {"enabled": "yes"}})
    from reflex.contracts import default_policy
    assert default_policy()["breaker"]["enabled"] is True and default_policy()["breaker"]["threshold_share"] == 0.05


# ---- drift check -------------------------------------------------------------------------------------------------
def test_drift_check_notices_a_hand_edit_before_the_next_write_and_stops_writing(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    assert checks.drift(aws, cfg, T5) == {"drifted": 0}                  # nothing but the product has written
    ipset, token = aws.get_ip_set(cfg.block_set_arn)
    aws.update_ip_set(cfg.block_set_arn, sorted(set(ipset["Addresses"]) | {"203.0.113.99/32"}), token)     # a person adds an entry
    assert checks.drift(aws, cfg, T5) == {"drifted": 1}
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any("changed outside the product" in a["title"] for a in alerts)
    assert ap.drift_marker(aws, cfg, cfg.names.block_set)
    # the product now refuses to write that set, and the kill switch does not look at the marker
    assert enforce.update_set.__name__ and pytest.raises(enforce.Drifted, enforce.update_set, aws, cfg, cfg.block_set_arn,
                                                         cfg.names.block_set, lambda s: s, T5, "x")
    kill.kill(aws, cfg, T5)
    assert blocking(aws, cfg) == ([], [])


def test_drift_check_with_nothing_written_yet_is_silent(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, policy(), [])
    assert checks.drift(aws, cfg, T5) == {"drifted": 0}


# ---- 'is it connected to the web ACL?' -----------------------------------------------------------------------------------
def make_acl(cfg, name, groups):
    rules = [{"Name": f"ref{i}", "Priority": i, "VisibilityConfig": VIS, "Statement": {"RuleGroupReferenceStatement": {"ARN": arn}},
              **({"OverrideAction": {"Count": {}}} if count else {"OverrideAction": {"None": {}}})} for i, (arn, count) in enumerate(groups)]
    boto3.client("wafv2").create_web_acl(Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}}, VisibilityConfig=VIS, Rules=rules)


def titles(aws, cfg):
    return {json.loads(aws.get_text(cfg.work_bucket, k))["title"] for k, _ in aws.list_keys(cfg.work_bucket, "findings/")}


def test_connected_check_reports_a_missing_or_overridden_connection(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, policy(), [])
    out = checks.connected(aws, cfg, T5)                                 # no web ACL at all
    assert out["shadow_acls"] == 0 and "The shadow group is not connected to any web ACL" in titles(aws, cfg)
    assert "The enforce group is not connected to any web ACL" in titles(aws, cfg)
    make_acl(cfg, "customer-acl", [(cfg.shadow_group_arn, True), (cfg.enforce_group_arn, True)])
    out = checks.connected(aws, cfg, "2026-12-14T10:50:00Z")
    assert out == {"alerts": 1, "shadow_acls": 1, "enforce_acls": 1}      # enforce mode, but the ACL overrides it to Count
    assert "The enforce group is overridden to Count" in titles(aws, cfg)


def test_connected_check_is_quiet_when_both_are_connected_right(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, policy(), [])
    make_acl(cfg, "customer-acl", [(cfg.shadow_group_arn, True), (cfg.enforce_group_arn, False)])
    assert checks.connected(aws, cfg, T5) == {"alerts": 0, "shadow_acls": 1, "enforce_acls": 1}
    # in observe mode a missing enforce reference is only information
    aws2, cfg2 = pipe.setup(env, monkeypatch, {"mode": "observe"}, [])
    assert checks.check_stage(aws2, cfg2, T5)["drifted"] == 0


def test_the_agent_still_has_no_permission_to_connect_anything():
    from pathlib import Path
    for f in (Path(checks.__file__).parent).glob("*.py"):
        text = f.read_text()
        assert "update_web_acl" not in text and "associate_web_acl" not in text, f.name


# ---- v0.1.1: the breaker measures would-be-legitimate traffic -------------------------------------------------------
def _botnet(n_addr=30, per=7, answers=60):
    blocked = [rec(1797069700000 + i, f"203.0.113.{i % n_addr + 1}", "BLOCK", "reflex-block-set", "example-fw-enforce") for i in range(n_addr * per)]
    decoys = [rec(1797069750000 + i, f"203.0.113.{200 + i % 20}", "BLOCK", "reflex-answer-0123456789ab", "example-fw-enforce") for i in range(answers)]
    return blocked, decoys


def test_a_blocked_botnet_and_decoy_answers_do_not_trip_the_breaker(env, monkeypatch):
    blocked, decoys = _botnet()
    legit = [rec(1797069600000 + i, f"198.51.100.{i % 9 + 1}") for i in range(80)]
    aws, cfg, calls = breaker_env(env, monkeypatch, legit + blocked + decoys)           # 270 of 350 requests blocked by the product's own rules
    out = breaker.check(aws, cfg, "2026-12-12T10:30:00Z")
    assert out["tripped"] == 0 and calls == [] and out["total"] == 80 and out["blocked"] == 0 and out["excluded"] == 270


def test_a_rule_that_blocks_established_clients_still_trips_amid_a_blocked_botnet(env, monkeypatch):
    blocked, decoys = _botnet()
    legit = [rec(1797069600000 + i, f"198.51.100.{i % 9 + 1}") for i in range(80)]
    wrong = [rec(1797069800000 + i, f"198.51.100.{i % 9 + 1}", "BLOCK", "reflex-rate-0123456789ab", "example-fw-enforce") for i in range(20)]
    aws, cfg, calls = breaker_env(env, monkeypatch, legit + wrong + blocked + decoys)
    out = breaker.check(aws, cfg, "2026-12-12T10:30:00Z")
    assert out["tripped"] == 1 and out["blocked"] == 20 and len(calls) == 1


def test_the_old_measure_would_have_tripped_on_the_botnet():
    """The attack, shown on the plain count: every one of these is 'blocked by the product'."""
    blocked, decoys = _botnet()
    cfg = type("C", (), {"names": type("N", (), {"enforce_group": "example-fw-enforce"})()})()
    recs = [breaker.parse_waf_line(x) for x in blocked + decoys]
    assert all(breaker.blocked_by_product(r, cfg) for r in recs)


# ---- v0.1.1: the WAF steps come first, and one failing step does not stop the others -------------------------------------
def _promoted(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    assert stages.apply_stage(aws, cfg, T4)["promoted"] >= 2
    return aws, cfg


def test_if_the_halt_parameter_cannot_be_written_the_firewall_is_still_put_back_to_count(env, monkeypatch):
    from botocore.exceptions import ClientError
    aws, cfg = _promoted(env, monkeypatch)

    def refuse(self, name, value):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "PutParameter")
    monkeypatch.setattr(Aws, "put_parameter", refuse)
    out = kill.kill(aws, cfg, T5)
    assert blocking(aws, cfg) == ([], [])                                  # nothing can block
    assert out["halted"] == 0 and any("halt" in e and "ThrottlingException" in e for e in out["errors"])
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any("halt" in a["desc"] and "could not" in a["desc"] for a in alerts if a["title"].startswith("Kill switch"))


def test_the_halt_parameter_is_written_after_the_firewall_steps(env, monkeypatch):
    aws, cfg = _promoted(env, monkeypatch)
    order = []
    for fn in ("update_rule_group", "update_ip_set", "put_parameter"):
        orig = getattr(Aws, fn)
        monkeypatch.setattr(Aws, fn, lambda self, *a, _o=orig, _f=fn, **k: order.append(_f) or _o(self, *a, **k))
    out = kill.kill(aws, cfg, T5)
    assert order[-1] == "put_parameter" and "put_parameter" not in order[:-1] and out["halted"] == 1 and out["errors"] == []


def test_one_failing_firewall_step_is_reported_and_the_rest_still_run(env, monkeypatch):
    from botocore.exceptions import ClientError
    aws, cfg = _promoted(env, monkeypatch)
    orig = Aws.update_ip_set

    def refuse_block(self, arn, *a, **k):
        if arn == cfg.block_set_arn:
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "UpdateIPSet")
        return orig(self, arn, *a, **k)
    monkeypatch.setattr(Aws, "update_ip_set", refuse_block)
    out = kill.kill(aws, cfg, T5)
    g, _ = enforce_state(aws, cfg)
    assert g["Rules"] == [] and all(r["Action"] == {"Count": {}} for r in shadow_rules(aws, cfg))        # the rules still went to Count and out
    assert out["halted"] == 1 and any("block set" in e for e in out["errors"])                             # and the flag was written; the failure is reported


# ---- v0.1.1: a restored snapshot cannot enable Block while halted or in observe ------------------------------------------
def test_a_snapshot_with_block_rules_cannot_be_restored_while_halted_or_in_observe_or_if_it_is_not_a_clean_rule(env, monkeypatch):
    aws, cfg = _promoted(env, monkeypatch)
    out = kill.kill(aws, cfg, T5)
    g_snap = [k for k in out["snapshots"] if "example-fw-enforce/" in k and "emptied" not in k][0]      # the enforce group as it was, Block rules and all
    with pytest.raises(enforce.RollbackError, match="halted|not enforce"):
        enforce.rollback(aws, cfg, g_snap, "2026-12-13T11:00:00Z")
    assert blocking(aws, cfg) == ([], [])
    boto3.client("ssm").put_parameter(Name=cfg.halt_param, Type="String", Value="resumed", Overwrite=True)
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy(mode="observe")), Overwrite=True)
    with pytest.raises(enforce.RollbackError, match="not enforce"):                      # observe: still not
        enforce.rollback(aws, cfg, g_snap, "2026-12-13T11:00:00Z")
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy()), Overwrite=True)
    # a tampered snapshot: a Block rule that is not 'condition AND NOT never-block set' is refused even in enforce mode
    snap = json.loads(aws.get_text(cfg.snapshot_bucket, g_snap))
    for r in snap["rule_group"]["Rules"]:
        if r["Action"] != {"Count": {}}:
            r["Statement"] = {"IPSetReferenceStatement": {"ARN": cfg.block_set_arn}}
    aws.put_object(cfg.snapshot_bucket, "snapshots/example-fw-enforce/forged.json", json.dumps(snap))
    with pytest.raises(enforce.RollbackError, match="never-block"):
        enforce.rollback(aws, cfg, "snapshots/example-fw-enforce/forged.json", "2026-12-13T11:00:00Z")
    assert blocking(aws, cfg) == ([], [])
    enforce.rollback(aws, cfg, g_snap, "2026-12-13T11:00:00Z")                           # the real one, in enforce mode, is fine
    assert blocking(aws, cfg)[0]
    # a Block rule in a snapshot of the shadow group is never restored
    sh = json.loads(aws.get_text(cfg.snapshot_bucket, g_snap))
    aws.put_object(cfg.snapshot_bucket, "snapshots/example-fw-shadow/forged.json", json.dumps(sh))
    with pytest.raises(enforce.RollbackError, match="shadow"):
        enforce.rollback(aws, cfg, "snapshots/example-fw-shadow/forged.json", "2026-12-13T11:00:00Z")
