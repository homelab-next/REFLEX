"""Step 12: the enforce group and block set, promotion by policy, the answering decoy, caps, expiry,
roll back. With the install defaults nothing blocks."""
import json

import boto3
import pytest

import cfn
import pipe
from pipe import T4
from reflex import apply as ap
from reflex import enforce, stages
from reflex import rulebuilder as rb
from reflex.aws_io import Aws
from reflex.contracts import check_ledger_record, check_policy, default_policy, load_policy
from reflex.heuristics import make
from reflex.names import Names

LOGS = ["waf_history.jsonl", "waf_decoy_probe.jsonl"]
T5 = "2026-12-13T10:50:00Z"


def policy(**kw):
    p = {"mode": "enforce", "never_block": ["198.51.100.0/24"],
         "decoy_paths": {"confirmed": ["/.env", "/backup.zip"]}}
    p.update(kw)
    return p


def scored(env, monkeypatch, pol):
    aws, cfg = pipe.setup(env, monkeypatch, pol, LOGS)
    pipe.drive(aws, cfg)
    return aws, cfg


def enforce_state(aws, cfg):
    g, _ = aws.get_rule_group(cfg.enforce_group_arn)
    return g, aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]


class Spy:
    """Counts every firewall write the product makes, by object name."""

    def __init__(self, monkeypatch):
        self.writes = []
        for fn in ("update_rule_group", "update_ip_set"):
            orig = getattr(Aws, fn)

            def wrap(self_, arn, *a, _o=orig, _fn=fn, **k):
                self.writes.append((_fn, arn.split("/")[2]))
                return _o(self_, arn, *a, **k)
            monkeypatch.setattr(Aws, fn, wrap)


# ---- the install default blocks nothing ------------------------------------------------------------
@pytest.mark.parametrize("pol", [
    {"decoy_paths": {"confirmed": ["/.env", "/backup.zip"]}},                       # a policy that says nothing about mode
    {"mode": "observe", "decoy_paths": {"confirmed": ["/.env", "/backup.zip"]}},
    {"mode": "halted", "decoy_paths": {"confirmed": ["/.env", "/backup.zip"]}}])
def test_defaults_and_observe_block_nothing(env, monkeypatch, pol):
    aws, cfg = pipe.setup(env, monkeypatch, pol, LOGS)
    spy = Spy(monkeypatch)
    pipe.drive(aws, cfg)
    stages.apply_stage(aws, cfg, T5)
    assert len(pipe.ledger(aws, cfg, "scored")) >= 3                      # proposals did reach 'scored'; they went no further
    for state in ("promoted", "waiting", "expired"):
        assert pipe.ledger(aws, cfg, state) == {}
    g, block = enforce_state(aws, cfg)
    assert g["Rules"] == [] and block == []
    assert not [w for w in spy.writes if w[1] in ("example-fw-enforce", "example-fw-block")]
    assert aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"]                # still only watched


def test_the_install_default_is_observe_everywhere():
    assert default_policy()["mode"] == "observe"
    assert load_policy("{}")["mode"] == "observe"
    t = cfn.load()
    assert json.loads(t["Parameters"]["PolicyDocument"]["Default"])["mode"] == "observe"
    # the test web ACL forces both groups to Count whatever the policy says
    refs = [r for r in t["Resources"]["TestWebAcl"]["Properties"]["Rules"]]
    assert len(refs) == 2 and all(r["OverrideAction"] == {"Count": {}} for r in refs)


# ---- promotion by policy -----------------------------------------------------------------------------
def test_enforce_promotes_within_the_leash(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    out = stages.apply_stage(aws, cfg, T4)
    assert out["promoted"] >= 2
    g, block = enforce_state(aws, cfg)
    names_ = {r["Name"]: r for r in g["Rules"]}
    assert "reflex-block-set" in names_ and rb.answer_rule_name("/.env") in names_
    for r in g["Rules"]:
        assert rb.enforce_rule_problems(r, cfg.block_set_arn, cfg.never_block_arn) == []
    ans = names_[rb.answer_rule_name("/.env")]
    assert ans["Action"] == {"Block": {"CustomResponse": {"ResponseCode": 404, "CustomResponseBodyKey": "reflex-decoy-404"}}}
    assert g["CustomResponseBodies"] == {"reflex-decoy-404": {"ContentType": "TEXT_PLAIN", "Content": "Not Found"}}
    assert block and set(block) <= {"203.0.113.50/32", "203.0.113.60/32", "203.0.113.70/32"}
    # moved, not copied: the watch set and shadow group no longer hold what is now enforced
    watch = aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"]
    assert not set(block) & set(watch)
    shadow, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert rb.decoy_rule_name("/.env") not in [r["Name"] for r in shadow["Rules"]]
    assert all(r["Action"] == {"Count": {}} for r in shadow["Rules"])
    rows = pipe.ledger(aws, cfg, "promoted")
    assert len(rows) == out["promoted"]
    for r in rows.values():
        assert check_ledger_record(r) == [], check_ledger_record(r)
        assert r["promoted_at"] == T4 and r["snapshot_key"].startswith("snapshots/")
        assert r["expires_at"] == ("2026-12-14T10:40:00Z" if r["kind"] == "watch_address" else "2026-12-20T10:40:00Z")


def test_the_never_block_set_is_checked_again_at_the_moment_of_blocking(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    ipset, token = aws.get_ip_set(cfg.never_block_arn)
    aws.update_ip_set(cfg.never_block_arn, ["203.0.113.0/24"], token)          # the customer lists the whole range after scoring
    out = stages.apply_stage(aws, cfg, T4)
    _, block = enforce_state(aws, cfg)
    assert block == [] and out["promoted"] <= 2          # only decoy rules can go: no address
    assert any("overlaps the never-block" in r["detail"] for r in pipe.ledger(aws, cfg, "rejected").values())


def test_a_decoy_hit_address_and_a_decoy_follow_their_own_switches(env, monkeypatch):
    pol = policy(autonomy={"block_decoy_hit_address": False, "promote_decoy": False})
    aws, cfg = scored(env, monkeypatch, pol)
    stages.apply_stage(aws, cfg, T4)
    _, block = enforce_state(aws, cfg)
    assert "203.0.113.50/32" not in block                       # the decoy-hit address now waits for a person
    g, _ = enforce_state(aws, cfg)
    assert not [r for r in g["Rules"] if r["Name"].startswith(rb.ANSWER_PREFIX)]
    assert pipe.ledger(aws, cfg, "waiting")


def test_who_may_act_alone():
    pol = default_policy()
    assert pol["autonomy"]["promote_address"] is False                 # v0.1.1: a loud address waits for a person unless the customer says otherwise
    pol["autonomy"]["promote_address"] = True
    def p(kind, fields, name="loud_address", typ="heuristic"):
        q = make(kind, fields, "r", name, [{"table": "addresses", "key": "k"}], "2026-12-12T10:00:00Z")
        q["source"]["type"] = typ
        return q
    a = p("watch_address", {"address": "203.0.113.5/32"})
    assert enforce.route(a, pol) == "address"
    assert enforce.route(p("watch_address", {"address": "203.0.113.5/32"}, "decoy_hit"), pol) == "address"
    assert enforce.route(p("watch_address", {"address": "203.0.113.5/32"}, "decoy_hit_browser"), pol) == "person"       # every hit looked like a browser's
    assert enforce.route(p("watch_address", {"address": "203.0.113.0/24"}), pol) == "person"
    assert enforce.route(p("watch_address", {"address": "203.0.113.5/32"}, "anthropic.claude-haiku-5-5", "model"), pol) == "person"
    assert enforce.route(p("decoy_path", {"path": "/.env", "mode": "count"}), pol) == "decoy"
    for by in ("address", "ja4_path", "ja3_path"):
        assert enforce.route(p("rate_limit", {"path_prefix": "/api", "limit": 30, "window_s": 300, "count_by": by}), pol) == "person"
    pol["autonomy"]["promote_address"] = False
    assert enforce.route(a, pol) == "person"


def test_the_inert_page_response_is_a_customer_choice_and_fixed_text(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy(decoy_response="inert_page"))
    stages.apply_stage(aws, cfg, T4)
    g, _ = enforce_state(aws, cfg)
    assert g["CustomResponseBodies"] == {"reflex-decoy-page": rb.DECOY_RESPONSES["inert_page"]["body"]}
    for d in rb.DECOY_RESPONSES.values():
        body = json.dumps(d["body"]).lower()
        assert len(d["body"]["Content"]) < 4096
        for word in ("password", "secret", "token", "api_key", "passwd", "begin ", "akia"):
            assert word not in body
    assert check_policy({"decoy_response": "write_me_a_poem"})


# ---- caps -------------------------------------------------------------------------------------------------
def test_caps_stop_the_agent_and_say_so(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy(caps={"blocks_per_hour": 1, "pattern_rules_per_day": 0}))
    out = stages.apply_stage(aws, cfg, T4)
    assert out["promoted"] == 1
    _, block = enforce_state(aws, cfg)
    assert len(block) == 1
    g, _ = enforce_state(aws, cfg)
    assert not [r for r in g["Rules"] if r["Name"].startswith(rb.ANSWER_PREFIX)]
    left = pipe.ledger(aws, cfg, "scored")
    assert left                                               # what the caps held back is still waiting, scored
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any(a["title"].startswith("Cap reached") and a["category"] == "self" for a in alerts)
    # a second run in the same hour promotes nothing more
    assert stages.apply_stage(aws, cfg, "2026-12-13T10:55:00Z")["promoted"] == 0


def test_the_total_cap_counts_what_is_in_force(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy(caps={"blocks_total": 1}))
    assert stages.apply_stage(aws, cfg, T4)["promoted"] >= 1
    assert len(enforce_state(aws, cfg)[1]) == 1


# ---- expiry ---------------------------------------------------------------------------------------------------
def test_blocks_expire_when_the_customers_setting_says_and_never_means_never(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy(expiry={"address_hours": 1, "pattern_days": "never"}))
    stages.apply_stage(aws, cfg, T4)
    g, block = enforce_state(aws, cfg)
    assert block
    ans = [r["Name"] for r in g["Rules"] if r["Name"].startswith(rb.ANSWER_PREFIX)]
    assert ans and {r["expires_at"] for r in pipe.ledger(aws, cfg, "promoted").values() if r["kind"] == "decoy_path"} == {"never"}
    assert stages.apply_stage(aws, cfg, "2026-12-13T10:55:00Z")["expired"] == 0           # not yet
    out = stages.apply_stage(aws, cfg, "2026-12-13T11:41:00Z")
    assert out["expired"] == len(block)
    g2, block2 = enforce_state(aws, cfg)
    assert block2 == [] and [r["Name"] for r in g2["Rules"] if r["Name"].startswith(rb.ANSWER_PREFIX)] == ans    # the 'never' ones stay
    assert set(pipe.ledger(aws, cfg, "expired")) and not [r for r in pipe.ledger(aws, cfg, "promoted").values() if r["kind"] == "watch_address"]


def test_expiry_runs_even_after_the_customer_switches_back_to_observe(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy(expiry={"address_hours": 1}))
    stages.apply_stage(aws, cfg, T4)
    assert enforce_state(aws, cfg)[1]
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Overwrite=True, Value=json.dumps(policy(mode="observe", expiry={"address_hours": 1})))
    stages.apply_stage(aws, cfg, "2026-12-13T12:00:00Z")
    assert enforce_state(aws, cfg)[1] == []


def test_expiry_setting_contract():
    assert check_policy({"expiry": {"address_hours": "never", "pattern_days": "never"}}) == []
    assert check_policy({"expiry": {"address_hours": 0}}) and check_policy({"expiry": {"address_hours": "soon"}})
    assert default_policy()["expiry"] == {"address_hours": 24, "pattern_days": 7, "approval_hours": 1}


# ---- roll back --------------------------------------------------------------------------------------------------
def test_roll_back_is_one_call_and_only_touches_the_products_own_objects(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    rows = [r for r in pipe.ledger(aws, cfg, "promoted").values() if r["kind"] == "watch_address"]
    snap = rows[0]["snapshot_key"]
    assert "ipset-promote" in snap and enforce_state(aws, cfg)[1]
    out = enforce.rollback(aws, cfg, snap, T5)
    assert out["restored"] == "example-fw-block" and out["rows"] >= 1
    assert enforce_state(aws, cfg)[1] == []
    assert pipe.ledger(aws, cfg, "rolled_back")
    # and it can be undone: the restore took a snapshot of what it replaced
    enforce.rollback(aws, cfg, out["undo_snapshot"], "2026-12-13T10:56:00Z")
    assert enforce_state(aws, cfg)[1]
    # the enforce group goes back one step too
    g_snap = [r for r in pipe.ledger(aws, cfg, "promoted").values() if r["kind"] == "decoy_path"][0]["snapshot_key"]
    enforce.rollback(aws, cfg, g_snap, "2026-12-13T10:57:00Z")
    assert not [r for r in enforce_state(aws, cfg)[0]["Rules"] if r["Name"].startswith(rb.ANSWER_PREFIX)]
    for bad in ("snapshots/customer-acl/x.json", "../snapshots/example-fw-block/x.json", "snapshots/example-fw-block/../x", "x", "snapshots/example-fw-never-block/x.json"):
        with pytest.raises(enforce.RollbackError):
            enforce.rollback(aws, cfg, bad, T5)
    with pytest.raises(enforce.RollbackError):                     # a rule group snapshot cannot be written into an IP set
        key = "snapshots/example-fw-block/forged.json"
        aws.put_object(cfg.snapshot_bucket, key, json.dumps({"rule_group": {"Rules": []}}))
        enforce.rollback(aws, cfg, key, T5)


def test_the_apply_handler_takes_a_rollback_event(env, monkeypatch):
    from reflex import handlers
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    key = [r for r in pipe.ledger(aws, cfg, "promoted").values() if r["kind"] == "watch_address"][0]["snapshot_key"]
    for k, v in (("PREFIX", "example-fw"), ("WORK_BUCKET", cfg.work_bucket), ("SNAPSHOT_BUCKET", cfg.snapshot_bucket), ("LEDGER_TABLE", cfg.ledger_table),
                 ("BLOCK_SET_ARN", cfg.block_set_arn), ("ENFORCE_GROUP_ARN", cfg.enforce_group_arn),
                 ("SHADOW_GROUP_ARN", cfg.shadow_group_arn), ("WATCH_SET_ARN", cfg.watch_set_arn),
                 ("POLICY_PARAM", cfg.policy_param), ("NEVER_BLOCK_ARN", cfg.never_block_arn), ("HALT_PARAM", cfg.halt_param)):
        monkeypatch.setenv(k, v)
    assert handlers.apply_handler({"action": "rollback", "snapshot_key": key})["restored"] == "example-fw-block"


# ---- a hand edit stops the writes -------------------------------------------------------------------------------------
def test_a_hand_edit_of_the_enforce_group_stops_promotion_and_is_never_overwritten(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    waf = boto3.client("wafv2")
    g = aws.get_rule_group(cfg.enforce_group_arn)
    p = ap.parse_waf_arn(cfg.enforce_group_arn) if hasattr(ap, "parse_waf_arn") else None
    from reflex.aws_io import parse_waf_arn
    p = parse_waf_arn(cfg.enforce_group_arn)
    orig = Aws.update_rule_group

    def edit_then_write(self, arn, group, rules, token, bodies=None):
        if arn == cfg.enforce_group_arn:                  # someone edits the group between our read and our write
            waf.update_rule_group(Name=p["name"], Scope="REGIONAL", Id=p["id"], Rules=[], VisibilityConfig=group["VisibilityConfig"], LockToken=token)
        return orig(self, arn, group, rules, token, bodies)
    monkeypatch.setattr(Aws, "update_rule_group", edit_then_write)
    stages.apply_stage(aws, cfg, T4)
    assert enforce_state(aws, cfg)[1] == []                         # nothing blocked
    assert pipe.ledger(aws, cfg, "drift_stopped")
    monkeypatch.setattr(Aws, "update_rule_group", orig)
    assert stages.apply_stage(aws, cfg, T5)["promoted"] == 0         # it stays stopped
    assert enforce_state(aws, cfg)[1] == []


# ---- the halt flag ----------------------------------------------------------------------------------------------------------
def test_a_halted_product_refuses_all_promotion_until_a_person_resumes(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    boto3.client("ssm").put_parameter(Name=cfg.halt_param, Type="String", Value="halted")
    spy = Spy(monkeypatch)
    assert stages.apply_stage(aws, cfg, T4)["promoted"] == 0
    assert not [w for w in spy.writes if w[1] in ("example-fw-enforce", "example-fw-block")]
    boto3.client("ssm").put_parameter(Name=cfg.halt_param, Type="String", Value="resumed", Overwrite=True)
    assert stages.apply_stage(aws, cfg, T4)["promoted"] >= 1


# ---- builder invariants ------------------------------------------------------------------------------------------------------
def test_enforce_rules_always_exempt_the_never_block_set_and_cannot_be_tampered_with():
    never = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-never-block/22222222-2222-2222-2222-222222222222"
    block = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-block/33333333-3333-3333-3333-333333333333"
    import copy
    for rule in (rb.build_block_rule(block, never), rb.build_answer_decoy_rule("/.env", never), rb.build_answer_decoy_rule("/x y", never, "inert_page")):
        assert rb.enforce_rule_problems(rule, block, never) == []
        assert rb.rule_problems(rule, Names(), block, never)             # the shadow check refuses a Block: the two groups cannot be mixed up
        assert rb.to_count(rule)["Action"] == {"Count": {}} and "CustomResponse" not in json.dumps(rb.to_jsonable(rb.to_count(rule)))
        for mutate in (lambda r: r["Statement"]["AndStatement"]["Statements"].pop(),
                       lambda r: r.update(Action={"Allow": {}}),
                       lambda r: r.update(Action={"Block": {"CustomResponse": {"ResponseCode": 200, "CustomResponseBodyKey": "my-own"}}}),
                       lambda r: r["Statement"]["AndStatement"]["Statements"].append({"IPSetReferenceStatement": {"ARN": "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/customer/x"}})):
            r = copy.deepcopy(rule)
            mutate(r)
            assert rb.enforce_rule_problems(r, block, never)


def test_build_still_makes_only_count_rules():
    class C:
        never_block_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-never-block/2"
    with pytest.raises(rb.RuleBuildError):
        rb.build({"kind": "decoy_path", "fields": {"path": "/x", "mode": "answer"}}, C)
    kind, rule = rb.build({"kind": "decoy_path", "fields": {"path": "/x", "mode": "count"}}, C)
    assert rule["Action"] == {"Count": {}}


# ---- v0.1.1: decoy planting ---------------------------------------------------------------------------------------
class _Fix:
    """The fixture folder, with a Referer and Sec-Fetch headers added to every request from 203.0.113.50: a visitor whose
    browser was made to fetch the decoy by a planted image or link."""

    def __init__(self, real, ips=("203.0.113.50",)):
        self.real, self.ips = real, ips

    def __truediv__(self, name):
        fix = self

        class F:
            def read_bytes(self_):
                data = (fix.real / name).read_bytes()
                out = []
                for ln in data.decode().splitlines():
                    d = json.loads(ln)
                    if d["httpRequest"]["clientIp"] in fix.ips:
                        d["httpRequest"]["headers"] += [{"name": "Referer", "value": "https://www.example.com/blog"},
                                                        {"name": "Sec-Fetch-Dest", "value": "image"}]
                    out.append(json.dumps(d))
                return "\n".join(out).encode()
        return F()


def test_a_decoy_hit_that_looks_like_a_browser_waits_for_a_person(env, monkeypatch):
    monkeypatch.setattr(pipe, "FIX", _Fix(pipe.FIX))
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    _, block = enforce_state(aws, cfg)
    assert "203.0.113.50/32" not in block                       # the planted-image victim is not blocked
    waiting = [r for r in pipe.ledger(aws, cfg, "waiting").values() if r["proposal"]["fields"].get("address") == "203.0.113.50/32"]
    assert waiting and waiting[0]["proposal"]["source"]["name"] == "decoy_hit_browser"


def test_a_decoy_hit_with_no_browser_marks_is_still_the_one_automatic_block(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    assert "203.0.113.50/32" in enforce_state(aws, cfg)[1]


def test_a_loud_address_waits_for_a_person_by_default(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy())
    stages.apply_stage(aws, cfg, T4)
    block = enforce_state(aws, cfg)[1]
    assert "203.0.113.70/32" not in block          # the loud address
    assert "203.0.113.70/32" in {r["proposal"]["fields"]["address"] for r in pipe.ledger(aws, cfg, "waiting").values()}


def test_a_loud_address_is_blocked_alone_when_the_customer_turns_that_on(env, monkeypatch):
    aws, cfg = scored(env, monkeypatch, policy(autonomy={"promote_address": True}))
    stages.apply_stage(aws, cfg, T4)
    assert "203.0.113.70/32" in enforce_state(aws, cfg)[1]
