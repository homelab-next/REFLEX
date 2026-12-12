"""WAF capacity (0.4.0). The stand-in for CheckCapacity answers with an honest ESTIMATE written from the capacity table in AWS's documentation (`rulebuilder.estimate_wcu`):
a contains or contains-word match about 10, exactly or starts-with about 2, each text transformation 10 more, AND/OR/NOT 1 plus what they hold. It is NOT the service: what WAF
really charges stays unproven (README). Moto only."""
import dataclasses
import json

import boto3

import pipe
from reflex import rulebuilder as rb, standing
from reflex.contracts import default_policy, load_policy
from synth import at

NOW = at(300)
NEVER = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/example-fw-never-block/x"


def tok(i, match="contains", case="insensitive", action="count"):
    return {"token": f"tooly{i}x", "match": match, "case": case, "action": action, "source": "mine", "observed": "2026-12-12"}


def test_the_estimate_follows_the_documented_table():
    assert rb.estimate_wcu(rb.build_decoy_rule("/.env", NEVER)) == 5                                          # and 1 + exactly 2 + not 1 + ip set 1
    assert rb.estimate_wcu(rb.build_watch_rule(NEVER, NEVER)) == 4
    assert rb.estimate_wcu(rb.build_tool_token_rule(tok(1), NEVER)) == 23                                     # and 1 + contains 10 + lowercase 10 + not 2
    assert rb.estimate_wcu(rb.build_tool_token_rule(tok(1, "word"), NEVER)) == 23
    assert rb.estimate_wcu(rb.build_tool_token_rule(tok(1, "starts_with"), NEVER)) == 15
    assert rb.estimate_wcu(rb.build_tool_token_rule(tok(1, "exact", "sensitive"), NEVER)) == 5                # no transformation
    assert rb.estimate_wcu(rb.build_tool_token_rule(tok(1, "contains", "sensitive"), NEVER)) == 13
    assert rb.rate_wcu({"path_prefix": "/login", "count_by": "ja4_path", "limit": 100, "window_s": 60}) > rb.rate_wcu({"path_prefix": "/login", "count_by": "address", "limit": 100, "window_s": 60})


def _policy(n_tokens, decoys=6, honey=4):
    p = default_policy()
    p["mode"], p["model"] = "enforce", "off"
    p["decoy_paths"]["confirmed"] = [f"/d{i}.php" for i in range(decoys)]
    p["fast_lane"].update({"mode": "observe", "honeytoken": True, "honeytokens": [{"path": f"/honey-{i}-xx"} for i in range(honey)]})
    p["inline"]["tool_tokens"] = [tok(i) for i in range(n_tokens)]
    p["risk"]["mode"] = "observe"
    return p


def _setup(env, monkeypatch, p):
    aws, cfg = pipe.setup(env, monkeypatch, p)
    return aws, dataclasses.replace(cfg, risk_enabled=True, risk_table="x")


def _names(aws, cfg):
    return [r["Name"] for r in aws.get_rule_group(cfg.shadow_group_arn)[0].get("Rules", [])]


def test_a_rule_that_does_not_fit_leaves_the_others_written_decoys_and_honeytokens_first(env, monkeypatch):
    p = _policy(5)                                    # 4 watch + 6 decoys 30 + 4 honeytokens 20 = 54; each token 23: two fit in 100, three do not
    aws, cfg = _setup(env, monkeypatch, p)
    out = standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), NOW)
    names = _names(aws, cfg)
    assert sum(n.startswith(rb.DECOY_PREFIX) for n in names) == 6 and sum(n.startswith(rb.HONEY_PREFIX) for n in names) == 4
    assert sum(n.startswith(rb.TOOL_PREFIX) for n in names) == 2
    assert out["standing_problem"] == 0 and out["standing_nofit"] == 3 and out["standing_added"] == 12
    alert = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert [a for a in alert if a["type"] == "standing_capacity" and a["data"]["left_out"] == "3"]


def test_a_second_run_with_the_same_policy_changes_nothing_more(env, monkeypatch):
    p = _policy(5)
    aws, cfg = _setup(env, monkeypatch, p)
    standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), NOW)
    before = _names(aws, cfg)
    out = standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), at(900))
    assert _names(aws, cfg) == before and out["standing_added"] == 0 and out["standing_problem"] == 0


def test_the_order_of_what_is_added_does_not_depend_on_the_order_the_policy_lists_it():
    rules = [rb.build_tool_token_rule(tok(1), NEVER), rb.build_inline_rate_rule("/x", 100, 60, NEVER), rb.build_honeytoken_rule({"path": "/hhhh"}, NEVER), rb.build_decoy_rule("/.env", NEVER)]
    order = [r["Name"][:11] for r in sorted(rules, key=lambda r: (standing._rank(r), r["Name"]))]
    assert order == ["reflex-deco", "reflex-hone", "reflex-inli", "reflex-tool"]


def test_the_shipped_template_sizes_the_shadow_group_for_the_shipped_rules_and_says_what_a_token_costs():
    import yaml
    txt = open("template.yaml").read()
    import re
    default = int(re.search(r"ShadowCapacity:\n    Type: Number\n    Default: (\d+)", txt).group(1))
    sh, _ = standing.wcu_needed(default_policy()["caps"])
    assert sh["shipped"] <= default <= 1500, (sh, default)
    assert "attack-tool" in txt.split("ShadowCapacity:")[1].split("EnforceCapacity:")[0]


def test_the_v031_decoy_and_honeytoken_rules_had_the_same_flaw_at_twenty_entries(env, monkeypatch):
    """With the old default of 100 units, 5 per decoy or honeytoken and 4 for the watch rule, 19 entries fit and the 20th does not. In v0.3.1 all the missing rules went in ONE update, so
    the 20th stopped every one of them. Now 19 are written, the 20th is left out, and an alert says so."""
    p = _policy(0, decoys=20, honey=0)
    aws, cfg = _setup(env, monkeypatch, p)
    out = standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), NOW)
    assert sum(x.startswith(rb.DECOY_PREFIX) for x in _names(aws, cfg)) == 19 and out["standing_nofit"] == 1 and out["standing_problem"] == 0


# ---- both groups and the web ACL (0.4.1) ---------------------------------------------------------------------------------------------------------------
def _template_default(name):
    import re
    return int(re.search(name + r":\n    Type: Number\n    Default: (\d+)", open("template.yaml").read()).group(1))


def test_everything_shipped_and_allowed_fits_both_groups_as_the_template_sizes_them():
    caps = default_policy()["caps"]
    shadow, enforce = standing.wcu_needed(caps)                       # the shipped rules, and what the customer's allowed tokens add
    assert shadow["shipped"] <= _template_default("ShadowCapacity") and shadow["with_tokens"] <= _template_default("ShadowCapacity")
    assert enforce["shipped"] <= _template_default("EnforceCapacity") and enforce["with_tokens"] <= _template_default("EnforceCapacity")


def test_the_two_groups_leave_a_stated_room_in_the_web_acl_of_1500():
    total = _template_default("ShadowCapacity") + _template_default("EnforceCapacity")
    assert total <= 1500                                              # inside the included capacity: no extra request charge from REFLEX's own groups
    left = 1500 - total
    readme = open("README.md").read()
    assert f"{total} WCU" in readme and f"{left} WCU" in readme
    txt = open("template.yaml").read()
    assert f"{left}" in txt.split("EnforceCapacity:")[1].split("PolicyDocument:")[0]


def test_a_promotion_that_does_not_fit_the_enforce_group_is_a_finding_not_only_a_ledger_state(env, monkeypatch):
    from reflex import enforce
    aws, cfg = _setup(env, monkeypatch, _policy(0, decoys=0, honey=0))
    monkeypatch.setattr(aws, "check_capacity", lambda scope, rules: 10 ** 6)
    seen = []
    monkeypatch.setattr(enforce.alerts, "emit", lambda a, c, items, now: seen.extend(items))
    enforce._capacity_alert(aws, cfg, ValueError("capacity: rules need 900, the group has 100"), NOW)
    assert seen and seen[0]["type"] == "enforce_capacity"
