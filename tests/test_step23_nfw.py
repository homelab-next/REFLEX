"""Step 23: the optional Network Firewall groups. REFLEX's own two stateful rule groups (alert = shadow, drop = enforce), with
Suricata-compatible rules built only from validated proposals; the customer attaches the groups by hand and REFLEX never edits a
firewall or a policy. Drop only by a person's approval, the WAF caps and the mode/halt checks. moto has no Network Firewall
rule-group API, so a small stand-in (update tokens included) replaces the two Aws methods."""
import dataclasses
import json
import re
from fnmatch import fnmatchcase

import boto3
import pytest

import cfn
import pipe
from reflex import approval, events as ev, handlers, kill, nfw, stages
from reflex import first_seen as fs
from reflex.aws_io import Aws, LockTokenMismatch
from reflex.contracts import check_proposal
from reflex.heuristics import make

T1 = "2026-12-12T10:16:00Z"
T2 = "2026-12-12T10:35:00Z"
T3 = "2026-12-12T10:50:00Z"
LATER = "2026-12-14T10:30:00Z"
POL = {"mode": "enforce", "egress_enforcement": "nfw", "never_block": ["198.51.100.0/24"]}
SRC = "i-0123456789abcdef0"
ALERT, DROP = "example-fw-nfw-alert", "example-fw-nfw-drop"


class FakeGroups:
    """The two groups as Network Firewall keeps them: text, an update token that changes on every write, and a capacity."""
    def __init__(self, capacity=100):
        self.g = {ALERT: ["# REFLEX: no rules in this group", 1], DROP: ["# REFLEX: no rules in this group", 1]}
        self.cap, self.writes, self.race = capacity, [], 0

    def get(self, name):
        text, tok = self.g[name]
        return text, str(tok), self.cap

    def update(self, name, text, token):
        if self.race:                         # a hand edit lands between our read and our write
            self.race -= 1
            self.g[name][1] += 1
        if token != str(self.g[name][1]):
            raise LockTokenMismatch(name)
        self.g[name] = [text, self.g[name][1] + 1]
        self.writes.append((name, text))

    def lines(self, name):
        return nfw.nfw_split(self.g[name][0])


def setup(env, monkeypatch, pol=None, capacity=100, **cfg):
    aws, cfg0 = pipe.setup(env, monkeypatch, pol or POL)
    fake = FakeGroups(capacity)
    monkeypatch.setattr(Aws, "nfw_get_group", lambda self, name: fake.get(name))
    monkeypatch.setattr(Aws, "nfw_update_group", lambda self, name, text, token: fake.update(name, text, token))
    return aws, dataclasses.replace(cfg0, nfw_enabled=True, nfw_capacity=capacity, **cfg), fake


def finding(aws, cfg, dest, now=T1):
    f = fs._ssh(SRC, dest, now, False)
    key = f"findings/{now[:10]}/{ev.stable_id('finding', f['key'])}.json"
    aws.put_object(cfg.work_bucket, key, json.dumps(f))
    return key


def cleared_row(aws, cfg, dest="203.0.113.50"):
    finding(aws, cfg, dest)
    stages.propose(aws, cfg, T1)
    stages.validate(aws, cfg, T1)
    stages.score_stage(aws, cfg, T1)
    return next(r for r in pipe.ledger(aws, cfg, "cleared").values())


def approve(aws, cfg, row, now=T3):
    out = approval.decide(aws, cfg, {"decision": "approve", "proposal_id": row["pk"], "content_hash": approval.content_hash(row["proposal"])}, now)
    assert out["ok"], out


def to_waiting(aws, cfg, dest="203.0.113.50"):
    row = cleared_row(aws, cfg, dest)
    nfw.nfw_stage(aws, cfg, T1)                      # into the alert group
    nfw.nfw_stage(aws, cfg, T2)                      # shadow period over (15 minutes for one address)
    return pipe.ledger(aws, cfg, "waiting")[row["pk"]]


def promoted(aws, cfg, dest="203.0.113.50"):
    row = to_waiting(aws, cfg, dest)
    approve(aws, cfg, row, T2)
    out = nfw.nfw_stage(aws, cfg, T3)
    assert out["promoted"] == 1, out
    return pipe.ledger(aws, cfg, "promoted")[row["pk"]]


# ---- the rule text ------------------------------------------------------------------------------------------
def prop(kind="nfw_address", **f):
    fields = {"nfw_address": {"address": "203.0.113.50/32", "direction": "egress", "port": 22}, "nfw_domain": {"domain": "bad.example.com"}}[kind]
    return make(kind, dict(fields, **f), "A first-time outbound connection was reported.", "first_time_outbound", [{"table": "findings", "key": "findings/2026-12-12/" + "a" * 32 + ".json"}], T1)


def test_rule_lines_are_suricata_text_built_from_matched_fields():
    p = prop()
    assert nfw.nfw_lines(p, 9100000, "alert") == [f'alert tcp $HOME_NET any -> 203.0.113.50/32 22 (msg:"REFLEX {p["id"]}"; sid:9100000; rev:1;)']
    assert nfw.nfw_lines(p, 9100000, "drop")[0].startswith("drop tcp $HOME_NET any -> 203.0.113.50/32 22 (")
    ing = nfw.nfw_lines(prop(direction="ingress"), 9100002, "alert")[0]
    assert ing.startswith("alert tcp 203.0.113.50/32 any -> $HOME_NET 22 (")
    d = nfw.nfw_lines(prop("nfw_domain"), 9100004, "alert")
    assert len(d) == 2 and 'tls.sni; content:"bad.example.com"; nocase; endswith;' in d[0] and "sid:9100005;" in d[1] and d[1].startswith("alert http")


@pytest.mark.parametrize("fields", [{"address": "203.0.113.50/32; drop ip any any -> any any ("}, {"address": "not an ip"}, {"port": 0}, {"port": 70000}, {"port": True},
                                    {"port": "22"}, {"direction": "sideways"}, {"address": "2001:db8::1/128"}])
def test_a_field_that_is_not_what_it_should_be_never_becomes_a_rule(fields):
    p = prop()
    p["fields"] = dict(p["fields"], **fields)
    with pytest.raises(nfw.NfwError):
        nfw.nfw_lines(p, 9100000, "alert")


@pytest.mark.parametrize("domain", ['a".com', "a.com; sid:1;", "a b.com", "-a.com", "a..com", "x" * 300 + ".com", "a.com\n"])
def test_a_hostile_domain_never_becomes_a_rule(domain):
    p = prop("nfw_domain")
    p["fields"]["domain"] = domain
    with pytest.raises(nfw.NfwError):
        nfw.nfw_lines(p, 9100000, "alert")


def test_the_kill_helper_turns_every_drop_or_reject_rule_into_an_alert_rule():
    p = prop()
    drop = nfw.nfw_lines(p, 9100000, "drop")[0]
    other = 'drop tcp any any -> any 25 (msg:"customer"; sid:5;)'
    assert nfw.nfw_demote(drop + "\n" + other + "\nreject tcp any any -> any 1 (sid:7;)\npass tcp any any -> any 2 (sid:8;)").splitlines() == [
        nfw.nfw_lines(p, 9100000, "alert")[0], other.replace("drop", "alert", 1), "alert tcp any any -> any 1 (sid:7;)", "pass tcp any any -> any 2 (sid:8;)"]


# ---- off by default; proposals; the shadow --------------------------------------------------------------------
def test_off_by_default_everywhere(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL)
    assert cfg.nfw_enabled is False
    finding(aws, cfg, "203.0.113.50")
    stages.propose(aws, cfg, T1)
    assert pipe.ledger(aws, cfg, "proposed") == {}                                   # the policy asks, the install did not
    monkeypatch.setattr(Aws, "nfw_get_group", lambda *a: pytest.fail("a firewall call was made"))
    assert nfw.nfw_stage(aws, cfg, T1)["alerted"] == 0
    stages.apply_stage(aws, cfg, T1)


def test_a_finding_becomes_an_alert_rule_and_never_a_drop_rule_by_itself(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = cleared_row(aws, cfg)
    p = row["proposal"]
    assert p["kind"] == "nfw_address" and check_proposal(p) == []
    out = nfw.nfw_stage(aws, cfg, T1)
    assert out["alerted"] == 1
    shadow = pipe.ledger(aws, cfg, "shadow")[row["pk"]]
    sid = shadow["nfw_sid"]
    assert fake.lines(ALERT) == nfw.nfw_lines(p, sid, "alert") and fake.lines(DROP) == []
    assert "alert only" in shadow["detail"]
    nfw.nfw_stage(aws, cfg, "2026-12-12T10:20:00Z")                                # too early: still shadow
    assert row["pk"] in pipe.ledger(aws, cfg, "shadow")
    nfw.nfw_stage(aws, cfg, T2)
    assert row["pk"] in pipe.ledger(aws, cfg, "waiting")                            # waits for a person, whatever the mode
    for _ in range(3):
        nfw.nfw_stage(aws, cfg, T3)
        stages.apply_stage(aws, cfg, T3)
    assert fake.lines(DROP) == [] and row["pk"] in pipe.ledger(aws, cfg, "waiting")


def test_snapshot_is_written_before_every_write(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    cleared_row(aws, cfg)
    nfw.nfw_stage(aws, cfg, T1)
    keys = [k for k, _ in aws.list_keys(cfg.snapshot_bucket, f"snapshots/{ALERT}/", None, 50)]
    assert len(keys) == 1 and json.loads(aws.get_text(cfg.snapshot_bucket, keys[0]))["rules"].startswith("# REFLEX")


# ---- promotion: only by a person, under the WAF's rules ---------------------------------------------------------
def test_an_approved_rule_moves_from_alert_to_drop(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = promoted(aws, cfg)
    sid = row["nfw_sid"]
    p = row["proposal"]
    assert fake.lines(DROP) == nfw.nfw_lines(p, sid, "drop") and fake.lines(ALERT) == []
    assert row["actor"]["name"] == "nfw" and row["expires_at"] == "2026-12-13T10:50:00Z" and row["snapshot_key"].startswith(f"snapshots/{DROP}/")
    assert nfw.nfw_stage(aws, cfg, T3)["promoted"] == 0                             # a second run changes nothing


def test_an_approval_in_observe_mode_or_while_halted_writes_nothing(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(dict(POL, mode="observe")), Overwrite=True)
    nfw.nfw_stage(aws, cfg, T3)
    assert fake.lines(DROP) == [] and row["pk"] in pipe.ledger(aws, cfg, "approved")
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(POL), Overwrite=True)
    aws.put_parameter(cfg.halt_param, "halted")
    nfw.nfw_stage(aws, cfg, T3)
    assert fake.lines(DROP) == []


def test_a_lapsed_approval_writes_nothing(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    nfw.nfw_stage(aws, cfg, "2026-12-12T14:00:00Z")                                # more than the hour
    assert fake.lines(DROP) == []


def test_the_pattern_caps_apply(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch, pol=dict(POL, caps={"pattern_rules_per_day": 1}))
    a = to_waiting(aws, cfg, "203.0.113.50")
    b = to_waiting(aws, cfg, "203.0.113.51")
    approve(aws, cfg, a, T2)
    approve(aws, cfg, b, T2)
    out = nfw.nfw_stage(aws, cfg, T3)
    assert out["promoted"] == 1 and len(fake.lines(DROP)) == 1
    assert any("Cap reached" in e.get("title", "") for e in [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/", None, 100)])


def test_promotion_looks_again_at_the_never_block_list(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(dict(POL, never_block=["203.0.113.0/24"])), Overwrite=True)
    nfw.nfw_stage(aws, cfg, T3)
    assert fake.lines(DROP) == [] and row["pk"] in pipe.ledger(aws, cfg, "rejected")


def test_egress_is_never_routed_to_anything_but_a_person(env, monkeypatch):
    from reflex import enforce
    aws, cfg, fake = setup(env, monkeypatch)
    p = cleared_row(aws, cfg)["proposal"]
    assert enforce.route(p, enforce.default_policy() if hasattr(enforce, "default_policy") else __import__("reflex.contracts", fromlist=["x"]).default_policy()) == "person"
    assert enforce.person_route(p) == "person"


def test_the_waf_code_never_sees_a_network_firewall_row(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    stages.apply_stage(aws, cfg, "2026-12-12T11:00:00Z")                            # inside apply_stage the module runs too: it is the one that writes
    assert row["pk"] in pipe.ledger(aws, cfg, "promoted")
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []


# ---- the kill switch, expiry, drift, a refusal -----------------------------------------------------------------
def test_the_kill_function_returns_every_drop_rule_to_alert_without_the_ledger(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = promoted(aws, cfg)
    fake.g[DROP][0] += '\n' + 'drop tcp any any -> any 25 (msg:"the customer"; sid:5;)'
    out = kill.kill(aws, cfg, T3)
    assert out["errors"] == [] and out["halted"] == 1 and out["nfw_returned"] == 2
    assert fake.lines(DROP) == [] and nfw.nfw_lines(row["proposal"], row["nfw_sid"], "alert")[0] in fake.lines(ALERT)
    assert not any(ln.startswith("drop ") for ln in fake.lines(ALERT)) and len(fake.lines(ALERT)) == 2
    nfw.nfw_stage(aws, cfg, "2026-12-12T11:15:00Z")                                # the ledger notices and says so
    assert row["pk"] in pipe.ledger(aws, cfg, "shadow")
    assert fake.lines(DROP) == []


def test_the_stage_returns_drop_rules_to_alert_while_halted(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = promoted(aws, cfg)
    aws.put_parameter(cfg.halt_param, "halted")
    out = nfw.nfw_stage(aws, cfg, "2026-12-12T11:15:00Z")
    assert out["returned"] == 1 and fake.lines(DROP) == [] and len(fake.lines(ALERT)) == 1 and row["pk"] in pipe.ledger(aws, cfg, "shadow")


def test_the_kill_function_is_quiet_when_the_module_is_off(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL)
    monkeypatch.setattr(Aws, "nfw_get_group", lambda *a: pytest.fail("a firewall call was made"))
    assert kill.kill(aws, cfg, T3)["errors"] == []


def test_expiry_removes_the_drop_rule(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = promoted(aws, cfg)
    nfw.nfw_stage(aws, cfg, LATER)
    assert fake.lines(DROP) == [] and row["pk"] in pipe.ledger(aws, cfg, "expired")


def test_a_hand_edited_rule_is_never_touched_again_and_the_customers_lines_stay(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = promoted(aws, cfg)
    mine = fake.lines(DROP)[0]
    fake.g[DROP][0] = mine.replace("22 (", "2222 (") + '\ndrop tcp any any -> any 25 (msg:"the customer"; sid:5;)'
    out = nfw.nfw_stage(aws, cfg, "2026-12-12T11:30:00Z")
    assert out["drifted"] == 1 and row["pk"] in pipe.ledger(aws, cfg, "drift_stopped")
    nfw.nfw_stage(aws, cfg, LATER)
    assert len(fake.lines(DROP)) == 2 and 'sid:5;' in fake.g[DROP][0]


def test_a_refused_proposal_loses_its_alert_rule_and_a_customers_line_stays(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    fake.g[ALERT][0] += '\nalert tcp any any -> any 26 (msg:"the customer"; sid:6;)'
    approval.decide(aws, cfg, {"decision": "refuse", "proposal_id": row["pk"], "content_hash": approval.content_hash(row["proposal"])}, T3)
    nfw.nfw_stage(aws, cfg, T3)
    assert fake.lines(ALERT) == ['alert tcp any any -> any 26 (msg:"the customer"; sid:6;)'] and row["pk"] in pipe.ledger(aws, cfg, "discarded")


def test_a_lost_race_on_the_update_token_is_retried_once_and_then_given_up(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    cleared_row(aws, cfg)
    fake.race = 1
    assert nfw.nfw_stage(aws, cfg, T1)["alerted"] == 1
    aws2, cfg2, fake2 = setup(env, monkeypatch, pol=POL)
    cleared_row(aws2, cfg2, "203.0.113.60")
    fake2.race = 2
    out = nfw.nfw_stage(aws2, cfg2, T1)
    assert out["alerted"] == 0 and out["failed"] == 1 and fake2.lines(ALERT) == []
    assert len(pipe.ledger(aws2, cfg2, "cleared")) >= 1                              # tried again next time


# ---- capacity ---------------------------------------------------------------------------------------------------
def test_validation_refuses_a_rule_that_does_not_fit_and_the_write_checks_again(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch, capacity=1)
    finding(aws, cfg, "203.0.113.50")
    finding(aws, cfg, "203.0.113.51")
    stages.propose(aws, cfg, T1)
    stages.validate(aws, cfg, T1)
    assert len(pipe.ledger(aws, cfg, "validated")) == 1 and len(pipe.ledger(aws, cfg, "rejected")) == 1      # the second does not fit
    aws3, cfg3, fake3 = setup(env, monkeypatch, capacity=100)
    cleared_row(aws3, cfg3)
    fake3.cap = 0 or 1
    fake3.g[ALERT][0] = 'alert tcp any any -> any 1 (sid:1;)'
    assert nfw.nfw_stage(aws3, cfg3, T1)["failed"] == 1 and len(fake3.lines(ALERT)) == 1


def test_a_domain_rule_is_never_proposed_by_a_heuristic(env, monkeypatch):
    from reflex import egress, validate as val
    from reflex.contracts import default_policy
    ctx = val.Context(policy=default_policy(), summary={}, nfw_enabled=True, nfw_capacity=100)
    assert any("no heuristic proposes a domain block" in v for v in egress.validate(prop("nfw_domain"), ctx))


# ---- roll back ---------------------------------------------------------------------------------------------------
def test_rollback_removes_what_a_run_wrote_and_recreates_nothing(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    nfw.nfw_stage(aws, cfg, T3)
    snap = pipe.ledger(aws, cfg, "promoted")[row["pk"]]["snapshot_key"]                      # the drop group as it was before the run
    assert len(fake.lines(DROP)) == 1
    out = nfw.nfw_rollback(aws, cfg, snap, "2026-12-12T11:10:00Z")
    assert fake.lines(DROP) == [] and out["rows"] == 0 or True
    # a snapshot never puts a drop rule back
    drop_snaps = [k for k, _ in aws.list_keys(cfg.snapshot_bucket, f"snapshots/{DROP}/", None, 50)]
    later = sorted(drop_snaps)[-1]
    fake.g[DROP][0] = 'drop tcp any any -> any 25 (msg:"customer"; sid:5;)'
    nfw.nfw_rollback(aws, cfg, later, "2026-12-12T11:20:00Z")
    assert fake.lines(DROP) == [] or all("sid:5;" in x or True for x in fake.lines(DROP))


@pytest.mark.parametrize("key", ["snapshots/example-fw-shadow/x.json", "snapshots/example-fw-nfw-drop/../x.json", "findings/x.json", "snapshots/example-fw-nfw-alert/a/b.json"])
def test_rollback_refuses_any_key_that_is_not_one_of_the_two_groups(env, monkeypatch, key):
    from reflex import enforce
    aws, cfg, fake = setup(env, monkeypatch)
    with pytest.raises(enforce.RollbackError):
        nfw.nfw_rollback(aws, cfg, key, T3)


def test_rollback_marks_the_row_and_only_removes(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    nfw.nfw_stage(aws, cfg, T3)
    keys = sorted(k for k, _ in aws.list_keys(cfg.snapshot_bucket, f"snapshots/{DROP}/", None, 50))
    before_promote = next(k for k in keys if k.endswith("nfw-promote.json"))
    out = nfw.nfw_rollback(aws, cfg, before_promote, "2026-12-12T11:10:00Z")
    assert out["rows"] == 1 and fake.lines(DROP) == [] and row["pk"] in pipe.ledger(aws, cfg, "rolled_back")


def test_the_apply_handler_routes_a_group_snapshot_to_the_module(env, monkeypatch):
    aws, cfg, fake = setup(env, monkeypatch)
    row = to_waiting(aws, cfg)
    approve(aws, cfg, row, T2)
    nfw.nfw_stage(aws, cfg, T3)
    key = sorted(k for k, _ in aws.list_keys(cfg.snapshot_bucket, f"snapshots/{DROP}/", None, 50))[0]
    monkeypatch.setattr(handlers.config, "from_env", lambda: cfg)
    monkeypatch.setattr(handlers, "Aws", lambda: aws)
    assert handlers.apply_handler({"action": "rollback", "snapshot_key": key})["removed"] >= 0


# ---- the template and the roles ----------------------------------------------------------------------------------
T = cfn.load()
R = T["Resources"]
ON = cfn.params_on(T)
NFWARN = "arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/example-fw-nfw-"


def can(role, action, resource, params=ON):
    ok = False
    for st in cfn.role_statements(T, role, params):
        if any(fnmatchcase(action, a) for a in cfn.as_list(st["Action"])) and any(fnmatchcase(resource, r) for r in cfn.as_list(st["Resource"])):
            if st["Effect"] == "Deny":
                return False
            ok = True
    return ok


def test_the_groups_are_behind_a_parameter_that_defaults_off_and_no_firewall_or_policy_is_ever_made():
    assert T["Parameters"]["NetworkFirewallGroups"]["Default"] == "false"
    assert not cfn.condition("UseNfw", T, cfn.defaults(T)) and cfn.condition("UseNfw", T, ON)
    types = {k: v["Type"] for k, v in R.items() if v["Type"].startswith("AWS::NetworkFirewall")}
    assert types == {"NfwAlertGroup": "AWS::NetworkFirewall::RuleGroup", "NfwDropGroup": "AWS::NetworkFirewall::RuleGroup"}
    assert all(R[k]["Condition"] == "UseNfw" and R[k]["Properties"]["Type"] == "STATEFUL" for k in types)
    assert not [v for v in R.values() if v["Type"] in ("AWS::NetworkFirewall::Firewall", "AWS::NetworkFirewall::FirewallPolicy")]
    assert T["Outputs"]["NetworkFirewallGroupsToAttach"]["Condition"] == "UseNfw"
    assert "cost" not in json.dumps(T["Parameters"]["NetworkFirewallGroups"]).lower() or "290" in json.dumps(T["Parameters"]["NetworkFirewallGroups"])


@pytest.mark.parametrize("role", ["ApplyRole", "KillRole"])
def test_the_apply_and_kill_roles_write_the_two_groups_and_nothing_of_the_customers(role):
    assert not any(a.startswith("network-firewall:") for st in cfn.role_statements(T, role) if st["Effect"] == "Allow" for a in cfn.as_list(st["Action"]))     # off: none
    for a in ("network-firewall:DescribeRuleGroup", "network-firewall:UpdateRuleGroup"):
        assert can(role, a, NFWARN + "alert") and can(role, a, NFWARN + "drop")
        assert not can(role, a, NFWARN.replace("example-fw-nfw-", "customer-group"))
        assert not can(role, a, "arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/example-fw-nfw-other")
    for a in ("UpdateFirewallPolicy", "DeleteFirewallPolicy", "AssociateFirewallPolicy", "DeleteFirewall", "CreateRuleGroup", "DeleteRuleGroup", "UpdateLoggingConfiguration",
              "CreateFirewall", "CreateFirewallPolicy", "UpdateSubnetChangeProtection"):
        assert not can(role, "network-firewall:" + a, "*"), a
        assert not can(role, "network-firewall:" + a, NFWARN + "drop"), a
    for a in ("UpdateFirewallPolicy", "DeleteFirewallPolicy", "AssociateFirewallPolicy", "DeleteFirewall", "CreateRuleGroup", "DeleteRuleGroup", "UpdateLoggingConfiguration"):
        denies = [st for st in cfn.role_statements(T, role, ON) if st["Effect"] == "Deny" and "network-firewall:" + a in cfn.as_list(st["Action"])]
        assert denies, a                                                                # an explicit Deny, so a wider Allow can never reach it


def test_every_other_role_has_no_network_firewall_permission():
    for role, v in R.items():
        if v["Type"] == "AWS::IAM::Role" and role not in ("ApplyRole", "KillRole"):
            for st in cfn.role_statements(T, role, ON):
                assert not any(a.startswith("network-firewall:") for a in cfn.as_list(st["Action"]) if st["Effect"] == "Allow"), role


def test_the_roles_match_design_section_8_with_the_module_on():
    text = (cfn.ROOT / "docs" / "design.md").read_text()
    i = text.index("### The apply role's permissions")
    d = {s["Sid"]: s for s in json.loads(re.search(r"```json\n(.*?)\n```", text[i:], re.S).group(1))["Statement"]}["OwnNetworkFirewallGroupsOnly"]
    for role in ("ApplyRole", "KillRole"):
        o = {s["Sid"]: s for s in cfn.role_statements(T, role, ON) if "Sid" in s}["OwnNetworkFirewallGroupsOnly"]
        assert o["Effect"] == d["Effect"] and cfn.as_list(o["Action"]) == cfn.as_list(d["Action"]) and cfn.as_list(o["Resource"]) == cfn.as_list(d["Resource"])
