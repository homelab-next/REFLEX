"""Step 19: the optional NACL module. Deny entries in reserved rule numbers of ONE network ACL, only after a person approves,
with expiry and a one-step roll back, and never a change to an entry REFLEX did not make."""
import dataclasses
import json

import boto3
import pytest

import pipe
from reflex import approval, egress, events as ev, handlers, nacl, stages
from reflex import first_seen as fs
from reflex.contracts import check_ledger_record, check_policy, check_proposal, default_policy
from reflex.heuristics import make

T1 = "2026-12-12T10:16:00Z"
T2 = "2026-12-12T10:30:00Z"
LATER = "2026-12-14T10:30:00Z"           # past the 24-hour default expiry
POL = {"mode": "enforce", "egress_enforcement": "nacl", "never_block": ["198.51.100.0/24"]}
SRC = "i-0123456789abcdef0"


def make_acl(customer=()):
    ec2 = boto3.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    acl = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
    for number, egress_, action, cidr, port in customer:
        ec2.create_network_acl_entry(NetworkAclId=acl, RuleNumber=number, Protocol="6", RuleAction=action, Egress=egress_,
                                     CidrBlock=cidr, PortRange={"From": port, "To": port})
    return acl


def finding(aws, cfg, dest, now=T1, port=22):
    f = fs._finding("first-outbound", SRC, dest, port, now, False, "medium", "x", "y") if port != 22 else fs._ssh(SRC, dest, now, False)
    key = f"findings/{now[:10]}/{ev.stable_id('finding', f['key'])}.json"
    aws.put_object(cfg.work_bucket, key, json.dumps(f))
    return key


def entries(acl, customer_only=False):
    """The entries of the ACL as a comparable list, without the two implicit last rules."""
    out = boto3.client("ec2").describe_network_acls(NetworkAclIds=[acl])["NetworkAcls"][0]["Entries"]
    return sorted((e["Egress"], e["RuleNumber"], e["RuleAction"], e["CidrBlock"], e.get("PortRange", {}).get("From"))
                  for e in out if e["RuleNumber"] != 32767)


def setup(env, monkeypatch, customer=(), pol=None, **cfg):
    aws, cfg0 = pipe.setup(env, monkeypatch, pol or POL)
    acl = make_acl(customer)
    return aws, dataclasses.replace(cfg0, nacl_id=acl, **cfg), acl


def waiting_row(aws, cfg, dest="203.0.113.50"):
    finding(aws, cfg, dest)
    stages.propose(aws, cfg, T1)
    stages.validate(aws, cfg, T1)
    stages.score_stage(aws, cfg, T1)
    return next(iter(pipe.ledger(aws, cfg, "waiting").values()))


def approve(aws, cfg, row, now=T1):
    out = approval.decide(aws, cfg, {"decision": "approve", "proposal_id": row["pk"], "content_hash": approval.content_hash(row["proposal"])}, now)
    assert out["ok"], out


def run(aws, cfg, now=T2):
    return nacl.nacl_stage(aws, cfg, now)


# ---- off by default ----------------------------------------------------------------------------------
def test_off_by_default_everywhere(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL)
    assert cfg.nacl_id == "" and default_policy()["egress_enforcement"] == "off"
    finding(aws, cfg, "203.0.113.50")
    stages.propose(aws, cfg, T1)
    assert pipe.ledger(aws, cfg, "proposed") == {}                       # the policy asks, the install did not
    assert nacl.nacl_stage(aws, cfg, T1) == {"created": 0, "removed": 0, "reused": 0, "drifted": 0, "waiting": 0, "failed": 0}
    aws2, cfg2, _ = setup(env, monkeypatch, pol={"mode": "enforce"})     # installed, but the policy is off
    finding(aws2, cfg2, "203.0.113.51")
    stages.propose(aws2, cfg2, T1)
    assert pipe.ledger(aws2, cfg2, "proposed") == {}
    assert check_policy({"egress_enforcement": "maybe"}) and check_policy({"egress_enforcement": "nacl"}) == []


# ---- the lifecycle: proposed by fixed code from a finding, always waits for a person ------------------------
def test_a_first_time_outbound_finding_becomes_a_waiting_nacl_proposal(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    p = row["proposal"]
    assert p["kind"] == "nacl_deny" and p["fields"] == {"nacl_id": acl, "address": "203.0.113.50/32", "direction": "egress", "port": 22}
    assert check_proposal(p) == [] and p["source"] == {"type": "heuristic", "name": "first_time_outbound"}
    assert check_ledger_record(row) == []
    assert "DENY TCP to 203.0.113.50/32 port 22" in ev.render_rule(p) and "person" in ev.render_rule(p)
    assert not pipe.ledger(aws, cfg, "shadow") and not pipe.ledger(aws, cfg, "cleared")        # there is no Count mode for a NACL
    assert entries(acl) == []


def test_nothing_is_written_without_a_person_whatever_the_mode(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    waiting_row(aws, cfg)
    stages.apply_stage(aws, cfg, T2)                 # the WAF apply stage never touches a module proposal (and does not send it back)
    run(aws, cfg)
    assert entries(acl) == [] and len(pipe.ledger(aws, cfg, "waiting")) == 1


def test_an_approval_alone_in_observe_mode_writes_nothing(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(dict(POL, mode="observe")), Overwrite=True)
    run(aws, cfg)
    assert entries(acl) == [] and row["pk"] in pipe.ledger(aws, cfg, "approved")


def test_approved_in_enforce_mode_writes_exactly_one_deny_in_the_reserved_range(env, monkeypatch):
    customer = [(100, False, "allow", "0.0.0.0/0", 443), (100, True, "allow", "0.0.0.0/0", 443)]
    aws, cfg, acl = setup(env, monkeypatch, customer)
    before = entries(acl)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    out = run(aws, cfg)
    assert out["created"] == 1
    assert entries(acl) == sorted(before + [(True, 10, "deny", "203.0.113.50/32", 22)])
    done = pipe.ledger(aws, cfg, "promoted")[row["pk"]]
    assert check_ledger_record(done) == []
    assert done["nacl_entry"] == {"direction": "egress", "rule_number": 10, "cidr": "203.0.113.50/32", "port": 22}
    assert done["expires_at"] == "2026-12-13T10:30:00Z" and done["snapshot_key"].startswith("snapshots/example-fw-nacl/")
    assert run(aws, cfg)["created"] == 0                                 # a second run changes nothing


def test_a_lapsed_approval_writes_nothing(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row, now=T1)
    run(aws, cfg, now="2026-12-12T12:30:00Z")                            # more than the default hour later
    assert entries(acl) == []


def test_the_kill_flag_stops_a_write_and_removes_what_is_there(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch, [(100, False, "allow", "0.0.0.0/0", 443)])
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    assert (True, 10, "deny", "203.0.113.50/32", 22) in entries(acl)
    aws.put_parameter(cfg.halt_param, "halted")
    out = run(aws, cfg, "2026-12-12T10:45:00Z")
    assert out["removed"] == 1 and entries(acl) == [(False, 100, "allow", "0.0.0.0/0", 443)]
    assert row["pk"] in pipe.ledger(aws, cfg, "rolled_back")
    nxt = waiting_row_after_halt(aws, cfg)
    approve(aws, cfg, nxt, "2026-12-12T10:46:00Z")
    run(aws, cfg, "2026-12-12T10:47:00Z")
    assert entries(acl) == [(False, 100, "allow", "0.0.0.0/0", 443)]       # still halted: nothing is written


def waiting_row_after_halt(aws, cfg):
    finding(aws, cfg, "203.0.113.60", "2026-12-12T10:44:00Z")
    stages.propose(aws, cfg, "2026-12-12T10:45:00Z")
    stages.validate(aws, cfg, "2026-12-12T10:45:00Z")
    stages.score_stage(aws, cfg, "2026-12-12T10:45:00Z")
    return next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["proposal"]["fields"]["address"] == "203.0.113.60/32")


def test_expiry_removes_only_its_own_entry(env, monkeypatch):
    customer = [(100, False, "allow", "0.0.0.0/0", 443), (11, True, "deny", "192.0.2.9/32", 25)]     # one inside the reserved range, not ours
    aws, cfg, acl = setup(env, monkeypatch, customer)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    assert (True, 10, "deny", "203.0.113.50/32", 22) in entries(acl)
    run(aws, cfg, "2026-12-12T20:00:00Z")
    assert (True, 10, "deny", "203.0.113.50/32", 22) in entries(acl)       # not due yet
    out = run(aws, cfg, LATER)
    assert out["removed"] == 1
    assert entries(acl) == sorted([(False, 100, "allow", "0.0.0.0/0", 443), (True, 11, "deny", "192.0.2.9/32", 25)])
    assert row["pk"] in pipe.ledger(aws, cfg, "expired")


def test_a_customer_entry_in_the_reserved_range_is_skipped_never_replaced(env, monkeypatch):
    customer = [(10, True, "allow", "0.0.0.0/0", 22), (11, True, "deny", "192.0.2.9/32", 25)]
    aws, cfg, acl = setup(env, monkeypatch, customer)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    assert entries(acl) == sorted(customer_entries(customer) + [(True, 12, "deny", "203.0.113.50/32", 22)])
    run(aws, cfg, LATER)
    assert entries(acl) == sorted(customer_entries(customer))


def customer_entries(customer):
    return [(e, n, a, c, p) for n, e, a, c, p in customer]


def test_when_every_reserved_number_is_a_customers_nothing_is_written(env, monkeypatch):
    customer = [(10 + i, True, "deny", f"192.0.2.{i + 1}/32", 25) for i in range(8)]
    aws, cfg, acl = setup(env, monkeypatch, customer)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    out = run(aws, cfg)
    assert out["created"] == 0 and out["failed"] == 1
    assert entries(acl) == sorted(customer_entries(customer))
    assert row["pk"] in pipe.ledger(aws, cfg, "apply_failed")


def test_a_full_range_reuses_the_oldest_of_ours_and_says_so(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch, [(100, True, "allow", "0.0.0.0/0", 443)])
    for i in range(9):                                                      # eight fill the range; the ninth reuses the oldest
        now = f"2026-12-12T10:{20 + i:02d}:00Z"
        finding(aws, cfg, f"203.0.113.{100 + i}", now)
        stages.propose(aws, cfg, now)
        stages.validate(aws, cfg, now)
        stages.score_stage(aws, cfg, now)
        row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["proposal"]["fields"]["address"] == f"203.0.113.{100 + i}/32")
        approve(aws, cfg, row, now)
        assert run(aws, cfg, now)["created"] == 1
    mine = [e for e in entries(acl) if e[1] != 100]
    assert len(mine) == 8 and (True, 10, "deny", "203.0.113.108/32", 22) in mine and not any(e[3] == "203.0.113.100/32" for e in mine)
    assert (True, 100, "allow", "0.0.0.0/0", 443) in entries(acl)
    assert any(r["detail"].startswith("the slot was reused") for r in pipe.ledger(aws, cfg, "expired").values())
    msgs = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/", None, 500)]
    assert any(m["type"] == "nacl_slots" for m in msgs)


def test_a_hand_edited_entry_of_ours_is_never_touched_again(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    ec2 = boto3.client("ec2")
    ec2.delete_network_acl_entry(NetworkAclId=acl, RuleNumber=10, Egress=True)
    ec2.create_network_acl_entry(NetworkAclId=acl, RuleNumber=10, Protocol="6", RuleAction="allow", Egress=True, CidrBlock="0.0.0.0/0", PortRange={"From": 22, "To": 22})
    out = run(aws, cfg, LATER)                                              # past its expiry: it would be removed if it were still ours
    assert out["drifted"] == 1 and out["removed"] == 0
    assert (True, 10, "allow", "0.0.0.0/0", 22) in entries(acl)
    assert row["pk"] in pipe.ledger(aws, cfg, "drift_stopped")


def test_rollback_removes_one_runs_entries_and_recreates_nothing(env, monkeypatch):
    customer = [(100, True, "allow", "0.0.0.0/0", 443)]
    aws, cfg, acl = setup(env, monkeypatch, customer)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    snap = pipe.ledger(aws, cfg, "promoted")[row["pk"]]["snapshot_key"]
    out = handlers_rollback(aws, cfg, snap)
    assert out["removed"] == 1 and entries(acl) == [(True, 100, "allow", "0.0.0.0/0", 443)]
    assert row["pk"] in pipe.ledger(aws, cfg, "rolled_back")
    again = handlers_rollback(aws, cfg, snap)
    assert again["removed"] == 0 and entries(acl) == [(True, 100, "allow", "0.0.0.0/0", 443)]       # nothing comes back from a snapshot


def handlers_rollback(aws, cfg, key):
    return nacl.nacl_rollback(aws, cfg, key, "2026-12-12T11:00:00Z")


@pytest.mark.parametrize("key", ["snapshots/example-fw-block/x.json", "snapshots/example-fw-nacl/../example-fw-block/x.json", "x", "snapshots/example-fw-nacl/a/b.json"])
def test_rollback_refuses_any_key_that_is_not_a_nacl_snapshot(env, monkeypatch, key):
    aws, cfg, acl = setup(env, monkeypatch)
    with pytest.raises(Exception):
        nacl.nacl_rollback(aws, cfg, key, T2)


def test_a_refused_proposal_is_discarded_and_nothing_was_written(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    assert approval.decide(aws, cfg, {"decision": "refuse", "proposal_id": row["pk"], "content_hash": approval.content_hash(row["proposal"])}, T1)["ok"]
    run(aws, cfg)
    stages.apply_stage(aws, cfg, T2)
    assert row["pk"] in pipe.ledger(aws, cfg, "discarded") and entries(acl) == []


# ---- the refusals, at validation and again at the moment of writing ------------------------------------------
def test_validation_refuses_what_it_cannot_confirm(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch, pol=dict(POL, never_block=["203.0.113.0/24"]))
    finding(aws, cfg, "203.0.113.50")
    stages.propose(aws, cfg, T1)
    stages.validate(aws, cfg, T1)
    rej = pipe.ledger(aws, cfg, "rejected")
    assert len(rej) == 1 and "never-block" in next(iter(rej.values()))["detail"]


def test_a_forged_or_wrong_proposal_is_refused(env, monkeypatch):
    from reflex import validate as val
    aws, cfg, acl = setup(env, monkeypatch)
    summary = json.loads(aws.get_text(cfg.work_bucket, finding(aws, cfg, "203.0.113.50")))
    key = "findings/2026-12-12/" + "a" * 32 + ".json"
    good = {"nacl_id": acl, "address": "203.0.113.50/32", "direction": "egress", "port": 22}

    def verdict(fields, **ctx):
        p = make("nacl_deny", dict(good, **fields), "r", "first_time_outbound", [{"table": "findings", "key": key}], T1)
        c = val.Context(policy=default_policy(), summary=summary, nacl_id=acl, **ctx)
        return val.validate_one(p, c)
    assert verdict({}) == []
    assert any("not the one installed" in r for r in verdict({"nacl_id": "acl-0000000000000000"}))
    assert any("evidence" in r for r in verdict({"address": "203.0.113.99/32"}))
    assert any("evidence" in r for r in verdict({"port": 23}))
    assert any("private" in r for r in verdict({"address": "10.1.2.3/32"}))
    assert any("wider" in r for r in verdict({"address": "203.0.113.0/24"}))
    assert any("egress" in r for r in verdict({"direction": "ingress"}))
    assert any("not installed" in r for r in val.validate_one(
        make("nacl_deny", good, "r", "first_time_outbound", [{"table": "findings", "key": key}], T1), val.Context(policy=default_policy(), summary=summary)))
    assert check_proposal({**make("nacl_deny", good, "r", "x", [{"table": "findings", "key": key}], T1), "fields": dict(good, port=0)})


def test_promotion_looks_again_at_the_never_block_set(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    _, token = aws.get_ip_set(cfg.never_block_arn)
    aws.update_ip_set(cfg.never_block_arn, ["203.0.113.0/24"], token)       # the customer lists the address after the approval
    run(aws, cfg)
    assert entries(acl) == [] and row["pk"] in pipe.ledger(aws, cfg, "rejected")


@pytest.mark.parametrize("bad", ["not-an-ip", "203.0.113.0/24", "2001:db8::1", "203.0.113.5/32", "-1", "203.0.113.5\n10.0.0.1"])
def test_a_hostile_finding_never_becomes_a_proposal(bad):
    assert egress.candidate({"type": "first_time_outbound", "category": "detection", "data": {"destination": bad, "port": "22"}}) is None
    assert egress.candidate({"type": "first_time_outbound", "category": "detection", "data": {"destination": "203.0.113.5", "port": "70000"}}) is None
    assert egress.candidate({"type": "first_time_outbound", "category": "detection", "data": {"destination": "203.0.113.5", "port": "22; rm"}}) is None
    assert egress.candidate({"type": "new_port", "category": "detection", "data": {"destination": "203.0.113.5", "port": "22"}}) is None
    assert egress.candidate({"type": "first_time_outbound", "category": "detection", "data": {"destination": "203.0.113.5", "port": "22"}}) == ("203.0.113.5", 22)


def test_the_waf_promotion_code_neither_sees_nor_resets_an_approved_nacl_row(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    for _ in range(2):
        stages.apply_stage(aws, cfg, T2)
    assert row["pk"] in pipe.ledger(aws, cfg, "approved")                    # not sent back to waiting, not promoted by the wrong code
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []


def test_the_handler_runs_the_stage_and_rolls_back(env, monkeypatch):
    aws, cfg, acl = setup(env, monkeypatch)
    monkeypatch.setattr(handlers.config, "from_env", lambda: cfg)
    monkeypatch.setattr(handlers, "Aws", lambda: aws)
    monkeypatch.setattr(handlers, "now_iso", lambda: T2)
    out = handlers.nacl_handler({})
    assert out["created"] == 0
    with pytest.raises(Exception):
        handlers.nacl_handler({"action": "rollback", "snapshot_key": "snapshots/example-fw-block/x.json"})


# ---- the role: as tight as IAM allows, and the template says plainly what it cannot do ---------------------
import re
from fnmatch import fnmatchcase

import cfn

T = cfn.load()
ACL = "acl-0123456789abcdef0"
ON = cfn.params_on(T)
EC2 = "arn:aws:ec2:us-east-1:111122223333:network-acl/"


def can(action, resource, role="NaclRole"):
    ok = False
    for st in cfn.role_statements(T, role, ON):
        if any(fnmatchcase(action, a) for a in cfn.as_list(st["Action"])) and any(fnmatchcase(resource, r) for r in cfn.as_list(st["Resource"])):
            if st["Effect"] == "Deny":
                return False
            ok = True
    return ok


@pytest.mark.parametrize("action,resource,expected", [
    ("ec2:CreateNetworkAclEntry", EC2 + ACL, True),
    ("ec2:DeleteNetworkAclEntry", EC2 + ACL, True),
    ("ec2:CreateNetworkAclEntry", EC2 + "acl-00000000", False),                  # another ACL of the customer's
    ("ec2:DeleteNetworkAclEntry", EC2 + "acl-00000000", False),
    ("ec2:ReplaceNetworkAclEntry", EC2 + ACL, False),                            # never replaces an entry
    ("ec2:ReplaceNetworkAclAssociation", "*", False), ("ec2:CreateNetworkAcl", "*", False), ("ec2:DeleteNetworkAcl", EC2 + ACL, False),
    ("ec2:AuthorizeSecurityGroupIngress", "*", False), ("ec2:CreateRoute", "*", False),
    ("ec2:DescribeNetworkAcls", "*", True),                                      # a read; Describe cannot be scoped to one ACL
    ("wafv2:UpdateIPSet", "*", False), ("wafv2:UpdateWebACL", "*", False), ("network-firewall:UpdateRuleGroup", "*", False),
    ("iam:PassRole", "*", False), ("bedrock:InvokeModel", "*", False), ("ssm:PutParameter", "*", False),
    ("lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:example-fw-approve", False),
])
def test_the_nacl_role_changes_entries_of_the_one_named_acl_and_nothing_else(action, resource, expected):
    assert can(action, resource) is expected


def test_iam_cannot_name_a_rule_number_so_the_template_does_not_pretend_to():
    """The fence for the reserved numbers is the code, not IAM: no statement of the role carries a condition on a rule number."""
    for st in cfn.role_statements(T, "NaclRole", ON):
        assert "Condition" not in st, st
    text = (cfn.ROOT / "template.yaml").read_text()
    assert "NOT to those rule numbers" in text or "NOT to a range" in text.replace("\n      ", " ") or "cannot name a range of rule numbers" in text


def test_the_module_is_off_by_default_and_creates_no_acl():
    assert T["Parameters"]["NaclId"]["Default"] == "" and T["Conditions"]["HasNacl"] == {"Fn::Not": [{"Fn::Equals": [{"Ref": "NaclId"}, ""]}]}
    for k in ("NaclRole", "NaclFunction", "NaclLogs", "NaclErrorsAlarm"):
        assert T["Resources"][k]["Condition"] == "HasNacl"
    assert not [v for v in T["Resources"].values() if v["Type"].startswith("AWS::EC2::NetworkAcl")]


def design_nacl_role():
    text = (cfn.ROOT / "docs" / "design.md").read_text()
    i = text.index("### The nacl-apply role's permissions")
    return json.loads(re.search(r"```json\n(.*?)\n```", text[i:], re.S).group(1))["Statement"]


def test_the_nacl_role_matches_design_section_8():
    ours = {s["Sid"]: s for s in cfn.role_statements(T, "NaclRole", ON) if "Sid" in s}
    seen = set()
    for d in design_nacl_role():
        o = ours[d["Sid"]]
        seen.add(d["Sid"])
        assert o["Effect"] == d["Effect"] and cfn.as_list(o["Action"]) == cfn.as_list(d["Action"]), d["Sid"]
        assert cfn.as_list(o["Resource"]) == cfn.as_list(d["Resource"]), d["Sid"]
    assert seen == {"ChangeEntriesOfTheOneNamedAcl", "ReadAclsDescribeCannotBeScoped", "ReadNeverBlock", "NeverAnythingButEntries"}
    assert set(ours) - seen == {"WriteSnapshots", "ReadSnapshotsForRollback", "WriteAlerts", "ReadPolicyAndHaltFlag", "LedgerReadWrite", "ReadApprovalRecords", "NeverInvokeApprove", "OwnLogs"}


# ---- 0.2.1: the kill switch removes REFLEX's own NACL entries itself, at once ------------------------------------------------------
def test_the_kill_switch_removes_our_nacl_entries_at_once_and_only_ours(env, monkeypatch):
    from reflex import kill
    customer = [(100, False, "allow", "0.0.0.0/0", 443), (11, True, "deny", "192.0.2.9/32", 25)]
    aws, cfg, acl = setup(env, monkeypatch, customer)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    assert (True, 10, "deny", "203.0.113.50/32", 22) in entries(acl)
    out = kill.kill(aws, cfg, "2026-12-12T10:35:00Z")                     # no 15-minute wait for the NACL function
    assert out["halted"] == 1 and out["nacl_removed"] == 1 and out["errors"] == []
    assert entries(acl) == sorted([(False, 100, "allow", "0.0.0.0/0", 443), (True, 11, "deny", "192.0.2.9/32", 25)])
    assert row["pk"] in pipe.ledger(aws, cfg, "rolled_back")
    assert any(k.endswith("-nacl-kill.json") for k, _ in aws.list_keys(cfg.snapshot_bucket, "snapshots/", None, 100))


def test_the_kill_switch_leaves_an_entry_that_was_changed_by_hand(env, monkeypatch):
    from reflex import kill
    aws, cfg, acl = setup(env, monkeypatch)
    row = waiting_row(aws, cfg)
    approve(aws, cfg, row)
    run(aws, cfg)
    ec2 = boto3.client("ec2")
    ec2.replace_network_acl_entry(NetworkAclId=acl, RuleNumber=10, Protocol="6", RuleAction="deny", Egress=True, CidrBlock="192.0.2.0/24", PortRange={"From": 80, "To": 80})
    out = kill.kill(aws, cfg, "2026-12-12T10:35:00Z")
    assert out["nacl_removed"] == 0 and (True, 10, "deny", "192.0.2.0/24", 80) in entries(acl) and out["halted"] == 1


def test_a_failing_nacl_step_is_caught_and_the_halt_flag_is_still_written(env, monkeypatch):
    from reflex import kill
    from reflex.aws_io import Aws
    aws, cfg, acl = setup(env, monkeypatch)
    monkeypatch.setattr(Aws, "describe_nacl_entries", lambda self, nid: (_ for _ in ()).throw(RuntimeError("ec2 down")))
    out = kill.kill(aws, cfg, "2026-12-12T10:35:00Z")
    assert out["halted"] == 1 and out["nacl_removed"] == 0 and any(e.startswith("network ACL entries removed") for e in out["errors"])


def test_the_kill_role_may_only_delete_entries_of_the_one_acl_and_read_the_ledger(env):
    import cfn
    T = cfn.load()
    on = {**cfn.defaults(T), "NaclId": "acl-0123456789abcdef0"}
    sts = {s["Sid"]: s for s in cfn.role_statements(T, "KillRole", on) if "Sid" in s}
    assert cfn.as_list(sts["NaclEntriesRemoveOnly"]["Action"]) == ["ec2:DeleteNetworkAclEntry"] and sts["NaclEntriesRemoveOnly"]["Resource"].endswith("network-acl/acl-0123456789abcdef0")
    assert "NaclEntriesRemoveOnly" not in {s.get("Sid") for s in cfn.role_statements(T, "KillRole")}        # absent while the module is off
    assert sorted(cfn.as_list(sts["NaclLedgerRead"]["Action"])) == ["dynamodb:Query"]
    assert cfn.as_list(sts["NaclLedgerWrite"]["Action"]) == ["dynamodb:PutItem"] and sts["NaclLedgerWrite"]["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"] == ["p-*"]
