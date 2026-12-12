"""An approval is a record in its own table that only the approve function and the approval link can write (IAM), and promotion acts on an `approved`
ledger row only when that record exists. Before 0.4.2 the approval was just `state: approved` on a ledger row that six other roles could write."""
import copy
import json

import boto3

import cfn
import pipe
from reflex import approval, enforce, stages
from test_step14_approval import T5, WAIT, call, waiting

T = cfn.load()
ROLES = {k for k, v in T["Resources"].items() if v["Type"] == "AWS::IAM::Role"}
WRITES = {"dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem", "dynamodb:TransactWriteItems"}
TABLE = "<ApprovalsTable.Arn>"


def statements(role, params=None):
    return cfn.role_statements(T, role, params or cfn.params_on(T))


def can_write(role, params=None):
    for st in statements(role, params):
        if st["Effect"] != "Allow":
            continue
        acts, res = cfn.as_list(st["Action"]), cfn.as_list(st["Resource"])
        if any(a in WRITES or a in ("dynamodb:*", "*") for a in acts) and any(r in (TABLE, "*") or r.startswith("<ApprovalsTable") for r in res):
            return True
    return False


def test_only_the_approve_function_and_the_link_can_write_an_approval():
    assert {r for r in ROLES if can_write(r)} == {"ApproveRole", "LinkRole"}


def test_no_role_has_a_wildcard_that_reaches_the_approval_table():
    for r in ROLES:
        for st in statements(r):
            acts, res = cfn.as_list(st["Action"]), cfn.as_list(st["Resource"])
            if st["Effect"] == "Allow" and any(a.startswith("dynamodb:") and a.endswith("*") or a == "*" for a in acts):
                raise AssertionError((r, st))
            if st["Effect"] == "Allow" and "*" in res and any(a in WRITES for a in acts):
                raise AssertionError((r, st))


def test_the_roles_that_act_on_an_approval_can_only_read_the_record():
    for r in ("ApplyRole", "NaclRole", "ApproverRole"):
        sts = [s for s in statements(r) if any(x.startswith("<ApprovalsTable") for x in cfn.as_list(s["Resource"]))]
        assert sts and all(cfn.as_list(s["Action"]) == ["dynamodb:GetItem"] for s in sts), r


def test_the_ledger_roles_are_not_what_makes_an_approval():
    # the table is its own resource, and the approval writers are the only roles whose policy names it with a write action
    assert T["Resources"]["ApprovalsTable"]["Type"] == "AWS::DynamoDB::Table"
    assert T["Globals"]["Function"]["Environment"]["Variables"]["APPROVALS_TABLE"] == {"Ref": "ApprovalsTable"}


def test_an_approved_row_written_by_another_role_is_not_promoted(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["kind"] == "watch_address")
    forged = dict(row, state="approved", updated="2026-12-13T10:49:00Z", actor={"type": "person", "name": "approver"})
    aws.put_item(cfg.ledger_table, forged)                      # what any role with PutItem on the ledger could do: no approval record
    stages.apply_stage(aws, cfg, T5)
    assert row["pk"] not in pipe.ledger(aws, cfg, "promoted")
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []


def test_a_record_for_other_content_or_another_time_does_not_count(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["kind"] == "watch_address")
    assert call(aws, cfg, row)["ok"]
    approved = pipe.ledger(aws, cfg, "approved")[row["pk"]]
    assert enforce.approval_recorded(aws, cfg, approved)
    assert not enforce.approval_recorded(aws, cfg, dict(approved, updated="2026-12-13T10:49:59Z"))
    other = copy.deepcopy(approved)
    other["proposal"]["reason"] = "something else"
    assert not enforce.approval_recorded(aws, cfg, other)


def test_a_real_approval_writes_its_record_and_a_refusal_writes_none(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    rows = [r for r in pipe.ledger(aws, cfg, "waiting").values()][:2]
    assert call(aws, cfg, rows[0])["ok"] and call(aws, cfg, rows[1], decision="refuse")["ok"]
    rec = aws.get_item(cfg.approvals_table, rows[0]["pk"], "APPROVAL")
    assert rec["decision"] == "approved" and rec["content_hash"] == approval.content_hash(rows[0]["proposal"])
    assert aws.get_item(cfg.approvals_table, rows[1]["pk"], "APPROVAL") is None
    assert json.dumps(rec) and boto3
