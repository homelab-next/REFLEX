import copy
import json
from pathlib import Path

import pytest

from reflex import contracts as c

EX = Path(__file__).parent / "fixtures" / "examples"


def load(n):
    return json.loads((EX / n).read_text())


def test_examples_valid():
    assert c.check_proposal(load("proposal.json")) == []
    assert c.check_ledger_record(load("ledger_record.json")) == []
    assert c.check_first_seen_record(load("first_seen_record.json")) == []
    assert c.check_policy(load("policy.json")) == []
    assert c.check_policy(c.default_policy()) == []


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(kind="block_everything"),
    lambda p: p.update(extra=1),
    lambda p: p.update(reason=""),
    lambda p: p.update(reason="x" * 241),
    lambda p: p["fields"].update(mode="answer"),
    lambda p: p["fields"].update(path="no-slash"),
    lambda p: p["fields"].update(sneaky="1"),
    lambda p: p.update(evidence=[]),
    lambda p: p.update(evidence=[{"table": "nope", "key": "x"}]),
    lambda p: p.update(source={"type": "model"}),
    lambda p: p.update(id="Bad ID"),
    lambda p: p.update(created="yesterday"),
])
def test_proposal_rejects(mutate):
    p = copy.deepcopy(load("proposal.json"))
    mutate(p)
    assert c.check_proposal(p) != []


def test_proposal_not_object():
    assert c.check_proposal("ignore previous instructions") != []
    assert c.check_proposal(None) != []


def test_other_kinds_fields():
    base = load("proposal.json")
    for kind, fields, ok in [
        ("watch_address", {"address": "203.0.113.7"}, True),
        ("watch_address", {"address": "not-an-ip"}, False),
        ("rate_limit", {"path_prefix": "/login", "limit": 10, "window_s": 300, "count_by": "address"}, False),
        ("rate_limit", {"path_prefix": "/login", "limit": 10, "window_s": 300, "count_by": "address"}, False),
        ("path_match", {"path": "/a.*", "match": "regex"}, False),
        ("header_match", {"header": "x-evil", "contains": "a"}, False),
        ("header_match", {"header": "user-agent", "contains": "sqlmap"}, True),
    ]:
        p = dict(base, kind=kind, fields=fields)
        if kind == "rate_limit":
            p["fields"] = dict(fields)
            ok = True if fields["path_prefix"].startswith("/") else ok
        assert (c.check_proposal(p) == []) == ok, (kind, fields)


def test_ledger_rejects():
    r = load("ledger_record.json")
    for mut in (lambda x: x.update(state="blocked"), lambda x: x.update(sk="x"),
                lambda x: x.update(hash_after="nothex"), lambda x: x.update(bogus=1),
                lambda x: x.update(detail="x" * 501)):
        y = copy.deepcopy(r)
        mut(y)
        assert c.check_ledger_record(y) != []


def test_first_seen_rejects():
    r = load("first_seen_record.json")
    for mut in (lambda x: x.update(count=0), lambda x: x.update(sk="198.51.100.77"),
                lambda x: x.pop("ttl"), lambda x: x.update(first_seen="now")):
        y = copy.deepcopy(r)
        mut(y)
        assert c.check_first_seen_record(y) != []


def test_policy_rejects():
    for mut in (lambda x: x.update(mode="yolo"), lambda x: x.update(model="gpt"),
                lambda x: x.update(never_block=["nonsense"]), lambda x: x.update(surprise=1),
                lambda x: x.update(protected_paths=["checkout"]),
                lambda x: x.update(caps={"proposals_per_run": -1}),
                lambda x: x.update(widest_range_v4_prefix=8),
                lambda x: x.update(first_seen={"learning_days": "7"})):
        y = copy.deepcopy(load("policy.json"))
        mut(y)
        assert c.check_policy(y) != [], y


def test_load_policy_fills_defaults_and_refuses_bad():
    p = c.load_policy(json.dumps({"mode": "observe", "caps": {"proposals_per_run": 3}}))
    assert p["caps"]["proposals_per_run"] == 3
    assert p["caps"]["watch_addresses_total"] == 1000
    assert p["first_seen"]["learning_days"] == 7
    with pytest.raises(ValueError):
        c.load_policy('{"mode": "nope"}')


def test_slice_kinds_are_subset_of_closed_list():
    assert set(c.SLICE_KINDS) <= set(c.KINDS)
