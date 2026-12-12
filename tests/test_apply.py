import json

import boto3
import pytest

from reflex import apply as ap
from reflex import rulebuilder as rb
from reflex.contracts import check_ledger_record
from reflex.heuristics import make

NOW = "2026-12-12T10:30:00Z"


def decoy(path="/.env"):
    return make("decoy_path", {"path": path, "mode": "count"}, "r", "t", [{"table": "decoy_hits", "key": "k"}], NOW)


def addr(ip="203.0.113.50"):
    return make("watch_address", {"address": ip + "/32"}, "r", "t", [{"table": "addresses", "key": ip}], NOW)


def test_decoy_rule_goes_into_shadow_group_with_snapshot_and_ledger(env):
    aws, cfg = env
    p = decoy()
    res = ap.apply_validated(aws, cfg, [p], NOW)
    assert res == [{"id": p["id"], "state": "shadow", "detail": rb.decoy_rule_name("/.env")}]
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    names = [r["Name"] for r in group["Rules"]]
    assert names == ["reflex-watch-set", rb.decoy_rule_name("/.env")]
    for r in group["Rules"]:
        assert rb.rule_problems(r, cfg.names, cfg.watch_set_arn, cfg.never_block_arn) == []
    # snapshot of the group as it was BEFORE the write
    keys = [k for k, _ in aws.list_keys(cfg.snapshot_bucket, "snapshots/")]
    assert len(keys) == 1
    snap = json.loads(aws.get_text(cfg.snapshot_bucket, keys[0]))
    assert [r["Name"] for r in snap["rule_group"]["Rules"]] == ["reflex-watch-set"]
    # ledger: current state row and one history row, both valid contracts
    rows = aws.query_pk(cfg.ledger_table, p["id"])
    assert {r["sk"] for r in rows} == {"STATE", f"EVENT#{NOW}#0"}
    for r in rows:
        assert check_ledger_record(r) == [], check_ledger_record(r)
        assert r["state"] == "shadow" and r["hash_before"] != r["hash_after"]
        assert r["snapshot_key"] == keys[0]
    assert aws.query_state(cfg.ledger_table, "shadow")[0]["pk"] == p["id"]


def test_address_goes_into_watch_set_and_never_into_a_block_anything(env):
    aws, cfg = env
    p = addr()
    assert ap.apply_validated(aws, cfg, [p], NOW)[0]["state"] == "shadow"
    ipset, _ = aws.get_ip_set(cfg.watch_set_arn)
    assert ipset["Addresses"] == ["203.0.113.50/32"]
    # a second run with the same proposal writes nothing and takes no second snapshot beyond the read one
    res = ap.apply_validated(aws, cfg, [p], "2026-12-12T10:45:00Z")
    assert res[0]["detail"] == "already in the watch set"
    nev, _ = aws.get_ip_set(cfg.never_block_arn)
    assert nev["Addresses"] == []


def test_idempotent_rule(env):
    aws, cfg = env
    ap.apply_validated(aws, cfg, [decoy()], NOW)
    res = ap.apply_validated(aws, cfg, [decoy()], "2026-12-12T10:45:00Z")
    assert res[0]["detail"] == "rule already present"
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert len(group["Rules"]) == 2


def test_hand_edit_stops_writing_and_does_not_overwrite(env, monkeypatch):
    aws, cfg = env
    # a person edits the rule group by hand between our read and our write
    group, token = aws.get_rule_group(cfg.shadow_group_arn)
    orig = type(aws).get_rule_group

    def stale(self, arn):
        g, t = orig(self, arn)
        boto3.client("wafv2").update_rule_group(      # the hand edit
            Name=cfg.names.shadow_group, Scope="REGIONAL", Id=arn.split("/")[-1],
            Description="edited by a person", Rules=g["Rules"], VisibilityConfig=g["VisibilityConfig"], LockToken=t)
        return g, t
    monkeypatch.setattr(type(aws), "get_rule_group", stale)
    p = decoy()
    res = ap.apply_validated(aws, cfg, [p], NOW)
    assert res[0]["state"] == "drift_stopped"
    monkeypatch.setattr(type(aws), "get_rule_group", orig)
    g2, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert [r["Name"] for r in g2["Rules"]] == ["reflex-watch-set"]          # our write did not land
    assert g2["Description"] == "edited by a person"                        # theirs was not overwritten
    assert ap.drift_marker(aws, cfg, cfg.names.shadow_group)
    # while stopped, nothing more is written to that group
    res = ap.apply_validated(aws, cfg, [decoy("/backup.zip")], "2026-12-12T10:45:00Z")
    assert res[0]["state"] == "drift_stopped"
    assert aws.query_pk(cfg.ledger_table, p["id"])[0]["state"] == "drift_stopped"


def test_capacity_refusal(env):
    aws, cfg = env
    ps = [decoy(f"/d{i}") for i in range(30)]
    res = ap.apply_validated(aws, cfg, ps, NOW)
    assert {r["state"] for r in res} == {"apply_failed"}
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert len(group["Rules"]) == 1


def test_unbuildable_kind_is_refused_not_written(env):
    aws, cfg = env
    bad = {"id": "p-ffffffffffffffff", "kind": "rate_limit", "fields": {}, "reason": "r",
           "source": {"type": "heuristic", "name": "t"}, "evidence": [{"table": "paths", "key": "k"}], "created": NOW}
    assert ap.apply_validated(aws, cfg, [bad], NOW)[0]["state"] == "apply_failed"
    ipv6 = make("watch_address", {"address": "2001:db8::1/128"}, "r", "t", [{"table": "addresses", "key": "2001:db8::1"}], NOW)
    assert ap.apply_validated(aws, cfg, [ipv6], NOW)[0]["state"] == "apply_failed"


def test_nothing_it_wrote_can_block(env):
    aws, cfg = env
    ap.apply_validated(aws, cfg, [decoy(), decoy("/backup.zip"), addr()], NOW)
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert "Block" not in json.dumps(rb.to_jsonable(group))
