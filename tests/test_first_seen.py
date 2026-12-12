import json

import pytest

from helpers import lines
from reflex import events as ev
from reflex.aws_io import Aws
from reflex.contracts import default_policy
from reflex.first_seen import DynamoStore, MemoryStore, process
from reflex.flow import summarise_flow

T1, T2, T3 = "2026-12-12T10:15:00Z", "2026-12-12T10:30:00Z", "2026-12-12T10:45:00Z"


def rows(name):
    return summarise_flow(lines(name), default_policy())["outbound"]


def test_flow_summary_only_outbound_opens_from_inside():
    s = summarise_flow(lines("flow_run1.log"), default_policy())
    got = {(r["source"], r["destination"], r["port"]): r["count"] for r in s["outbound"]}
    # the ssh and the https opener; not the reply, not the inbound ssh, not the private
    # destination, not the rejected attempt, not the NODATA line
    assert got == {("i-0abc1234567890def", "198.51.100.77", 22): 2, ("i-0abc1234567890def", "198.51.100.80", 443): 1}


def test_private_destinations_included_when_setting_says_so():
    p = default_policy()
    p["first_seen"]["private_ranges_excluded"] = False
    dsts = {r["destination"] for r in summarise_flow(lines("flow_run1.log"), p)["outbound"]}
    assert "10.0.2.20" in dsts


def test_no_header_means_no_trust():
    assert summarise_flow(lines("flow_noheader.log"), default_policy())["outbound"] == []


def test_hostile_flow_input():
    s = summarise_flow(lines("flow_hostile.log"), default_policy())
    assert [(r["source"], r["destination"]) for r in s["outbound"]] == [("i-0abc1234567890def", "198.51.100.90")]
    assert s["totals"]["invalid_lines"] >= 3
    assert "IGNORE" not in json.dumps(s) and "rm -rf" not in json.dumps(s)


@pytest.fixture(params=["memory", "dynamo"])
def store(request, env):
    if request.param == "memory":
        return MemoryStore()
    aws, cfg = env
    return DynamoStore(aws, cfg.first_seen_table)


def test_known_pair_silent_new_pair_one_finding(store):
    pol = default_policy()
    f1 = process(rows("flow_run1.log"), store, pol, T1)
    assert len(f1) == 1                                  # one SSH pair, in learning: still alerts, marked
    assert f1[0]["data"]["destination"] == "198.51.100.77" and f1[0]["data"]["during_learning"] == "true"
    assert "learning" in f1[0]["desc"]
    assert process(rows("flow_run1.log"), store, pol, T2) == []        # the same pair again: silent
    f3 = process(rows("flow_run2.log"), store, pol, T3)                 # known silent, new one finding
    assert [f["data"]["destination"] for f in f3] == ["198.51.100.78"]
    assert process(rows("flow_run2.log"), store, pol, T3) == []         # and only one


def test_replies_and_inbound_raise_none(store):
    only_reply = [r for r in rows("flow_run1.log") if r["port"] != 22]
    assert process(only_reply, store, default_policy(), T1) == []


def test_after_learning_period_alert_is_not_marked(store):
    pol = default_policy()
    process([], store, pol, "2026-12-01T00:00:00Z")                    # learning starts
    f = [x for x in process(rows("flow_run1.log"), store, pol, "2026-12-12T10:15:00Z") if x["type"] == "first_time_outbound"]
    assert len(f) == 1 and f[0]["data"]["during_learning"] == "false"


def test_learning_setting_can_silence_port22_during_learning(store):
    pol = default_policy()
    pol["first_seen"]["port22_alerts_during_learning"] = False
    assert process(rows("flow_run1.log"), store, pol, T1) == []
    # but the pair is recorded, so it is known afterwards
    assert process(rows("flow_run1.log"), store, pol, "2027-01-30T00:00:00Z") == []


def test_a_flood_is_one_event_is_not_recorded_and_does_not_restart_learning(store):
    pol = default_policy()
    start = store.get_meta()
    f = process(rows("flow_flood.log"), store, pol, T1)
    assert len(f) == 1 and f[0]["type"] == "first_seen_flood" and f[0]["category"] == "self"
    assert int(f[0]["data"]["total"]) > pol["first_seen"]["max_alerts_per_run"]
    assert store.get_meta() == T1 and start is None            # learning began with the first run and was not restarted by the flood
    # the flood was NOT made the baseline: the next run still sees it as new (an attacker cannot hide behind a flood)
    again = process(rows("flow_flood.log"), store, pol, T2)
    assert len(again) == 1 and again[0]["type"] == "first_seen_flood"
    assert store.get_meta() == T1


def test_findings_become_valid_events():
    f = process(rows("flow_run1.log"), MemoryStore(), default_policy(), T1)[0]
    e = ev.finding_generic(f, "111122223333", "us-east-1")
    assert e["class_uid"] == 2004 and e["severity_id"] == 3
    assert e["unmapped"]["reflex"]["data"]["source"] == "i-0abc1234567890def"
    assert ev.finding_generic(f, "111122223333", "us-east-1")["metadata"]["uid"] == e["metadata"]["uid"]


def test_dynamo_conditional_write_counts_second_sighting(env):
    aws, cfg = env
    st = DynamoStore(aws, cfg.first_seen_table)
    process(rows("flow_run1.log"), st, default_policy(), T1)
    process(rows("flow_run1.log"), st, default_policy(), T2)
    item = aws.get_item(cfg.first_seen_table, "i-0abc1234567890def", "198.51.100.77|22")
    assert item["count"] == 2 and item["first_seen"] == T1 and item["last_seen"] == T2
