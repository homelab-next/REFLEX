"""Incident linking (design 3.4 and 1.6; batch 2 follow-up): an inbound actor's episode and the episode of the instance it reached share one incident, each names the
other, the join escalates both; in either order of arrival; and unrelated actors are never merged. Moto only."""
import json

from reflex import risk
from synth import BROWSER_HEADERS, BROWSER_UA, INST, at, flow_line, waf_line
from test_risk_flow import LABEL, MB, learned, put_flow, run, set_assets
from test_risk_function import NOW, risk_events, rig, table      # noqa: F401

DEST = "198.51.100.77"
TOOL = "ArtEx/1.0"


def attacker(ip, sec, ua=TOOL, rid=0):
    return [waf_line(sec, ip, "/search", args="q=x", ua=ua, labels=(LABEL,), rid=rid)]


def callback_flows(sec=120):
    return [flow_line(sec, DEST, 4444), flow_line(sec + 60, "10.0.2.20", 22)] + [flow_line(sec + 70 + i, f"10.0.3.{i + 1}", 445, action="REJECT") for i in range(20)]


def inc(aws, cfg):
    return sorted({e["incident"] for e in risk_events(aws, cfg) if e.get("incident")})


def eps(aws):
    return {e["entity"]: e for e in table(aws).open_episodes()}


def setup(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    return aws, cfg


def test_both_episodes_name_each_other_share_one_incident_and_both_escalate(rig):
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.70", 60), name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    e = eps(aws)
    a, i = e["addr:203.0.113.70"], e["inst:" + INST]
    assert a["incident"] == i["incident"] and a["incident"].startswith("inc-")
    assert a["linked"] == [i["id"]] and i["linked"] == [a["id"]]
    assert i["state"] == "escalated" and a["state"] == "escalated"
    assert len(inc(aws, cfg)) == 1
    mine = [x for x in risk_events(aws, cfg) if x["entity"] == "inst:" + INST]
    assert all(x["incident"] == inc(aws, cfg)[0] for x in mine)                    # every event of the instance episode carries the incident from its first


def test_the_instance_episode_arriving_first_is_joined_when_the_inbound_one_appears(rig):
    aws, cfg = setup(rig)
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    assert "inst:" + INST not in eps(aws) or eps(aws)["inst:" + INST]["incident"] is None
    run(rig, waf=attacker("203.0.113.70", 60), name="w", now="2026-12-12T10:09:00Z")
    e = eps(aws)
    assert e["addr:203.0.113.70"]["incident"] == e["inst:" + INST]["incident"] and e["inst:" + INST]["incident"]
    assert len(inc(aws, cfg)) == 1


def test_the_instance_episode_opening_late_after_the_inbound_one_is_still_joined(rig):
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.70", 60), name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:14:00Z")                 # the flow log is 14 minutes late
    e = eps(aws)
    assert e["addr:203.0.113.70"]["incident"] == e["inst:" + INST]["incident"] and e["inst:" + INST]["incident"]


def test_a_replay_changes_nothing_and_sends_no_new_event(rig):
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.70", 60), name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    before = (len(risk_events(aws, cfg)), inc(aws, cfg), table(aws).ledger_snapshot())
    run(rig, waf=attacker("203.0.113.70", 60), name="w", now="2026-12-12T10:08:30Z")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:40Z")
    assert (len(risk_events(aws, cfg)), inc(aws, cfg)) == before[:2]


def test_an_unrelated_actor_that_reached_the_same_instance_later_is_not_merged(rig):
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.70", 60), name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    run(rig, waf=attacker("203.0.113.99", 2000, rid=5), name="late", now="2026-12-12T10:40:00Z")     # a second tool user, half an hour after the behaviour
    e = eps(aws)
    assert "addr:203.0.113.99" in e and e["addr:203.0.113.99"]["incident"] is None and e["addr:203.0.113.99"]["linked"] == []
    assert e["inst:" + INST]["linked"] == [e["addr:203.0.113.70"]["id"]]


def test_an_actor_that_reached_it_long_before_the_behaviour_is_not_the_cause(rig):
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.71", 60), name="w")
    run(rig, callback_flows(sec=3600), name="f", now="2026-12-12T11:08:00Z")                         # the behaviour starts an hour after the reach
    e = eps(aws)
    assert e["addr:203.0.113.71"]["incident"] is None and e["inst:" + INST]["incident"] is None


def test_two_actors_inside_the_window_the_instance_joins_only_the_nearest(rig):
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.70", 20) + attacker("203.0.113.72", 100, rid=3), name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    e = eps(aws)
    i = e["inst:" + INST]
    assert len(i["linked"]) == 1 and i["linked"][0] == e["addr:203.0.113.72"]["id"]                  # the later reach is the nearer one
    assert e["addr:203.0.113.70"]["incident"] is None                                                # the other keeps its own episode, unlinked


def test_a_harmless_client_without_an_episode_of_its_own_is_never_linked(rig):
    aws, cfg = setup(rig)
    run(rig, waf=[waf_line(60, "198.51.100.12", "/search", args="q=x", ua=BROWSER_UA, headers=BROWSER_HEADERS)], name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    assert all(e["incident"] is None for e in eps(aws).values())


def test_the_finding_shows_the_incident_and_the_linked_episode(rig):
    from reflex import events
    aws, cfg = setup(rig)
    run(rig, waf=attacker("203.0.113.70", 60), name="w")
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    rec = [x for x in risk_events(aws, cfg) if x["entity"] == "inst:" + INST][-1]
    r = events.finding_risk(rec, "111122223333", "us-east-1")["unmapped"]["reflex"]["risk"]
    assert r["incident"] == rec["incident"] and len(r["linked_episodes"]) == 1


def test_hostile_evidence_in_a_reach_row_links_nothing(rig):
    from reflex import riskadapter
    aws, cfg = setup(rig)
    run(rig, callback_flows(), name="f", now="2026-12-12T10:08:00Z")
    o = riskadapter.make_observation("inst:" + INST, "reached_by_exploit", "from addr:../../etc;DROP", at(60), at(70), NOW)
    table(aws).put_observation(o)
    run(rig, callback_flows(), name="g", now="2026-12-12T10:09:00Z")
    assert all(e["incident"] is None for e in eps(aws).values())


# ---- framing (0.4.0): a bystander is not joined to an incident through a cluster it only borders ----------------------------------------------------------
def test_a_member_of_a_cluster_with_no_points_of_its_own_does_not_link_the_cluster_to_an_instance():
    from reflex import riskadapter, riskdata, riskstore, risklink
    st = riskstore.MemoryStore()
    now = "2026-12-12T10:10:00Z"
    inst, ent, cl = "inst:" + INST, "addr:203.0.113.70", "cl:0123456789abcdef"
    st.put_observation(riskadapter.make_observation(inst, "reached_by_exploit", "from " + ent, "2026-12-12T10:01:00Z", "2026-12-12T10:01:30Z", now))
    st.put_observation(riskadapter.make_observation(inst, "exploit_callback", "to 198.51.100.77:4444", "2026-12-12T10:03:00Z", "2026-12-12T10:03:00Z", now))
    eps = {inst: {"id": "ep-" + "a" * 16, "state": "open", "linked": [], "incident": None}, cl: {"id": "ep-" + "b" * 16, "state": "open", "linked": [], "incident": None}}
    assert risklink.pairs(st, eps, {ent: cl}) == []                                  # the bystander has nothing of its own
    st.put_observation(riskadapter.make_observation(ent, "tool_token", "artex (word)", "2026-12-12T10:00:00Z", "2026-12-12T10:01:00Z", now))
    assert [p[:2] for p in risklink.pairs(st, eps, {ent: cl})] == [(cl, inst)]       # one that pays its own way does
