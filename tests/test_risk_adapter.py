"""Step 5 of the risk design: the existing heuristics and findings become observations; episodes and events with attacks[]; observe mode adds nothing else."""
import json

import pytest

from helpers import lines
from reflex import attack, events as ev, riskadapter, riskdata, riskepisode, riskscore, riskstore
from reflex import riskcontracts as rc
from reflex.contracts import default_policy
from reflex.heuristics import propose
from reflex.waf_summary import summarise_waf

NOW = "2026-12-12T10:20:00Z"
SET = riskdata.settings_of()


def pol():
    p = default_policy()
    p["decoy_paths"]["confirmed"] = ["/.env", "/backup.zip"]
    return p


def adapt(name, policy=None):
    policy = policy or pol()
    s = summarise_waf(lines(name), policy["decoy_paths"]["suggested"], login_paths=policy["login_paths"])
    return riskadapter.from_proposals(propose(s, policy, NOW), s, NOW), s


def test_the_existing_heuristics_become_valid_observations_with_the_registry_points():
    (obs, skipped), _ = adapt("waf_decoy_probe.jsonl")
    assert skipped == 0 and obs
    assert all(rc.check_observation(o) == [] for o in obs)
    by = {(o["entity"], o["rule"]): o for o in obs}
    d = by[("addr:203.0.113.50", "decoy_hit")]
    assert d["points"] == 60 and d["class"] == "deception" and d["evidence"] in ("/.env", "/backup.zip") and d["tactic"] == "reconnaissance"
    assert d["technique"] == "T1595.003" and d["technique_conf"] == "medium" and d["tactic_conf"] == "high"
    assert ("addr:203.0.113.70", "loud_address") in by and ("addr:203.0.113.60", "probing") in by
    assert by[("addr:203.0.113.70", "loud_address")]["evidence"] == "volume"           # fixed evidence: a repeat folds


def test_nothing_in_normal_traffic_becomes_an_observation():
    (obs, _), _ = adapt("waf_normal.jsonl")
    assert obs == []


def test_rotating_actor_becomes_one_observation_per_member_address():
    (obs, _), s = adapt("waf_rotating.jsonl")
    rot = [o for o in obs if o["rule"] == "rotating_actor"]
    assert rot and len({o["entity"] for o in rot}) == len(rot) and all(o["tactic"] == "command-and-control" and o["tactic_conf"] == "low" for o in rot)
    assert len({o["evidence"] for o in rot}) == 1


def test_the_same_summary_twice_is_the_same_observations():
    a, _ = adapt("waf_decoy_probe.jsonl")
    b, _ = adapt("waf_decoy_probe.jsonl")
    assert a == b


def test_a_hostile_proposal_or_summary_is_skipped_and_counted_never_raised():
    s = {"addresses": [], "actors": [], "window": {"start": NOW, "end": NOW}}
    bad = [{"source": {"name": "no_such"}, "kind": "watch_address", "evidence": [{"table": "addresses", "key": "203.0.113.5"}]},
           {"source": {"name": "probing"}, "kind": "watch_address", "evidence": [{"table": "addresses", "key": "not-an-address"}]},
           {"source": {"name": "probing"}, "kind": "watch_address", "evidence": []},
           {"source": {"name": "probing"}}, "x", None]
    obs, skipped = riskadapter.from_proposals(bad, s, NOW)
    assert obs == [] and skipped >= 5


def test_an_ipv6_client_is_one_entity_per_slash_64():
    s = {"addresses": [{"ip": "2001:db8:1:2::5", "first": NOW, "last": NOW}], "actors": [], "window": {"start": NOW, "end": NOW}}
    p = [{"source": {"name": "probing"}, "kind": "watch_address", "evidence": [{"table": "addresses", "key": "2001:db8:1:2::5"}], "fields": {}},
         {"source": {"name": "probing"}, "kind": "watch_address", "evidence": [{"table": "addresses", "key": "2001:db8:1:2::9"}], "fields": {}}]
    s["addresses"].append({"ip": "2001:db8:1:2::9", "first": NOW, "last": NOW})
    obs, _ = riskadapter.from_proposals(p, s, NOW)
    assert [o["entity"] for o in obs] == ["addr:2001:db8:1:2::/64"] and rc.check_observation(obs[0]) == []


def finding(key, typ, sev, data, t="2026-12-12T10:00:00Z"):
    return {"key": key, "time": t, "severity": sev, "title": "t", "desc": "d", "type": typ, "category": "detection", "data": data}


def test_first_seen_findings_become_observations_on_the_instance():
    f = finding("first-outbound|i-0abc|198.51.100.7|22", "first_time_outbound", "medium", {"source": "i-0abc", "destination": "198.51.100.7", "port": "22"})
    (o,) = riskadapter.from_finding(f, NOW)
    assert o["entity"] == "inst:i-0abc" and o["rule"] == "first_outbound_ssh" and o["evidence"] == "198.51.100.7|22" and o["technique"] == "T1572"
    (p,) = riskadapter.from_finding(finding("new_port|i-0abc|198.51.100.7|8443", "new_port", "medium", {"source": "i-0abc", "destination": "198.51.100.7", "port": "8443"}), NOW)
    assert p["rule"] == "new_port" and p["evidence"] == "port 8443" and p["technique"] == "T1571"
    (c,) = riskadapter.from_finding(finding("new_country|group#web|198.51.100.7|443", "new_country", "medium", {"source": "group#web", "destination": "198.51.100.0/24", "port": "443"}), NOW)
    assert c["entity"] == "inst:group#web" and rc.check_observation(c) == [] and c["tactic"] is None


def test_guardduty_findings_score_by_severity_on_the_instance_and_the_remote_address():
    for sev, rule, pts in (("high", "guardduty_high", 40), ("medium", "guardduty_medium", 20), ("low", "guardduty_low", 8)):
        out = riskadapter.from_finding(finding("guardduty|x", "guardduty", sev, {"finding_id": "x", "type": "Recon:EC2/Portscan", "instance": "i-0abc", "remote": "203.0.113.9"}), NOW)
        assert sorted(o["entity"] for o in out) == ["addr:203.0.113.9", "inst:i-0abc"] and all(o["rule"] == rule and o["points"] == pts for o in out)
    (o,) = riskadapter.from_finding(finding("g", "guardduty", "high", {"type": "UnauthorizedAccess:EC2/SSHBruteForce", "instance": "i-0abc", "remote": ""}), NOW)
    assert o["technique"] == "T1110" and o["tactic"] == "credential-access" and o["tactic_conf"] == "low"
    assert riskadapter.from_finding(finding("g", "guardduty", "high", {"type": "X", "instance": "", "remote": "10.0.0.5"}), NOW) == []       # a private remote address is no entity


def test_sensor_findings_and_unknown_findings():
    (a,) = riskadapter.from_finding(finding("s", "sensor_alert", "high", {"source": "203.0.113.9", "destination": "10.0.0.5", "port": "22", "sid": "2001219", "count": "3"}), NOW)
    assert a["entity"] == "addr:203.0.113.9" and a["rule"] == "sensor_alert_high" and a["points"] == 30 and a["evidence"] == "sid 2001219"
    (n,) = riskadapter.from_finding(finding("s", "sensor_notice", "medium", {"source": "10.0.0.5", "destination": "10.0.0.6", "note": "SSH::Password_Guessing"}), NOW)
    assert n["entity"] == "inst:10.0.0.5" and n["rule"] == "sensor_notice"
    for f in (finding("x", "something_else", "high", {}), finding("x", "guardduty", "weird", {}), {"type": "guardduty"}, "x", None, {"type": "sensor_alert", "time": 5}):
        assert riskadapter.from_finding(f, NOW) == []


def test_text_is_cleaned_and_cut_before_it_becomes_evidence():
    f = finding("new_port|i|d|1", "new_port", "medium", {"source": "i-0abc", "destination": "d", "port": "80\x00\x1b[31m" + "9" * 50})
    (o,) = riskadapter.from_finding(f, NOW)
    assert "\x00" not in o["evidence"] and len(o["evidence"]) <= 120


# ---- the episode machine -------------------------------------------------------------------------------------------------
def at(sec):
    from datetime import datetime, timedelta, timezone
    return (datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


def O(rule, t, evidence="e", entity="addr:203.0.113.5"):
    r = riskdata.RULES[rule]
    return {"entity": entity, "rule": rule, "evidence": evidence, **attack.mapping(r["attack"], r["variant"]), "class": r["class"], "points": r["points"],
            "first": t, "last": t, "days": [t[:10]], "seen": t}


def test_one_ordinary_observation_never_opens_an_episode_and_nothing_scores_nothing():
    r = riskepisode.evaluate_entity("addr:203.0.113.5", [O("probing", at(0))], at(1), SET)
    assert r["episode"] is None and r["events"] == []
    assert riskepisode.evaluate_entity("addr:203.0.113.5", [], at(1), SET)["episode"] is None


def test_an_alone_signal_opens_an_episode_at_once_with_high_severity_and_a_receipt():
    r = riskepisode.evaluate_entity("addr:203.0.113.5", [O("decoy_hit", at(0), "/.env")], at(1), SET)
    ep, (e,) = r["episode"], r["events"]
    assert ep["state"] == "open" and ep["severity"] == "high" and ep["alone"] and rc.check_episode(ep) == []
    assert e["activity"] == "open" and e["episode"] == ep["id"] and e["receipt"]["observations"][0]["rule"] == "decoy_hit" and e["calibrated"] is False


def test_two_weak_signals_cross_the_threshold_and_open_medium():
    obs = [O("probing", at(0), "a"), O("credential_stuffing", at(5), "b")]
    r = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(10), SET)
    assert r["episode"]["state"] == "open" and r["episode"]["severity"] == "medium" and r["fired"] == "10m"
    assert [e["activity"] for e in r["events"]] == ["open"]


def test_a_high_score_escalates_in_the_same_evaluation_and_only_once():
    obs = [O("decoy_hit", at(0), "/.env"), O("probing", at(5), "a"), O("login_pressure", at(8), "/login")]
    r = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(10), SET)
    assert [e["activity"] for e in r["events"]] == ["open", "escalate"] and r["episode"]["state"] == "escalated" and r["episode"]["severity"] == "high"
    again = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(20), SET, episode=r["episode"])
    assert again["events"] == [] and again["episode"]["state"] == "escalated"


def test_a_new_tactic_makes_one_update_and_at_most_one_in_fifteen_minutes():
    SET2 = riskdata.settings_of({"thresholds": {"open": 50, "escalate": 400}})     # high enough that nothing here escalates
    
    obs = [O("probing", at(0), "a"), O("credential_stuffing", at(5), "b")]
    first = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(10), SET2)
    ep = first["episode"]
    more = obs + [O("first_outbound_ssh", at(30), "d")]                 # command and control, low confidence: not a stage
    assert riskepisode.evaluate_entity("addr:203.0.113.5", more, at(40), SET2, episode=ep)["events"] == []
    m = O("probing", at(30), "disc")
    m.update(tactic="discovery", tactic_conf="medium", technique="T1046", technique_conf="medium", points=10)
    r = riskepisode.evaluate_entity("addr:203.0.113.5", obs + [m], at(40), SET2, episode=ep)
    assert [e["activity"] for e in r["events"]] == ["update"] and r["episode"]["last_update_event"] == at(40)
    m2 = O("probing", at(50), "coll")
    m2.update(tactic="collection", tactic_conf="medium", technique=None, technique_conf=None, points=10)
    r2 = riskepisode.evaluate_entity("addr:203.0.113.5", obs + [m, m2], at(60), SET2, episode=r["episode"])
    assert r2["events"] == []                                           # inside 15 minutes: no second update
    r3 = riskepisode.evaluate_entity("addr:203.0.113.5", obs + [m, m2], at(40 + 15 * 60 + 1), SET2, episode=r["episode"])
    assert [e["activity"] for e in r3["events"]] == ["update"]


def test_an_episode_closes_after_24_quiet_hours_and_a_new_signal_opens_a_new_one():
    obs = [O("probing", at(0), "a"), O("credential_stuffing", at(5), "b")]
    ep = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(10), SET)["episode"]
    quiet = at(8 * 86400)                                               # everything has aged out of every window
    q1 = riskepisode.evaluate_entity("addr:203.0.113.5", obs, quiet, SET, episode=ep)
    assert q1["events"] == [] and q1["episode"]["quiet_since"] == quiet
    q2 = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(8 * 86400 + 86400), SET, episode=q1["episode"])
    assert [e["activity"] for e in q2["events"]] == ["close"] and q2["episode"]["state"] == "closed" and q2["episode"]["severity"] == "info"
    fresh = riskepisode.evaluate_entity("addr:203.0.113.5", [O("decoy_hit", at(9 * 86400), "/.env")], at(9 * 86400 + 1), SET)
    assert fresh["episode"]["id"] != ep["id"]


def test_flood_order_keeps_the_highest_scores_within_both_limits():
    lim = {"max_open_episodes": 5, "opens_per_hour": 3}
    cand = [(10, "a"), (90, "b"), (50, "c"), (70, "d"), (30, "e")]
    kept, dropped = riskepisode.select_openings(cand, open_count=3, opened_this_hour=0, limits=lim)
    assert kept == ["b", "d"] and dropped == 3
    assert riskepisode.select_openings(cand, 5, 0, lim) == ([], 5)


def test_the_state_row_keeps_fifteen_days_of_daily_peaks():
    r = riskepisode.evaluate_entity("addr:203.0.113.5", [O("probing", at(0))], at(1), SET)
    s = riskepisode.state_row("addr:203.0.113.5", r["results"], r["scores"], None, None, at(1))
    assert rc.check_state(s) == [] and s["peaks"]["2026-12-12"]["10m"] == 25
    s2 = riskepisode.state_row("addr:203.0.113.5", r["results"], {"10m": 5, "1h": 5, "24h": 5, "7d": 5}, None, s, at(2))
    assert s2["peaks"]["2026-12-12"]["10m"] == 25
    old = dict(s2, peaks={"2026-11-01": {"10m": 1}, "2026-12-12": {"10m": 1}})
    assert "2026-11-01" not in riskepisode.state_row("addr:203.0.113.5", r["results"], r["scores"], None, old, at(3))["peaks"]


# ---- the outbound event ----------------------------------------------------------------------------------------------------
def test_the_episode_event_is_an_ocsf_detection_finding_with_attacks_and_a_receipt():
    obs = [O("decoy_hit", at(0), "/.env"), O("probing", at(5), "a"), O("login_pressure", at(8), "/login")]
    r = riskepisode.evaluate_entity("addr:203.0.113.5", obs, at(10), SET)
    o, e = r["events"]
    e1 = ev.finding_risk(o, "111122223333", "us-east-1")
    assert e1["class_uid"] == 2004 and e1["activity_name"] == "Create" and e1["type_uid"] == 200401 and e1["status"] == "New"
    fi = e1["finding_info"]
    assert fi["uid"] == r["episode"]["id"] and fi["types"] == ["risk_episode"] and fi["first_seen_time"] <= fi["last_seen_time"]
    tactics = {a["tactic"]["uid"] for a in fi["attacks"]}
    assert tactics == {"TA0043", "TA0006"} and all(a["version"] == "20.1" for a in fi["attacks"])
    e2 = ev.finding_risk(r["events"][1], "111122223333", "us-east-1")
    assert e2["activity_name"] == "Update" and e2["severity"] == "High" and e2["finding_info"]["uid"] == fi["uid"] and e2["metadata"]["uid"] != e1["metadata"]["uid"]
    rk = e2["unmapped"]["reflex"]["risk"]
    assert rk["calibrated"] is False and "uncalibrated" in rk["note"] and rk["mode"] == "observe" and rk["baseline_hash"] is None
    assert rk["receipt"]["observations"][0]["technique_confidence"] and rk["threshold"] == {"open": 50.0, "escalate": 90.0}
    assert e2["risk_score"] == r["events"][1]["score"] and e2["confidence_id"] == 3
    json.dumps(e2)                                                      # serialisable


def test_hostile_text_in_a_stored_event_is_cleaned_when_it_leaves():
    r = riskepisode.evaluate_entity("addr:203.0.113.5", [O("decoy_hit", at(0), "/.env")], at(1), SET)
    rec = r["events"][0]
    rec["entity"] = "addr:203.0.113.5\x00\x1b[31m <script>"
    rec["receipt"]["observations"][0]["evidence"] = "see https://evil.example/x \x00 [click](http://x)" + "z" * 500
    rec["receipt"]["observations"][0]["rule"] = "r" * 500
    out = json.dumps(ev.finding_risk(rec, "111122223333", "us-east-1"))
    assert "\\u0000" not in out and "\\u001b" not in out and "<script>" not in out and "evil.example" not in out and "](http" not in out
    e = ev.finding_risk(rec, "111122223333", "us-east-1")
    ob = e["unmapped"]["reflex"]["risk"]["receipt"]["observations"][0]
    assert len(ob["evidence"]) <= 120 and len(ob["rule"]) <= 40 and "\x00" not in ob["evidence"]


def test_a_late_episode_says_so():
    o = O("decoy_hit", at(0), "/.env")
    o["seen"] = at(1500)                                               # first written 25 minutes after the request
    r = riskepisode.evaluate_entity("addr:203.0.113.5", [o], at(1500), SET)
    assert r["events"][0]["late_minutes"] == 25
    assert "Seen late by 25 minutes" in ev.finding_risk(r["events"][0], "111122223333", "us-east-1")["message"]


def test_an_alone_signal_opens_an_episode_only_while_it_is_fresh():
    """An `alone` signal skips the threshold, not the clock: seen days ago and still inside the 7-day window it must not open (or reopen) an episode."""
    d = O("decoy_hit", at(0), "/.env")
    assert riskepisode.evaluate_entity("addr:203.0.113.5", [d], at(1800), SET)["episode"] is not None                      # half an hour old: fresh
    for later in (4 * 3600, 26 * 3600, 4 * 86400):
        r = riskepisode.evaluate_entity("addr:203.0.113.5", [d], at(later), SET)
        assert r["episode"] is None and r["events"] == [], later
    again = dict(d, last=at(4 * 86400 - 60), first=at(4 * 86400 - 60), days=[at(4 * 86400)[:10]])                        # the same signal seen again a minute ago: fresh again
    assert riskepisode.evaluate_entity("addr:203.0.113.5", [again], at(4 * 86400), SET)["episode"] is not None


def test_a_closed_episode_is_not_reopened_by_the_same_old_alone_signal_on_a_later_touch():
    d = O("decoy_hit", at(0), "/.env")
    ep = riskepisode.evaluate_entity("addr:203.0.113.5", [d], at(60), SET)["episode"]
    quiet = riskepisode.evaluate_entity("addr:203.0.113.5", [d], at(5 * 86400), SET, episode=ep)
    closed = riskepisode.evaluate_entity("addr:203.0.113.5", [d], at(6 * 86400 + 600), SET, episode=quiet["episode"])
    assert closed["episode"]["state"] == "closed"
    other = O("loud_address", at(6 * 86400 + 900), "volume")                                                               # an unrelated new fact touches the entity
    r = riskepisode.evaluate_entity("addr:203.0.113.5", [d, other], at(6 * 86400 + 1000), SET)
    assert r["episode"] is None
