"""Step 2 of the risk design: the contracts of the scorer and the policy's `risk` section."""
import copy

import pytest

from reflex import riskcontracts as rc
from reflex import riskdata
from reflex.contracts import check_policy, default_policy, load_policy

T = "2026-12-12T10:00:00Z"


def obs(**kw):
    o = {"entity": "addr:203.0.113.5", "rule": "probing", "evidence": "25 paths", "tactic": "reconnaissance", "tactic_conf": "high",
         "technique": "T1595.003", "technique_conf": "medium", "class": "normal", "points": 25, "first": T, "last": T, "days": ["2026-12-12"], "seen": T}
    o.update(kw)
    return o


def episode(**kw):
    ep = {"id": "ep-0123456789abcdef", "entity": "addr:203.0.113.5", "state": "open", "severity": "medium", "opened": T, "updated": T,
          "last_update_event": None, "quiet_since": None, "scores": {"10m": 55}, "window": "10m", "alone": False, "receipt": {}, "linked": [],
          "incident": None, "events": 1, "calibrated": False}
    ep.update(kw)
    return ep


def test_a_good_observation_is_valid():
    assert rc.check_observation(obs()) == []


@pytest.mark.parametrize("kw,frag", [
    ({"entity": "203.0.113.5"}, "entity"), ({"entity": "addr:" + "x" * 200}, "entity"), ({"rule": "made_up"}, "registry"),
    ({"evidence": ""}, "evidence"), ({"evidence": "a\x00b"}, "control"), ({"evidence": "x" * 121}, "evidence"),
    ({"tactic": "made-up"}, "tactic"), ({"tactic_conf": None}, "go together"), ({"technique": "T0000"}, "technique"),
    ({"class": "odd"}, "class"), ({"points": 101}, "points"), ({"points": True}, "points"), ({"first": "yesterday"}, "first"),
    ({"first": "2026-12-12T11:00:00Z"}, "first must not be after last"), ({"days": []}, "days"), ({"days": ["2026-12-13", "2026-12-12"]}, "days")])
def test_a_bad_observation_is_refused(kw, frag):
    errs = rc.check_observation(obs(**kw))
    assert errs and any(frag in x for x in errs), errs


def test_an_observation_with_an_unknown_key_or_not_an_object_is_refused():
    assert rc.check_observation(dict(obs(), extra=1)) and rc.check_observation([]) and rc.check_observation(None)


def test_state_checker():
    s = {"entity": "inst:i-0abc", "scores": {"10m": 3, "7d": 9.5}, "episode": None, "flags": ["shared"], "cluster": None,
         "peaks": {"2026-12-12": {"10m": 4}}, "updated": T, "calibrated": False}
    assert rc.check_state(s) == []
    for bad in ({"scores": {"2m": 1}}, {"scores": {"10m": -1}}, {"episode": "x"}, {"flags": ["odd"]}, {"peaks": {"yesterday": {}}}, {"calibrated": "no"}, {"entity": "x"}):
        assert rc.check_state(dict(s, **bad)), bad
    assert rc.check_state(dict(s, extra=1))


def test_episode_checker():
    assert rc.check_episode(episode()) == []
    for bad in ({"id": "p-1"}, {"state": "paused"}, {"severity": "critical"}, {"opened": "now"}, {"window": "2m"}, {"alone": 1}, {"linked": ["x"]},
                {"incident": "x"}, {"events": -1}, {"events": True}, {"calibrated": None}, {"quiet_since": "x"}):
        assert rc.check_episode(episode(**bad)), bad
    assert rc.check_episode(episode(incident="inc-0123456789abcdef", linked=["ep-fedcba9876543210"])) == []


def test_signals_checker():
    assert rc.check_signals_parameter(riskdata.SIGNALS) == []
    assert rc.check_signals_parameter({"version": 0, "sections": {}}) and rc.check_signals_parameter({"version": 1, "sections": {"x": 1}})
    assert rc.check_signals_parameter({"version": 1, "sections": {}, "extra": 1}) and rc.check_signals_parameter("no")


def baseline_param():
    return {"hash": "a" * 64, "thresholds": {"external": {"10m": {"open": 50, "escalate": 90}}, "instance": {"1h": {"open": 120, "escalate": 200}}}}


def test_baseline_parameter_is_clamped():
    assert rc.check_baseline_parameter(baseline_param()) == []
    p = baseline_param()
    p["thresholds"]["external"]["10m"] = {"open": 30, "escalate": 90}
    assert any("open must be 40..120" in x for x in rc.check_baseline_parameter(p))
    p["thresholds"]["external"]["10m"] = {"open": 121, "escalate": 200}
    assert any("open must be 40..120" in x for x in rc.check_baseline_parameter(p))
    p["thresholds"]["external"]["10m"] = {"open": 50, "escalate": 60}
    assert any("escalate" in x for x in rc.check_baseline_parameter(p))
    p["thresholds"]["external"]["10m"] = {"open": 50, "escalate": 201}
    assert any("escalate" in x for x in rc.check_baseline_parameter(p))
    assert rc.check_baseline_parameter(dict(baseline_param(), hash="zz")) and rc.check_baseline_parameter({"hash": "a" * 64})


def baseline_file():
    return {"version": 1, "created": T, "days": 14, "thresholds": {}, "setters": [],
            "habits": [{"entity": "addr:203.0.113.5", "rule": "probing", "evidence": "25 paths", "approved": "2026-12-12", "review_after": "2027-03-12"}]}


def test_a_habit_can_never_be_a_deception_or_heavy_signal_and_at_most_50():
    assert rc.check_baseline_file(baseline_file()) == []
    f = baseline_file()
    f["habits"][0]["rule"] = "decoy_hit"
    assert rc.check_baseline_file(f)
    f["habits"][0]["rule"] = "guardduty_medium"
    assert rc.check_baseline_file(f)
    f = baseline_file()
    f["habits"] = f["habits"] * 51
    assert rc.check_baseline_file(f)
    f = baseline_file()
    f["days"] = 3
    assert rc.check_baseline_file(f)


# ---- the policy section ---------------------------------------------------------------------------------------------
def test_risk_is_off_by_default_and_the_default_policy_is_valid():
    p = default_policy()
    assert p["risk"]["mode"] == "off" and check_policy(p) == []
    assert p["risk"]["thresholds"] == {"open": 50, "escalate": 90}


def test_observe_is_accepted_and_propose_is_refused():
    assert check_policy({"risk": {"mode": "observe"}}) == []
    errs = check_policy({"risk": {"mode": "propose"}})
    assert errs and "propose is not built" in errs[0]
    assert check_policy({"risk": {"mode": "enforce"}})


@pytest.mark.parametrize("risk", [
    {"nope": 1}, {"thresholds": {"open": 30, "escalate": 90}}, {"thresholds": {"open": 50, "escalate": 60}}, {"thresholds": {"x": 1}},
    {"caps": {"rule": 0}}, {"caps": {"nope": 5}}, {"half_life_hours": {"1h": 3}}, {"points": {"made_up": 5}}, {"points": {"probing": 101}},
    {"points": {"probing": True}}, {"write_budget_per_hour": 0}, {"max_open_episodes": "many"}, {"opens_per_hour": -1}])
def test_a_bad_risk_setting_is_refused(risk):
    assert check_policy({"risk": risk})


def test_a_partial_risk_section_is_filled_from_the_defaults():
    p = load_policy({"risk": {"mode": "observe", "points": {"probing": 10}}})
    assert p["risk"]["mode"] == "observe" and p["risk"]["points"] == {"probing": 10}
    assert p["risk"]["write_budget_per_hour"] == 3000 and p["risk"]["thresholds"]["open"] == 50
    assert default_policy()["risk"]["points"] == {}                     # the default was not changed by the merge


def test_the_default_policy_keys_are_unchanged_apart_from_risk():
    p = copy.deepcopy(default_policy())
    p.pop("risk")
    assert check_policy(p) == []
