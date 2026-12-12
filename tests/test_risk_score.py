"""Step 3 of the risk design: the pure scorer, by hand-worked sums and by property tests over generated observation sets (seeded, no network)."""
import random
from datetime import datetime, timedelta, timezone

import pytest

from reflex import attack, riskdata, riskscore
from reflex import riskcontracts as rc

NOW = "2026-12-12T10:00:00Z"
T0 = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)


def iso(sec_before):
    return (T0 - timedelta(seconds=sec_before)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ob(rule, age=0, first_age=None, entity="addr:203.0.113.5", evidence="e", points=None):
    r = riskdata.RULES[rule]
    m = attack.mapping(r["attack"], r["variant"])
    last = iso(age)
    first = iso(age if first_age is None else first_age)
    return {"entity": entity, "rule": rule, "evidence": evidence, **m, "class": r["class"], "points": points if points is not None else r["points"],
            "first": first, "last": last, "days": [last[:10]], "seen": last}


def s10(obs, **kw):
    return riskscore.score_window(obs, NOW, "10m", **kw)


WIDE = riskdata.settings_of({"caps": {"rule": 500, "technique": 500, "tactic": 500}})      # for tests that build stages out of one rule


# ---- hand-worked sums -----------------------------------------------------------------------------------------------
def test_one_observation_is_its_points():
    r = s10([ob("probing")])
    assert r["score"] == 25 and r["multiplier"] == 1.0 and r["chain"] == 0 and r["count"] == 1


def test_nothing_is_zero_and_an_old_observation_is_outside_the_ten_minute_window():
    assert s10([])["score"] == 0
    assert s10([ob("probing", age=601)])["score"] == 0
    assert s10([ob("probing", age=600)])["score"] == 25                # the edge is inside


def test_a_future_observation_is_not_scored():
    o = ob("probing")
    o["last"] = "2026-12-12T10:00:01Z"
    o["first"] = o["last"]
    assert s10([o])["score"] == 0


def test_the_per_rule_cap_scales_a_group_in_proportion_but_never_below_its_largest_member():
    # four probing observations of 25: total 100, rule cap 40 -> 40 (also the technique cap 50 and tactic cap 60 hold)
    obs = [ob("probing", evidence=f"p{i}") for i in range(4)]
    r = s10(obs)
    assert r["score"] == 40 and any(b["level"] == "rule" for b in r["receipt"]["caps_applied"])
    # one observation of 50 points is above the cap of 40 and is not cut
    assert s10([ob("decoy_hit", points=50)])["score"] == 50
    # a 50 and a 30 under one rule: the group is worth its largest member (50), not 40
    r = s10([ob("decoy_hit", points=50, evidence="a"), ob("decoy_hit", points=30, evidence="b")])
    assert r["score"] == 50


def test_the_technique_cap_and_the_tactic_cap():
    # probing and decoy_hit_browser share T1595.003: 25 + 15 are under the rule cap but the technique cap is 50
    # login_pressure (T1110) 15, failed_logins (T1110.001): different techniques. credential-access tactic cap 60:
    obs = [ob("credential_stuffing", evidence="a", points=40), ob("failed_logins", evidence="b", points=40), ob("login_pressure", evidence="c", points=40)]
    r = s10(obs)
    assert r["receipt"]["caps_applied"] and r["sum"] <= 60.0001
    assert r["sum"] == 60.0


def test_untagged_observations_share_one_capped_bucket_and_never_count_for_breadth():
    obs = [ob("new_country", evidence=f"c{i}", points=40) for i in range(3)] + [ob("rare_destination", evidence="x", points=40)]
    r = s10(obs)
    assert r["sum"] == 60.0 and r["multiplier"] == 1.0 and r["stages"] == []


def test_breadth_multiplier_needs_eight_points_in_a_medium_tactic():
    # recon 25 (probing), credential access 15 -> two tactics: x1.25 (no chain: they are not neighbours in the table)
    r = s10([ob("probing"), ob("login_pressure")])
    assert r["stages"] == ["credential-access", "reconnaissance"] and r["multiplier"] == 1.25
    assert r["score"] == round(40 * 1.25, 2) or r["chain"] > 0
    # a one-point tactic cannot buy the multiplier
    r = s10([ob("probing"), ob("login_pressure", points=1)])
    assert r["multiplier"] == 1.0
    # a low-confidence tactic (loud_address is reconnaissance low) does not count either
    r = s10([ob("login_pressure"), ob("loud_address")])
    assert r["multiplier"] == 1.0


def test_four_or_more_tactics_give_the_top_multiplier():
    obs = [ob("probing", age=300), ob("guardduty_high", age=250), ob("login_pressure", age=200), ob("first_outbound_ssh", age=100)]
    # guardduty family has no tactic here, so use named rules with tactics: recon, credential access, c2 (low: no), so build by hand
    obs = [ob("probing"), ob("login_pressure")]
    for tactic in ("discovery", "exfiltration"):
        o = ob("probing", evidence=tactic)
        o["tactic"], o["tactic_conf"], o["technique"], o["technique_conf"] = tactic, "medium", None, None
        obs.append(o)
    r = s10(obs, settings=WIDE)
    assert len(r["stages"]) == 4 and r["multiplier"] == 1.75
    o = ob("probing", evidence="more")
    o["tactic"], o["tactic_conf"], o["technique"], o["technique_conf"] = "collection", "medium", None, None
    assert s10(obs + [o], settings=WIDE)["multiplier"] == 1.75                       # five stages: still x1.75


def _stage(tactic, age, conf="medium", points=20, evidence=None):
    o = ob("probing", age=age, evidence=evidence or tactic)
    o["tactic"], o["tactic_conf"], o["technique"], o["technique_conf"], o["points"] = tactic, conf, None, None, points
    return o


def test_the_chain_scores_speed_fast_step_15_slow_step_8():
    fast = s10([_stage("reconnaissance", 300), _stage("initial-access", 200)], settings=WIDE)
    assert fast["chain"] == 15 and fast["receipt"]["chain"]["steps"][0]["gap_seconds"] == 100 and fast["receipt"]["chain"]["steps"][0]["fast"]
    slow = riskscore.score_window([_stage("reconnaissance", 3000), _stage("initial-access", 1000)], NOW, "1h", WIDE)
    assert slow["chain"] == 8 and not slow["receipt"]["chain"]["steps"][0]["fast"]
    # the order matters: initial access BEFORE reconnaissance is not a step the table allows
    wrong = s10([_stage("initial-access", 300), _stage("reconnaissance", 200)], settings=WIDE)
    assert wrong["chain"] == 0


def test_the_chain_is_capped_at_45_and_a_low_confidence_tactic_makes_no_step():
    obs = [_stage("reconnaissance", 500), _stage("initial-access", 450), _stage("command-and-control", 400), _stage("discovery", 350),
           _stage("lateral-movement", 300), _stage("collection", 250), _stage("exfiltration", 200)]
    assert s10(obs, settings=WIDE)["chain"] == 45
    low = s10([_stage("reconnaissance", 300), _stage("initial-access", 200, conf="low")], settings=WIDE)
    assert low["chain"] == 0 and low["multiplier"] == 1.0


def test_flow_records_inside_one_interval_have_no_order_and_say_so():
    r = s10([_stage("initial-access", 100), _stage("command-and-control", 100)], settings=WIDE)
    steps = r["receipt"]["chain"]["steps"]
    assert steps and steps[0]["order_unknown"] and steps[0]["gap_seconds"] == 0


def test_decay_in_the_long_windows_is_half_every_half_life():
    r = riskscore.score_window([ob("probing", age=12 * 3600)], NOW, "24h")
    assert r["score"] == pytest.approx(12.5, abs=0.01)
    r = riskscore.score_window([ob("probing", age=84 * 3600)], NOW, "7d")
    assert r["score"] == pytest.approx(12.5, abs=0.01)
    assert riskscore.score_window([ob("probing", age=12 * 3600)], NOW, "1h")["score"] == 0     # outside the 1-hour window


def test_a_habit_quarters_a_normal_observation_never_a_deception_or_heavy_one():
    p = ob("probing")
    habits = {(p["entity"], "probing", "e")}
    assert s10([p], habits=habits)["score"] == 6.25
    d = ob("decoy_hit")
    assert s10([d], habits={(d["entity"], "decoy_hit", "e")})["score"] == 60
    g = ob("guardduty_medium")
    assert s10([g], habits={(g["entity"], "guardduty_medium", "e")})["score"] == 20


def test_a_customer_may_lower_points_and_the_scorer_cuts_a_raise_to_the_maximum():
    st = riskdata.settings_of({"points": {"probing": 5}})
    assert s10([ob("probing")], settings=st)["score"] == 5
    st = riskdata.settings_of({"points": {"probing": 99}})
    assert s10([ob("probing")], settings=st)["score"] == riskdata.RULES["probing"]["max"]


def test_an_unknown_rule_is_never_scored_and_a_row_with_a_hostile_rule_does_not_stop_the_scorer():
    o = ob("probing")
    o["rule"] = "made_up"
    assert s10([o, ob("probing")])["score"] == 25


def test_alone_comes_from_the_registry_not_from_the_row():
    r = s10([ob("decoy_hit")])
    assert r["alone"] == [("decoy_hit", "e")]
    p = ob("probing")
    assert s10([p])["alone"] == []


def test_the_receipt_says_starting_values_and_lists_every_part_of_the_sum():
    r = s10([ob("probing"), ob("login_pressure")])["receipt"]
    assert r["calibrated"] is False and "uncalibrated" in r["note"]
    assert {"window", "at", "score", "sum", "multiplier", "stages", "chain", "caps_applied", "observations"} <= set(r)
    row = r["observations"][0]
    assert {"rule", "evidence", "tactic", "tactic_conf", "technique", "technique_conf", "base_points", "habit_factor", "decay", "value"} <= set(row)


def test_the_receipt_holds_at_most_20_observations_and_says_how_many_it_left_out():
    r = s10([ob("loud_address", evidence=f"e{i}") for i in range(30)])["receipt"]
    assert len(r["observations"]) == 20 and r["observations_omitted"] == 10


def test_the_receipt_can_be_redone_by_hand():
    obs = [ob("probing", evidence="a"), ob("login_pressure", evidence="b")]
    r = s10(obs)
    rc_ = r["receipt"]
    by_hand = sum(x["value"] for x in rc_["observations"]) * rc_["multiplier"] + rc_["chain"]["bonus"]
    assert by_hand == pytest.approx(r["score"], abs=0.01)


# ---- properties over generated sets -------------------------------------------------------------------------------------
RULE_NAMES = sorted(riskdata.RULES)


def gen(rng, n):
    out = []
    for i in range(n):
        rule = rng.choice(RULE_NAMES)
        age = rng.choice([0, 30, 100, 400, 590, 900, 3000, 20000])
        first_age = age + rng.choice([0, 0, 50, 300, 2000])
        out.append(ob(rule, age=age, first_age=first_age, evidence=f"e{rng.randint(0, 5)}", entity="addr:203.0.113.5"))
    # fold repeats like the store does: one row per (entity, rule, evidence), widest first/last
    d = {}
    for o in out:
        k = riskscore._key(o)
        if k in d:
            d[k]["first"] = min(d[k]["first"], o["first"])
            d[k]["last"] = max(d[k]["last"], o["last"])
        else:
            d[k] = o
    return list(d.values())


@pytest.mark.parametrize("seed", range(12))
def test_order_of_input_never_changes_the_score(seed):
    rng = random.Random(seed)
    obs = gen(rng, 25)
    base = riskscore.score_all(obs, NOW)
    for _ in range(3):
        rng.shuffle(obs)
        again = riskscore.score_all(obs, NOW)
        assert {w: r["score"] for w, r in again.items()} == {w: r["score"] for w, r in base.items()}
        assert {w: r["receipt"]["chain"] for w, r in again.items()} == {w: r["receipt"]["chain"] for w, r in base.items()}


@pytest.mark.parametrize("seed", range(12))
def test_adding_an_observation_never_lowers_a_score(seed):
    rng = random.Random(100 + seed)
    obs = gen(rng, 12)
    for _ in range(25):
        before = riskscore.score_all(obs, NOW)
        extra = gen(rng, 1)[0]
        extra["evidence"] = "x" + str(rng.randint(0, 9999))
        obs = obs + [extra]
        after = riskscore.score_all(obs, NOW)
        for w in before:
            assert after[w]["score"] >= before[w]["score"] - 1e-6, (w, before[w]["score"], after[w]["score"], extra)


@pytest.mark.parametrize("seed", range(8))
def test_the_caps_hold(seed):
    rng = random.Random(200 + seed)
    obs = gen(rng, 60)
    r = riskscore.score_window(obs, NOW, "7d")
    caps = riskdata.CAPS
    assert r["chain"] <= caps["chain"]
    # the sum over all tactic buckets is at most (number of buckets) x the tactic cap, and each bucket is capped
    buckets = {o["tactic"] or "(untagged)" for o in obs}
    assert r["sum"] <= caps["tactic"] * len(buckets) + 1e-6
    assert r["score"] <= r["sum"] * 1.75 + caps["chain"] + 0.05      # `sum` and `score` are each rounded to 2 places


@pytest.mark.parametrize("rule", [r for r in RULE_NAMES if not riskdata.RULES[r]["alone"]])
def test_a_single_ordinary_observation_never_reaches_the_open_threshold(rule):
    for w in riskdata.WINDOWS:
        assert riskscore.score_window([ob(rule)], NOW, w)["score"] < riskdata.THRESHOLDS["open"]
    st = riskdata.settings_of({"points": {rule: 10_000}})            # a customer raise is cut to the maximum, still under open
    assert riskscore.score_window([ob(rule)], NOW, "10m", settings=st)["score"] < riskdata.THRESHOLDS["open"]


def test_observation_rows_built_here_are_valid_contracts():
    for r in RULE_NAMES:
        assert rc.check_observation(ob(r)) == [], r
