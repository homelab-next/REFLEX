"""Step 4 of the risk design: the store, in memory and in DynamoDB (moto). Every scenario runs on both and the digests are compared:
idempotence, late and out-of-order records, counters with `parts`, the write budget, retention."""
import itertools
import random

import pytest
from moto import mock_aws

import awsenv
from reflex import riskcontracts as rc
from reflex import riskdata, riskstore
from reflex.aws_io import Aws

NOW = "2026-12-12T10:00:00Z"


def ob(rule="probing", evidence="e", first="2026-12-12T09:50:00Z", last="2026-12-12T09:50:00Z", entity="addr:203.0.113.5"):
    from reflex import attack
    r = riskdata.RULES[rule]
    return {"entity": entity, "rule": rule, "evidence": evidence, **attack.mapping(r["attack"], r["variant"]), "class": r["class"], "points": r["points"],
            "first": first, "last": last, "days": [last[:10]], "seen": NOW}


@pytest.fixture(params=["memory", "dynamo"])
def store(request):
    if request.param == "memory":
        yield riskstore.MemoryStore()
        return
    with mock_aws():
        yield riskstore.DynamoStore(Aws(region="us-east-1"), awsenv.make_risk_table())


def both():
    """A (memory, dynamo) pair inside one moto context, to compare digests."""
    return riskstore.MemoryStore(), riskstore.DynamoStore(Aws(region="us-east-1"), awsenv.make_risk_table())


# ---- observations ---------------------------------------------------------------------------------------------------
def test_a_written_observation_reads_back_as_a_valid_contract(store):
    assert store.put_observation(ob()) == "applied"
    got = store.observations("addr:203.0.113.5")
    assert len(got) == 1 and rc.check_observation(got[0]) == []
    assert got[0]["days"] == ["2026-12-12"] and got[0]["first"] == got[0]["last"] == "2026-12-12T09:50:00Z"


def test_a_repeated_log_object_changes_nothing(store):
    o = ob()
    store.put_observation(o)
    d1 = store.ledger_digest()
    for _ in range(5):
        store.put_observation(o)
    assert store.ledger_digest() == d1 and len(store.observations(o["entity"])) == 1


def test_a_repeat_with_a_newer_last_only_moves_last_and_adds_no_points(store):
    store.put_observation(ob(first="2026-12-12T09:50:00Z", last="2026-12-12T09:50:00Z"))
    assert store.put_observation(ob(first="2026-12-12T09:55:00Z", last="2026-12-12T09:55:00Z")) == "applied"
    (r,) = store.observations("addr:203.0.113.5")
    assert r["first"] == "2026-12-12T09:50:00Z" and r["last"] == "2026-12-12T09:55:00Z" and r["points"] == riskdata.RULES["probing"]["points"]


def test_a_late_record_can_only_move_first_back_and_add_a_date(store):
    store.put_observation(ob(first="2026-12-12T09:50:00Z", last="2026-12-12T09:50:00Z"))
    assert store.put_observation(ob(first="2026-12-11T23:59:00Z", last="2026-12-11T23:59:00Z")) == "late"
    (r,) = store.observations("addr:203.0.113.5")
    assert r["first"] == "2026-12-11T23:59:00Z" and r["last"] == "2026-12-12T09:50:00Z" and r["days"] == ["2026-12-11", "2026-12-12"]
    assert store.put_observation(ob(first="2026-12-12T09:50:00Z", last="2026-12-12T09:50:00Z")) == "noop"


def test_delivery_order_does_not_change_the_final_row(store):
    sightings = [ob(first=t, last=t) for t in ("2026-12-12T09:40:00Z", "2026-12-12T09:44:00Z", "2026-12-12T09:51:00Z", "2026-12-11T22:00:00Z")]
    finals = set()
    for perm in itertools.permutations(sightings):
        s = riskstore.MemoryStore()
        for o in perm:
            s.put_observation(o)
        finals.add(s.ledger_digest())
    assert len(finals) == 1


def test_delivery_order_gives_the_same_table_in_dynamodb_too():
    with mock_aws():
        sightings = [ob(first=t, last=t) for t in ("2026-12-12T09:40:00Z", "2026-12-12T09:51:00Z", "2026-12-11T22:00:00Z", "2026-12-12T09:44:00Z")]
        digests = set()
        for i, perm in enumerate(itertools.islice(itertools.permutations(sightings), 6)):
            st = riskstore.DynamoStore(Aws(region="us-east-1"), awsenv.make_risk_table(f"t{i}"))
            for o in perm:
                st.put_observation(o)
            digests.add(st.ledger_digest())
        assert len(digests) == 1


def test_a_range_of_sightings_sets_first_and_last_in_one_call(store):
    store.put_observation(ob(first="2026-12-12T09:30:00Z", last="2026-12-12T09:50:00Z"))
    store.put_observation(ob(first="2026-12-12T09:20:00Z", last="2026-12-12T09:55:00Z"))
    (r,) = store.observations("addr:203.0.113.5")
    assert (r["first"], r["last"]) == ("2026-12-12T09:20:00Z", "2026-12-12T09:55:00Z")


def test_different_evidence_is_a_different_observation_and_entities_are_apart(store):
    store.put_observation(ob(evidence="a"))
    store.put_observation(ob(evidence="b"))
    store.put_observation(ob(evidence="a", entity="addr:203.0.113.6"))
    assert len(store.observations("addr:203.0.113.5")) == 2 and len(store.observations("addr:203.0.113.6")) == 1
    assert store.observation("addr:203.0.113.5", "probing", "a")["evidence"] == "a" and store.observation("addr:203.0.113.5", "probing", "zz") is None


def test_hostile_evidence_text_is_only_ever_data(store):
    ev = "x" * 119 + "'; DROP TABLE; {\"$\":1} ‮"
    store.put_observation(ob(evidence=ev[:120]))
    assert store.observations("addr:203.0.113.5")[0]["evidence"] == ev[:120]


def test_is_redundant_skips_a_sighting_in_the_same_ten_minute_bucket():
    row = ob(first="2026-12-12T09:50:00Z", last="2026-12-12T09:52:00Z")
    row["days"] = ["2026-12-12"]
    assert riskstore.is_redundant(row, ob(first="2026-12-12T09:51:00Z", last="2026-12-12T09:51:30Z"))
    assert not riskstore.is_redundant(row, ob(first="2026-12-12T09:51:00Z", last="2026-12-12T10:01:00Z"))        # next bucket
    assert not riskstore.is_redundant(row, ob(first="2026-12-12T09:49:00Z", last="2026-12-12T09:51:00Z"))        # earlier first
    assert not riskstore.is_redundant(None, ob())


def test_the_memory_store_and_dynamodb_agree_on_every_call():
    with mock_aws():
        rng = random.Random(7)
        mem, dyn = both()
        for _ in range(60):
            t = f"2026-12-{rng.choice([10, 11, 12]):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z"
            o = ob(rule=rng.choice(["probing", "decoy_hit", "login_pressure"]), evidence=rng.choice("abc"), first=t, last=t,
                   entity=rng.choice(["addr:203.0.113.5", "addr:198.51.100.9"]))
            assert mem.put_observation(o) == dyn.put_observation(o)
        assert mem.ledger_digest() == dyn.ledger_digest()


# ---- counters ---------------------------------------------------------------------------------------------------------
def test_a_counter_adds_once_per_log_object(store):
    e, sk = "inst:i-0abc", "v#2026-12-12#198.51.100.7"
    assert store.add_counter(e, sk, {"bytes_out": 100}, "part-1", NOW)
    assert store.add_counter(e, sk, {"bytes_out": 50, "bytes_in": 7}, "part-2", NOW)
    d = store.ledger_digest()
    assert not store.add_counter(e, sk, {"bytes_out": 100}, "part-1", NOW) and store.ledger_digest() == d        # a replay is skipped
    c = store.counter(e, sk)
    assert c["bytes_out"] == 150 and c["bytes_in"] == 7 and c["parts"] == ["part-1", "part-2"]


def test_counter_replays_in_any_order_give_the_same_totals():
    with mock_aws():
        mem, dyn = both()
        parts = [("p%d" % i, {"bytes_out": 10 * (i + 1)}) for i in range(5)]
        random.Random(3).shuffle(parts)
        for st in (mem, dyn):
            for p, a in parts + parts[:3]:
                st.add_counter("inst:i-0abc", "v#d#*", a, p, NOW)
        assert mem.ledger_digest() == dyn.ledger_digest() and mem.counter("inst:i-0abc", "v#d#*")["bytes_out"] == 150


# ---- the budget -----------------------------------------------------------------------------------------------------------
def test_the_write_budget_is_shared_and_never_exceeded(store):
    assert store.take_budget("2026-12-12T10", 100, 150, NOW) == 100
    assert store.take_budget("2026-12-12T10", 100, 150, NOW) == 50
    assert store.take_budget("2026-12-12T10", 10, 150, NOW) == 0
    assert store.take_budget("2026-12-12T11", 10, 150, NOW) == 10          # a new hour has a new budget


# ---- state and episodes -----------------------------------------------------------------------------------------------------
def _state():
    return {"entity": "addr:203.0.113.5", "scores": {"10m": 12}, "episode": None, "flags": [], "cluster": None, "peaks": {}, "updated": NOW, "calibrated": False}


def _ep(i=1, state="open", updated=NOW):
    return {"id": f"ep-{i:016x}", "entity": "addr:203.0.113.5", "state": state, "severity": "medium", "opened": NOW, "updated": updated, "last_update_event": None,
            "quiet_since": None, "scores": {"10m": 55}, "window": "10m", "alone": False, "receipt": {"x": [1, 2.5]}, "linked": [], "incident": None, "events": 1, "calibrated": False}


def test_state_round_trips_and_a_missing_row_is_none(store):
    assert store.get_state("addr:203.0.113.5") is None
    store.put_state("addr:203.0.113.5", _state(), NOW)
    assert store.get_state("addr:203.0.113.5") == _state() and rc.check_state(store.get_state("addr:203.0.113.5")) == []


def test_only_open_episodes_are_in_the_sparse_index_and_closing_removes_one(store):
    store.put_episode(_ep(1, updated="2026-12-12T10:00:00Z"), NOW)
    store.put_episode(_ep(2, updated="2026-12-12T09:00:00Z"), NOW)
    store.put_episode(_ep(3, state="closed"), NOW)
    assert [e["id"] for e in store.open_episodes()] == [_ep(2)["id"], _ep(1)["id"]]
    store.put_episode(_ep(2, state="closed", updated=NOW), NOW)
    assert [e["id"] for e in store.open_episodes()] == [_ep(1)["id"]]
    assert store.get_episode(_ep(2)["id"])["state"] == "closed" and store.get_episode("ep-ffffffffffffffff") is None
    assert rc.check_episode(store.get_episode(_ep(1)["id"])) == []
    store.put_episode_event(_ep(1)["id"], NOW, {"activity": "open"}, NOW)


# ---- retention -----------------------------------------------------------------------------------------------------------------
def test_every_row_carries_a_ttl_and_retention_matches_the_design():
    s = riskstore.MemoryStore()
    s.put_observation(ob(first="2026-12-12T09:50:00Z", last="2026-12-12T09:50:00Z"))
    s.add_counter("inst:i-1", "v#d#*", {"bytes_out": 1}, "p", NOW)
    s.put_state("addr:203.0.113.5", _state(), NOW)
    s.put_episode(_ep(), NOW)
    s.take_budget("h", 1, 10, NOW)
    assert all("ttl" in r for r in s.rows.values())
    obs_row = next(r for k, r in s.rows.items() if k[1].startswith("o#"))
    assert obs_row["ttl"] == int(riskstore._epoch_of("2026-12-12T09:50:00Z") + 8 * 86400)
    assert s.expire_rows("2026-12-19T10:00:00Z") == 1                      # 7 days on: only the 2-day budget row is gone (an observation lives 8 days after its last sighting)
    assert s.expire_rows("2026-12-21T10:00:00Z") == 1                      # past 8 days: the observation
    assert s.expire_rows("2026-12-22T10:00:00Z") == 1                      # past 9: the counter
    assert s.expire_rows("2027-01-02T10:00:00Z") == 1                      # past 15: the state row
    assert s.expire_rows("2027-03-30T10:00:00Z") == 1 and s.rows == {}      # past 90: the episode


def test_the_ttl_attribute_in_dynamodb_is_the_same_number():
    with mock_aws():
        mem, dyn = both()
        o = ob()
        mem.put_observation(o), dyn.put_observation(o)
        assert mem.ledger_digest() == dyn.ledger_digest()
