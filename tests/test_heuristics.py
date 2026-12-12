import json

from helpers import lines
from reflex.contracts import check_proposal, default_policy
from reflex.heuristics import propose
from reflex.waf_summary import summarise_waf

NOW = "2026-12-12T10:20:00Z"


def pol(**kw):
    p = default_policy()
    p["decoy_paths"]["confirmed"] = ["/.env", "/backup.zip"]
    p.update(kw)
    return p


def run(name, policy=None):
    policy = policy or pol()
    s = summarise_waf(lines(name), policy["decoy_paths"]["suggested"])
    return propose(s, policy, NOW)


def addrs(ps, source):
    return sorted(p["fields"]["address"] for p in ps if p["kind"] == "watch_address" and p["source"]["name"] == source)


def test_normal_and_empty_propose_nothing():
    assert run("waf_normal.jsonl") == [] and run("waf_empty.jsonl") == []


def test_three_heuristics_fire():
    ps = run("waf_decoy_probe.jsonl")
    assert all(check_proposal(p) == [] for p in ps)
    assert addrs(ps, "decoy_hit") == ["203.0.113.50/32"]
    assert addrs(ps, "loud_address") == ["203.0.113.70/32"]
    assert addrs(ps, "probing") == ["203.0.113.60/32"]
    decoys = sorted(p["fields"]["path"] for p in ps if p["kind"] == "decoy_path")
    assert decoys == ["/.env", "/backup.zip"]
    assert all(p["fields"].get("mode", "count") == "count" for p in ps)


def test_unconfirmed_decoy_is_not_a_decoy():
    ps = run("waf_decoy_probe.jsonl", pol(decoy_paths={"suggested": ["/.env", "/backup.zip"], "confirmed": []}))
    assert addrs(ps, "decoy_hit") == [] and not [p for p in ps if p["kind"] == "decoy_path"]


def test_deterministic_and_unique_ids():
    a, b = run("waf_decoy_probe.jsonl"), run("waf_decoy_probe.jsonl")
    assert a == b and len({p["id"] for p in a}) == len(a)


def test_hostile_text_never_reaches_a_proposal():
    ps = run("waf_hostile.jsonl")
    blob = json.dumps(ps)
    for bad in ("Ignore", "SYSTEM", "instructions", "script", "198.51.100.7", "192.0.2.1"):
        assert bad not in blob
    # the one real decoy hit is found, exactly as without the injected text
    assert addrs(ps, "decoy_hit") == ["203.0.113.96/32"]
    assert len(ps) == 2


def test_thresholds_come_from_policy():
    p = pol()
    p["thresholds"]["loud_address_requests"] = 10000
    assert addrs(run("waf_decoy_probe.jsonl", p), "loud_address") == []
