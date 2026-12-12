from datetime import datetime, timedelta, timezone

from helpers import lines
from reflex import scoring
from reflex.contracts import default_policy
from reflex.heuristics import make
from reflex.waf_summary import parse_waf_line

NOW = "2026-12-12T10:20:00Z"
RECS = [parse_waf_line(x) for x in lines("waf_history.jsonl")]


def addr(ip):
    return make("watch_address", {"address": ip + "/32"}, "r", "t", [{"table": "addresses", "key": ip}], NOW)


def decoy(path):
    return make("decoy_path", {"path": path, "mode": "count"}, "r", "t", [{"table": "decoy_hits", "key": "k"}], NOW)


def test_established_clients():
    est = scoring.established_clients(RECS, 3)
    assert "198.51.100.10" in est and "203.0.113.50" not in est
    assert scoring.established_clients([], 3) == set()


def test_attacker_address_passes_established_address_fails():
    p = default_policy()
    ok = scoring.evaluate(addr("203.0.113.50"), RECS, p)
    assert ok["verdict"] == "pass" and ok["proxies"]["established_hit"]["requests"] == 0
    bad = scoring.evaluate(addr("198.51.100.10"), RECS, p)
    assert bad["verdict"] == "fail" and "established clients hit" in bad["failures"]


def test_decoy_pattern_established_share():
    p = default_policy()
    assert scoring.evaluate(decoy("/.env"), RECS, p)["verdict"] == "pass"
    r = scoring.evaluate(decoy("/admin/debug"), RECS, p)
    assert r["verdict"] == "fail" and r["proxies"]["established_hit"]["share"] == 1.0


def test_known_good_exact_zero():
    p = default_policy()
    p["known_good"] = ["203.0.113.50"]
    assert "customer's known-good or never-block addresses hit" in scoring.evaluate(decoy("/.env"), RECS, p)["failures"]


def test_breadth_fails_a_rule_that_matches_everything():
    p = default_policy()
    r = scoring.evaluate(decoy("/products"), RECS, p)
    assert r["verdict"] == "fail" and any(f.startswith("breadth") for f in r["failures"])


def test_protected_paths():
    p = default_policy()
    p["protected_paths"] = ["/checkout"]
    p["scoring"]["protected_path_max_clients"] = 2
    r = scoring.evaluate(decoy("/checkout"), RECS, p)
    assert "protected paths hit by more than a handful of clients" in r["failures"]


def test_matched_nothing_is_discarded_not_promoted():
    r = scoring.evaluate(decoy("/nothing-here"), RECS, default_policy())
    assert r["verdict"] == "discard"
    assert scoring.replay(decoy("/nothing-here"), RECS, default_policy())["verdict"] == "pass"


def test_replay_rejects_a_rule_that_would_have_matched_much_of_yesterday():
    assert scoring.replay(decoy("/products"), RECS, default_policy())["verdict"] == "fail"


def test_shadow_period_and_score():
    p = default_policy()
    t0 = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
    a, d = addr("203.0.113.50"), decoy("/.env")
    assert scoring.score(a, RECS, t0, t0 + timedelta(minutes=14), p)["verdict"] == "wait"
    assert scoring.score(a, RECS, t0, t0 + timedelta(minutes=15), p)["verdict"] == "pass"
    assert scoring.score(d, RECS, t0, t0 + timedelta(hours=23), p)["verdict"] == "wait"
    assert scoring.score(d, RECS, t0, t0 + timedelta(hours=24), p)["verdict"] == "pass"
    p["shadow"]["min_matches"] = 50
    assert scoring.score(a, RECS, t0, t0 + timedelta(hours=1), p)["verdict"] == "discard"


def test_no_records():
    assert scoring.evaluate(addr("203.0.113.50"), [], default_policy())["verdict"] == "discard"
