"""The lab's own tests: small and fast. The long runs (full scenario in both modes, 100,000-line load) are run by hand: python -m lab.runner, python -m lab.load."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lab import actors, addrs                                    # noqa: E402
from lab.runner import Lab, _hits, version_tuple                  # noqa: E402
from lab.simclock import SimClock                                 # noqa: E402
from lab.waf import StandInWaf                                    # noqa: E402

NEVER, BLOCKSET, WATCH = "arn:never", "arn:block", "arn:watch"


class FakeAws:
    def __init__(self, rules, sets):
        self.rules, self.sets = rules, sets

    def get_rule_group(self, arn):
        return {"Rules": self.rules, "CustomResponseBodies": {"b": {"ContentType": "TEXT_PLAIN", "Content": "Not Found"}}}, "t"

    def get_ip_set(self, arn):
        return {"Addresses": self.sets.get(arn, [])}, "t"


def req(ip="198.51.100.9", uri="/", headers=()):
    return {"ip": ip, "uri": uri, "args": "", "headers": list(headers), "method": "GET", "seq": 1}


def not_never():
    return {"NotStatement": {"Statement": {"IPSetReferenceStatement": {"ARN": NEVER}}}}


def vis(n):
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": n}


def test_standin_ip_set_block_never_block_labels_and_custom_response():
    rules = [
        {"Name": "decoy", "Priority": 0, "Action": {"Count": {}}, "RuleLabels": [{"Name": "reflex:decoy"}], "VisibilityConfig": vis("d"),
         "Statement": {"AndStatement": {"Statements": [{"ByteMatchStatement": {"SearchString": b"/.env", "FieldToMatch": {"UriPath": {}},
                                                                              "TextTransformations": [{"Priority": 0, "Type": "NONE"}], "PositionalConstraint": "EXACTLY"}}, not_never()]}}},
        {"Name": "answer", "Priority": 1, "VisibilityConfig": vis("a"), "Action": {"Block": {"CustomResponse": {"ResponseCode": 404, "CustomResponseBodyKey": "b"}}},
         "Statement": {"AndStatement": {"Statements": [{"ByteMatchStatement": {"SearchString": b"/x", "FieldToMatch": {"UriPath": {}}, "TextTransformations": [], "PositionalConstraint": "STARTS_WITH"}}, not_never()]}}},
        {"Name": "block", "Priority": 2, "Action": {"Block": {}}, "VisibilityConfig": vis("b"),
         "Statement": {"AndStatement": {"Statements": [{"IPSetReferenceStatement": {"ARN": BLOCKSET}}, not_never()]}}}]
    w = StandInWaf(FakeAws(rules, {BLOCKSET: ["198.51.100.9/32", "203.0.113.0/24"], NEVER: ["203.0.113.5/32"]}), [("g", "arn:g")])
    d, rec = w.evaluate(req(uri="/.env", ip="198.51.100.20"), 1000.0)
    assert d["action"] == "ALLOW" and rec["labels"] == [{"name": "awswaf:111122223333:rulegroup:g:reflex:decoy"}] and rec["nonTerminatingMatchingRules"]
    d, rec = w.evaluate(req(uri="/x/y", ip="198.51.100.20"), 1000.0)
    assert d["action"] == "BLOCK" and d["code"] == 404 and d["body"] == "Not Found" and rec["responseCodeSent"] == 404
    d, rec = w.evaluate(req(ip="198.51.100.9"), 1000.0)
    assert d["action"] == "BLOCK" and d["rule"] == "block" and rec["terminatingRuleId"] == "block"
    assert w.evaluate(req(ip="203.0.113.5"), 1000.0)[0]["action"] == "ALLOW"          # the never-block set wins
    assert w.evaluate(req(ip="203.0.113.6"), 1000.0)[0]["action"] == "BLOCK"           # a /24 in the set


def test_standin_rate_rule_counts_per_address_over_its_window():
    rate = {"RateBasedStatement": {"Limit": 3, "EvaluationWindowSec": 60, "AggregateKeyType": "IP"}}
    rules = [{"Name": "rate", "Priority": 0, "Action": {"Block": {}}, "VisibilityConfig": vis("r"), "Statement": {"AndStatement": {"Statements": [rate, not_never()]}}}]
    w = StandInWaf(FakeAws(rules, {}), [("g", "arn:g")])
    acts = [w.evaluate(req(), 1000.0 + i)[0]["action"] for i in range(6)]
    assert acts == ["ALLOW", "ALLOW", "ALLOW", "BLOCK", "BLOCK", "BLOCK"]
    assert w.evaluate(req(), 1200.0)[0]["action"] == "ALLOW"                           # the window passed
    assert w.evaluate(req(ip="198.51.100.10"), 1200.0)[0]["action"] == "ALLOW"        # another address has its own count


def test_standin_ignores_statements_it_does_not_know_and_says_so_in_the_docs():
    rules = [{"Name": "x", "Priority": 0, "Action": {"Block": {}}, "VisibilityConfig": vis("x"), "Statement": {"SqliMatchStatement": {}}}]
    assert StandInWaf(FakeAws(rules, {}), [("g", "arn:g")]).evaluate(req(), 1.0)[0]["action"] == "ALLOW"
    assert "does not reproduce".lower() in sys.modules["lab.waf"].__doc__.lower() or "NOT REPRODUCE" in sys.modules["lab.waf"].__doc__


def test_local_mode_refuses_anything_but_loopback():
    for ok in ("127.0.0.1", "127.9.9.9", "localhost"):
        addrs.assert_loopback(ok)
    for bad in ("198.51.100.9", "10.0.0.1", "example.com", "0.0.0.0", "::2", ""):
        with pytest.raises(addrs.NotLoopback):
            addrs.assert_loopback(bad)
    with pytest.raises(ValueError):
        actors.Driver(None, None, SimClock(), 0, mode="aws")


def test_every_source_maps_to_a_documentation_address_and_scripts_are_data():
    for src, shown in addrs.SOURCE_MAP.items():
        assert src.startswith("127.") and shown.split(".")[0:3] in (["198", "51", "100"], ["203", "0", "113"])
    steps = actors.attacker_script()
    assert {s.phase for s in steps} >= {"probe", "marker_artex_ua", "marker_norma_ua", "decoy", "honeytoken", "exploit_lookalike", "callback", "fanout", "transfer"}
    assert any(s.ua == "ArtEx/1.0" for s in steps) and any(s.ua == "norma/0.4" for s in steps)
    assert all(s.kind in ("http", "implant") for s in steps)


def test_entity_matching():
    assert _hits("198.51.100.77", "198.51.100.0/24") and not _hits("198.51.100.200", "198.51.100.0/25")
    assert _hits("10.0.2.", "10.0.2.5") and _hits("198.51.100.9", "198.51.100.9")
    assert version_tuple("0.3.0") < version_tuple("0.4.0")


@pytest.fixture(scope="module")
def enforce_run():
    return Lab("enforce", end_s=2400, harmless=False).run()


def test_enforce_run_detects_blocks_and_proves_rollback_and_kill_switch(enforce_run):
    r = enforce_run
    ph = r["phases"]
    assert ph["decoy"]["status"] == "detected" and ph["decoy"]["detected_by"][0]["detector"] == "fast_lane:decoy"
    assert ph["honeytoken"]["blocked"] and ph["honeytoken"]["blocked_by"] == ["reflex-block-set"]          # the decoy block reached the next request
    assert ph["honeytoken_alone"]["status"] == "detected"
    assert 3.0 < r["fast_lane_request_to_write_s"][0] < 10.0
    p = r["rollback_and_kill_switch"]
    assert p["ok"], p
    assert p["halt_param"] == "halted" and p["block_set_after_kill"] == [] and not p["attacker3_blocked_after_kill"]


def test_detections_not_built_in_this_version_are_never_a_pass(enforce_run, monkeypatch):
    import reflex
    if version_tuple(reflex.VERSION) >= (0, 4, 0):
        pytest.skip("0.4.0 is installed: these phases are now read as detected or missed, see lab/expectations.json")
    for ph in ("marker_artex_ua", "marker_norma_ua", "exploit_lookalike", "fanout", "transfer"):
        v = enforce_run["phases"][ph]
        assert v["status"] == "not built yet" and v["pending"] and not v["detected_by"], ph


def test_harmless_actors_are_not_flagged_or_blocked_in_observe():
    r = Lab("observe", end_s=1800, attacker=False).run()
    assert r["requests"]["blocked"] == 0
    assert not [a for a, v in r["false_positives"].items() if v["false_positive"]], r["false_positives"]


def test_load_run_small_and_hostile_lines_do_not_stop_the_stage():
    from lab import load
    r = load.run(4000, heavy=False)
    assert r["summary_caps_held"] and r["flow_rows_cap_held"]
    assert r["waf_totals"]["invalid_lines"] > 0 and r["waf_totals"]["requests"] > 3000
    assert all(v["ok"] for v in r["fast_lane_hostile"].values())
