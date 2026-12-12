"""Bugs the lab found in REFLEX 0.3.0: each test failed before its fix."""
import json

from reflex import guardduty
from reflex.waf_summary import parse_waf_line, summarise_waf


def nested(depth):
    return '{"timestamp":1797069610000,"httpRequest":{"clientIp":"198.51.100.5","uri":"/n","x":' + "[" * depth + "]" * depth + "}}"


def test_deeply_nested_waf_line_is_a_bad_line_not_a_crash():
    assert parse_waf_line(nested(100000)) is None
    out = summarise_waf(iter([nested(100000), nested(5000)]), ["/.env"])
    assert out["totals"]["invalid_lines"] >= 1


def test_deeply_nested_guardduty_body_is_dropped():
    assert guardduty.parse_finding("[" * 100000 + "]" * 100000) is None


# ---- memory: what the lab's child-process run (lab/memory.py) found, as small fast tests ---------------------------
import tracemalloc                                                   # noqa: E402

from reflex import breaker, flow, logread, stages                    # noqa: E402
from reflex.config import Config                                     # noqa: E402
from reflex.contracts import load_policy                             # noqa: E402
from reflex.names import Names                                       # noqa: E402


def waf(i, ua="ua", rule="Default_Action", uri="/p", counted=()):
    return json.dumps({"timestamp": 1797069610000 + i, "action": "COUNT", "terminatingRuleId": rule,
                       "nonTerminatingMatchingRules": [{"ruleId": c} for c in counted],
                       "httpRequest": {"clientIp": f"198.51.{(i >> 8) & 255}.{i & 255}", "uri": uri, "args": "", "headers": [{"name": "User-Agent", "value": ua}]}})


def test_summary_tables_a_flood_could_fill_are_bounded_and_the_overflow_is_counted():
    lines = [waf(i, ua=f"ua-{i}", rule=f"rule-{i}", uri="/.env") for i in range(300)]
    out = summarise_waf(iter(lines), ["/.env"], caps={"tracked_uas": 50, "tracked_rules": 20, "tracked_decoy": 10})
    assert out["overflow"]["user_agents"] == 250 and out["overflow"]["rules"] == 280 and out["overflow"]["decoy_hits"] == 290
    assert len(out["decoy_hits"]) <= 10 and out["totals"]["requests"] == 300           # every request is still counted


def test_summarise_time_budgets_fit_the_function_timeout_together():
    assert sum(stages.SUMMARISE_SECONDS.values()) <= 100


def test_scoring_keeps_records_in_memory_under_a_byte_budget_and_says_so(monkeypatch):
    fat = [waf(i, ua="x" * 400, uri="/" + "u" * 1900) for i in range(400)]
    size = len(fat[0]) + 1

    class A:
        def list_keys(self, *a, **k):
            return [("AWSLogs/x/WAFLogs/k", 1)]

        def stream_lines(self, bucket, key, max_line):
            return iter(fat)

        def put_object(self, *a, **k):
            pass
    monkeypatch.setattr(stages, "SCORE_BYTES", size * 100)
    recs = stages._records(A(), Config(names=Names(), log_bucket="b", work_bucket="w"), "2026-12-12T10:00:00Z")
    assert 90 <= len(recs) <= 110                                        # it stopped, instead of holding all 400


def test_breaker_table_is_bounded_and_beyond_it_a_request_is_judged_alone(monkeypatch):
    monkeypatch.setattr(breaker, "MAX_TRACKED", 5)
    cfg = Config(names=Names())
    lines = [waf(i, rule="reflex-x") for i in range(20)]
    lines = [l.replace('"action": "COUNT"', '"action": "BLOCK"') for l in lines]
    total, blocked, excluded = breaker.measure(lines, cfg)
    assert (total, blocked, excluded) == (20, 20, 0)                     # the same answer a full table gives
    stopped = [l.replace('"reflex-x"', '"reflex-block-set"') for l in lines]
    assert breaker.measure(stopped, cfg)[2] == 20                       # a request stopped by the block-set rule is left out on either path


def test_flow_candidates_are_compact_not_whole_records():
    head = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status instance-id flow-direction tcp-flags pkt-srcaddr pkt-dstaddr"
    rows = [f"2 111122223333 eni-0aaa1111bbbb2222c 10.0.1.10 198.51.{(i >> 8) & 255}.{i & 255} {32768 + i % 20000} 443 6 1 60 1797069610 1797069670 ACCEPT OK i-0123456789abcdef0 egress 2 10.0.1.10 198.51.100.1"
            for i in range(30000)]
    pol = load_policy({"version": 1})
    tracemalloc.start()
    out = flow.summarise_flow([head] + rows, pol)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert out["totals"]["records"] == 30000 and len(out["outbound"]) == flow.MAX_ROWS
    assert peak < 30 * 1024 * 1024, peak                                 # whole dicts took about 2 KB each (60 MB here)
