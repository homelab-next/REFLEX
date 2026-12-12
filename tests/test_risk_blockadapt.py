"""16.1 item 2 (batch 2, step B): `block_adapt`. After WAF blocked a client on a route, the same client returns to that route within 60 seconds with a changed shape
(method, content type or set of parameter names), three times or more. It reads the WAF action, not the status code. Moto only."""
import json

from reflex import riskdata, riskscore
from synth import waf_line
from test_risk_function import NOW, policy, put_log, rig, set_policy, sqs, table      # noqa: F401
from test_risk_profile import obs_of
from reflex import risk

IP = "203.0.113.90"


def blocked(sec, **kw):
    return waf_line(sec, IP, "/api/orders", action="BLOCK", **kw)


def adapt_chain():
    return [blocked(10, args="id=1"),
            waf_line(20, IP, "/api/orders", method="POST", ctype="application/json"),            # a move into a JSON body shows as a change of method and content type
            waf_line(30, IP, "/api/orders", args="id=1&debug=1"),                                # a changed set of parameter names
            waf_line(40, IP, "/api/orders", method="PUT", ctype="application/x-www-form-urlencoded")]


def test_three_changed_shapes_within_a_minute_of_a_block_score_35_normal_t1190():
    o = [x for x in obs_of(adapt_chain()) if x["rule"] == "block_adapt"]
    assert len(o) == 1 and o[0]["points"] == 35 and o[0]["class"] == "normal" and o[0]["technique"] == "T1190" and o[0]["tactic"] == "initial-access"
    assert o[0]["evidence"] == "route /api/orders" and o[0]["first"] < o[0]["last"]
    assert not riskdata.RULES["block_adapt"]["alone"] and riskdata.RULES["block_adapt"]["max"] < riskdata.THRESHOLDS["open"]


def test_a_developer_fixing_a_blocked_request_by_hand_scores_nothing():
    assert not [x for x in obs_of([blocked(10, args="id=1"), waf_line(20, IP, "/api/orders", args="id=2&x=1")]) if x["rule"] == "block_adapt"]
    two = adapt_chain()[:3]
    assert not [x for x in obs_of(two) if x["rule"] == "block_adapt"]


def test_the_same_request_again_is_not_a_change_and_a_slow_return_is_not_within_a_minute():
    same = [blocked(10, args="id=1")] + [waf_line(20 + 10 * i, IP, "/api/orders", args="id=1", action="BLOCK") for i in range(5)]
    assert not [x for x in obs_of(same) if x["rule"] == "block_adapt"]
    slow = [blocked(10, args="id=1"), waf_line(100, IP, "/api/orders", method="POST"), waf_line(200, IP, "/api/orders", args="a=1"), waf_line(300, IP, "/api/orders", method="PUT")]
    assert not [x for x in obs_of(slow) if x["rule"] == "block_adapt"]


def test_it_needs_a_block_by_waf_and_is_per_route_and_per_client():
    allowed = [waf_line(10, IP, "/api/orders", args="id=1")] + adapt_chain()[1:]
    assert not [x for x in obs_of(allowed) if x["rule"] == "block_adapt"]
    other_route = [blocked(10, args="id=1")] + [waf_line(20 + i, IP, "/api/other", method=m) for i, m in enumerate(("POST", "PUT", "PATCH"))]
    assert not [x for x in obs_of(other_route) if x["rule"] == "block_adapt"]
    other_client = [blocked(10, args="id=1")] + [waf_line(20 + i, "203.0.113.91", "/api/orders", method=m) for i, m in enumerate(("POST", "PUT", "PATCH"))]
    assert not [x for x in obs_of(other_client) if x["rule"] == "block_adapt"]


def test_it_is_the_same_whatever_order_the_lines_arrive_in():
    lines = adapt_chain()
    assert obs_of(lines) == obs_of(list(reversed(lines)))


def test_alone_it_opens_nothing_and_with_a_second_signal_it_opens_an_episode(rig):
    aws, cfg, called = rig
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "\n".join(adapt_chain()) + "\n")]), NOW)
    assert out["episodes_opened"] == 0 and table(aws).observations("addr:" + IP)[0]["rule"] == "block_adapt"
    more = "\n".join([waf_line(50, IP, "/.env"), waf_line(51, IP, "/backup.zip")]) + "\n"
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "b", more)]), NOW)
    assert out["episodes_opened"] == 1
