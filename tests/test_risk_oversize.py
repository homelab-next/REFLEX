"""Padding cannot hide a name or a marker (0.4.0): the user agent, the request line and the header list are scanned beyond the old cuts, and a line over the size limit still
gives its address, action, labels and the token and marker checks. Moto-free: the collector is fed lines directly."""
import json

from reflex import riskdetect, riskwaf
from reflex.contracts import default_policy
from synth import BROWSER_HEADERS, BROWSER_UA, waf_line

NOW = "2026-12-12T10:10:00Z"


def obs(lines):
    col = riskdetect.WafCollector(default_policy())
    for ln in lines:
        col.feed(ln)
    return col, col.observations(NOW)[0]


def rules(o):
    return sorted({(x["rule"], x["entity"]) for x in o})


def test_a_token_after_a_long_user_agent_is_still_seen():
    _, o = obs([waf_line(60, "203.0.113.70", "/", ua="Mozilla/5.0 " + "x" * 700 + " ArtEx/1.0")])
    assert ("tool_token", "addr:203.0.113.70") in rules(o)


def test_a_marker_after_a_long_path_or_query_is_still_seen():
    _, o = obs([waf_line(60, "203.0.113.71", "/" + "a" * 2500, args="p=" + "b" * 3000 + "&x=artex-probe-1")])
    assert ("probe_marker", "addr:203.0.113.71") in rules(o)
    _, o = obs([waf_line(61, "203.0.113.72", "/" + "a" * 2500 + "/hexstrikexsstest123")])
    assert ("probe_marker", "addr:203.0.113.72") in rules(o)


def test_a_marker_header_after_many_other_headers_is_still_seen():
    hdrs = [(f"x-pad-{i}", "v") for i in range(300)] + [("x-artx-key", "1")]
    _, o = obs([waf_line(60, "203.0.113.73", "/", ua=BROWSER_UA, headers=hdrs)])
    assert ("probe_marker", "addr:203.0.113.73") in rules(o)


def test_a_line_over_the_limit_still_gives_address_action_token_marker_and_labels():
    big = [("x-pad", "p" * (riskwaf.MAX_LINE + 100))]
    ln = waf_line(60, "203.0.113.74", "/x", ua="ArtEx/1.0", headers=big, action="BLOCK", args="q=zzz-nonexistent", labels=("awswaf:managed:aws:core-rule-set:SizeRestrictions_Body",))
    assert len(ln) > riskwaf.MAX_LINE
    r = riskwaf.parse(ln)
    assert r is not None and r["ip"] == "203.0.113.74" and r["action"] == "BLOCK" and r["oversized"] is True
    col, o = obs([ln])
    assert {("tool_token", "addr:203.0.113.74"), ("probe_marker", "addr:203.0.113.74"), ("exploit_attempt", "addr:203.0.113.74")} <= set(rules(o))
    assert col.stats["oversized"] == 1


def test_a_line_cut_in_the_middle_still_gives_what_came_before_the_cut():
    big = [("x-pad", "p" * 20000)]
    ln = waf_line(60, "203.0.113.75", "/x", ua="ArtEx/1.0", headers=big, action="COUNT", labels=("awswaf:managed:aws:core-rule-set:SizeRestrictions_Body",))
    cut = ln[:ln.index("x-pad") + 17000]                 # what the reader keeps of a line it cuts: valid JSON no more
    assert not _is_json(cut)
    r = riskwaf.parse(cut)
    assert r is not None and r["ip"] == "203.0.113.75" and r["action"] == "COUNT" and "ArtEx" in r["ua"] and r["oversized"] is True
    _, o = obs([cut])
    assert ("tool_token", "addr:203.0.113.75") in rules(o)


def test_a_plain_line_is_read_as_before_and_garbage_over_the_limit_is_still_none():
    r = riskwaf.parse(waf_line(60, "203.0.113.76", "/x", ua=BROWSER_UA, headers=BROWSER_HEADERS))
    assert r["oversized"] is False and r["ua"] == BROWSER_UA
    assert riskwaf.parse("x" * (riskwaf.MAX_LINE + 5)) is None and riskwaf.parse("{" + "a" * 20000) is None


def test_the_number_of_big_lines_parsed_whole_is_bounded():
    col = riskdetect.WafCollector(default_policy())
    for i in range(riskdetect.MAX_BIG_LINES + 20):
        col.feed(waf_line(60, f"203.0.113.{i % 200 + 1}", "/x", ua="curl/8", headers=[("x-pad", "p" * (riskwaf.MAX_LINE + 10))]))
    assert col.stats["oversized"] == riskdetect.MAX_BIG_LINES + 20 and col.stats["oversized_salvaged"] == 20


def _is_json(s):
    try:
        json.loads(s)
        return True
    except ValueError:
        return False
