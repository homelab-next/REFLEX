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
