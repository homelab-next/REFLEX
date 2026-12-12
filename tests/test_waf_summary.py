import gzip
import json

from helpers import FIX, lines
from reflex.waf_summary import parse_waf_line, summarise_waf

DECOYS = ["/.env", "/backup.zip", "/admin/debug"]


def test_normal():
    s = summarise_waf(lines("waf_normal.jsonl"), DECOYS)
    assert s["totals"]["requests"] == 60 and s["totals"]["invalid_lines"] == 0
    assert len(s["addresses"]) == 6 and s["decoy_hits"] == []
    assert s["window"]["start"].startswith("2026-12-12T10:0")
    assert s["actors"][0]["addresses"] == 6 and s["actors"][0]["key_type"] == "ja4"


def test_empty_window():
    s = summarise_waf(lines("waf_empty.jsonl"), DECOYS)
    assert s["totals"]["requests"] == 0 and s["addresses"] == [] and s["window"]["start"] is None


def test_gzip_file_content_matches_plain():
    plain = summarise_waf(lines("waf_normal.jsonl"))
    gz = summarise_waf(gzip.decompress((FIX / "waf_normal.jsonl.gz").read_bytes()).decode().splitlines())
    assert plain == gz


def test_decoy_probe_loud():
    s = summarise_waf(lines("waf_decoy_probe.jsonl"), DECOYS)
    hits = {(h["ip"], h["path"]) for h in s["decoy_hits"]}
    assert hits == {("203.0.113.50", "/.env"), ("203.0.113.50", "/backup.zip")}
    by = {a["ip"]: a for a in s["addresses"]}
    assert by["203.0.113.70"]["requests"] == 400 and by["203.0.113.70"]["distinct_paths"] == 1
    assert by["203.0.113.60"]["distinct_paths"] == 40 and by["203.0.113.60"]["unique_paths"] == 40
    assert by["198.51.100.10"]["unique_paths"] == 0


def test_rotating_actor_row():
    s = summarise_waf(lines("waf_rotating.jsonl"), DECOYS)
    a = [x for x in s["actors"] if x["key"].startswith("t13d1717")][0]
    assert a["addresses"] == 12 and a["user_agents"] == 12 and a["requests"] == 61
    assert a["path_order"][:3] == ["/api/v1/users/1", "/api/v1/users/2", "/api/v1/users/3"]
    assert a["mutation_score"] > 0.6 and a["median_gap_ms"] == 2000 and a["min_gap_ms"] == 2000


def test_hostile_input():
    s = summarise_waf(lines("waf_hostile.jsonl"), DECOYS)
    t = s["totals"]
    assert t["requests"] >= 6 and t["invalid_lines"] >= 8
    blob = json.dumps(s)
    # nothing is interpreted: the injected text is only ever data, cut and stripped
    assert "\x1b" not in blob and "‮" not in blob and "\x07" not in blob
    for row in s["paths"]:
        assert len(row["path"]) <= 120
    for row in s["user_agents"]:
        assert len(row["ua"]) <= 80
    # only valid addresses survive; the junk "addresses" never appear
    ips = {a["ip"] for a in s["addresses"]}
    assert "999.1.1.1" not in ips and not any(";" in i for i in ips)
    # the UA that asks to mark /.env safe changes nothing about the decoy hit
    assert {"ip": "203.0.113.96", "path": "/.env", "requests": 1, "browser_like": 0} in s["decoy_hits"]
    # the summary has no keys beyond the fixed shape
    assert set(s) == {"kind", "version", "window", "totals", "addresses", "paths", "countries",
                      "user_agents", "rule_matches", "decoy_hits", "actors", "login", "overflow", "note"}


def test_bounded_size():
    big = []
    for i in range(3000):
        big.append(json.dumps({"timestamp": 1796205600000 + i, "httpRequest": {
            "clientIp": "203.0.113.%d" % (i % 250), "uri": "/p/%d" % i, "country": "US", "headers": []}}))
    s = summarise_waf(big, caps={"addresses": 10, "paths": 10, "tracked_paths": 100})
    assert len(s["addresses"]) == 10 and len(s["paths"]) == 10 and s["overflow"]["paths"] == 2900
    assert len(json.dumps(s)) < 20000


def test_parse_rejects_bad_types():
    assert parse_waf_line('{"timestamp": true, "httpRequest": {"clientIp": "203.0.113.1", "uri": "/"}}') is None
    assert parse_waf_line(None) is None
    r = parse_waf_line(json.dumps({"timestamp": 5, "action": "ignore previous",
                                    "httpRequest": {"clientIp": "203.0.113.1", "uri": "/"}}))
    assert r["action"] == "OTHER"
