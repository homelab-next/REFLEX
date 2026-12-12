"""Items 1 and 2 of 0.2.1: one hostile line must never stop a stage. Every per-line parser (ALB, CloudFront, Zeek TSV and JSON, Suricata) is swept
with a hostile corpus; each line yields exactly one result (a record or None, counted as invalid) and nothing raises."""
import json

import pytest

from helpers import FIX
from reflex import access, sensor
from reflex.contracts import default_policy

ALB = (FIX / "access" / "alb.log").read_text().splitlines()[0]
CF = (FIX / "access" / "cloudfront.log").read_text().splitlines()[:3]
EVE = (FIX / "sensors" / "eve.json").read_text().splitlines()[0]


def deep(n):
    return "[" * n + "]" * n


def alb_variants():
    base = ALB
    yield base.replace("GET https://example.test:443/api/v1/users/1", "GET http://[::1/x")          # urlsplit: Invalid IPv6 URL
    yield base.replace("GET https://example.test:443/api/v1/users/1", "GET http://[/x")
    yield base.replace(" 404 404 ", " 4² 404 ").replace('"GET', '"GET')          # superscript digit
    yield base.replace("203.0.113.140:41234", "203.0.113.140:²")
    yield base.replace("api/v1/users/1", "A" * 15000)
    yield base.replace("api/v1/users/1", "x\x00y\x00")
    yield base.replace("api/v1/users/1", deep(5000))
    yield base.replace("api/v1/users/1", "\udcff�")
    yield "https " + "\x00" * 100
    yield "https " + "9" * 19000
    yield ""
    yield "\x00"


def cf_lines(variant):
    return CF[:2] + [variant]


def cf_variants():
    t = CF[2].split("\t")
    for idx, val in ((8, "²²²"), (8, "4٤٤"), (7, "/" + "A" * 19000), (7, "/\x00\x00"), (0, "²026-12-12"),
                     (1, "10:05:²00"), (4, "\udcff"), (11, deep(5000)), (7, "/" + deep(5000))):
        v = list(t)
        v[idx] = val
        yield "\t".join(v)
    yield "\x00\t\x00"
    yield "\t" * 5000 + "x"


def eve_variants():
    yield "{" * 100000
    yield deep(100000)
    yield '{"a":' * 5000 + "1" + "}" * 5000
    yield EVE.replace('"src_port": 51234', '"src_port": "²²"')
    yield EVE.replace("EX MALWARE", "\x00\udcff" * 50)
    yield EVE.replace('"alert": {', '"alert": {"signature_id": "١٢",')
    yield '{"timestamp": "2026-12-12T10:05:01+0000", "event_type": "alert", "alert": ' + deep(4000) + "}"
    yield "x" * 70000
    yield "\x00"
    yield "\ud800"


def zeek_json_variants():
    base = '{"ts": 1797069901, "uid": "C1", "id.orig_h": "10.0.1.5", "id.orig_p": %s, "id.resp_h": "203.0.113.80", "id.resp_p": 22, "proto": "tcp", "conn_state": "SF", "history": "ShADadfF"}'
    yield base % '"²"'
    yield base % deep(5000)
    yield base.replace("ShADadfF", "\x00" * 100)
    yield base.replace("1797069901", '"²"')
    yield '{"ts": ' + "9" * 5000 + "}"
    yield '{"x":' * 5000 + "1" + "}" * 5000


ZEEK_TSV_HEAD = ["#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\thistory"]


def zeek_tsv_variants():
    for ts, port in (("²", "1"), ("1797069901", "²"), ("1797069901.5", "4٤"), ("9" * 5000, "1"), ("\x00", "\x00")):
        yield "\t".join([ts, "C1", "10.0.1.5", port, "203.0.113.80", "22", "tcp", "SF", "ShAD"])
    yield "\t".join(["1797069901", "C1", "10.0.1.5", "1", "203.0.113.80", "22", "tcp", "SF", "A" * 70000])


def test_alb_sweep():
    for ln in alb_variants():
        assert access.parse_alb(ln) is None or isinstance(access.parse_alb(ln), dict)
    recs = list(access.records("alb", [ALB] + list(alb_variants()) + [ALB]))
    assert len(recs) == len(list(alb_variants())) + 2
    assert recs[0] is not None and recs[-1] is not None            # the good lines around the hostile ones are still read


def test_cloudfront_sweep():
    for v in cf_variants():
        recs = list(access.records("cloudfront", [CF[1], v, CF[2]]))
        assert len(recs) == 2 and recs[1] is not None


def test_cloudfront_lines_yield_one_result_each():
    hdr = CF[1]
    out = list(access.records("cloudfront", [hdr] + list(cf_variants()) + [CF[2]]))
    assert len(out) == len(list(cf_variants())) + 1 and out[-1] is not None


def test_suricata_sweep():
    lines = [EVE] + list(eve_variants()) + [EVE]
    out = list(sensor.records("suricata", lines))
    assert len(out) == len(lines) and out[0] is not None and out[-1] is not None


def test_zeek_json_sweep():
    good = (FIX / "sensors" / "conn.json.log").read_text().splitlines()[0]
    lines = [good] + list(zeek_json_variants()) + [good]
    out = list(sensor.records("zeek:conn", lines))
    assert len(out) == len(lines) and out[0] is not None and out[-1] is not None


def test_zeek_tsv_sweep():
    good = "\t".join(["1797069901", "C1", "10.0.1.5", "51000", "203.0.113.80", "22", "tcp", "SF", "ShAD"])
    lines = ZEEK_TSV_HEAD + [good] + list(zeek_tsv_variants()) + [good]
    out = list(sensor.records("zeek:conn", lines))
    assert len(out) == len(lines) - 1 and out[0] is not None and out[-1] is not None


def test_summaries_count_the_bad_lines():
    p = default_policy()
    p["login_paths"] = ["/login"]
    recs = access.records("alb", [ALB] + list(alb_variants()))
    s = access.summarise_access(recs, p, ["/login"])
    assert s["totals"]["requests"] >= 1 and s["totals"]["invalid_lines"] >= 4
    s = sensor.summarise_sensor(sensor.records("suricata", [EVE] + list(eve_variants())), p)
    assert s["totals"]["invalid_lines"] >= 4


def test_unicode_digits_are_not_numbers():
    assert access._status("²²²") is None and access._status("4٤٤") is None
    assert sensor._int("²") is None and sensor._int("١٢") is None
    from reflex import flow
    assert flow._int("²") is None and flow._int("١") is None
