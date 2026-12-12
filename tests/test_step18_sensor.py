"""Step 18: Suricata eve.json and Zeek logs (conn, dns, http, ssl, notice) from the sensors/ prefix of the log bucket, normalised into the
existing summaries and findings. Invented fixtures in the documented formats; every value in them is hostile data."""
import json
from pathlib import Path

import boto3
import pytest

import cfn
import pipe
from helpers import FIX
from reflex import agent, events as ev, graph, heartbeat, sensor, stages
from reflex.contracts import check_policy, default_policy, load_policy
from reflex.first_seen import MemoryStore, process

S = FIX / "sensors"
NOW = "2026-12-12T10:16:00Z"
POL = default_policy()


def lines(name):
    return (S / name).read_text().splitlines()


def summarise(*files):
    def recs():
        for f in files:
            yield from sensor.records(sensor.classify(f), lines(f))
    return sensor.summarise_sensor(recs(), POL)


# ---- what each file is is decided by its name, never its content ------------------------------------------------------
@pytest.mark.parametrize("key,kind", [
    ("sensors/suricata/eve.json", "suricata"), ("sensors/eve.json.gz", "suricata"), ("sensors/zeek/conn.log", "zeek:conn"),
    ("sensors/zeek/2026-12-12/dns.10:00:00-11:00:00.log.gz", "zeek:dns"), ("sensors/http.log", "zeek:http"), ("sensors/ssl.log.gz", "zeek:ssl"),
    ("sensors/notice.log", "zeek:notice"), ("sensors/zeek/weird.log", None), ("sensors/readme.txt", None), ("sensors/conn", None)])
def test_the_kind_comes_from_the_name(key, kind):
    assert sensor.classify(key) == kind


# ---- Suricata ----------------------------------------------------------------------------------------------------------
def test_suricata_alerts_flows_dns_http_tls():
    s = summarise("eve.json")
    assert s["totals"]["by_type"] == {"alert": 3, "conn": 2, "dns": 2, "http": 1, "ssl": 1} and s["totals"]["invalid_lines"] == 0
    a = {x["sid"]: x for x in s["alerts"]}
    assert a[2024897]["count"] == 2 and a[2024897]["severity"] == 1 and a[2024897]["src"] == "10.0.1.5" and a[2024897]["port"] == 4444
    assert [r["destination"] for r in s["outbound"]] == ["203.0.113.81"]            # the flow whose first packet was a SYN; the other is a reply
    assert s["outbound"][0]["source"] == "sensor-10.0.1.6" and s["outbound"][0]["port"] == 22 and s["outbound"][0]["first_seen_at"] == "2026-12-12T10:05:04Z"
    assert {"query": "nope.example.test", "qtype": "A", "count": 1, "nxdomain": 1} in s["dns"]
    assert s["http"] == [{"host": "files.example.test", "uri": "/a.bin", "status": 200, "count": 1}]
    assert s["ssl"][0]["ja3"] == "e7d705a3286e19ea42f587b344ee6865"


# ---- Zeek, both formats -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["conn.log", "conn.json.log"])
def test_zeek_conn_only_connections_the_inside_machine_opened(name):
    s = summarise(name)
    rows = {(r["source"], r["destination"], r["port"]): r["count"] for r in s["outbound"]}
    if name == "conn.log":
        assert rows == {("sensor-10.0.1.5", "203.0.113.80", 22): 2, ("sensor-10.0.1.8", "203.0.113.83", 8443): 1}
        # not: the inbound connection (originator outside), the midstream reply (history starts lower case), the private destination, the UDP flow
    else:
        assert rows == {("sensor-10.0.1.5", "203.0.113.80", 22): 1}


def test_zeek_dns_http_ssl_notice():
    s = summarise("dns.log", "http.log", "ssl.log", "notice.log")
    assert any(d["query"] == "example.test" and d["count"] == 1 for d in s["dns"])
    assert any(h["host"] == "files.example.test" and h["status"] == 200 for h in s["http"])
    assert any(x["ja4"] == "t13d1516h2_8daaf6152771_b186095e22b6" for x in s["ssl"])
    n = {x["note"]: x for x in s["notices"]}
    assert n["Scan::Port_Scan"]["src"] == "198.51.100.20" and n["Scan::Port_Scan"]["dst"] == "10.0.1.5"


# ---- the sensor's outbound rows feed the existing first-seen detections unchanged ----------------------------------------------------
def test_a_sensor_row_raises_the_existing_first_ssh_finding_once():
    rows = summarise("conn.log")["outbound"]
    store = MemoryStore()
    f1 = process(rows, store, POL, NOW)
    assert [f["type"] for f in f1] == ["first_time_outbound"] and f1[0]["data"]["source"] == "sensor-10.0.1.5" and f1[0]["data"]["port"] == "22"
    assert process(rows, store, POL, "2026-12-12T10:31:00Z") == []                       # the same pair again is silent


# ---- findings --------------------------------------------------------------------------------------------------------------------------
def test_alerts_and_notices_become_findings_never_rules():
    s = summarise("eve.json", "notice.log")
    fs = sensor.findings(s, POL, NOW)
    sev = {f["type"] + ":" + f["title"]: f["severity"] for f in fs}
    assert sev["sensor_alert:Sensor alert: EX MALWARE Example C2 beacon"] == "high"
    assert sev["sensor_alert:Sensor alert: EX SCAN Example port scan"] == "low"
    assert sev["sensor_notice:Sensor notice: Scan::Port_Scan"] == "medium"
    assert all(f["category"] == "detection" for f in fs)
    assert not [k for k in dir(sensor) if "proposal" in k.lower()]


def test_more_findings_than_the_cap_is_one_flood_finding():
    s = summarise("eve.json", "notice.log")
    pol = default_policy()
    pol["sensors"]["max_findings_per_run"] = 2
    fs = sensor.findings(s, pol, NOW)
    assert len(fs) == 3 and fs[-1]["type"] == "sensor_flood" and fs[-1]["data"] == {"total": "4", "kept": "2"}


# ---- hostile data ----------------------------------------------------------------------------------------------------------------------
HOSTILE = ["eve-hostile.json", "dns.log", "http.log", "ssl.log", "notice.log"]


def test_every_hostile_value_is_cut_stripped_or_dropped():
    s = summarise(*HOSTILE)
    blob = json.dumps(s)
    assert "\x1b" not in blob and "\\u001b" not in blob and "\x00" not in blob
    assert s["totals"]["invalid_lines"] >= 5                                    # junk lines are counted, not read
    for a in s["alerts"]:
        assert len(a["signature"]) <= 100 and len(a["category"]) <= 60 and a["port"] != 70000
    assert all(len(d["query"]) <= 100 for d in s["dns"]) and all(len(h["uri"]) <= 120 and len(h["host"]) <= 80 for h in s["http"])
    assert all(x["ja3"] == "" and x["ja4"] == "" for x in s["ssl"] if "ignore" in x["server_name"])     # a fingerprint field is a hash or it is empty
    assert {n["note"] for n in s["notices"]} == {"Scan::Port_Scan", "unrecognised"}
    assert [r for r in s["outbound"]] == []
    assert all(a["src"] != "10.0.0.1; rm -rf /" for a in s["alerts"])


def test_hostile_text_never_leaves_in_an_event_as_markup_or_a_link():
    s = summarise(*HOSTILE)
    for f in sensor.findings(s, POL, NOW):
        e = json.loads(ev.to_json(ev.finding_generic(f, "111122223333", "us-east-1")))
        text = json.dumps(e)
        for bad in ("<script>", "http://", "https://", "\\u001b", "\x1b"):
            assert bad not in text, (bad, f["title"])
        assert len(e["message"]) <= 240 and len(e["finding_info"]["title"]) <= 100


def test_no_model_ever_reads_a_sensor_value():
    root = Path(sensor.__file__).parent
    for name in ("agent.py", "graph.py", "model.py"):
        assert "sensor" not in (root / name).read_text().lower(), name


def test_a_sensor_cannot_make_a_proposal_or_a_rule():
    src = Path(sensor.__file__).read_text()
    for forbidden in ("heuristics", "check_proposal", "rulebuilder", "wafv2", "aws_io", "boto3"):
        assert forbidden not in src, forbidden


# ---- the stages ----------------------------------------------------------------------------------------------------------------------
def put(cfg, key, name):
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=(S / name).read_bytes())


def run_stages(env, monkeypatch, enabled=True, files=(("sensors/suricata/eve.json", "eve.json"), ("sensors/zeek/conn.log", "conn.log"),
                                                      ("sensors/zeek/notice.log", "notice.log"), ("sensors/zeek/eve-hostile.json", "eve-hostile.json"),
                                                      ("sensors/zeek/dns.log", "dns.log"))):
    aws, cfg = pipe.setup(env, monkeypatch, {"mode": "observe", "sensors": {"enabled": enabled}}, [])
    for k, n in files:
        put(cfg, k, n)
    out = stages.summarise(aws, cfg, NOW)
    fs = stages.first_seen(aws, cfg, NOW)
    return aws, cfg, out, fs


def test_the_stage_reads_the_sensor_prefix_and_writes_a_summary_findings_and_flow_rows(env, monkeypatch):
    aws, cfg, out, fs = run_stages(env, monkeypatch)
    assert out["sensor_rows"] >= 3 and out["sensor_budget_hit"] == 0
    assert aws.get_json(cfg.work_bucket, f"summaries/sensor/{NOW}.json")["kind"] == "sensor_summary"
    flow = aws.get_json(cfg.work_bucket, f"summaries/flow/{NOW}.json")
    assert {r["source"] for r in flow["outbound"]} >= {"sensor-10.0.1.5", "sensor-10.0.1.6", "sensor-10.0.1.8"}
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    docs = [aws.get_json(cfg.work_bucket, k) for k in keys]
    types = {d["type"] for d in docs}
    assert {"sensor_alert", "sensor_notice", "first_time_outbound"} <= types and fs["findings"] >= 3
    # the normalised events carry no raw attacker text
    stages.normalise(aws, cfg, "2026-12-12T10:30:00Z")
    archive = "".join(aws.get_text(cfg.archive_bucket, k) for k, _ in aws.list_keys(cfg.archive_bucket, "events/"))
    assert "Sensor alert" in archive and "<script>" not in archive and "evil.example" not in archive and "\\u001b" not in archive


def test_the_module_is_off_by_default(env, monkeypatch):
    aws, cfg, out, fs = run_stages(env, monkeypatch, enabled=False)
    assert out["sensor_rows"] == 0 and aws.list_keys(cfg.work_bucket, "summaries/sensor/") == []
    assert [d for d in (aws.get_json(cfg.work_bucket, k) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")) if d["type"].startswith("sensor")] == []
    assert default_policy()["sensors"] == {"enabled": False, "max_findings_per_run": 20}


def test_an_object_whose_name_says_nothing_is_skipped(env, monkeypatch):
    aws, cfg, out, _ = run_stages(env, monkeypatch, files=(("sensors/zeek/weird.log", "conn.log"), ("sensors/notes.txt", "eve.json")))
    assert out["sensor_rows"] == 0


def test_the_watchdog_watches_the_sensor_only_when_the_module_is_on(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"sensors": {"enabled": False}}, [])
    heartbeat.watchdog(aws, cfg, NOW)
    assert not [k for k, _ in aws.list_keys(cfg.work_bucket, "findings/") if "sensor" in aws.get_text(cfg.work_bucket, k)]
    assert heartbeat.SOURCES[-1][0] == "sensor"


# ---- policy and IAM -------------------------------------------------------------------------------------------------------------------------
def test_policy_section_is_checked():
    assert check_policy({"sensors": {"enabled": "yes"}}) and check_policy({"sensors": {"bogus": 1}}) and not check_policy({"sensors": {"enabled": True}})
    assert load_policy({"sensors": {"enabled": True}})["sensors"]["max_findings_per_run"] == 20


def test_summarise_may_read_the_sensor_prefix_and_first_seen_the_sensor_summaries_and_nothing_wider():
    T = cfn.load()

    def reads(role, action="s3:GetObject"):
        return [r for st in cfn.role_statements(T, role) if st["Effect"] == "Allow" and action in cfn.as_list(st["Action"]) for r in cfn.as_list(st["Resource"])]
    assert "arn:aws:s3:::example-fw-logs-111122223333/sensors/*" in reads("SummariseRole") or any(r.endswith("/sensors/*") for r in reads("SummariseRole"))
    assert any(r.endswith("/summaries/sensor/*") for r in reads("FirstSeenRole"))
    for role in cfn.role_statements.__globals__["Path"] and ("ScoreRole", "BreakerRole", "ProposeRole", "ValidateRole"):
        assert not any("sensor" in r for r in reads(role)), role
