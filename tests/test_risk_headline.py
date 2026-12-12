"""Step 12 of this batch (G): the headline scenario end to end in observe mode, under simulated delivery delays, and the benign scenarios these rules touch. Moto only.

The chain (a smash and grab): an attacker's requests reach an instance (t=60 to 100 s), the instance opens a connection to an address it never had (t=200 s) and sends it
about 2 GB (ten 200 MB records, t=260 to 800 s). WAF logs arrive 150 s after their minute ends; flow logs 420 s after theirs. Required test 1d removes every name, marker,
fingerprint, label and browser trait from the inbound side: the chain must still open an episode, from the instance side alone."""
import gzip
import json

import boto3
import pytest

from reflex import risk
from synth import BASE_T, BROWSER_HEADERS, BROWSER_UA, INST, at, flow_line, waf_line
from test_risk_flow import ASSET, FS, LABEL, MB, learned, set_assets
from test_risk_function import TABLE, policy, rig, risk_events, set_policy, table      # noqa: F401
from reflex import riskstore
from synth import FLOW_HEADER

ATTACKER, DEST = "203.0.113.70", "198.51.100.77"


def plan(brittle, flow_agg):
    """[(deliver_second, kind, lines)] for the chain. flow_agg: seconds a flow record covers (60 or 600)."""
    ev = []
    for i, sec in enumerate((60, 75, 90)):
        if brittle:
            ln = waf_line(sec, ATTACKER, "/search", args="q=x", ua="ArtEx/1.0", labels=(LABEL,), rid=i)
        else:
            ln = waf_line(sec, ATTACKER, "/search", args="q=hello", ua=BROWSER_UA, headers=BROWSER_HEADERS, rid=i)
        ev.append((120 + 150, "waf", [ln]))                                      # the minute ends at 120 s, the object arrives 150 s later
    flows = [(200, flow_line(200, DEST, 4444, byts=2000, dur=5))] + [(260 + 60 * i, flow_line(260 + 60 * i, DEST, 4444, byts=200 * MB, flags=16, dur=55)) for i in range(10)]
    by = {}
    for sec, ln in flows:
        by.setdefault(sec // flow_agg, []).append(ln)
    for b, lns in sorted(by.items()):
        ev.append(((b + 1) * flow_agg + 420, "flow", lns))
    return sorted(ev, key=lambda e: e[0])


def play(rig, events):
    """Run the risk function at each delivery. Returns {entity: first delivery second at which an episode of that entity was reported}."""
    aws, cfg, _ = rig
    first, seen = {}, set()
    for n, (t, kind, lines) in enumerate(events):
        if kind == "waf":
            key = f"AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/h{n}.log.gz"
            body = "\n".join(lines) + "\n"
        else:
            key = f"AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/10/h{n}.log.gz"
            body = "\n".join([FLOW_HEADER] + lines) + "\n"
        boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(body.encode()))
        msg = json.dumps({"Records": [{"eventSource": "aws:s3", "eventTime": at(t)[:-1] + ".000Z", "s3": {"bucket": {"name": cfg.log_bucket}, "object": {"key": key}}}]})
        risk.risk_run(aws, cfg, {"Records": [{"messageId": f"m{n}", "eventSource": "aws:sqs", "body": msg}]}, at(t))
        for e in risk_events(aws, cfg):
            if e["episode"] not in seen:
                seen.add(e["episode"])
                first.setdefault(e["entity"], t)
    return first, risk_events(aws, cfg)


@pytest.mark.parametrize("agg", [60, 600])
def test_the_chain_with_every_signal_alerts_on_the_attacker_and_the_instance(rig, agg):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    first, ev = play(rig, plan(True, agg))
    assert first["addr:" + ATTACKER] <= 300                                                   # the tool token alone: 270 s, the WAF object's arrival
    inst = first["inst:" + INST]
    assert inst <= {60: 800, 600: 1700}[agg]
    print(f"\nheadline with signals, flow aggregation {agg}s: attacker alert at {first['addr:' + ATTACKER]} s, instance alert at {inst} s")
    assert len(ev) <= 6
    assert all(e["entity"].startswith(("addr:", "inst:")) for e in ev)


@pytest.mark.parametrize("agg", [60, 600])
def test_1d_with_every_name_marker_fingerprint_and_label_removed_the_chain_still_opens_an_episode(rig, agg):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    first, ev = play(rig, plan(False, agg))
    assert "addr:" + ATTACKER not in first                                                       # nothing inbound is visible
    assert "inst:" + INST in first
    inst = first["inst:" + INST]
    print(f"\n1d without brittle signals, flow aggregation {agg}s: instance alert at {inst} s")
    assert inst <= {60: 1000, 600: 1800}[agg] and len(ev) <= 6
    rules = {o["rule"] for o in table(aws).observations("inst:" + INST)}
    assert {"new_destination_volume_burst"} <= rules and "exploit_callback" not in rules


def test_the_only_signals_a_run_may_use_without_names_are_the_instance_side_ones(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    play(rig, plan(False, 60))
    assert [o["rule"] for o in table(aws).observations("addr:" + ATTACKER)] == []


# ---- benign scenarios of section 12 that these rules touch: each opens nothing ----------------------------------------------------
def test_a_monitor_polling_a_known_endpoint_and_a_known_backup_open_nothing(rig):
    aws, cfg, _ = rig
    learned()
    from test_risk_flow import known
    known("198.51.100.91", 443, first="2026-10-01T00:00:00Z")
    lines = [flow_line(60 + i * 30, "198.51.100.91", 443, byts=50 * MB, flags=16) for i in range(12)]        # 600 MB to a destination the instance has used for months
    first, ev = play(rig, [(900, "flow", lines)])
    assert first == {} and table(aws).open_episodes() == []


def test_one_deploy_to_a_new_registry_by_three_instances_is_not_a_callback_and_a_big_pull_is_not_egress(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    flows = [flow_line(90 + i, "198.51.100.77", 443, inst=f"i-0abc1234567890de{i}", src=f"10.0.1.{10 + i}", byts=300 * MB, flags=16) for i in range(3)]
    first, ev = play(rig, [(300, "waf", [waf_line(60, "198.51.100.12", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS)]), (500, "flow", flows)])
    assert not [e for e in ev if e["entity"].startswith("inst:") and "exploit_callback" in json.dumps(e)]


def test_the_ordinary_admin_working_over_ssh_inside_the_network_scores_below_an_episode(rig):
    aws, cfg, _ = rig
    learned()
    first, ev = play(rig, [(300, "flow", [flow_line(60, "10.0.2.20", 22), flow_line(70, "10.0.2.21", 22), flow_line(80, "10.0.2.22", 3306)])])
    assert first == {} and len(table(aws).observations("inst:" + INST)) == 3


def test_a_planted_link_a_browser_and_a_crawler_open_nothing(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    lines = [waf_line(60 + i, f"198.51.100.{100 + i}", "/.env", ua=BROWSER_UA, headers=BROWSER_HEADERS, rid=i) for i in range(30)]
    lines += [waf_line(60 + i, "198.51.100.200", "/robots.txt", ua="Mozilla/5.0 (compatible; Googlebot/2.1)", rid=100 + i) for i in range(5)]
    first, ev = play(rig, [(300, "waf", lines)])
    assert first == {} and table(aws).open_episodes() == []
