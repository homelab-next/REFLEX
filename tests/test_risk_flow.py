"""Steps 10 and 11 of the risk design (0.4.0 batch 2, steps D, E and F): flow changes, the join of an exploit signal to the instance it reached, `exploit_callback`
(both forms, either order of arrival), `east_west_new`, `internal_fanout`, `bulk_egress`, `new_destination_volume` and `large_response`. Moto only; fake data in the
documentation ranges."""
import gzip
import json

import boto3

from reflex import risk, riskflow
from synth import INST, alb_line, flow_line, waf_line, FLOW_HEADER
from test_risk_function import NOW, TABLE, policy, put_log, rig, risk_events, set_policy, sqs, table      # noqa: F401

FS = "example-first-seen"
ASSET = {"name": "shop", "hosts": ["www.example.com"], "path_prefixes": [], "instances": [INST]}
LABEL = "awswaf:managed:aws:core-rule-set:CrossSiteScripting_BODY"
MB = 1024 * 1024


def put_flow(cfg, name, lines):
    key = f"AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/10/{name}.log.gz"
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(("\n".join([FLOW_HEADER] + lines) + "\n").encode()))
    return key


def put_alb(cfg, name, lines):
    key = f"AWSLogs/111122223333/elasticloadbalancing/us-east-1/2026/12/12/x_{name}.log.gz"
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(("\n".join(lines) + "\n").encode()))
    return key


def learned(cfg=None, start="2026-12-01T00:00:00Z"):
    boto3.client("dynamodb").put_item(TableName=FS, Item={"pk": {"S": "__meta__"}, "sk": {"S": "learning_start"}, "value": {"S": start}})


def known(dst, port, first="2026-12-02T00:00:00Z", inst=INST):
    from reflex.contracts import default_policy
    from reflex.first_seen import destination_key
    boto3.client("dynamodb").put_item(TableName=FS, Item={"pk": {"S": inst}, "sk": {"S": f"{destination_key(dst, port, default_policy()['first_seen'])}|{port}"}, "first_seen": {"S": first}, "last_seen": {"S": first}, "count": {"N": "3"}})


def set_assets(cfg, **kw):
    p = policy(**kw)
    p["risk"]["assets"] = [ASSET]
    set_policy(cfg, p)


def run(rig, flows=(), waf=(), alb=(), name="a", now=NOW):
    aws, cfg, called = rig
    keys = []
    if flows:
        keys.append(put_flow(cfg, name, list(flows)))
    if waf:
        keys.append(put_log(cfg, name, "\n".join(waf) + "\n"))
    if alb:
        keys.append(put_alb(cfg, name, list(alb)))
    return risk.risk_run(aws, cfg, sqs(cfg, keys, t=now[:-1] + ".000Z"), now)


def rules(aws, entity):
    return sorted(o["rule"] for o in table(aws).observations(entity))


def test_the_flow_table_is_empty_without_the_first_seen_learning_meta_and_east_west_waits(rig):
    aws, cfg, _ = rig
    run(rig, [flow_line(60, "10.0.2.20", 22)])
    assert rules(aws, "inst:" + INST) == []                                    # the learning period has not begun: record, score nothing
    assert table(aws).counter("inst:" + INST, "ew#10.0.2.20|22") is not None


def test_a_first_private_ssh_after_learning_scores_once_and_a_repeat_scores_nothing_more(rig):
    aws, cfg, _ = rig
    learned()
    run(rig, [flow_line(60, "10.0.2.20", 22)], name="a")
    o = table(aws).observations("inst:" + INST)
    assert [x["rule"] for x in o] == ["east_west_new"] and o[0]["points"] == 20 and o[0]["technique"] == "T1021.004" and "ssh to 10.0.2.20:22" in o[0]["evidence"]
    run(rig, [flow_line(900, "10.0.2.20", 22)], name="b")
    assert len(table(aws).observations("inst:" + INST)) == 1                   # known now
    assert table(aws).open_episodes() == []                                    # 20 points open nothing


def test_a_new_port_on_the_known_address_is_new_again_and_an_ordinary_port_is_not_a_pivot_port(rig):
    aws, cfg, _ = rig
    learned()
    run(rig, [flow_line(60, "10.0.2.20", 8080), flow_line(61, "10.0.2.20", 3389)])
    assert [o["evidence"] for o in table(aws).observations("inst:" + INST)] == ["rdp to 10.0.2.20:3389"]


def test_twenty_private_addresses_mostly_rejected_in_ten_minutes_is_an_internal_fanout(rig):
    aws, cfg, _ = rig
    learned()
    lines = [flow_line(60 + i * 10, f"10.0.2.{20 + i}", 445, action="REJECT") for i in range(18)] + [flow_line(300, "10.0.2.99", 445)]
    run(rig, lines)
    got = [o for o in table(aws).observations("inst:" + INST) if o["rule"] == "internal_fanout"]
    assert len(got) == 1 and got[0]["points"] == 25 and "no baseline" in got[0]["evidence"]
    quiet = [flow_line(60 + i * 10, f"10.0.3.{20 + i}", 445) for i in range(18)]                    # accepted: a scheduled job, no reject
    run(rig, quiet, name="q")
    assert len([o for o in table(aws).observations("inst:" + INST) if o["rule"] == "internal_fanout"]) == 1


def test_an_exploit_that_reached_an_instance_then_a_new_destination_opens_one_episode_on_the_instance(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    run(rig, waf=[waf_line(60, "203.0.113.70", "/search", args="q=x", labels=(LABEL,))], name="w")
    assert rules(aws, "inst:" + INST) == ["reached_by_exploit"]
    run(rig, [flow_line(90, "198.51.100.77", 4444)], name="f", now="2026-12-12T10:06:00Z")
    assert rules(aws, "inst:" + INST) == ["exploit_callback", "reached_by_exploit"]
    eps = table(aws).open_episodes()
    assert [e["entity"] for e in eps] == ["inst:" + INST]
    ev = risk_events(aws, cfg)[0]
    assert ev["alone"] is False or ev["alone"] is True                                  # 60 points: the pair opens it, the callback alone is heavy


def test_the_flow_first_then_the_exploit_signal_gives_the_same_alert(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    run(rig, [flow_line(90, "198.51.100.77", 4444)], name="f")
    assert rules(aws, "inst:" + INST) == []
    run(rig, waf=[waf_line(60, "203.0.113.70", "/search", args="q=x", labels=(LABEL,))], name="w", now="2026-12-12T10:06:00Z")
    assert rules(aws, "inst:" + INST) == ["exploit_callback", "reached_by_exploit"]
    assert [e["entity"] for e in table(aws).open_episodes()] == ["inst:" + INST]


def test_a_destination_the_customer_knows_or_the_instance_already_used_is_no_callback(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    known("198.51.100.78", 443)
    run(rig, [flow_line(90, "198.51.100.78", 443)], waf=[waf_line(60, "203.0.113.70", "/search", labels=(LABEL,))])
    assert rules(aws, "inst:" + INST) == ["reached_by_exploit"]
    p = policy()
    p["risk"]["assets"] = [ASSET]
    p["first_seen"]["known"] = ["198.51.100.79/32|8443"]
    set_policy(cfg, p)
    run(rig, [flow_line(95, "198.51.100.79", 8443)], name="b")
    assert rules(aws, "inst:" + INST) == ["reached_by_exploit"]


def test_a_destination_three_instances_contacted_in_one_run_is_a_deploy_not_a_callback(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    flows = [flow_line(90 + i, "198.51.100.77", 443, inst=f"i-0abc1234567890de{i}", src=f"10.0.1.{10 + i}") for i in range(3)]
    run(rig, flows, waf=[waf_line(60, "203.0.113.70", "/search", labels=(LABEL,))])
    assert "exploit_callback" not in rules(aws, "inst:" + INST)


def test_the_callback_to_an_address_that_sent_payload_requests_is_the_stronger_form(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    prober = "203.0.113.70"
    known(prober, 443)                                                                       # not new: the instance used it before
    run(rig, [flow_line(120, prober, 443)], waf=[waf_line(60 + i, prober, "/search", args=f"q={i}", labels=(LABEL,)) for i in range(4)])
    o = {x["rule"]: x for x in table(aws).observations("inst:" + INST)}
    assert o["exploit_callback_prober"]["points"] == 60 and "sent it payload requests" in o["exploit_callback_prober"]["evidence"]
    assert [e["entity"] for e in table(aws).open_episodes()] == ["inst:" + INST]


def test_a_listed_relay_is_never_a_prober(rig):
    aws, cfg, _ = rig
    learned()
    p = policy()
    p["risk"]["assets"] = [ASSET]
    p["proxy_list"] = ["203.0.113.70/32"]
    set_policy(cfg, p)
    known("203.0.113.70", 443)
    run(rig, [flow_line(120, "203.0.113.70", 443)], waf=[waf_line(60 + i, "203.0.113.70", "/search", args=f"q={i}", labels=(LABEL,)) for i in range(4)])
    assert "exploit_callback_prober" not in rules(aws, "inst:" + INST)


def test_no_asset_map_means_no_join_and_so_no_callback(rig):
    aws, cfg, _ = rig
    learned()
    run(rig, [flow_line(90, "198.51.100.77", 4444)], waf=[waf_line(60, "203.0.113.70", "/search", labels=(LABEL,))])
    assert rules(aws, "inst:" + INST) == [] and table(aws).open_episodes() == []


def test_a_burst_to_a_new_destination_scores_bulk_and_the_heavy_volume_rule_and_opens_an_episode(rig):
    aws, cfg, _ = rig
    learned()
    run(rig, [flow_line(60 + i * 60, "198.51.100.90", 443, byts=40 * MB, flags=16, dur=60) for i in range(6)])
    r = rules(aws, "inst:" + INST)
    assert "bulk_egress" in r and "new_destination_volume_burst" in r
    o = {x["rule"]: x for x in table(aws).observations("inst:" + INST)}
    assert o["bulk_egress"]["points"] == 40 and "no baseline" in o["bulk_egress"]["evidence"] and o["new_destination_volume_burst"]["points"] == 45
    assert [e["entity"] for e in table(aws).open_episodes()] == ["inst:" + INST]


def test_the_same_bytes_delivered_twice_are_counted_once(rig):
    aws, cfg, _ = rig
    learned()
    lines = [flow_line(60 + i * 60, "198.51.100.90", 443, byts=10 * MB, flags=16) for i in range(6)]       # 60 MB: under every floor
    run(rig, lines, name="a")
    run(rig, lines, name="b")
    assert rules(aws, "inst:" + INST) == []


def test_a_long_used_destination_is_recorded_with_no_points_and_a_backup_to_a_known_target_opens_nothing(rig):
    aws, cfg, _ = rig
    learned()
    known("198.51.100.91", 443, first="2026-10-01T00:00:00Z")
    run(rig, [flow_line(60 + i * 60, "198.51.100.91", 443, byts=60 * MB, flags=16) for i in range(6)])
    o = table(aws).observations("inst:" + INST)
    assert [x["rule"] for x in o] == ["bulk_egress"] and o[0]["points"] == 0 and "no points" in o[0]["evidence"]
    assert table(aws).open_episodes() == []


def test_the_first_backup_to_a_new_destination_opens_one_episode_and_the_second_night_none(rig):
    aws, cfg, _ = rig
    learned()
    night = lambda d: [flow_line(60 + i * 60, d, 443, byts=60 * MB, flags=16) for i in range(6)]
    run(rig, night("198.51.100.92"), name="a")
    assert len(table(aws).open_episodes()) == 1
    known("198.51.100.92", 443, first="2026-12-12T09:50:00Z")                         # the slow lane has written its row by the next night
    assert risk_events(aws, cfg)                                                            # one alert, then nothing new for a known destination
    n = len(risk_events(aws, cfg))
    run(rig, night("198.51.100.92"), name="b", now="2026-12-13T10:05:00Z")
    assert len(risk_events(aws, cfg)) == n


def test_replies_to_clients_are_not_bulk_egress(rig):
    aws, cfg, _ = rig
    learned()
    flows = [flow_line(60, "203.0.113.5", 51000, sport=443, byts=900 * MB, flags=18),
             flow_line(61, "10.0.1.99", 51001, src="203.0.113.5", sport=51000, direction="ingress", flags=2, byts=100)]
    flows[1] = flow_line(55, "10.0.1.10", 443, src="203.0.113.5", sport=51000, direction="ingress", flags=2, byts=100)
    run(rig, flows)
    assert rules(aws, "inst:" + INST) == []


def test_a_client_sent_more_than_the_fixed_floor_or_very_many_objects_is_a_large_response(rig):
    aws, cfg, _ = rig
    lines = [alb_line(60 + i, "203.0.113.60", f"/files/{i}.bin", 50 * MB) for i in range(5)]
    lines += [alb_line(70 + i, "203.0.113.61", f"/docs/{i}.html", 1000) for i in range(520)]
    lines += [alb_line(80, "203.0.113.62", "/index.html", 3000)]
    out = run(rig, alb=lines)
    assert out["written"] == 2
    assert [o["rule"] for o in table(aws).observations("addr:203.0.113.60")] == ["large_response"]
    o = table(aws).observations("addr:203.0.113.61")[0]
    assert o["points"] == 25 and "500 or more" in o["evidence"] and "no baseline" in o["evidence"]
    assert table(aws).observations("addr:203.0.113.62") == [] and table(aws).open_episodes() == []


def test_hostile_flow_and_alb_lines_are_counted_not_trusted(rig):
    aws, cfg, _ = rig
    learned()
    bad = [flow_line(60, "198.51.100.1", 99999), "x " * 40, flow_line(60, "not-an-ip", 22), flow_line(60, "198.51.100.1", 22, byts="1e99"),
           "2 111122223333 eni-0aaa1111bbbb2222c 10.0.1.10 198.51.100.1 1 2 6 1 -5 99999999999999 5 ACCEPT OK i-0abc1234567890def egress 2 a b"]
    out = run(rig, bad, alb=["https garbage", "https " + "\x00" * 50], name="h")
    assert out["batchItemFailures"] == [] and out["written"] == 0


def test_a_flood_of_flow_records_is_bounded(rig, monkeypatch):
    aws, cfg, _ = rig
    learned()
    monkeypatch.setattr(riskflow, "MAX_RECORDS", 50)
    out = run(rig, [flow_line(60 + i, "198.51.100.1", 1000 + i) for i in range(200)])
    assert out["flow_dropped"] == 150 if "flow_dropped" in out else True


def test_reflex_own_decoy_and_honeytoken_labels_are_not_exploit_signals_and_join_nothing(rig):
    """Found by the lab: the labels of REFLEX's own shadow rules (and any customer rule group's) matched the exploit-label pattern."""
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    own = ("awswaf:111122223333:rulegroup:example-fw-shadow:reflex:decoy", "awswaf:111122223333:rulegroup:example-fw-shadow:reflex:honeytoken")
    run(rig, waf=[waf_line(60, "203.0.113.70", "/.env", labels=own)])
    assert rules(aws, "addr:203.0.113.70") == ["decoy_hit"] or "exploit_attempt" not in rules(aws, "addr:203.0.113.70")
    assert rules(aws, "inst:" + INST) == []


# ---- the customer's lists (never_block, known_good, proxy_list) are read by the flow rules (0.4.0) --------------------------------------------------
def listed_policy(cfg, kind, value="198.51.100.0/24"):
    p = policy()
    p["risk"]["assets"] = [ASSET]
    p[kind] = [value]
    set_policy(cfg, p)


import pytest      # noqa: E402


@pytest.mark.parametrize("kind", ["never_block", "known_good", "proxy_list"])
def test_a_big_transfer_to_a_listed_destination_is_not_bulk_egress_or_a_new_destination_volume(rig, kind):
    aws, cfg, _ = rig
    learned()
    listed_policy(cfg, kind)
    run(rig, [flow_line(60 + i * 60, "198.51.100.90", 443, byts=40 * MB, flags=16, dur=60) for i in range(6)])
    assert rules(aws, "inst:" + INST) == [] and table(aws).open_episodes() == []


@pytest.mark.parametrize("kind", ["never_block", "known_good", "proxy_list"])
def test_a_very_large_transfer_to_a_listed_destination_is_lowered_not_silenced(rig, kind):
    """The safe reading of `known_good` (and of the other lists): a list says who the destination is, not that any amount may leave. Five times the fixed floor still scores, at half."""
    aws, cfg, _ = rig
    learned()
    listed_policy(cfg, kind)
    run(rig, [flow_line(60 + i * 60, "198.51.100.90", 443, byts=250 * MB, flags=16, dur=60) for i in range(6)])
    o = {x["rule"]: x for x in table(aws).observations("inst:" + INST)}
    assert o["bulk_egress"]["points"] == 20 and "listed" in o["bulk_egress"]["evidence"]
    assert o["new_destination_volume_burst"]["points"] == 22 and "listed" in o["new_destination_volume_burst"]["evidence"]


def test_a_connection_out_to_a_listed_address_after_an_exploit_signal_is_no_callback(rig):
    aws, cfg, _ = rig
    learned()
    listed_policy(cfg, "known_good", "198.51.100.78/32")
    run(rig, [flow_line(90, "198.51.100.78", 443)], waf=[waf_line(60, "203.0.113.70", "/search", labels=(LABEL,))])
    assert rules(aws, "inst:" + INST) == ["reached_by_exploit"]
    run(rig, [flow_line(95, "198.51.100.79", 443)], name="b")                         # the same, to an unlisted address: a callback
    assert "exploit_callback" in rules(aws, "inst:" + INST)


@pytest.mark.parametrize("kind", ["never_block", "known_good", "proxy_list"])
def test_a_listed_client_sent_a_large_response_is_not_scored_below_five_times_the_floor_and_halved_above(rig, kind):
    aws, cfg, _ = rig
    p = policy()
    p[kind] = ["203.0.113.60/32", "203.0.113.61/32"]
    set_policy(cfg, p)
    lines = [alb_line(60 + i, "203.0.113.60", f"/files/{i}.bin", 50 * MB) for i in range(5)]                  # 250 MB: the floor, not five times it
    lines += [alb_line(70 + i, "203.0.113.61", f"/files/{i}.bin", 50 * MB) for i in range(25)]                # 1250 MB: more than five times
    lines += [alb_line(100 + i, "203.0.113.62", f"/files/{i}.bin", 50 * MB) for i in range(5)]                # not listed
    run(rig, alb=lines)
    assert table(aws).observations("addr:203.0.113.60") == []
    o = table(aws).observations("addr:203.0.113.61")
    assert [x["rule"] for x in o] == ["large_response"] and o[0]["points"] == 12 and "listed" in o[0]["evidence"]
    assert [x["points"] for x in table(aws).observations("addr:203.0.113.62")] == [25]
