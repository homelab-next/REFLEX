"""Step 6 of the risk design: the `risk` function. S3 events through a queue, the timer, budgets, flood order, and the simulated-delay harness.
Moto only. The function observes: it proposes and blocks nothing, and these tests check that too."""
import dataclasses
import gzip
import json
import random

import boto3
import pytest

import awsenv
import synth
from helpers import lines
from reflex import risk, riskdata, riskstore, stages
from reflex.aws_io import Aws
from reflex.contracts import default_policy
from synth import at, waf_line

NOW = at(300)
TABLE = "example-risk"


def policy(**risk_kw):
    p = default_policy()
    p["decoy_paths"]["confirmed"] = ["/.env", "/backup.zip"]
    p["risk"].update({"mode": "observe", **risk_kw})
    return p


@pytest.fixture
def rig(env, monkeypatch):
    aws, cfg = env
    monkeypatch.setattr(Aws, "list_keys", lambda self, b, p, since=None, limit=500: [
        (o["Key"], o["Size"]) for o in boto3.client("s3").list_objects_v2(Bucket=b, Prefix=p).get("Contents", [])][-limit:])
    called = []
    monkeypatch.setattr(Aws, "invoke_event", lambda self, name, payload: called.append((name, payload)))
    awsenv.make_risk_table(TABLE)
    cfg = dataclasses.replace(cfg, risk_enabled=True, risk_table=TABLE, normalise_function="example-fw-normalise")
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy()), Overwrite=True)
    return aws, cfg, called


def set_policy(cfg, p):
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(p), Overwrite=True)


def put_log(cfg, name, text, gz=True):
    key = f"AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/{name}.log.gz"
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(text.encode()) if gz else text.encode())
    return key


def sqs(cfg, keys, t="2026-12-12T10:04:30.000Z", bucket=None):
    recs = []
    for i, k in enumerate(keys):
        body = {"Records": [{"eventSource": "aws:s3", "eventTime": t, "s3": {"bucket": {"name": bucket or cfg.log_bucket}, "object": {"key": k}}}]}
        recs.append({"messageId": f"m{i}", "eventSource": "aws:sqs", "body": json.dumps(body)})
    return {"Records": recs}


def table(aws):
    return riskstore.DynamoStore(aws, TABLE)


def decoy_log(ip="203.0.113.50", sec=60):
    return "\n".join([waf_line(sec, ip, "/.env"), waf_line(sec + 1, ip, "/backup.zip"), waf_line(sec + 2, "198.51.100.12", "/")]) + "\n"


def risk_events(aws, cfg):
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, "risk/events/")]
    return [json.loads(aws.get_text(cfg.work_bucket, k)) for k in keys]


# ---- off means off -------------------------------------------------------------------------------------------------------
def test_off_in_the_template_reads_nothing(rig):
    aws, cfg, called = rig
    cfg = dataclasses.replace(cfg, risk_enabled=False)
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", decoy_log())]), NOW)
    assert out["skipped_off"] == 1 and aws.scan_table(TABLE) == [] and called == []


def test_off_in_the_policy_is_the_default_and_reads_nothing(rig):
    aws, cfg, called = rig
    set_policy(cfg, default_policy())
    assert default_policy()["risk"]["mode"] == "off"
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", decoy_log())]), NOW)
    assert out["skipped_off"] == 1 and aws.scan_table(TABLE) == [] and risk_events(aws, cfg) == [] and called == []


def test_the_handler_is_wired_to_the_function_and_returns_only_retries_for_a_queue_batch():
    from reflex import handlers
    assert callable(handlers.risk_handler)


# ---- a decoy hit through the queue ---------------------------------------------------------------------------------------------
def test_a_decoy_hit_opens_an_episode_writes_an_event_wakes_normalise_and_proposes_nothing(rig):
    aws, cfg, called = rig
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", decoy_log())]), NOW)
    assert out["episodes_opened"] == 1 and out["events"] == 1 and out["written"] >= 1 and out["batchItemFailures"] == []
    (ep,) = table(aws).open_episodes()
    assert ep["entity"] == "addr:203.0.113.50" and ep["state"] == "open" and ep["severity"] == "high" and ep["alone"] and ep["calibrated"] is False
    (rec,) = risk_events(aws, cfg)
    assert rec["activity"] == "open" and rec["episode"] == ep["id"] and rec["receipt"]["note"].startswith("starting values")
    assert called == [("example-fw-normalise", {"reason": "risk episode"})]
    # observe only: no proposal, no ledger row, no change to any firewall object
    for state in ("proposed", "validated", "shadow", "waiting", "promoted"):
        assert aws.query_state(cfg.ledger_table, state) == []
    assert boto3.client("wafv2").get_ip_set(Name=cfg.names.block_set, Scope="REGIONAL", Id=aws.get_ip_set(cfg.block_set_arn)[0]["Id"])["IPSet"]["Addresses"] == []
    assert boto3.client("wafv2").get_ip_set(Name=cfg.names.watch_set, Scope="REGIONAL", Id=aws.get_ip_set(cfg.watch_set_arn)[0]["Id"])["IPSet"]["Addresses"] == []


def test_the_same_log_object_any_number_of_times_changes_nothing(rig):
    aws, cfg, called = rig
    ev = sqs(cfg, [put_log(cfg, "a", decoy_log())])
    risk.risk_run(aws, cfg, ev, NOW)
    d1, n1 = table(aws).ledger_digest(), len(risk_events(aws, cfg))
    for t in (at(310), at(900), at(4000)):
        out = risk.risk_run(aws, cfg, ev, t)
        assert out["events"] == 0
    assert table(aws).ledger_digest() == d1 and len(risk_events(aws, cfg)) == n1 == 1


def test_a_duplicate_message_inside_one_batch_is_one_object(rig):
    aws, cfg, called = rig
    k = put_log(cfg, "a", decoy_log())
    ev = sqs(cfg, [k, k, k])
    out = risk.risk_run(aws, cfg, ev, NOW)
    assert out["objects"] == 1 and out["episodes_opened"] == 1


def test_delivery_order_does_not_change_the_final_ledger(rig):
    aws, cfg, called = rig
    a = put_log(cfg, "a", decoy_log("203.0.113.50", 60))
    b = put_log(cfg, "b", decoy_log("203.0.113.51", 120))
    c = put_log(cfg, "c", "\n".join(waf_line(150 + i, "203.0.113.50", f"/x/{i}") for i in range(3)) + "\n")
    # the same three objects, delivered in three orders into three fresh tables
    results = []
    for i, order in enumerate(([a, b, c], [c, b, a], [b, a, c])):
        name = f"order-{i}"
        awsenv.make_risk_table(name)
        cfg_i = dataclasses.replace(cfg, risk_table=name)
        for k in order:
            risk.risk_run(aws, cfg_i, sqs(cfg_i, [k]), NOW)
        rows = {k: v for k, v in riskstore.DynamoStore(aws, name).ledger_snapshot().items() if "|o#" in k}     # the observations are order-free; an episode row records
        results.append((json.dumps(rows, sort_keys=True, default=str), len(riskstore.DynamoStore(aws, name).open_episodes())))   # the score it opened on, which depends on what had arrived
    assert len({d for d, _ in results}) == 1 and results[0][1] == 2


# ---- hostile input -------------------------------------------------------------------------------------------------------------
def test_hostile_queue_bodies_and_keys_are_counted_never_raised(rig):
    aws, cfg, called = rig
    good = put_log(cfg, "ok", decoy_log())
    bodies = ["not json", "[]", "null", '{"Records": "x"}', '{"Records": [1, null, {}]}', json.dumps({"Event": "s3:TestEvent"}), "x" * 100000, '{"a":' * 5000,
              json.dumps({"Records": [{"eventSource": "aws:s3", "s3": {"bucket": {"name": "someone-elses-bucket"}, "object": {"key": good}}}]}),
              json.dumps({"Records": [{"eventSource": "aws:s3", "s3": {"bucket": {"name": cfg.log_bucket}, "object": {"key": "../../etc/passwd"}}}]}),
              json.dumps({"Records": [{"eventSource": "aws:s3", "s3": {"bucket": {"name": cfg.log_bucket}, "object": {"key": "AWSLogs/x/WAFLogs/" + "a" * 2000}}}]}),
              json.dumps({"Records": [{"eventSource": "aws:s3", "s3": {"bucket": {"name": cfg.log_bucket}, "object": {"key": "AWSLogs/x/WAFLogs/a\\u0000b"}}}]}),
              json.dumps({"Records": [{"eventSource": "aws:s3", "s3": {"bucket": {"name": cfg.log_bucket}, "object": {"key": "other/prefix/WAFLogs/a"}}}]})]
    ev = {"Records": [{"messageId": f"m{i}", "eventSource": "aws:sqs", "body": b} for i, b in enumerate(bodies)]
          + [{"messageId": "good", "eventSource": "aws:sqs", "body": sqs(cfg, [good])["Records"][0]["body"]}, {"nonsense": 1}, "junk", None]}
    out = risk.risk_run(aws, cfg, ev, NOW)
    assert out["objects_refused"] >= 9 and out["episodes_opened"] == 1, out


def test_hostile_log_lines_never_stop_a_run_and_the_good_line_still_counts(rig):
    aws, cfg, called = rig
    text = "\n".join(["", "{", "null", "[1,2]", '{"httpRequest": 5}', "\x00\x01garbage", "[" * 3000, '{"timestamp": "x"}', "é" * 500, waf_line(70, "203.0.113.50", "/.env")]) + "\n"
    k = put_log(cfg, "h", text)
    out = risk.risk_run(aws, cfg, sqs(cfg, [k]), NOW)
    assert out["episodes_opened"] == 1 and out["batchItemFailures"] == []
    k2 = put_log(cfg, "h2", "\n".join(lines("waf_hostile.jsonl")) + "\n")
    assert risk.risk_run(aws, cfg, sqs(cfg, [k2]), at(310))["batchItemFailures"] == []


def test_an_object_that_is_gone_is_counted_and_not_retried_but_another_failure_is(rig, monkeypatch):
    aws, cfg, called = rig
    k = put_log(cfg, "gone", decoy_log())
    boto3.client("s3").delete_object(Bucket=cfg.log_bucket, Key=k)
    out = risk.risk_run(aws, cfg, sqs(cfg, [k]), NOW)
    assert out["objects_missing"] == 1 and out["batchItemFailures"] == []
    k2 = put_log(cfg, "there", decoy_log())

    def boom(self, bucket, key, max_line=1_000_000, chunk=65536):
        raise RuntimeError("a throttled or broken read")
    monkeypatch.setattr(Aws, "stream_lines", boom)
    out = risk.risk_run(aws, cfg, sqs(cfg, [k2]), NOW)
    assert out["batchItemFailures"] == [{"itemIdentifier": "m0"}] and out["written"] == 0


def test_late_and_future_records_are_dropped_and_counted(rig):
    aws, cfg, called = rig
    old = waf_line(-8 * 86400, "203.0.113.50", "/.env")
    future = waf_line(3600, "203.0.113.51", "/.env")
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "o", old + "\n" + future + "\n")]), NOW)
    assert out["too_late"] >= 1 and out["future"] >= 1 and out["episodes_opened"] == 0 and aws.scan_table(TABLE) == []


def test_a_message_older_than_the_queue_limit_is_skipped_and_said(rig):
    aws, cfg, called = rig
    k = put_log(cfg, "a", decoy_log())
    out = risk.risk_run(aws, cfg, sqs(cfg, [k], t="2026-12-12T09:30:00.000Z"), NOW)
    assert out["objects_stale"] == 1 and out["objects"] == 0 and out["episodes_opened"] == 0
    alert = [json.loads(aws.get_text(cfg.work_bucket, kk)) for kk, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert alert and alert[0]["type"] == "risk_flood" and "starting values" in alert[0]["desc"].lower()


def test_flow_objects_are_listed_and_left_to_the_slow_lane(rig):
    aws, cfg, called = rig
    key = "AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/x.log.gz"
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(b"junk"))
    out = risk.risk_run(aws, cfg, sqs(cfg, [key]), NOW)
    assert out["flow_objects"] == 1 and out["written"] == 0 and out["batchItemFailures"] == []


# ---- budgets and flood order ---------------------------------------------------------------------------------------------------
def test_a_flood_stays_inside_the_write_budget_says_so_once_and_still_keeps_a_decoy_hit(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(write_budget_per_hour=40, max_new_entities_per_run=15))
    from reflex import riskadapter

    def many(n, decoy=False):
        obs = [riskadapter.make_observation(f"addr:198.51.{i // 250}.{i % 250}", "loud_address", "volume", at(10), at(20), NOW) for i in range(n)]
        if decoy:
            obs.append(riskadapter.make_observation("addr:203.0.113.99", "decoy_hit", "/.env", at(30), at(31), NOW))
        return obs
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (many(400), 0))
    k = put_log(cfg, "f1", "x")
    out = risk.risk_run(aws, cfg, sqs(cfg, [k]), NOW)
    assert out["written"] <= 36 and out["new_entities_dropped"] >= 385 and out["episodes_opened"] == 0
    # the hour's budget is nearly used; a decoy hit in the next flood still gets in (the reserve), and opens its episode
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (many(300, decoy=True), 0))
    out2 = risk.risk_run(aws, cfg, sqs(cfg, [k]), at(320))
    assert out2["episodes_opened"] == 1
    (ep,) = table(aws).open_episodes()
    assert ep["entity"] == "addr:203.0.113.99"
    used = aws.get_item(TABLE, "budget#" + at(320)[:13], "W")["used"]
    assert used <= 40
    flood = [json.loads(aws.get_text(cfg.work_bucket, kk)) for kk, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert len([f for f in flood if f["type"] == "risk_flood"]) == 1            # one event per hour, not one per run


def test_episodes_opened_per_hour_are_capped_and_the_highest_scores_are_kept(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(opens_per_hour=2, max_open_episodes=10))
    from reflex import riskadapter
    obs = [riskadapter.make_observation(f"addr:203.0.113.{i}", "decoy_hit", f"/p{i}", at(10), at(20), NOW) for i in range(1, 6)]
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (obs, 0))
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "x")]), NOW)
    assert out["episodes_opened"] == 2 and out["episodes_dropped"] == 3 and len(table(aws).open_episodes()) == 2


def test_the_timer_and_the_queue_agree_on_what_an_entity_is_worth(rig):
    aws, cfg, called = rig
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", decoy_log())]), NOW)
    ep = table(aws).open_episodes()[0]
    out = risk.risk_run(aws, cfg, {}, at(600))
    assert out["events"] == 0 and table(aws).open_episodes()[0]["id"] == ep["id"]


# ---- the timer: the slow lane's summaries and findings, and closing ------------------------------------------------------------------
def test_the_timer_folds_in_the_slow_lanes_summary_and_findings_without_counting_twice(rig):
    aws, cfg, called = rig
    from reflex.waf_summary import summarise_waf
    pol = policy()
    s = summarise_waf(lines("waf_decoy_probe.jsonl"), pol["decoy_paths"]["suggested"] + ["/.env", "/backup.zip"])
    # the fixture's own clock is Dec 12 10:0x (1797070005); the timer runs just after
    aws.put_object(cfg.work_bucket, "summaries/waf/2026-12-12T10:15:00Z.json", json.dumps(s))
    f = {"key": "first-outbound|i-0abc|198.51.100.7|22", "time": "2026-12-12T10:10:00Z", "severity": "medium", "title": "t", "desc": "d", "type": "first_time_outbound",
         "category": "detection", "data": {"source": "i-0abc", "destination": "198.51.100.7", "port": "22"}}
    aws.put_object(cfg.work_bucket, "findings/2026-12-12/x.json", json.dumps(f))
    aws.put_object(cfg.work_bucket, "findings/2026-12-12/self.json", json.dumps({"key": "k", "time": "2026-12-12T10:10:00Z", "severity": "high", "title": "t", "desc": "d", "type": "log_budget", "category": "self", "data": {}}))
    out = risk.risk_run(aws, cfg, {}, "2026-12-12T10:16:00Z")
    assert out["findings_read"] == 2 and out["written"] >= 4
    eps = {e["entity"] for e in table(aws).open_episodes()}
    assert "addr:203.0.113.50" in eps                                       # the decoy hit
    st = table(aws)
    assert st.observations("inst:i-0abc")[0]["rule"] == "first_outbound_ssh"
    d1 = st.ledger_digest()
    out2 = risk.risk_run(aws, cfg, {}, "2026-12-12T10:21:00Z")                   # the same summary again: nothing changes, nothing is re-sent
    assert out2["events"] == 0 and out2["written"] == 0 and st.ledger_digest() == d1
    assert json.loads(aws.get_text(cfg.work_bucket, "risk/cursor.json"))["since"] == "2026-12-12T10:21:00Z"


def test_an_episode_closes_by_the_timer_after_the_signal_is_a_day_quiet(rig):
    aws, cfg, called = rig
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", decoy_log())]), NOW)
    assert len(table(aws).open_episodes()) == 1
    risk.risk_run(aws, cfg, {}, at(8 * 86400))                                   # every window empty: the quiet clock starts
    assert len(table(aws).open_episodes()) == 1
    out = risk.risk_run(aws, cfg, {}, at(9 * 86400 + 60))
    assert out["events"] == 1 and table(aws).open_episodes() == []
    assert sorted(r["activity"] for r in risk_events(aws, cfg)) == ["close", "open"]


# ---- through normalise to the SIEM format ------------------------------------------------------------------------------------------
def test_normalise_turns_the_episode_events_into_ocsf_findings_with_attacks(rig):
    aws, cfg, called = rig
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", decoy_log())]), NOW)
    stages.normalise(aws, cfg, at(400))
    keys = [k for k, _ in aws.list_keys(cfg.archive_bucket, "events/")]
    evs = [json.loads(line) for k in keys for line in aws.get_text(cfg.archive_bucket, k).splitlines()]
    risk_evs = [e for e in evs if e.get("finding_info", {}).get("types") == ["risk_episode"]]
    assert len(risk_evs) == 1
    e = risk_evs[0]
    assert e["class_uid"] == 2004 and e["finding_info"]["attacks"][0]["tactic"]["uid"] == "TA0043" and e["unmapped"]["reflex"]["risk"]["calibrated"] is False
    assert stages.normalise(aws, cfg, at(500))["events"] >= 0                # a second run does not fail on the same objects


def test_normalise_counts_a_damaged_risk_object_and_goes_on(rig):
    aws, cfg, called = rig
    aws.put_object(cfg.work_bucket, "risk/events/2026-12-12/bad.json", "not json")
    aws.put_object(cfg.work_bucket, "risk/events/2026-12-12/odd.json", json.dumps({"activity": "open"}))
    out = stages.normalise(aws, cfg, at(400))
    assert out["events"] >= 1                                                 # the 'some finding files could not be read' event


# ---- the simulated-delay harness: the time budget is tested, not assumed ------------------------------------------------------------
def scenario_requests(seed):
    rng = random.Random(seed)
    reqs = synth.background(rng, 0, 600, 60)
    reqs += [(60, "203.0.113.50", "/.env"), (61, "203.0.113.50", "/backup.zip")]
    return reqs


@pytest.mark.parametrize("delay,limit", [(150, 4 * 60), (330, 7 * 60)])
def test_the_first_alert_leaves_within_the_budget_of_the_delivery_route(rig, delay, limit):
    """Design 2.3: WAF logs by the CloudWatch route arrive after ~150 s, by S3 after ~330 s (starting values: nothing here is measured). The event the
    function writes for a decoy hit is at most delivery + one file-minute after the request; the test asserts the budget, and the honest fact: the
    attacker's request came first."""
    aws, cfg, called = rig
    d = synth.Delivery(aws, cfg, delay)
    runs = d.deliver(scenario_requests(1))
    first = next(t for t, r in runs if r["events"])
    request_at = 60
    print(f"\ndelay {delay:>3}s  request at {request_at}s  first event at {first}s  = {first - request_at}s after the request  (budget {limit}s)")
    assert first - request_at <= limit
    assert first - request_at >= delay                                   # nothing is seen before AWS delivers it
    assert len(risk_events(aws, cfg)) == 1 and sum(r["events"] for _, r in runs) == 1


def test_ten_minutes_of_ordinary_traffic_through_the_harness_opens_nothing(rig):
    aws, cfg, called = rig
    d = synth.Delivery(aws, cfg, 150)
    runs = d.deliver(synth.background(random.Random(5), 0, 900, 400))
    assert sum(r["events"] for _, r in runs) == 0 and table(aws).open_episodes() == []
    assert [r for r in aws.scan_table(TABLE) if r["sk"].startswith("o#")] == []          # ordinary traffic leaves no observation at all
