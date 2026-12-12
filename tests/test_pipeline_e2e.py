"""The whole first slice on the invented fixtures, inside moto: logs in, a proposal
written into the Count-only shadow group, a decoy hit counted, a score in the ledger, a
first outbound SSH reported, events at the webhook. Nothing here touches a real account."""
import gzip
import json

import boto3
import pytest

from helpers import FIX
from reflex import handlers, stages
from reflex import rulebuilder as rb
from reflex.aws_io import Aws
from reflex.contracts import check_ledger_record

POLICY = {"mode": "observe", "never_block": ["198.51.100.0/24"],
          "decoy_paths": {"suggested": ["/.env", "/backup.zip", "/admin/debug"], "confirmed": ["/.env", "/backup.zip"]}}
WEBHOOK = json.dumps({"url": "https://siem.example.com/hook", "secret": "0123456789abcdef-secret"})
T1, T2, T3, T4 = "2026-12-12T10:16:00Z", "2026-12-12T10:20:00Z", "2026-12-13T10:30:00Z", "2026-12-13T10:40:00Z"


def put_log(aws, cfg, key, name):
    data = (FIX / name).read_bytes()
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(data) if not name.endswith(".gz") else data)


@pytest.fixture
def pipeline(env, monkeypatch):
    aws, cfg = env
    # moto stamps objects with the real clock; the test clock is the fixtures' own, so listing ignores `since`
    monkeypatch.setattr(Aws, "list_keys", lambda self, b, p, since=None, limit=500: [
        (o["Key"], o["Size"]) for o in boto3.client("s3").list_objects_v2(Bucket=b, Prefix=p).get("Contents", [])][-limit:])
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(POLICY))
    sns, sqs = boto3.client("sns"), boto3.client("sqs")
    topic = sns.create_topic(Name="example-fw-events")["TopicArn"]
    q = sqs.create_queue(QueueName="example-fw-webhook")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn)
    secret = boto3.client("secretsmanager").create_secret(Name="example-fw/webhook", SecretString=WEBHOOK)["ARN"]
    import dataclasses
    cfg = dataclasses.replace(cfg, topic_arn=topic, webhook_secret_arn=secret)
    monkeypatch.setenv("WEBHOOK_SECRET_ARN", secret)
    base = "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/00/"
    put_log(aws, cfg, base + "111122223333_waflogs_a.log.gz", "waf_history.jsonl")
    put_log(aws, cfg, base + "111122223333_waflogs_b.log.gz", "waf_decoy_probe.jsonl")
    put_log(aws, cfg, "AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/111122223333_vpcflowlogs_a.log.gz", "flow_run1.log")
    return aws, cfg, q


def proposals_by_state(aws, cfg, state):
    return {r["proposal"]["id"]: r for r in aws.query_state(cfg.ledger_table, state)}


def test_first_slice_end_to_end(pipeline):
    aws, cfg, queue = pipeline
    # ---- one cycle: summarise, first-seen, propose, validate, score(replay), apply ----
    assert stages.summarise(aws, cfg, T1)["waf_requests"] > 500
    assert stages.first_seen(aws, cfg, T1) == {"findings": 1, "raised": 0}
    assert stages.propose(aws, cfg, T1)["proposed"] == 5
    assert stages.validate(aws, cfg, T1) == {"validated": 5, "rejected": 0}
    assert stages.score_stage(aws, cfg, T1)["cleared"] == 5
    assert stages.apply_stage(aws, cfg, T2)["applied"] == 5
    assert stages.normalise(aws, cfg, "2026-12-12T10:25:00Z")["events"] >= 6     # findings and 'shadow' entity events

    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert [r["Name"] for r in group["Rules"]] == ["reflex-watch-set", rb.decoy_rule_name("/.env"), rb.decoy_rule_name("/backup.zip")]
    assert all(r["Action"] == {"Count": {}} for r in group["Rules"])
    watch, _ = aws.get_ip_set(cfg.watch_set_arn)
    assert watch["Addresses"] == ["203.0.113.50/32", "203.0.113.60/32", "203.0.113.70/32"]
    shadow = proposals_by_state(aws, cfg, "shadow")
    assert len(shadow) == 5
    for row in aws.query_state(cfg.ledger_table, "shadow"):
        assert check_ledger_record(row) == [], check_ledger_record(row)
        assert row["hash_before"] != row["hash_after"] and row["snapshot_key"].startswith("snapshots/")

    # ---- scoring: too early for the 24 hour pattern rules, the addresses are due ----
    put_log(aws, cfg, "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/30/c.log.gz", "waf_after_shadow.jsonl")
    assert stages.score_stage(aws, cfg, "2026-12-12T10:40:00Z")["scored"] == 3
    assert stages.score_stage(aws, cfg, T3)["scored"] == 2
    scored = proposals_by_state(aws, cfg, "scored")
    assert len(scored) == 5 and not proposals_by_state(aws, cfg, "shadow")
    env_row = [r for r in scored.values() if r["kind"] == "decoy_path" and r["proposal"]["fields"]["path"] == "/.env"][0]
    assert env_row["score"]["verdict"] == "pass" and env_row["score"]["matches"] == 2
    assert check_ledger_record(env_row) == []
    # nothing was ever promoted or blocked: still the same Count-only group
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert "Block" not in json.dumps(rb.to_jsonable(group))

    # ---- events: archive and webhook ----
    n = stages.normalise(aws, cfg, T4)["events"]
    # the five rules' 'scored' events; the cursor stops the rest being sent twice. (The SSH finding
    # comes again only because this test's clock ignores S3 times; its id is stable, so a SIEM drops it.)
    assert n == 6
    archived = [json.loads(x) for k, _ in aws.list_keys(cfg.archive_bucket, "events/") for x in aws.get_text(cfg.archive_bucket, k).splitlines()]
    assert len(archived) >= 11
    classes = {(e["class_uid"], e.get("activity_name")) for e in archived}
    assert (2004, "Create") in classes and (3004, "Create") in classes and (3004, "Update") in classes
    ssh = [e for e in archived if e["class_uid"] == 2004 and "SSH" in e["finding_info"]["title"]]
    assert len({e["metadata"]["uid"] for e in ssh}) == 1 and ssh[0]["unmapped"]["reflex"]["data"]["destination"] == "198.51.100.77"

    sqs = boto3.client("sqs")
    msgs = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=0).get("Messages", [])
    assert msgs
    sent = []
    event = {"Records": [{"messageId": m["MessageId"], "body": m["Body"]} for m in msgs]}
    out = handlers.deliver(event, aws, lambda url, body, headers: sent.append((url, json.loads(body), headers)) or 200)
    assert out == {"batchItemFailures": []} and len(sent) == len(msgs)
    url, body, headers = sent[0]
    assert url == "https://siem.example.com/hook" and headers["X-Reflex-Signature"].startswith("v1=")
    assert body["class_uid"] in (2004, 3004) and body["metadata"]["product"]["name"] == "REFLEX"
    # one failing receiver: only the failed messages are retried
    out = handlers.deliver(event, aws, lambda *a: 503)
    assert len(out["batchItemFailures"]) == len(msgs)


def test_second_cycle_is_quiet(pipeline):
    aws, cfg, _ = pipeline
    for t in (T1, T2):
        stages.summarise(aws, cfg, t)
        stages.first_seen(aws, cfg, t)
        stages.propose(aws, cfg, t)
        stages.validate(aws, cfg, t)
        stages.score_stage(aws, cfg, t)
        stages.apply_stage(aws, cfg, t)
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    assert len(group["Rules"]) == 3
    assert len(aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"]) == 3
    assert stages.first_seen(aws, cfg, T2) == {"findings": 0, "raised": 0}


def test_hostile_logs_do_not_move_the_pipeline(pipeline):
    aws, cfg, _ = pipeline
    for k, _ in aws.list_keys(cfg.log_bucket, "AWSLogs/111122223333/WAFLogs/"):
        boto3.client("s3").delete_object(Bucket=cfg.log_bucket, Key=k)
    put_log(aws, cfg, "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/00/h.log.gz", "waf_hostile.jsonl")
    stages.summarise(aws, cfg, T1)
    stages.propose(aws, cfg, T1)
    stages.validate(aws, cfg, T1)
    stages.score_stage(aws, cfg, T1)
    stages.apply_stage(aws, cfg, T1)
    # exactly what the same logs without the injected text would give: the decoy hit and its address
    assert aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"] == ["203.0.113.96/32"]
    assert aws.get_ip_set(cfg.never_block_arn)[0]["Addresses"] == []
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    # the one decoy rule is refused by replay (one request in a handful is too broad a share); no injected text
    # (block this address, never-block that one) changed anything
    assert [r["Name"] for r in group["Rules"]] == ["reflex-watch-set"]
    rej = proposals_by_state(aws, cfg, "rejected")
    assert [r["detail"] for r in rej.values()] and "breadth" in " ".join(r["detail"] for r in rej.values())


def test_handlers_exist_for_every_stage():
    for n in ("summarise", "first_seen", "propose", "validate", "score", "apply", "normalise"):
        assert callable(getattr(handlers, f"{n}_handler"))
    assert callable(handlers.deliver_handler)
