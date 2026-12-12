"""A moto-backed pipeline for the tests of later steps: logs in, policy in, stages run by hand."""
import dataclasses
import gzip
import json

import boto3

from helpers import FIX
from reflex.aws_io import Aws

BASE = "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/00/"


def sync_never_block(aws, cfg, policy):
    """What the install page tells the customer to do: the policy's never-block, proxy and known-good lists go into the WAF
    never-block IP set too (the agent may read that set and never write it)."""
    want = sorted({c for k in ("never_block", "proxy_list", "known_good") for c in policy.get(k, [])})
    _, token = aws.get_ip_set(cfg.never_block_arn)
    aws.update_ip_set(cfg.never_block_arn, want, token)


def setup(env, monkeypatch, policy, logs=(), sync_never=True, **cfg_changes):
    aws, cfg = env
    # moto stamps objects with the real clock; the test clock is the fixtures' own, so listing ignores `since`
    monkeypatch.setattr(Aws, "list_keys", lambda self, b, p, since=None, limit=500: [
        (o["Key"], o["Size"]) for o in boto3.client("s3").list_objects_v2(Bucket=b, Prefix=p).get("Contents", [])][-limit:])
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy), Overwrite=True)
    if sync_never:
        sync_never_block(aws, cfg, policy)
    for i, name in enumerate(logs):
        boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=f"{BASE}{i}.log.gz", Body=gzip.compress((FIX / name).read_bytes()))
    return aws, dataclasses.replace(cfg, **cfg_changes)


def ledger(aws, cfg, state):
    return {r["pk"]: r for r in aws.query_state(cfg.ledger_table, state)}


T1, T2, T3, T4 = "2026-12-12T10:16:00Z", "2026-12-12T10:20:00Z", "2026-12-13T10:30:00Z", "2026-12-13T10:40:00Z"


def drive(aws, cfg):
    """Logs in, through summarise, propose, validate, replay, shadow writes, and both scoring passes:
    the proposals end up 'scored' (and, in enforce mode, the apply stage at T3 may promote them)."""
    from reflex import stages
    stages.summarise(aws, cfg, T1)
    stages.propose(aws, cfg, T1)
    stages.validate(aws, cfg, T1)
    stages.score_stage(aws, cfg, T1)
    stages.apply_stage(aws, cfg, T2)
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=BASE.replace("10/00/", "10/30/") + "z.log.gz",
                                  Body=gzip.compress((FIX / "waf_after_shadow.jsonl").read_bytes()))
    stages.score_stage(aws, cfg, "2026-12-12T10:40:00Z")
    stages.score_stage(aws, cfg, T3)


def put_approved(aws, cfg, p, updated, actor="approver"):
    """An `approved` ledger row AND the approval record the approve function would have written with it (promotion trusts no row without the record)."""
    from reflex import approval
    aws.put_item(cfg.ledger_table, {"pk": p["id"], "sk": "STATE", "state": "approved", "kind": p["kind"], "proposal": p,
                                    "actor": {"type": "person", "name": actor}, "updated": updated})
    aws.put_item(cfg.approvals_table, approval.approval_record(p["id"], p, updated))
