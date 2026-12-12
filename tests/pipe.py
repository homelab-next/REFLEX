"""A moto-backed pipeline for the tests of later steps: logs in, policy in, stages run by hand."""
import dataclasses
import gzip
import json

import boto3

from helpers import FIX
from reflex.aws_io import Aws

BASE = "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/00/"


def setup(env, monkeypatch, policy, logs=(), **cfg_changes):
    aws, cfg = env
    # moto stamps objects with the real clock; the test clock is the fixtures' own, so listing ignores `since`
    monkeypatch.setattr(Aws, "list_keys", lambda self, b, p, since=None, limit=500: [
        (o["Key"], o["Size"]) for o in boto3.client("s3").list_objects_v2(Bucket=b, Prefix=p).get("Contents", [])][-limit:])
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy), Overwrite=True)
    for i, name in enumerate(logs):
        boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=f"{BASE}{i}.log.gz", Body=gzip.compress((FIX / name).read_bytes()))
    return aws, dataclasses.replace(cfg, **cfg_changes)


def ledger(aws, cfg, state):
    return {r["pk"]: r for r in aws.query_state(cfg.ledger_table, state)}
