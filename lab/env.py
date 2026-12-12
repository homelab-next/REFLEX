"""The moto-backed AWS account the lab runs REFLEX in, outside pytest: fake credentials, no config files, the same two moto fixes the test
suite makes (WAF capacity, rule-group replace). Nothing here can reach a real account: moto intercepts every boto3 call."""
import contextlib
import dataclasses
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def fake_credentials():
    for k, v in (("AWS_ACCESS_KEY_ID", "testing"), ("AWS_SECRET_ACCESS_KEY", "testing"), ("AWS_SESSION_TOKEN", "testing"),
                 ("AWS_DEFAULT_REGION", "us-east-1"), ("AWS_REGION", "us-east-1"), ("AWS_SHARED_CREDENTIALS_FILE", os.devnull),
                 ("AWS_CONFIG_FILE", os.devnull), ("AWS_EC2_METADATA_DISABLED", "true")):
        os.environ[k] = v
    os.environ.pop("AWS_PROFILE", None)


@contextlib.contextmanager
def lab_account(mtimes):
    """Yields (aws, cfg). `mtimes` maps S3 key -> simulated delivery time (epoch seconds): `list_keys(since=...)` uses it, because moto stamps
    objects with the wall clock and the lab's logs are delivered in simulated time."""
    fake_credentials()
    sys.path.insert(0, str(ROOT / "tests"))
    sys.path.insert(0, str(ROOT / "src"))
    from moto import mock_aws
    from moto.wafv2 import models as wafm

    import awsenv
    from reflex.aws_io import Aws

    def fake_capacity(self, scope, rules):
        return sum(4 if r["Name"] == "reflex-watch-set" else 5 for r in rules)
    real = wafm.WAFV2Backend.update_rule_group

    def update_rule_group(self, name, scope, id, description, rules, visibility_config, lock_token, custom_response_bodies):
        group = real(self, name, scope, id, description, rules, visibility_config, lock_token, custom_response_bodies)
        group.rules = [wafm.FakeRule(**{wafm.camelcase_to_underscores(k): v for k, v in r.items()}) for r in (rules or [])]
        group.custom_response_bodies = custom_response_bodies or {}
        return group

    def list_keys(self, bucket, prefix, since=None, limit=500):
        import boto3
        out = []
        for page in boto3.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
            for o in page.get("Contents", []):
                t = mtimes.get(o["Key"])
                if since is not None and t is not None and datetime.fromtimestamp(t, tz=timezone.utc) < since:
                    continue
                out.append((t if t is not None else 0, o["Key"], o["Size"]))
        out.sort()
        return [(k, s) for _, k, s in out][-limit:]
    saved = (Aws.check_capacity, Aws.list_keys, wafm.WAFV2Backend.update_rule_group)
    Aws.check_capacity, Aws.list_keys, wafm.WAFV2Backend.update_rule_group = fake_capacity, list_keys, update_rule_group
    try:
        with mock_aws():
            yield awsenv.make_env()
    finally:
        Aws.check_capacity, Aws.list_keys, wafm.WAFV2Backend.update_rule_group = saved


def put_policy(cfg, policy):
    import boto3
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy), Overwrite=True)


def sync_never_block(aws, cfg, policy):
    want = sorted({c for k in ("never_block", "proxy_list", "known_good") for c in policy.get(k, [])})
    _, token = aws.get_ip_set(cfg.never_block_arn)
    aws.update_ip_set(cfg.never_block_arn, want, token)


def with_topic(cfg):
    return dataclasses.replace(cfg)
