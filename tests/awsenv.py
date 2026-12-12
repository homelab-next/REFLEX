"""Builds the product's AWS objects inside moto (an in-memory imitation of AWS)."""
import boto3

from reflex import rulebuilder as rb
from reflex.aws_io import Aws
from reflex.config import Config
from reflex.names import Names

NAMES = Names()
VIS = {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "x"}


def make_env(with_watch_rule=True):
    waf = boto3.client("wafv2")
    s3 = boto3.client("s3")
    ddb = boto3.client("dynamodb")
    for b in ("aws-waf-logs-example", "example-work", "example-snap", "example-archive"):
        s3.create_bucket(Bucket=b)
    watch = waf.create_ip_set(Name=NAMES.watch_set, Scope="REGIONAL", IPAddressVersion="IPV4", Addresses=[])["Summary"]
    never = waf.create_ip_set(Name=NAMES.never_block_set, Scope="REGIONAL", IPAddressVersion="IPV4", Addresses=[])["Summary"]
    rules = [rb.build_watch_rule(watch["ARN"], never["ARN"], 0)] if with_watch_rule else []
    g = waf.create_rule_group(Name=NAMES.shadow_group, Scope="REGIONAL", Capacity=100, Rules=rules,
                              VisibilityConfig=VIS)["Summary"]
    block = waf.create_ip_set(Name=NAMES.block_set, Scope="REGIONAL", IPAddressVersion="IPV4", Addresses=[])["Summary"]
    enforce = waf.create_rule_group(Name=NAMES.enforce_group, Scope="REGIONAL", Capacity=100, VisibilityConfig=VIS)["Summary"]
    for t in ("example-ledger", "example-first-seen", "example-approvals"):
        gsi = {"GlobalSecondaryIndexes": [{"IndexName": "state-index", "KeySchema": [
            {"AttributeName": "gsi_state", "KeyType": "HASH"}, {"AttributeName": "updated", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "ALL"}}]} if t == "example-ledger" else {}
        attrs = [{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}]
        if gsi:
            attrs += [{"AttributeName": "gsi_state", "AttributeType": "S"}, {"AttributeName": "updated", "AttributeType": "S"}]
        ddb.create_table(
            TableName=t, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=attrs,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}], **gsi)
    cfg = Config(names=NAMES, log_bucket="aws-waf-logs-example", work_bucket="example-work",
                 snapshot_bucket="example-snap", archive_bucket="example-archive",
                 ledger_table="example-ledger", first_seen_table="example-first-seen", approvals_table="example-approvals",
                 policy_param="/example-fw/policy", shadow_group_arn=g["ARN"], watch_set_arn=watch["ARN"],
                 never_block_arn=never["ARN"], topic_arn="", shadow_capacity=100,
                 enforce_group_arn=enforce["ARN"], block_set_arn=block["ARN"], halt_param=NAMES.halt_param)
    return Aws(region="us-east-1"), cfg


def make_risk_table(name="example-risk"):
    """The risk table of the template (risk-design 10.1): key pk/sk, a sparse index of open episodes, a ttl attribute."""
    boto3.client("dynamodb").create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a in ("pk", "sk", "gsi_open", "updated")],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        GlobalSecondaryIndexes=[{"IndexName": "open-index", "KeySchema": [{"AttributeName": "gsi_open", "KeyType": "HASH"}, {"AttributeName": "updated", "KeyType": "RANGE"}],
                                 "Projection": {"ProjectionType": "ALL"}}])
    return name
