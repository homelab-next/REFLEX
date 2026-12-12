import os
from dataclasses import dataclass

from .names import Names


@dataclass(frozen=True)
class Config:
    names: Names
    log_bucket: str = ""
    work_bucket: str = ""
    snapshot_bucket: str = ""
    archive_bucket: str = ""
    ledger_table: str = ""
    first_seen_table: str = ""
    policy_param: str = ""
    shadow_group_arn: str = ""
    watch_set_arn: str = ""
    never_block_arn: str = ""
    enforce_group_arn: str = ""
    block_set_arn: str = ""
    halt_param: str = ""            # written by the kill switch only; a person resumes by changing it
    kill_function: str = ""         # name or ARN, invoked by the circuit breaker
    topic_arn: str = ""
    webhook_secret_arn: str = ""
    alert_topic_arn: str = ""       # email through SNS: plain-text alerts that passed the severity floor
    slack_secret_arn: str = ""
    teams_secret_arn: str = ""
    splunk_secret_arn: str = ""
    elastic_secret_arn: str = ""
    shadow_capacity: int = 100
    window_minutes: int = 15
    lookback_hours: int = 96
    max_log_objects: int = 200
    model_id: str = "none"          # an install parameter; "none" means no model call is possible
    escalation_model_id: str = "none"   # level 2 only: the one stronger model the propose role may call; "none" means no escalation


def from_env(env=None):
    e = os.environ if env is None else env
    names = Names(prefix=e.get("PREFIX", "example-fw"), region=e.get("AWS_REGION", "us-east-1"),
                  account=e.get("ACCOUNT_ID", "111122223333"), scope=e.get("WAF_SCOPE", "REGIONAL"))
    g = e.get
    return Config(
        names=names, log_bucket=g("LOG_BUCKET", ""), work_bucket=g("WORK_BUCKET", ""),
        snapshot_bucket=g("SNAPSHOT_BUCKET", ""), archive_bucket=g("ARCHIVE_BUCKET", ""),
        ledger_table=g("LEDGER_TABLE", ""), first_seen_table=g("FIRST_SEEN_TABLE", ""),
        policy_param=g("POLICY_PARAM", ""), shadow_group_arn=g("SHADOW_GROUP_ARN", ""),
        watch_set_arn=g("WATCH_SET_ARN", ""), never_block_arn=g("NEVER_BLOCK_ARN", ""),
        enforce_group_arn=g("ENFORCE_GROUP_ARN", ""), block_set_arn=g("BLOCK_SET_ARN", ""),
        halt_param=g("HALT_PARAM", ""), kill_function=g("KILL_FUNCTION", ""),
        topic_arn=g("TOPIC_ARN", ""), webhook_secret_arn=g("WEBHOOK_SECRET_ARN", ""),
        alert_topic_arn=g("ALERT_TOPIC_ARN", ""), slack_secret_arn=g("SLACK_SECRET_ARN", ""), teams_secret_arn=g("TEAMS_SECRET_ARN", ""),
        splunk_secret_arn=g("SPLUNK_SECRET_ARN", ""), elastic_secret_arn=g("ELASTIC_SECRET_ARN", ""),
        shadow_capacity=int(g("SHADOW_CAPACITY", "100")), window_minutes=int(g("WINDOW_MINUTES", "15")),
        lookback_hours=int(g("LOOKBACK_HOURS", "96")), max_log_objects=int(g("MAX_LOG_OBJECTS", "200")), model_id=g("MODEL_ID", "none"),
        escalation_model_id=g("ESCALATION_MODEL_ID", "none"))
