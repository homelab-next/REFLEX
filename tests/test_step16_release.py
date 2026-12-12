"""Step 16: the heartbeat and the log watchdog, the alarms, the cost caps, the stranger's README, the
placeholder scan, and the release tool (a deterministic package and SHA256SUMS; nothing is published)."""
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone

import boto3
import pytest

import cfn
from reflex import connectors, events as ev, heartbeat
from reflex.contracts import check_policy, default_policy, load_policy

ROOT = cfn.ROOT
T = cfn.load()
R = T["Resources"]


def tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


# ---- the heartbeat and the watchdog -------------------------------------------------------------------------------------
def findings(aws, cfg):
    return [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]


def wall(minutes_ahead=0):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes_ahead)).strftime("%Y-%m-%dT%H:%M:%SZ")


def setup(env, policy=None):
    aws, cfg = env
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(policy or {}), Overwrite=True)
    return aws, cfg


def test_the_heartbeat_is_one_event_a_day_that_reaches_people_whatever_the_floor(env):
    aws, cfg = setup(env, {"mode": "observe"})
    assert heartbeat.run(aws, cfg, "2026-12-12T06:30:00Z", {"task": "heartbeat"}) == {"heartbeat": 1}
    assert heartbeat.run(aws, cfg, "2026-12-12T18:30:00Z", {"task": "heartbeat"}) == {"heartbeat": 0}      # the same day: not written again
    f = findings(aws, cfg)
    assert len(f) == 1 and f[0]["type"] == "heartbeat" and f[0]["severity"] == "info" and f[0]["data"]["mode"] == "observe"
    e = ev.finding_generic(f[0], "111122223333", "us-east-1")
    assert connectors.passes_floor(e, default_policy())
    assert heartbeat.run(aws, cfg, "2026-12-13T06:30:00Z", {"task": "heartbeat"}) == {"heartbeat": 1}      # the next day: one more


def test_a_source_that_delivered_and_stopped_is_one_alert_a_day_and_one_that_never_came_is_said_for_waf_only(env):
    aws, cfg = setup(env)
    aws.put_object(cfg.log_bucket, "AWSLogs/111122223333/WAFLogs/us-east-1/acl/2026/12/12/10/00/a.log.gz", b"x")
    assert heartbeat.watchdog(aws, cfg, wall()) == {"alerts": 0}                          # delivered just now: quiet
    out = heartbeat.watchdog(aws, cfg, wall(180))                                          # three hours on: stale
    assert out == {"alerts": 1}
    again = heartbeat.watchdog(aws, cfg, wall(185))
    assert again == {"alerts": 0}                                                           # the same day: one event, not one per run
    a = [x for x in findings(aws, cfg) if x["type"] == "no_logs"]
    assert len(a) == 1 and a[0]["severity"] == "high" and "WAF logs" in a[0]["title"] and a[0]["data"]["source"] == "waf"
    # flow logs never arrived: not an alert (not everyone uses them); WAF logs never arrived: said once
    aws2, cfg2 = setup(env, {"heartbeat": {"watch_waf_logs": False}})
    assert heartbeat.watchdog(aws2, cfg2, wall(500)) == {"alerts": 0}                      # the customer switched the WAF watch off


def test_a_waf_log_feed_that_never_arrived_is_said_once(env):
    aws, cfg = setup(env)
    boto3.client("s3").create_bucket(Bucket="aws-waf-logs-empty")
    assert heartbeat.watchdog(aws, cfg, wall()) == {"alerts": 1}
    a = findings(aws, cfg)[0]
    assert "ever arrived" in a["desc"] and heartbeat.watchdog(aws, cfg, wall(15)) == {"alerts": 0}


def test_the_heartbeat_settings_are_checked():
    assert check_policy({"heartbeat": {"stale_minutes": "an hour"}}) and check_policy({"heartbeat": {"stale_minutes": 90}}) == []
    assert check_policy({"heartbeat": {"watch_waf_logs": 1}}) and check_policy({"heartbeat": {"nope": True}})
    assert load_policy({})["heartbeat"]["stale_minutes"] == 60


# ---- the template: alarms, the function, the cost caps ------------------------------------------------------------------
def test_there_is_an_alarm_for_a_failed_run_a_dead_letter_queue_and_no_run_in_30_minutes():
    alarms = {k: v["Properties"] for k, v in R.items() if v["Type"] == "AWS::CloudWatch::Alarm"}
    fn_alarms = {k for k in alarms if k.endswith("ErrorsAlarm")}
    fns = {k for k, v in R.items() if v["Type"] == "AWS::Serverless::Function"}
    assert {k[:-len("ErrorsAlarm")] + "Function" for k in fn_alarms} == fns                 # every function has an error alarm
    for k in fn_alarms:
        a = alarms[k]
        assert a["MetricName"] == "Errors" and a["Namespace"] == "AWS/Lambda" and a["AlarmActions"] == [{"Ref": "AlertsTopic"}]
        assert R[k].get("Condition") == R[k[:-len("ErrorsAlarm")] + "Function"].get("Condition")
    dlq = {k for k in alarms if k.endswith("DeadLetterAlarm")}
    queues = {k for k, v in R.items() if v["Type"] == "AWS::SQS::Queue" and k.endswith("DeadLetterQueue")}
    assert {k[:-len("DeadLetterAlarm")] for k in dlq} == {k[:-len("DeadLetterQueue")] for k in queues}
    no_run = alarms["NoRunAlarm"]
    assert no_run["Period"] == 1800 and no_run["TreatMissingData"] == "breaching" and no_run["ComparisonOperator"] == "LessThanThreshold"
    assert alarms["BillingAlarm"]["Namespace"] == "AWS/Billing" and R["BillingAlarm"]["Condition"] == "HasBillingAlarm"
    assert not [a for a in alarms.values() if a["AlarmActions"] not in ([{"Ref": "AlertsTopic"}], [{"Ref": "KillAlarmTopic"}])]


def test_the_heartbeat_function_has_two_schedules_and_a_role_that_reads_names_only():
    ev_ = R["HeartbeatFunction"]["Properties"]["Events"]
    assert {json.loads(e["Properties"]["Input"])["task"] for e in ev_.values()} == {"heartbeat", "watchdog"}
    acts = {a for s in cfn.role_statements(T, "HeartbeatRole") if s["Effect"] == "Allow" for a in cfn.as_list(s["Action"])}
    assert acts == {"s3:ListBucket", "s3:PutObject", "s3:GetObject", "ssm:GetParameter", "logs:CreateLogStream", "logs:PutLogEvents"}
    gets = [s for s in cfn.role_statements(T, "HeartbeatRole") if "s3:GetObject" in cfn.as_list(s["Action"])]
    assert all("findings" in json.dumps(s["Resource"]) for s in gets)                  # it cannot read a log


def test_the_cost_caps_are_in_the_template_and_the_policy():
    g = T["Globals"]["Function"]
    assert g["ReservedConcurrentExecutions"] == 1 and g["Timeout"] <= 120 and g["MemorySize"] <= 512
    for k, v in R.items():
        if v["Type"] == "AWS::Serverless::Function":
            p = v["Properties"]
            assert p.get("Timeout", g["Timeout"]) <= (180 if k == "ProposeFunction" else 120) and p.get("MemorySize", g["MemorySize"]) <= (1024 if k == "ProposeFunction" else 512), k
            assert p.get("ReservedConcurrentExecutions", 1) <= 1, k
        if v["Type"] == "AWS::Logs::LogGroup":
            assert v["Properties"]["RetentionInDays"] <= 30, k
        if v["Type"] == "AWS::SQS::Queue" and "RedrivePolicy" in v["Properties"]:
            assert v["Properties"]["RedrivePolicy"]["maxReceiveCount"] <= 5, k
    for b in ("LogBucket", "WorkBucket", "ArchiveBucket"):
        assert R[b]["Properties"]["LifecycleConfiguration"]["Rules"][0]["ExpirationInDays"] == {"Ref": "RetentionDays"}
    pol = default_policy()
    ml = pol["model_limits"]
    assert 0 < ml["tokens_in_per_run"] <= 60000 and 0 < ml["tokens_per_day"] and 0 < ml["tokens_per_month"] and ml["max_proposals"] <= 10
    assert pol["alerts"]["max_per_day"] <= 200 and pol["caps"]["proposals_per_run"] <= 50
    assert T["Parameters"]["ModelId"]["Default"] == "none" and T["Parameters"]["MonthlyChargeAlarmUsd"]["Default"] == 0


# ---- the placeholder scan -------------------------------------------------------------------------------------------------
def test_no_invented_placeholder_is_left_in_a_shipped_file():
    scan = tool("placeholder_scan")
    assert scan.scan(ROOT) == []


@pytest.mark.parametrize("line", ["TODO: write this", "set FIXME later", "token: CHANGEME", "name: your-account-id", "Lorem ipsum dolor", "<your bucket here>",
                                  "value: {{ secret }}", "key: XXXXXXXX", "replace_me", "to be decided TBD"])
def test_the_scan_catches_what_it_is_for(tmp_path, line):
    scan = tool("placeholder_scan")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text(f"x = 1\n# {line}\n")
    assert [h[:2] for h in scan.scan(tmp_path)] == [("src/a.py", 2)]


def test_the_scan_holds_the_strangers_documents_to_a_stricter_rule(tmp_path):
    scan = tool("placeholder_scan")
    (tmp_path / "docs").mkdir()
    (tmp_path / "README.md").write_text("run it with <prefix> as the name\n")
    (tmp_path / "docs" / "contracts.md").write_text("the key is <destination>|<port>\n")           # contract notation is allowed there
    assert [h[:2] for h in scan.scan(tmp_path)] == [("README.md", 1)]


# ---- the stranger's README ------------------------------------------------------------------------------------------------------
def test_the_readme_can_be_followed_by_a_stranger():
    text = (ROOT / "README.md").read_text()
    for must in ("has never been deployed", "sha256sum -c SHA256SUMS", "sam build", "sam deploy", "CAPABILITY_NAMED_IAM", "billing alarm",
                 "never-block", "by hand", "Override rule group action to Count", "attaches only to CloudFront", "approve", "kill switch",
                 "/example-fw/halt", "Remove everything", "sam delete", "observe", "What is unproven", "Apache-2.0", "Best effort"):
        assert must.lower() in text.lower(), must
    assert not re.findall(r"<[A-Za-z][A-Za-z0-9 _-]*>", text)                       # every example uses a real value or a variable the text defines
    # every parameter the README names exists in the template, and every command it gives names a function the template creates
    for p in re.findall(r"\b(Prefix|Scope|CreateTestWebAcl|PolicyDocument|AlertEmail|SlackSecretArn|TeamsSecretArn|WebhookSecretArn|UseGuardDuty|TestVpcId|ModelId|"
                        r"AlarmWebAclName|EnforceRuleMetricName|BlockAlarmThreshold|MonthlyChargeAlarmUsd|RetentionDays)\b", text):
        assert p in T["Parameters"], p
    for fn in set(re.findall(r"--function-name (example-fw-[a-z-]+)", text)):
        assert fn.replace("example-fw", "${Prefix}") in {v["Properties"]["FunctionName"]["Fn::Sub"] for v in R.values() if v["Type"] == "AWS::Serverless::Function"}, fn


# ---- the release -----------------------------------------------------------------------------------------------------------------------
def make_repo(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "src", repo / "src", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "template.yaml", repo / "template.yaml")

    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a], cwd=repo, check=True, capture_output=True)
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "x")
    return repo, git


def test_the_release_is_deterministic_and_the_checksums_check(tmp_path):
    rel = tool("release")
    repo, git = make_repo(tmp_path)
    with pytest.raises(SystemExit) as no_tag:
        rel.build(repo, tmp_path / "o0")
    assert "tag" in str(no_tag.value)
    v = rel.version(repo)
    git("tag", f"v{v}")
    a, b = rel.build(repo, tmp_path / "o1"), rel.build(repo, tmp_path / "o2")
    sums = (a / "SHA256SUMS").read_text()
    assert sums == (b / "SHA256SUMS").read_text()                                          # twice, the same bytes
    names = [ln.split("  ")[1] for ln in sums.splitlines()]
    assert names == sorted(names) == [f"reflex-{v}-lambda.zip", f"reflex-{v}-source.tar.gz", f"reflex-{v}-template.yaml"]
    for ln in sums.splitlines():
        h, n = ln.split("  ")
        assert hashlib.sha256((a / n).read_bytes()).hexdigest() == h
    if shutil.which("sha256sum"):
        assert subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=a, capture_output=True).returncode == 0
    with zipfile.ZipFile(a / f"reflex-{v}-lambda.zip") as z:
        assert "reflex/handlers.py" in z.namelist() and all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in z.infolist())
        assert z.read("reflex/__init__.py").decode().count(f'VERSION = "{v}"') == 1
    assert (a / f"reflex-{v}-template.yaml").read_bytes() == (repo / "template.yaml").read_bytes()
    import tarfile
    with tarfile.open(a / f"reflex-{v}-source.tar.gz") as t:
        assert f"reflex-{v}/template.yaml" in t.getnames() and not any("/.git/" in n or n.endswith(".pyc") for n in t.getnames())


def test_the_release_tool_has_no_network_and_publishes_nothing():
    text = (ROOT / "tools" / "release.py").read_text()
    for bad in ("urllib", "requests", "socket", "http.client", "push", "boto3", "upload"):
        assert bad not in text.replace("publishes nothing", ""), bad
