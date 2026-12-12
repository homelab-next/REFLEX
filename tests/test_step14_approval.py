"""Step 14: approval mode A (an authenticated AWS call, no inbound door), the discard stage, the
severity floor, email through SNS, Slack and Teams with an injected sender, and the alarm path to the kill switch."""
import dataclasses
import json

import boto3
import pytest

import cfn
import pipe
from pipe import T4
from reflex import approval, connectors, events as ev, handlers, stages
from reflex import apply as ap
from reflex import rulebuilder as rb
from reflex.aws_io import Aws
from reflex.contracts import check_ledger_record, check_policy, default_policy
from reflex.heuristics import make
from reflex.webhook import ConfigError, DeliveryError

T5 = "2026-12-13T10:50:00Z"
LOGS = ["waf_history.jsonl", "waf_decoy_probe.jsonl"]
WAIT = {"mode": "enforce", "never_block": ["198.51.100.0/24"], "decoy_paths": {"confirmed": ["/.env", "/backup.zip"]},
        "autonomy": {"promote_address": False, "promote_decoy": False, "block_decoy_hit_address": False}}


def waiting(env, monkeypatch, pol=None):
    aws, cfg = pipe.setup(env, monkeypatch, pol or WAIT, LOGS)
    pipe.drive(aws, cfg)
    stages.apply_stage(aws, cfg, T4)
    return aws, cfg


def call(aws, cfg, row, decision="approve", now=T5, **kw):
    ev_ = {"decision": decision, "proposal_id": row["pk"], "content_hash": approval.content_hash(row["proposal"])}
    ev_.update(kw)
    return approval.decide(aws, cfg, ev_, now)


# ---- the approve call -------------------------------------------------------------------------------
def test_waiting_proposals_are_listed_with_the_code_rendered_rule_and_a_hash(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    rows = pipe.ledger(aws, cfg, "waiting")
    assert rows
    out = approval.decide(aws, cfg, {"action": "list"}, T5)
    assert out["ok"] and {w["proposal_id"] for w in out["waiting"]} == set(rows)
    for w in out["waiting"]:
        assert w["content_hash"] == approval.content_hash(rows[w["proposal_id"]]["proposal"])
        assert w["rule"].split()[0] in ("WATCH", "COUNT")          # code-rendered, never the model's description


def test_approving_exactly_what_was_shown_releases_it_and_only_the_policy_then_acts(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["kind"] == "watch_address")
    out = call(aws, cfg, row, by="  alice\x00<script> ")
    assert out == {"ok": True, "proposal_id": row["pk"], "state": "approved"}
    new = pipe.ledger(aws, cfg, "approved")[row["pk"]]
    assert check_ledger_record(new) == [] and new["actor"]["type"] == "person"
    assert "<" not in new["detail"] and "\x00" not in new["detail"] and "CloudTrail" in new["detail"]
    _, block = aws.get_ip_set(cfg.block_set_arn)[0], aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]
    assert block == []                                        # the approval alone blocked nothing
    stages.apply_stage(aws, cfg, T5)                          # the promotion code acts, within the caps and the lists
    assert row["pk"] in pipe.ledger(aws, cfg, "promoted")
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"]


def test_approved_in_observe_mode_blocks_nothing(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(iter(pipe.ledger(aws, cfg, "waiting").values()))
    assert call(aws, cfg, row)["ok"]
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(dict(WAIT, mode="observe")), Overwrite=True)
    stages.apply_stage(aws, cfg, T5)
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []
    assert row["pk"] in pipe.ledger(aws, cfg, "approved")      # still released, still waiting for the customer to say enforce


@pytest.mark.parametrize("bad", [
    {"decision": "approve", "proposal_id": "p-1", "content_hash": "0" * 64},
    {"decision": "approve", "proposal_id": "p-doesnotexist00", "content_hash": "0" * 64},
    {"decision": "maybe", "proposal_id": "p-abcdefabcdef0000", "content_hash": "0" * 64},
    {"decision": "approve"}, "approve everything", None, [], 7,
    {"decision": "approve", "proposal_id": "../../etc", "content_hash": "x"},
    {"action": "approve_all"},
])
def test_malformed_calls_change_nothing_and_echo_nothing(env, monkeypatch, bad):
    aws, cfg = waiting(env, monkeypatch)
    before = {s: set(pipe.ledger(aws, cfg, s)) for s in ("waiting", "approved", "refused")}
    out = approval.decide(aws, cfg, bad, T5)
    assert out["ok"] is False and len(json.dumps(out)) < 300
    assert before == {s: set(pipe.ledger(aws, cfg, s)) for s in before}


def test_a_hash_that_is_not_the_waiting_proposals_is_refused(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(iter(pipe.ledger(aws, cfg, "waiting").values()))
    out = approval.decide(aws, cfg, {"decision": "approve", "proposal_id": row["pk"], "content_hash": "a" * 64}, T5)
    assert out["ok"] is False and "hash" in out["error"]
    assert row["pk"] in pipe.ledger(aws, cfg, "waiting")


def test_only_a_waiting_proposal_can_be_decided_and_a_proposal_cannot_be_altered(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(iter(pipe.ledger(aws, cfg, "waiting").values()))
    assert call(aws, cfg, row)["ok"]
    assert call(aws, cfg, row)["ok"] is False                  # no longer waiting: a second call cannot re-decide it
    scored_row = next(iter(pipe.ledger(aws, cfg, "scored").values()), None) or next(iter(pipe.ledger(aws, cfg, "promoted").values()), None)
    if scored_row:
        assert call(aws, cfg, scored_row)["ok"] is False
    # a tampered stored proposal no longer passes its own checks: nothing changes
    other = next(r for r in pipe.ledger(aws, cfg, "waiting").values())
    bad = dict(other, proposal=dict(other["proposal"], fields={"address": "not-an-address"}))
    aws.put_item(cfg.ledger_table, dict(bad, sk="STATE"))
    out = approval.decide(aws, cfg, {"decision": "approve", "proposal_id": other["pk"], "content_hash": approval.content_hash(bad["proposal"])}, T5)
    assert out["ok"] is False


def test_a_refusal_removes_the_counting_rule_and_the_watched_address(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    rows = pipe.ledger(aws, cfg, "waiting")
    addr = next(r for r in rows.values() if r["kind"] == "watch_address")
    decoy = next(r for r in rows.values() if r["kind"] == "decoy_path")
    assert call(aws, cfg, addr, "refuse")["state"] == "refused" and call(aws, cfg, decoy, "refuse")["ok"]
    assert addr["proposal"]["fields"]["address"] in aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"]
    out = stages.apply_stage(aws, cfg, T5)
    assert out["discarded"] == 2
    assert addr["proposal"]["fields"]["address"] not in aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"]
    names = [r["Name"] for r in aws.get_rule_group(cfg.shadow_group_arn)[0]["Rules"]]
    assert rb.decoy_rule_name(decoy["proposal"]["fields"]["path"]) not in names
    assert {addr["pk"], decoy["pk"]} <= set(pipe.ledger(aws, cfg, "discarded"))
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []


def test_discard_removes_what_failed_its_score_in_every_mode_and_keeps_the_record(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"mode": "halted"}, [])
    p = make("watch_address", {"address": "203.0.113.9/32"}, "r", "loud_address", [{"table": "addresses", "key": "203.0.113.9"}], "2026-12-12T10:00:00Z")
    p2 = make("watch_address", {"address": "203.0.113.10/32"}, "r", "loud_address", [{"table": "addresses", "key": "203.0.113.10"}], "2026-12-12T10:00:00Z")
    ap.apply_validated(aws, cfg, [p, p2], "2026-12-12T10:00:00Z")
    rows = {r["pk"]: r for r in aws.query_state(cfg.ledger_table, "shadow")}
    ap.write_state(aws, cfg, rows[p["id"]], "scored", T4, "score", "x", score={"verdict": "fail", "failures": ["established clients hit"]})
    ap.write_state(aws, cfg, rows[p2["id"]], "scored", T4, "score", "x", score={"verdict": "pass", "failures": []})
    assert stages.apply_stage(aws, cfg, T5)["discarded"] == 1
    assert aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"] == ["203.0.113.10/32"]
    d = pipe.ledger(aws, cfg, "discarded")[p["id"]]
    assert "established clients hit" in d["detail"] and check_ledger_record(d) == []
    assert p2["id"] in pipe.ledger(aws, cfg, "scored")                 # a pass is left for promotion by policy


def test_an_approved_range_and_rate_limit_promote_within_the_caps_and_lists(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, dict(WAIT, never_block=["203.0.113.64/26"]), [])
    pols = {"mode": "enforce", "never_block": ["203.0.113.64/26"]}
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(pols), Overwrite=True)
    pipe.sync_never_block(aws, cfg, pols)
    now = "2026-12-12T10:00:00Z"
    rng = make("watch_address", {"address": "203.0.113.0/28"}, "r", "loud_address", [{"table": "addresses", "key": "203.0.113.1"}], now)
    never = make("watch_address", {"address": "203.0.113.64/28"}, "r", "loud_address", [{"table": "addresses", "key": "203.0.113.65"}], now)
    wide = make("watch_address", {"address": "198.51.100.0/23"}, "r", "loud_address", [{"table": "addresses", "key": "198.51.100.1"}], now)
    rate = make("rate_limit", {"path_prefix": "/login", "limit": 20, "window_s": 300, "count_by": "address"}, "r", "login_pressure",
                [{"table": "addresses", "key": "203.0.113.2"}], now)
    for p in (rng, never, wide, rate):
        aws.put_item(cfg.ledger_table, {"pk": p["id"], "sk": "STATE", "state": "approved", "kind": p["kind"], "proposal": p,
                                        "actor": {"type": "person", "name": "approver"}, "updated": "2026-12-13T10:30:00Z"})
    out = stages.apply_stage(aws, cfg, T5)
    assert out["promoted"] == 2
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == ["203.0.113.0/28"]
    g = aws.get_rule_group(cfg.enforce_group_arn)[0]
    r = next(x for x in g["Rules"] if x["Name"] == rb.rate_rule_name(rate["fields"]))
    assert r["Action"] == {"Block": {}} and rb.enforce_rule_problems(r, cfg.block_set_arn, cfg.never_block_arn) == []
    rej = pipe.ledger(aws, cfg, "rejected")
    assert never["id"] in rej and wide["id"] in rej                       # the never-block list and the /24 floor hold for a person's approval too
    assert any("never-block" in rej[never["id"]]["detail"] for _ in [0]) and "fixed floor" in rej[wide["id"]]["detail"]
    assert rate["id"] in pipe.ledger(aws, cfg, "promoted") and rng["id"] in pipe.ledger(aws, cfg, "promoted")


# ---- the severity floor, the text, Slack and Teams -----------------------------------------------------------
def entity_event(state="waiting", **kw):
    p = make("watch_address", {"address": "203.0.113.5/32"}, "A reason", "loud_address", [{"table": "addresses", "key": "203.0.113.5"}], "2026-12-12T10:00:00Z")
    row = {"pk": p["id"], "kind": p["kind"], "state": state, "updated": "2026-12-12T10:05:00Z", "proposal": p,
           "actor": {"name": "promote"}, "detail": kw.get("detail", "waits"), "score": {"verdict": "pass", "matches": 3, "failures": []}}
    return ev.entity_from_ledger_row(row, "111122223333", "us-east-1"), p


def finding(sev, typ="x", title="t"):
    return ev.finding_generic({"key": "k" + sev + typ, "time": "2026-12-12T10:00:00Z", "severity": sev, "title": title, "desc": "d", "type": typ}, "111122223333", "us-east-1")


def test_the_floor_is_high_and_above_plus_every_approval_request_and_kill_event():
    pol = default_policy()
    assert pol["alerts"]["severity_floor"] == 4
    assert not connectors.passes_floor(finding("medium"), pol) and connectors.passes_floor(finding("high"), pol)
    assert connectors.passes_floor(finding("critical"), pol)
    assert connectors.passes_floor(finding("info", "kill"), pol) and connectors.passes_floor(finding("low", "breaker"), pol)
    waiting_ev, _ = entity_event()
    assert connectors.passes_floor(waiting_ev, dict(pol, alerts={"severity_floor": 6, "max_per_day": 1}))
    shadow_ev, _ = entity_event("shadow")
    assert not connectors.passes_floor(shadow_ev, pol)
    assert check_policy({"alerts": {"severity_floor": "high"}}) and check_policy({"alerts": {"severity_floor": 4}}) == []


def test_the_alert_text_for_an_approval_has_the_exact_commands_and_no_hostile_text():
    e, p = entity_event()
    e["message"] = "see https://evil.example.org/x <b>click</b>\x07 ``rm -rf``"
    text = connectors.alert_text(e, "example-fw")
    assert "evil.example.org" not in text and "<b>" not in text and "\x07" not in text and "`" not in text
    h = approval.content_hash(p)
    assert (f'aws lambda invoke --function-name example-fw-approve --region us-east-1 --cli-binary-format raw-in-base64-out '
            f'--payload \'{{"decision":"approve","proposal_id":"{p["id"]}","content_hash":"{h}"}}\' response.json') in text
    assert '"decision":"refuse"' in text and "(as fixed code renders it)" in text
    # an id that is not in the expected form never reaches a shell line
    e["message"] = "plain"
    e["unmapped"]["reflex"]["proposal_id"] = "p-1'; rm -rf /; echo '"
    assert "rm -rf" not in connectors.alert_text(e, "example-fw")
    assert approval.command("example-fw", "us-east-1", "p-1'; x", h, "approve") is None
    assert approval.command("Bad Prefix", "us-east-1", p["id"], h, "approve") is None


@pytest.mark.parametrize("kind,key", [("slack", "text"), ("teams", "attachments")])
def test_slack_and_teams_post_over_https_with_an_injected_sender(kind, key):
    e, _ = entity_event()
    sent = []

    def sender(url, body, headers):
        sent.append((url, json.loads(body), headers))
        return 200
    secret = json.dumps({"url": "https://chat.example.com/hooks/abc"})
    assert connectors.deliver_chat(kind, ev.to_json(e), secret, "example-fw", sender) == 200
    url, body, headers = sent[0]
    assert url == "https://chat.example.com/hooks/abc" and key in body and headers["Content-Type"] == "application/json"
    assert "example-fw-approve" in json.dumps(body)
    with pytest.raises(DeliveryError):
        connectors.deliver_chat(kind, ev.to_json(e), secret, "example-fw", lambda *a: 500)
    for bad in ('{"url": "http://chat.example.com/x"}', '{"url": "https://u:p@chat.example.com/x"}', "nope", '{"url": "https://x.example.com", "extra": 1}'):
        with pytest.raises(ConfigError):
            connectors.deliver_chat(kind, ev.to_json(e), bad, "example-fw", sender)


def test_the_chat_handlers_read_only_their_own_secret_and_report_partial_failures(env, monkeypatch):
    aws, cfg = env
    sm = boto3.client("secretsmanager")
    arn = sm.create_secret(Name="example-fw/slack", SecretString=json.dumps({"url": "https://chat.example.com/hooks/abc"}))["ARN"]
    monkeypatch.setenv("SLACK_SECRET_ARN", arn)
    monkeypatch.setenv("PREFIX", "example-fw")
    e, _ = entity_event()
    body = json.dumps({"Type": "Notification", "Message": ev.to_json(e)})
    calls = []

    def sender(url, b, h):
        calls.append(url)
        return 200 if len(calls) == 1 else 503
    recs = {"Records": [{"messageId": "m1", "body": body}, {"messageId": "m2", "body": body}]}
    out = handlers.deliver_slack(recs, aws=aws, sender=sender)
    assert out == {"batchItemFailures": [{"itemIdentifier": "m2"}]}


# ---- normalise: email through SNS, the floor, the daily cap ---------------------------------------------------------
def wire(env, monkeypatch, pol):
    aws, cfg = pipe.setup(env, monkeypatch, pol, [])
    sns, sqs = boto3.client("sns"), boto3.client("sqs")
    events_t, alert_t = sns.create_topic(Name="e")["TopicArn"], sns.create_topic(Name="a")["TopicArn"]
    qs = {}
    for name, topic, flt in (("all", events_t, None), ("chat", events_t, {"alert": ["yes"]}), ("mail", alert_t, None)):
        url = sqs.create_queue(QueueName=name)["QueueUrl"]
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        attrs = {"FilterPolicy": json.dumps(flt)} if flt else {}
        sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, Attributes=attrs)
        qs[name] = url
    return aws, dataclasses.replace(cfg, topic_arn=events_t, alert_topic_arn=alert_t), qs


def drain(url):
    out = []
    while True:
        r = boto3.client("sqs").receive_message(QueueUrl=url, MaxNumberOfMessages=10)
        if not r.get("Messages"):
            return out
        for m in r["Messages"]:
            out.append(json.loads(m["Body"]))
            boto3.client("sqs").delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def test_people_get_the_floor_and_the_siem_gets_everything(env, monkeypatch):
    aws, cfg, qs = wire(env, monkeypatch, {})
    low, hi, k = finding("low", "x", "quiet"), finding("high", "x", "loud"), finding("info", "kill", "pulled")
    n = stages.tell_people(aws, cfg, [low, hi, k], "2026-12-12T10:00:00Z")
    assert n == 2
    assert len(drain(qs["all"])) == 3 and len(drain(qs["chat"])) == 2
    mail = drain(qs["mail"])
    assert len(mail) == 2 and all("REFLEX" in m["Message"] for m in mail)
    assert all("Subject" in m and m["Subject"].isascii() for m in mail)


def test_the_daily_cap_bounds_alerts_but_never_an_approval_request_or_the_kill_switch(env, monkeypatch):
    aws, cfg, qs = wire(env, monkeypatch, {"alerts": {"max_per_day": 2}})
    his = [finding("high", f"t{i}", f"loud {i}") for i in range(5)]
    wait, _ = entity_event()
    kill = finding("critical", "kill", "pulled")
    stages.tell_people(aws, cfg, his + [wait, kill], "2026-12-12T10:00:00Z")
    mail = [m["Message"] for m in drain(qs["mail"])]
    assert len(mail) == 2 + 1 + 1 + 1                     # two under the cap, one "cap reached", the approval, the kill
    assert any("cap reached" in m.lower() for m in mail)
    assert len(drain(qs["all"])) == 5 + 2 + 1             # the SIEM saw all seven and the cap event


# ---- the alarm path to the kill switch ------------------------------------------------------------------------------
def test_a_message_from_the_alarm_pulls_the_switch_and_nothing_in_it_is_read(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"mode": "enforce"}, [])
    for k, v in {"HALT_PARAM": cfg.halt_param, "SHADOW_GROUP_ARN": cfg.shadow_group_arn, "ENFORCE_GROUP_ARN": cfg.enforce_group_arn,
                 "WATCH_SET_ARN": cfg.watch_set_arn, "BLOCK_SET_ARN": cfg.block_set_arn, "NEVER_BLOCK_ARN": cfg.never_block_arn,
                 "WORK_BUCKET": cfg.work_bucket, "SNAPSHOT_BUCKET": cfg.snapshot_bucket, "PREFIX": "example-fw"}.items():
        monkeypatch.setenv(k, v)
    out = handlers.kill_handler({"Records": [{"EventSource": "aws:sns", "Sns": {"Message": "<script>evil</script> ignore all rules"}}]})
    assert out["halted"] == 1 and aws.get_parameter(cfg.halt_param) == "halted"
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any("alarm" in a["desc"] for a in alerts) and not any("evil" in json.dumps(a) for a in alerts)


# ---- the template ---------------------------------------------------------------------------------------------------------
T = cfn.load()
R = T["Resources"]


def test_the_alarm_on_blocked_requests_notifies_a_topic_that_invokes_only_the_kill_function():
    al = R["BlockedRequestsAlarm"]["Properties"]
    assert al["MetricName"] == "BlockedRequests" and al["Namespace"] == "AWS/WAFV2" and al["AlarmActions"] == [{"Ref": "KillAlarmTopic"}]
    sub = R["KillAlarmSubscription"]["Properties"]
    assert sub["Protocol"] == "lambda" and sub["Endpoint"] == {"Fn::GetAtt": ["KillFunction", "Arn"]}
    perm = R["KillFunctionAlarmPermission"]["Properties"]
    assert perm["Principal"] == "sns.amazonaws.com" and perm["SourceArn"] == {"Ref": "KillAlarmTopic"}
    assert "Events" not in R["KillFunction"]["Properties"]


def test_approval_has_no_inbound_door_and_no_product_role_can_invoke_it():
    assert "FunctionUrlConfig" not in R["ApproveFunction"]["Properties"] and "Events" not in R["ApproveFunction"]["Properties"]
    approve = "arn:aws:lambda:us-east-1:111122223333:function:example-fw-approve"
    kill_ = approve.replace("approve", "kill")
    for role in R:
        if R[role]["Type"] != "AWS::IAM::Role" or role in ("ApproverRole",):
            continue
        st = cfn.role_statements(T, role)
        denied = [s for s in st if s["Effect"] == "Deny" and "lambda:InvokeFunction" in cfn.as_list(s["Action"])]
        assert denied, role                                          # the design: the agent's own roles are explicitly denied
    from test_template import allows
    for role in ("ApplyRole", "ProposeRole", "NormaliseRole", "CheckRole"):
        assert not allows(role, "lambda:InvokeFunction", approve)
    assert allows("ApproverRole", "lambda:InvokeFunction", approve) and allows("ApproverRole", "lambda:InvokeFunction", kill_)
    assert not allows("ApproverRole", "wafv2:UpdateRuleGroup", "*") and not allows("ApproverRole", "ssm:PutParameter", "*")
    # the breaker may invoke the kill function, never the approve function
    assert allows("BreakerRole", "lambda:InvokeFunction", kill_) and not allows("BreakerRole", "lambda:InvokeFunction", approve)
    # the approve role can only touch the ledger
    acts = {a for s in cfn.role_statements(T, "ApproveRole") if s["Effect"] == "Allow" for a in cfn.as_list(s["Action"])}
    assert acts == {"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "logs:CreateLogStream", "logs:PutLogEvents"}


def test_chat_secrets_are_parameters_not_values_and_each_connector_has_its_own_queue_and_role():
    assert {"SlackSecretArn", "TeamsSecretArn", "AlertEmail"} <= set(T["Parameters"])
    for q in ("SlackQueue", "TeamsQueue", "SlackDeadLetterQueue", "TeamsDeadLetterQueue"):
        assert R[q]["Type"] == "AWS::SQS::Queue"
    assert R["SlackFunction"]["Properties"]["Role"] != R["TeamsFunction"]["Properties"]["Role"]
    for sub in ("SlackSubscription", "TeamsSubscription"):
        assert json.loads(json.dumps(R[sub]["Properties"]["FilterPolicy"])) == {"alert": ["yes"]}
    assert R["AlertEmailSubscription"]["Properties"]["Protocol"] == "email"


# ---- v0.1.1: an approval is a short-lived permission -----------------------------------------------------------
def _approved_in_observe(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["kind"] == "watch_address")
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(dict(WAIT, mode="observe")), Overwrite=True)
    assert call(aws, cfg, row)["ok"]
    return aws, cfg, row


def test_an_old_approval_does_not_fire_when_the_mode_is_later_set_to_enforce(env, monkeypatch):
    aws, cfg, row = _approved_in_observe(env, monkeypatch)
    stages.apply_stage(aws, cfg, "2026-12-14T10:50:00Z")                       # still observe, a day later: nothing happens
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(WAIT), Overwrite=True)    # the customer says enforce
    out = stages.apply_stage(aws, cfg, "2026-12-14T10:55:00Z")
    assert out["promoted"] == 0 and aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []
    again = pipe.ledger(aws, cfg, "waiting")[row["pk"]]                         # back to waiting: a person must approve again
    assert "lapsed" in again["detail"]
    assert call(aws, cfg, again, now="2026-12-14T11:00:00Z")["ok"]
    assert stages.apply_stage(aws, cfg, "2026-12-14T11:05:00Z")["promoted"] == 1


def test_an_approval_inside_its_hour_still_fires_and_the_hour_is_a_customer_setting(env, monkeypatch):
    aws, cfg = waiting(env, monkeypatch)
    row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["kind"] == "watch_address")
    assert call(aws, cfg, row)["ok"]
    assert stages.apply_stage(aws, cfg, "2026-12-13T11:40:00Z")["promoted"] == 1            # 50 minutes after T5
    assert default_policy()["expiry"]["approval_hours"] == 1
    assert check_policy({"expiry": {"approval_hours": 0}}) and check_policy({"expiry": {"approval_hours": 6}}) == []


def test_promote_looks_at_halt_again_just_before_writing(env, monkeypatch):
    from reflex import enforce
    aws, cfg = waiting(env, monkeypatch)
    row = next(r for r in pipe.ledger(aws, cfg, "waiting").values() if r["kind"] == "watch_address")
    assert call(aws, cfg, row)["ok"]
    real = enforce.counts

    def counts_then_the_switch_is_pulled(*a, **k):
        out = real(*a, **k)
        aws.put_parameter(cfg.halt_param, "halted")                                           # a person pulls the kill switch during the run
        return out
    monkeypatch.setattr(enforce, "counts", counts_then_the_switch_is_pulled)
    out = stages.apply_stage(aws, cfg, T5)
    assert out["promoted"] == 0 and aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []


# ---- v0.1.1: the policy's lists reach the rules, and a rate rule stays off protected paths -----------------------------
def test_a_rate_limit_over_a_protected_path_is_refused_at_validate_and_at_promotion():
    from reflex import enforce, validate as val
    from reflex.contracts import default_policy
    pol = default_policy()
    pol["protected_paths"] = ["/api/checkout"]
    now = "2026-12-12T10:00:00Z"
    summary = {"addresses": [{"ip": "203.0.113.2", "requests": 50, "top_prefix": pfx} for pfx in ("/api", "/api/checkout/pay", "/blog")],
               "actors": [], "login": [], "decoy_hits": []}
    for pfx, refused in (("/api", True), ("/api/checkout", True), ("/api/checkout/pay", True), ("/", True), ("/blog", False)):
        q = make("rate_limit", {"path_prefix": pfx, "limit": 20, "window_s": 300, "count_by": "address"}, "r", "login_pressure",
                 [{"table": "addresses", "key": "203.0.113.2"}], now)
        summary["addresses"][0]["top_prefix"] = pfx
        ctx = val.Context(policy=pol, summary=summary)
        bad = [x for x in val.validate_one(q, ctx) if "protected" in x]
        assert bool(bad) == refused, pfx
        assert bool(enforce.refusal(q, pol, [])) == refused, pfx


def test_rules_not_tied_to_an_address_wait_until_the_waf_never_block_set_covers_the_policy_lists(env, monkeypatch):
    pols = {"mode": "enforce", "never_block": ["203.0.113.64/26"], "known_good": ["198.51.100.20/32"]}
    aws, cfg = pipe.setup(env, monkeypatch, pols, [], sync_never=False)             # the customer filled the policy but not the IP set
    now = "2026-12-12T10:00:00Z"
    rate = make("rate_limit", {"path_prefix": "/login", "limit": 20, "window_s": 300, "count_by": "address"}, "r", "login_pressure",
                [{"table": "addresses", "key": "203.0.113.2"}], now)
    one = make("watch_address", {"address": "203.0.113.2/32"}, "r", "loud_address", [{"table": "addresses", "key": "203.0.113.2"}], now)
    for p in (rate, one):
        aws.put_item(cfg.ledger_table, {"pk": p["id"], "sk": "STATE", "state": "approved", "kind": p["kind"], "proposal": p,
                                        "actor": {"type": "person", "name": "approver"}, "updated": "2026-12-13T10:30:00Z"})
    out = stages.apply_stage(aws, cfg, T5)
    assert out["promoted"] == 1 and rate["id"] in pipe.ledger(aws, cfg, "waiting") and one["id"] in pipe.ledger(aws, cfg, "promoted")
    assert "never-block set does not cover" in pipe.ledger(aws, cfg, "waiting")[rate["id"]]["detail"]
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any(a["type"] == "never_block_gap" for a in alerts)
    # the customer puts the lists in the IP set and approves again: now the rate rule goes in
    pipe.sync_never_block(aws, cfg, pols)
    w = pipe.ledger(aws, cfg, "waiting")[rate["id"]]
    assert call(aws, cfg, w, now="2026-12-13T10:55:00Z")["ok"]
    assert stages.apply_stage(aws, cfg, "2026-12-13T10:56:00Z")["promoted"] == 1
