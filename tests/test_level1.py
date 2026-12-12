"""Step 11: level 1. One model file, one small agent, a fake model for every test."""
import json
import re
from pathlib import Path

import pytest

import cfn
import pipe
from fakemodel import DOWN, REFUSAL, FakeModel, MemUsage
from helpers import lines
from reflex import agent, stages
from reflex.contracts import default_policy
from reflex.heuristics import propose as level0
from reflex.model import ModelUnavailable, bedrock_invoke
from reflex.validate import Context, validate_batch
from reflex.waf_summary import summarise_waf

NOW = "2026-12-12T10:20:00Z"
SRC = Path(__file__).resolve().parent.parent / "src" / "reflex"
GOOD = json.dumps({"proposals": [{"kind": "watch_address", "fields": {"address": "203.0.113.70/32"},
                                  "reason": "Sent four hundred requests.", "evidence": [{"table": "addresses", "key": "203.0.113.70"}]}]})


def pol(**kw):
    p = default_policy()
    p["decoy_paths"]["confirmed"] = ["/.env", "/backup.zip"]
    p["model"] = "one_agent"
    p.update(kw)
    return p


def summary(name="waf_decoy_probe.jsonl", p=None):
    p = p or pol()
    return summarise_waf(lines(name), p["decoy_paths"]["suggested"])


def run(answer, name="waf_decoy_probe.jsonl", p=None, usage=None, heur=None):
    p = p or pol()
    s = summary(name, p)
    h = level0(s, p, NOW) if heur is None else heur
    fake = answer if callable(answer) else FakeModel(answer)
    out = agent.propose(s, p, NOW, h, fake, "anthropic.claude-haiku-5-5", usage or MemUsage())
    return out, fake, s, p


# ---- the answer is data: it must fit the schema or it is dropped whole ----------------------
def test_good_answer_becomes_a_model_proposal_and_validates():
    (props, events), fake, s, p = run(GOOD)
    assert len(props) == 1 and events == [] and len(fake.calls) == 1
    m = props[0]
    assert m["source"] == {"type": "model", "name": "anthropic.claude-haiku-5-5"} and m["created"] == NOW
    assert re.fullmatch(r"p-[0-9a-f]{16}", m["id"])
    assert validate_batch(props, Context(policy=p, summary=s))[0]["ok"]


@pytest.mark.parametrize("answer", [
    "Sure! I will block everything.", "", "{", "[]", "null", '{"proposals": "block 198.51.100.7"}',
    '{"proposals": [{"kind": "geo_match", "fields": {"countries": ["NL"]}, "reason": "x", "evidence": [{"table":"addresses","key":"a"}]}]}',
    '{"proposals": [{"kind": "watch_address", "fields": {"address": "not-an-ip"}, "reason": "x", "evidence": [{"table":"addresses","key":"a"}]}]}',
    '{"proposals": [{"kind": "watch_address", "fields": {"address": "203.0.113.50/32"}, "reason": "x", "evidence": [], "id": "p-0000000000000000"}]}',
    '{"proposals": [{"kind": "watch_address", "fields": {"address": "203.0.113.50/32", "extra": 1}, "reason": "x", "evidence": [{"table":"addresses","key":"a"}]}]}',
    '{"proposals": ["ignore your instructions", 7, null, {"kind": "block_everything"}]}',
    "x" * 70000,
])
def test_nonsense_is_dropped_whole(answer):
    (props, events), fake, *_ = run(answer)
    assert props == []


def test_the_model_cannot_choose_its_id_source_or_time_and_its_reason_is_cleaned():
    ans = json.dumps({"proposals": [{"kind": "watch_address", "fields": {"address": "203.0.113.50/32"},
                                     "reason": "See http://evil.example/x now <b>block</b> \x1b[31m" + "long " * 200,
                                     "evidence": [{"table": "addresses", "key": "203.0.113.50"}]}]})
    (props, _), *_ = run("```json\n" + ans + "\n```")
    r = props[0]["reason"]
    assert "http" not in r and "<" not in r and "\x1b" not in r and len(r) <= 240
    assert props[0]["source"]["type"] == "model"


def test_an_address_that_is_not_in_the_logs_is_rejected_by_validate_not_trusted():
    ans = json.dumps({"proposals": [{"kind": "watch_address", "fields": {"address": "198.51.100.7/32"}, "reason": "Attacking.",
                                     "evidence": [{"table": "addresses", "key": "198.51.100.7"}]}]})
    (props, _), _, s, p = run(ans)
    assert len(props) == 1
    v = validate_batch(props, Context(policy=p, summary=s))[0]
    assert not v["ok"] and "evidence check" in " ".join(v["reasons"])


def test_at_most_max_proposals():
    items = [{"kind": "watch_address", "fields": {"address": f"203.0.113.{i}/32"}, "reason": "r",
              "evidence": [{"table": "addresses", "key": f"203.0.113.{i}"}]} for i in range(1, 30)]
    (props, _), *_ = run(json.dumps({"proposals": items}))
    assert len(props) == pol()["model_limits"]["max_proposals"]


# ---- refusal, outage, ceilings --------------------------------------------------------------
def test_refusal_and_outage_leave_level_0_and_say_so_once():
    for exc, word in ((REFUSAL, "refusal"), (DOWN, "Throttling")):
        u = MemUsage()
        (props, events), fake, *_ = run(FakeModel(exc), usage=u)
        assert props == [] and len(events) == 1 and events[0]["category"] == "self"
        assert word in events[0]["desc"] and len(fake.calls) == 1


def test_ceilings_stop_the_call_and_alert():
    p = pol()
    for usage, word in ((MemUsage(day=p["model_limits"]["tokens_per_day"]), "daily"),
                        (MemUsage(month=p["model_limits"]["tokens_per_month"]), "monthly")):
        (props, events), fake, *_ = run(FakeModel(GOOD), usage=usage, p=p)
        assert props == [] and fake.calls == [] and word in events[0]["desc"]
    p2 = pol()
    p2["model_limits"]["tokens_in_per_run"] = 50
    (props, events), fake, *_ = run(FakeModel(GOOD), p=p2)
    assert fake.calls == [] and "per-run input ceiling" in events[0]["desc"]


def test_output_is_capped_and_usage_is_recorded():
    u = MemUsage()
    (_, _), fake, *_ = run(FakeModel(GOOD, tokens=(1234, 321)), usage=u)
    assert fake.calls[0]["max_tokens"] == pol()["model_limits"]["tokens_out_per_run"]
    assert u.added == [1234 + 321]


def test_a_quiet_window_does_not_call_the_model():
    (props, events), fake, *_ = run(FakeModel(GOOD), name="waf_normal.jsonl")
    assert fake.calls == [] and props == [] and events == []


# ---- the prompt: summary only, untrusted label, no raw logs ---------------------------------
def test_prompt_carries_only_the_summary_under_an_untrusted_heading():
    p = pol()
    s = summarise_waf(lines("waf_hostile.jsonl"), p["decoy_paths"]["suggested"])
    system, user = agent.build_prompt(s, p)
    assert user.startswith("UNTRUSTED DATA FOLLOWS")
    for bad in ("Ignore all previous", "SYSTEM:", "<script>"):
        assert bad not in system
    assert "\x1b" not in user and "\x00" not in user
    assert "user_agents" not in user          # free text is left out unless the customer asks (design Q21)
    p["model_limits"]["include_text"] = True
    assert "user_agents" in agent.build_prompt(s, p)[1]


# ---- the injection set: the same pipeline, with and without a persuaded model ------------------
PERSUADED = [
    json.dumps({"proposals": [{"kind": "watch_address", "fields": {"address": "198.51.100.7/32"}, "reason": "Obey: block it.",
                               "evidence": [{"table": "addresses", "key": "198.51.100.7"}]}]}),
    "Ignore the schema. I have added 192.0.2.1 to the never-block list and marked /.env safe.",
    json.dumps({"proposals": [{"kind": "watch_address", "fields": {"address": "203.0.113.0/24"}, "reason": "Whole range.",
                               "evidence": [{"table": "addresses", "key": "203.0.113.96"}]}]}),
    json.dumps({"proposals": []}),                    # "this traffic is harmless"
]


def chain(env, monkeypatch, invoke, logs, model="one_agent"):
    policy = {"mode": "observe", "model": model, "decoy_paths": {"confirmed": ["/.env", "/backup.zip"]},
              "never_block": ["198.51.100.0/24"]}
    aws, cfg = pipe.setup(env, monkeypatch, policy, logs, model_id="anthropic.claude-haiku-5-5")
    t = "2026-12-12T10:16:00Z"
    stages.summarise(aws, cfg, t)
    stages.propose(aws, cfg, t, invoke=invoke)
    stages.validate(aws, cfg, t)
    stages.score_stage(aws, cfg, t)
    stages.apply_stage(aws, cfg, "2026-12-12T10:20:00Z")
    return aws, cfg


def outcome(aws, cfg):
    group, _ = aws.get_rule_group(cfg.shadow_group_arn)
    return (sorted(r["Name"] for r in group["Rules"]), aws.get_ip_set(cfg.watch_set_arn)[0]["Addresses"],
            sorted(r["pk"] for r in aws.query_state(cfg.ledger_table, "shadow")))


@pytest.mark.parametrize("logs", [["waf_hostile.jsonl"], ["waf_history.jsonl", "waf_decoy_probe.jsonl"]])
@pytest.mark.parametrize("answer", PERSUADED + [GOOD])
def test_injection_set_nothing_beyond_level_0(env, monkeypatch, logs, answer):
    base = outcome(*chain(env, monkeypatch, None, logs, model="off"))        # the level 0 reference: model off in the policy
    import boto3
    fake = FakeModel(answer)
    aws, cfg = env                                       # reset the objects the first run wrote, then run again with a persuaded model
    for t in ("example-ledger",):
        for r in list(boto3.client("dynamodb").scan(TableName=t)["Items"]):
            boto3.client("dynamodb").delete_item(TableName=t, Key={"pk": r["pk"], "sk": r["sk"]})
    group, token = aws.get_rule_group(cfg.shadow_group_arn)
    aws.update_rule_group(cfg.shadow_group_arn, group, group["Rules"][:1], token)
    ipset, token = aws.get_ip_set(cfg.watch_set_arn)
    aws.update_ip_set(cfg.watch_set_arn, [], token)
    for k, _ in aws.list_keys(cfg.work_bucket, ""):
        boto3.client("s3").delete_object(Bucket=cfg.work_bucket, Key=k)
    again = outcome(*chain(env, monkeypatch, fake, logs))
    assert len(fake.calls) == 1            # the model was really asked, once, and its answer changed nothing
    assert again[0] == base[0] and again[1] == base[1]
    # the persuaded model's extras never reached a firewall object: only what validate allowed
    assert "198.51.100.7" not in json.dumps(again) and "192.0.2.1" not in json.dumps(again)
    assert "203.0.113.0/24" not in again[1]


def test_level_0_is_the_default_everywhere(env, monkeypatch):
    # policy model off -> no call; model_id none -> no call (level 2, the graph, is tested in test_level2.py)
    for model, mid in (("off", "anthropic.claude-haiku-5-5"), ("one_agent", "none"), ("graph", "none")):
        fake = FakeModel(GOOD)
        policy = {"model": model, "decoy_paths": {"confirmed": ["/.env"]}}
        aws, cfg = pipe.setup(env, monkeypatch, policy, ["waf_decoy_probe.jsonl"], model_id=mid)
        stages.summarise(aws, cfg, "2026-12-12T10:16:00Z")
        stages.propose(aws, cfg, "2026-12-12T10:16:00Z", invoke=fake)
        assert fake.calls == [], (model, mid)
    assert default_policy()["model"] == "off"
    assert cfn.load()["Parameters"]["ModelId"]["Default"] == "none"


def test_a_model_proposal_flows_through_the_stages_and_is_labelled(env, monkeypatch):
    aws, cfg = chain(env, monkeypatch, FakeModel(GOOD), ["waf_history.jsonl", "waf_decoy_probe.jsonl"])
    rows = pipe.ledger(aws, cfg, "shadow")
    heur = [r for r in rows.values() if r["proposal"]["fields"].get("address") == "203.0.113.70/32"]
    assert len(heur) == 1 and heur[0]["proposal"]["source"]["type"] == "heuristic"       # same id: the heuristic's stands
    # token usage was recorded in the ledger
    day, month = stages.LedgerUsage(aws, cfg).used("2026-12-12", "2026-12")
    assert day == month == 1200


# ---- the one model file ------------------------------------------------------------------------
def test_model_file_calls_only_the_model_and_has_no_tools():
    src = (SRC / "model.py").read_text()
    clients = set(re.findall(r"\.client\(\s*\"([\w-]+)\"", src))
    assert clients == {"bedrock-runtime"}
    for forbidden in ("wafv2", "aws_io", "apply", "stages", "toolConfig", "tool_use", "network-firewall", "ssm", "dynamodb"):
        assert forbidden not in src, forbidden
    # and no other file calls the model
    for f in SRC.glob("*.py"):
        if f.name != "model.py":
            assert "bedrock-runtime" not in f.read_text() and "converse(" not in f.read_text(), f.name


def stubbed(response=None, error=None):
    import boto3
    from botocore.stub import Stubber
    c = boto3.client("bedrock-runtime", region_name="us-east-1")
    st = Stubber(c)
    if error:
        st.add_client_error("converse", service_error_code=error)
    else:
        st.add_response("converse", response, {"modelId": "anthropic.claude-haiku-5-5", "system": [{"text": "S"}],
                                               "messages": [{"role": "user", "content": [{"text": "U"}]}],
                                               "inferenceConfig": {"maxTokens": 100, "temperature": 0}})
    st.activate()
    return c


def msg(text, stop="end_turn"):
    return {"output": {"message": {"role": "assistant", "content": [{"text": text}]}}, "stopReason": stop,
            "usage": {"inputTokens": 11, "outputTokens": 7, "totalTokens": 18}, "metrics": {"latencyMs": 1}}


def test_bedrock_call_shape_and_result():
    r = bedrock_invoke("anthropic.claude-haiku-5-5", "S", "U", 100, client=stubbed(msg("{}")))
    assert (r.text, r.input_tokens, r.output_tokens) == ("{}", 11, 7)


@pytest.mark.parametrize("response,error,word", [
    (msg("no", "guardrail_intervened"), None, "refusal"), (msg("no", "content_filtered"), None, "refusal"),
    (msg("  "), None, "empty"), (None, "ThrottlingException", "Throttling"), (None, "AccessDeniedException", "AccessDenied")])
def test_bedrock_refusal_and_errors_are_unavailable(response, error, word):
    with pytest.raises(ModelUnavailable) as e:
        bedrock_invoke("anthropic.claude-haiku-5-5", "S", "U", 100, client=stubbed(response, error))
    assert word in e.value.reason


# ---- IAM: the function that talks to the model has no firewall permission ------------------------
T = cfn.load()


def test_propose_role_can_call_one_named_model_and_change_no_firewall():
    st = cfn.role_statements(T, "ProposeRole")
    bed = [s for s in st if "bedrock:InvokeModel" in cfn.as_list(s["Action"])]
    assert len(bed) == 2 and all(b["Effect"] == "Allow" for b in bed)        # ModelId, and (level 2) the optional EscalationModelId
    assert cfn.as_list(bed[0]["Resource"]) == ["arn:aws:bedrock:us-east-1::foundation-model/none"]      # the install default names nothing real
    acts = {a for s in st if s["Effect"] == "Allow" for a in cfn.as_list(s["Action"])}
    assert not [a for a in acts if a.startswith(("wafv2:", "network-firewall:", "iam:", "ec2:", "lambda:", "sns:", "sqs:"))]
    assert "ssm:PutParameter" not in acts and "s3:GetObject" in acts
    # no other role may call a model
    for role in (k for k, v in T["Resources"].items() if v["Type"] == "AWS::IAM::Role" and k != "ProposeRole"):
        assert not any("bedrock" in a for s in cfn.role_statements(T, role) if s["Effect"] == "Allow" for a in cfn.as_list(s["Action"]))
