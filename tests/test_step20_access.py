"""Step 20: the join with ALB or CloudFront access logs: answer-code-driven probing and failed-login counting (credential stuffing).
Invented fixtures in the documented formats; every line is hostile data."""
import json

import boto3
import pytest

import cfn
import pipe
from helpers import FIX, lines
from reflex import access, agent, graph, heuristics, stages
from reflex.contracts import check_policy, default_policy, load_policy
from reflex.validate import Context, validate_batch
from reflex.waf_summary import summarise_waf

A = FIX / "access"
NOW = "2026-12-12T10:16:00Z"


def pol(**kw):
    p = default_policy()
    p["login_paths"] = ["/login"]
    p["access"]["enabled"] = True
    p.update(kw)
    return p


def alines(name):
    return (A / name).read_text().splitlines()


def asummary(*files, p=None):
    p = p or pol()

    def recs():
        for f in files:
            kind = "alb" if f.startswith("alb") else "cloudfront"
            yield from access.records(kind, alines(f))
    return access.summarise_access(recs(), p, p["login_paths"])


def joined(p=None, files=("alb.log",), waf="waf_decoy_probe.jsonl"):
    p = p or pol()
    s = summarise_waf(lines(waf), p["decoy_paths"]["suggested"], login_paths=p["login_paths"])
    s["access"] = asummary(*files, p=p)
    return s


# ---- parsing ----------------------------------------------------------------------------------------------------------
def test_alb_and_cloudfront_lines_parse():
    r = access.parse_alb(alines("alb.log")[0])
    assert r == {"ts": r["ts"], "ip": "203.0.113.140", "method": "GET", "path": "/api/v1/users/1", "query": "", "status": 404}
    cf = [x for x in access.records("cloudfront", alines("cloudfront.log")) if x]
    assert len(cf) == 10 and cf[0]["ip"] == "203.0.113.170" and cf[0]["status"] == 401 and cf[0]["path"] == "/login"
    assert cf[-1]["query"] == "page=3"


@pytest.mark.parametrize("key,kind", [("AWSLogs/111122223333/elasticloadbalancing/us-east-1/2026/12/12/x.log.gz", "alb"), ("cloudfront/E2ABC.2026-12-12-10.abc.gz", "cloudfront"),
                                      ("AWSLogs/111122223333/WAFLogs/x.gz", None), ("elasticloadbalancing/x.log", None), ("sensors/conn.log", None)])
def test_kind_from_the_name(key, kind):
    assert access.classify(key) == kind


def test_hostile_lines_are_dropped_or_cleaned():
    alb = [r for r in access.records("alb", alines("alb-hostile.log"))]
    good = [r for r in alb if r]
    assert [r["ip"] for r in good] == ["203.0.113.160", "203.0.113.160"] and all(len(r["path"]) <= 200 and "\x1b" not in json.dumps(r) for r in good)
    assert alb.count(None) == 6                          # a bad address, a status of 9999, a truncated line, an empty line, a huge line, a short request
    cf = [r for r in access.records("cloudfront", alines("cloudfront-hostile.log")) if r]
    assert [r["ip"] for r in cf] == ["203.0.113.171"] and len(cf[0]["query"]) <= 200
    assert list(access.records("cloudfront", ["no header", "1\t2"])) == [None, None]


# ---- the table -------------------------------------------------------------------------------------------------------------
def test_answer_driven_probing_is_the_edit_after_a_no_not_the_next_word():
    s = asummary("alb.log")
    rows = {a["ip"]: a for a in s["addresses"]}
    p, w = rows["203.0.113.140"], rows["203.0.113.141"]
    assert p["errors"] == 12 and p["followups"] == 11 and p["followup_share"] > 0.9
    assert w["errors"] == 10 and w["followups"] == 0                              # a word list moves to an unrelated word
    assert rows["198.51.100.10"]["errors"] == 0 and rows["198.51.100.10"]["followups"] == 0


def test_failed_logins_per_address_and_per_path():
    s = asummary("alb.log")
    rows = {a["ip"]: a for a in s["addresses"]}
    assert rows["203.0.113.142"]["failed_logins"] == 12 and rows["203.0.113.150"]["failed_logins"] == 5 and rows["198.51.100.10"]["failed_logins"] == 0
    (login,) = s["login"]
    assert login["path"] == "/login" and login["failed"] == 12 + 50 and login["addresses"] == 11 and login["max_per_address"] == 12
    assert login["quiet_addresses"] == 10 and login["quiet_failures"] == 50          # the one loud address is not part of the stuffing picture
    assert len(login["address_list"]) == 10
    cf = asummary("cloudfront.log")["login"][0]
    assert cf["failed"] == 6 and cf["addresses"] == 1


def test_a_summary_holds_numbers_and_the_customers_own_login_path_and_never_a_logged_string():
    s = asummary("alb-hostile.log", "cloudfront-hostile.log")
    assert "script" not in json.dumps(s) and "Ignore" not in json.dumps(s) and "evil" not in json.dumps(s)
    assert s["totals"]["invalid_lines"] >= 9


# ---- the heuristics --------------------------------------------------------------------------------------------------------------
def test_feedback_probing_and_failed_logins_propose_the_right_addresses_only():
    s = joined()
    props = heuristics.propose(s, pol(), NOW)
    by = {p["source"]["name"]: [q["fields"]["address"] for q in props if q["source"]["name"] == p["source"]["name"]] for p in props}
    assert by["feedback_probing"] == ["203.0.113.140/32"]
    assert by["failed_logins"] == ["203.0.113.142/32"]                       # the stuffing addresses fail five times each: below the per-address mark
    assert all(p["evidence"][0]["table"] in ("access", "addresses", "decoy_hits") for p in props)


def test_credential_stuffing_with_no_one_fingerprint_is_an_alert_not_a_rule():
    s = joined()
    assert [p for p in heuristics.propose(s, pol(), NOW) if p["source"]["name"] == "credential_stuffing"] == []
    (al,) = heuristics.access_alerts(s, pol(), NOW)
    assert al["type"] == "credential_stuffing" and "10 addresses failed to log in 50 times" in al["desc"]


def test_credential_stuffing_behind_one_fingerprint_is_a_fingerprint_rate_limit():
    s = joined()
    mine = s["access"]["login"][0]["address_list"]
    s["actors"] = [{"key": "t13d1517h2_5b57614c22b0_f2748d6cd58d", "key_type": "ja4", "addresses": 10, "user_agents": 1, "requests": 80, "path_order": ["/login"],
                    "mutation_score": 0, "median_gap_ms": 100, "gap_cv": 0.1, "distinct_requests": 1, "top_prefix": "/login", "address_list": mine, "path_overlap": 1.0}]
    props = [p for p in heuristics.propose(s, pol(), NOW) if p["source"]["name"] == "credential_stuffing"]
    assert len(props) == 1 and props[0]["kind"] == "rate_limit" and props[0]["fields"]["count_by"] == "ja4_path" and props[0]["fields"]["path_prefix"] == "/login"
    assert heuristics.access_alerts(s, pol(), NOW) == []
    v = validate_batch(props, Context(policy=pol(), summary=s))[0]
    assert v["ok"], v


def test_the_thresholds_matter():
    s = joined()
    p = pol()
    p["thresholds"]["stuffing_min_addresses"] = 50
    assert heuristics.access_alerts(s, p, NOW) == []
    p2 = pol()
    p2["thresholds"]["feedback_min_followups"] = 50
    assert not [q for q in heuristics.propose(s, p2, NOW) if q["source"]["name"] == "feedback_probing"]


def test_no_access_table_no_access_proposals():
    s = summarise_waf(lines("waf_decoy_probe.jsonl"), ["/.env"])
    assert not [q for q in heuristics.propose(s, pol(), NOW) if q["source"]["name"] in ("feedback_probing", "failed_logins", "credential_stuffing")]
    assert heuristics.access_alerts(s, pol(), NOW) == []


# ---- validate: the evidence must be in the table AND show what is claimed ----------------------------------------------------------
def test_the_evidence_check_for_access_rows():
    s = joined()
    p = pol()
    good = [q for q in heuristics.propose(s, p, NOW) if q["source"]["name"] == "feedback_probing"][0]
    assert validate_batch([good], Context(policy=p, summary=s))[0]["ok"]
    bad = dict(good, id="p-0123456789abcdef", fields={"address": "203.0.113.141/32"}, evidence=[{"table": "access", "key": "203.0.113.141"}])
    v = validate_batch([bad], Context(policy=p, summary=s))[0]
    assert not v["ok"] and any("evidence check" in r for r in v["reasons"])           # a word-list scanner is in the table but shows no answer-driven edits
    ghost = dict(good, id="p-0123456789abcde0", fields={"address": "198.51.100.7/32"}, evidence=[{"table": "access", "key": "198.51.100.7"}])
    assert not validate_batch([ghost], Context(policy=p, summary=s))[0]["ok"]


# ---- the models never see an access value --------------------------------------------------------------------------------------------
def test_no_model_prompt_carries_the_access_table():
    s = joined()
    p = pol()
    system, user = agent.build_prompt(s, p)
    assert "followups" not in user and "failed_logins" not in user and "203.0.113.142" not in user.split("addresses", 1)[0]
    import inspect
    assert "access" not in inspect.getsource(graph).split("def propose", 1)[1].lower().replace("accessed", "")


# ---- the stages -------------------------------------------------------------------------------------------------------------------------
def put(cfg, key, name):
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=(A / name).read_bytes())


ALB_KEY = "AWSLogs/111122223333/elasticloadbalancing/us-east-1/2026/12/12/x_app.example-alb_20261212T1005Z_10.0.2.10_1.log"


def stage_run(env, monkeypatch, enabled=True, extra=()):
    policy = {"mode": "observe", "login_paths": ["/login"], "access": {"enabled": enabled}}
    aws, cfg = pipe.setup(env, monkeypatch, policy, ["waf_decoy_probe.jsonl"])
    put(cfg, ALB_KEY, "alb.log")
    put(cfg, "cloudfront/E2ABC.2026-12-12-10.abc", "cloudfront.log")
    for k, n in extra:
        put(cfg, k, n)
    out = stages.summarise(aws, cfg, NOW)
    return aws, cfg, out


def test_the_stage_joins_both_logs_into_the_waf_summary(env, monkeypatch):
    aws, cfg, out = stage_run(env, monkeypatch)
    waf = aws.get_json(cfg.work_bucket, f"summaries/waf/{NOW}.json")
    assert out["access_requests"] == 105 + 10 and waf["access"]["totals"]["requests"] == 115 and out["access_budget_hit"] == 0
    assert {a["ip"] for a in waf["access"]["addresses"]} >= {"203.0.113.140", "203.0.113.170"}
    assert waf["access"]["login"][0]["failed"] == 62 + 6


def test_the_join_is_off_by_default(env, monkeypatch):
    aws, cfg, out = stage_run(env, monkeypatch, enabled=False)
    assert "access" not in aws.get_json(cfg.work_bucket, f"summaries/waf/{NOW}.json") and out["access_requests"] == 0
    assert default_policy()["access"]["enabled"] is False


def test_the_whole_chain_from_access_logs_to_a_shadow_watch_entry(env, monkeypatch):
    aws, cfg, _ = stage_run(env, monkeypatch)
    stages.propose(aws, cfg, NOW)
    got = {r["proposal"]["source"]["name"]: r["proposal"]["fields"]["address"] for r in aws.query_state(cfg.ledger_table, "proposed") if r["proposal"]["kind"] == "watch_address"}
    assert got["feedback_probing"] == "203.0.113.140/32" and got["failed_logins"] == "203.0.113.142/32"
    stages.validate(aws, cfg, NOW)
    states = {r["proposal"]["fields"]["address"]: "validated" for r in aws.query_state(cfg.ledger_table, "validated")}
    assert states.get("203.0.113.140/32") and states.get("203.0.113.142/32")
    alerts_ = [aws.get_json(cfg.work_bucket, k) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any(a["type"] == "credential_stuffing" for a in alerts_)


def test_hostile_access_lines_leave_nothing_behind_in_events(env, monkeypatch):
    aws, cfg, _ = stage_run(env, monkeypatch, extra=[("cloudfront/E2ABC.2026-12-12-10.hostile", "cloudfront-hostile.log"),
                                                    (ALB_KEY.replace("x_app", "y_app"), "alb-hostile.log")])
    stages.propose(aws, cfg, NOW)
    stages.validate(aws, cfg, NOW)
    stages.normalise(aws, cfg, "2026-12-12T10:30:00Z")
    archive = "".join(aws.get_text(cfg.archive_bucket, k) for k, _ in aws.list_keys(cfg.archive_bucket, "events/"))
    for bad in ("<script>", "evil.example", "Ignore previous", "198.51.100.7", "\\u001b"):
        assert bad not in archive, bad
    assert "feedback_probing" in archive


# ---- policy and IAM ---------------------------------------------------------------------------------------------------------------------------
def test_policy_access_section():
    assert check_policy({"access": {"enabled": "yes"}}) and check_policy({"access": {"failed_statuses": [42]}}) and check_policy({"access": {"nope": 1}})
    assert not check_policy({"access": {"enabled": True, "failed_statuses": [401, 403, 422]}})
    assert load_policy({"access": {"enabled": True}})["access"]["error_statuses"] == [403, 404, 500, 502, 503]


def test_the_summarise_role_may_read_the_access_prefixes_and_no_other_role_may():
    T = cfn.load()

    def reads(role):
        return [r for st in cfn.role_statements(T, role) if st["Effect"] == "Allow" and "s3:GetObject" in cfn.as_list(st["Action"]) for r in cfn.as_list(st["Resource"])]
    assert any(r.endswith("/cloudfront/*") for r in reads("SummariseRole"))
    for role in ("ScoreRole", "BreakerRole", "ProposeRole", "ValidateRole", "FirstSeenRole", "NormaliseRole"):
        assert not any("cloudfront" in r for r in reads(role)), role
