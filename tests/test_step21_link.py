"""Step 21: approval mode B, the opt-in signed approve link. Reviewed on its own because it is an inbound door: off by default,
single use, bound to the proposal's hash, short expiry, a key the customer rotates, constant-time compare, rate limited, every use
and every refused use an outbound event, refused while halted, and able to approve only what mode A could."""
import base64
import dataclasses
import inspect
import json
import re
from urllib.parse import urlencode

import boto3
import pytest

import cfn
import pipe
from reflex import approval, connectors, events as ev, handlers, links, stages
from reflex.aws_io import Aws
from reflex.contracts import check_policy, check_ledger_record, default_policy
from reflex.heuristics import make

T0 = "2026-12-12T10:00:00Z"
KEY = "WNrDvz7NPfp2kP5zd1qBEZsezHkZk7znEkgIKihxHuZzQT1M1mcAF6R_OeEkYzlw"          # a random test key (invented, used nowhere)
KEY2 = "xayeriygIScXCMvgkuYOELRUvwk7jwF-fhnktDwO9jD5tpki04ZPH47fRgHBT0aE"
BASE = "https://abc123.execute-api.us-east-1.amazonaws.com/prod"
POL = {"mode": "enforce", "never_block": ["198.51.100.0/24"], "approval_link": {"enabled": True}}
ADDR = {"address": "203.0.113.77/32"}


def setup(env, monkeypatch, pol=None, key=KEY):
    aws, cfg = pipe.setup(env, monkeypatch, pol or POL)
    sm = boto3.client("secretsmanager")
    try:
        arn = sm.create_secret(Name="example-fw/link", SecretString=json.dumps({"key": key}))["ARN"]
    except sm.exceptions.ResourceExistsException:
        arn = sm.describe_secret(SecretId="example-fw/link")["ARN"]
        sm.put_secret_value(SecretId=arn, SecretString=json.dumps({"key": key}))
    return aws, dataclasses.replace(cfg, link_secret_arn=arn, link_mint_function="example-fw-link-mint", link_base_url=BASE)


def put_waiting(aws, cfg, kind="watch_address", fields=ADDR, now=T0):
    ev_ = [{"table": "addresses", "key": "203.0.113.77"}]
    f = dict(fields)
    if kind == "rate_limit":
        f, ev_ = {"path_prefix": "/login", "limit": 30, "window_s": 300, "count_by": "address"}, [{"table": "addresses", "key": "203.0.113.77"}]
    p = make(kind, f, "Loud.", "loud_address", ev_, now)
    row = {"pk": p["id"], "sk": "STATE", "state": "waiting", "kind": kind, "proposal": p, "actor": {"type": "heuristic", "name": "loud_address"}, "updated": now, "detail": "waits"}
    aws.put_item(cfg.ledger_table, row)
    return aws.get_item(cfg.ledger_table, p["id"], "STATE")


def mint(aws, cfg, row, now=T0):
    out = links.mint(aws, cfg, {"proposal_id": row["pk"]}, now)
    assert out["ok"], out
    return out["url"]


def req(url, method="GET", form=None, ip="203.0.113.9", rid="req-1", b64=False):
    token = url.rsplit("/", 1)[1]
    body = urlencode(form) if form is not None else None
    if body is not None and b64:
        body = base64.b64encode(body.encode()).decode()
    return {"httpMethod": method, "pathParameters": {"token": token}, "body": body, "isBase64Encoded": b64,
            "requestContext": {"requestId": rid, "identity": {"sourceIp": ip}}}


def door(aws, cfg, event, now=T0):
    return links.handle(aws, cfg, event, now)


def decide(aws, cfg, url, row, decision="approve", now=T0, rid="req-2", **kw):
    return door(aws, cfg, req(url, "POST", {"decision": decision, "content_hash": approval.content_hash(row["proposal"])}, rid=rid, **kw), now)


def link_events(aws, cfg):
    out = []
    for k, _ in aws.list_keys(cfg.work_bucket, "findings/", None, 500):
        d = json.loads(aws.get_text(cfg.work_bucket, k))
        if d.get("type") == "approval_link":
            out.append(d)
    return out


def outcomes(aws, cfg):
    """The fixed code of each event; a request refused before its signature was proven is one summary event a minute that names the latest code."""
    return sorted(e["data"]["latest"] if e["data"]["outcome"] == "unsigned_refused" else e["data"]["outcome"] for e in link_events(aws, cfg))


# ---- the link itself ---------------------------------------------------------------------------------------------
def test_a_link_is_an_opaque_id_and_a_signature_and_holds_nothing_of_the_proposal(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    assert re.fullmatch(r"https://abc123\.execute-api\.us-east-1\.amazonaws\.com/prod/a/[0-9a-f]{32}\.[A-Za-z0-9_-]{43}", url)
    for secret in (row["pk"], approval.content_hash(row["proposal"]), "203.0.113.77", "watch", "approve"):
        assert secret not in url
    assert mint(aws, cfg, row) != url                                    # random: two links for one proposal differ
    lid = url.rsplit("/", 1)[1].split(".")[0]
    rec = aws.get_item(cfg.ledger_table, "link-" + lid, "LINK")
    assert rec["proposal_id"] == row["pk"] and rec["content_hash"] == approval.content_hash(row["proposal"])
    assert rec["expires_at"] == "2026-12-12T10:15:00Z"                   # 15 minutes by default
    assert links.verify(KEY.encode(), url.rsplit("/", 1)[1]) == lid
    assert links.verify(b"x" * 40, url.rsplit("/", 1)[1]) is None


def test_the_compare_is_constant_time():
    src = inspect.getsource(links)
    assert "compare_digest" in src and src.count("compare_digest") >= 3
    assert "== sig" not in src and "sig ==" not in src and "== token" not in src


def test_off_by_default_in_the_policy_and_in_the_template():
    assert default_policy()["approval_link"] == {"enabled": False, "expiry_minutes": 15, "max_requests_per_minute": 30, "max_unsigned_per_ip_per_minute": 20, "wide_needs_mode_a": True}
    assert check_policy({"approval_link": {"expiry_minutes": 0}}) and check_policy({"approval_link": {"expiry_minutes": 61}}) and check_policy({"approval_link": {"nope": 1}})
    assert check_policy({"approval_link": {"enabled": True, "expiry_minutes": 5}}) == []


def test_mint_is_refused_when_disabled_halted_or_not_waiting_or_wide(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, pol={"mode": "enforce"})
    row = put_waiting(aws, cfg)
    assert links.mint(aws, cfg, {"proposal_id": row["pk"]}, T0) == {"ok": False, "why": "not_enabled"}
    aws, cfg = setup(env, monkeypatch)
    assert links.mint(aws, cfg, {"proposal_id": "p-doesnotexist00"}, T0)["why"] == "not_waiting"
    assert links.mint(aws, cfg, {"proposal_id": "'; drop"}, T0)["why"] == "not_waiting"
    assert links.mint(aws, cfg, "not a dict", T0)["why"] == "not_waiting"
    wide = put_waiting(aws, cfg, "rate_limit")
    assert links.mint(aws, cfg, {"proposal_id": wide["pk"]}, T0)["why"] == "mode_a_only"
    net = put_waiting(aws, cfg, fields={"address": "203.0.113.0/24"})
    assert links.mint(aws, cfg, {"proposal_id": net["pk"]}, T0)["why"] == "mode_a_only"
    aws.put_parameter(cfg.halt_param, "halted")
    assert links.mint(aws, cfg, {"proposal_id": row["pk"]}, T0)["why"] == "halted"


# ---- opening the link never decides ------------------------------------------------------------------------------
def test_opening_the_link_only_shows_the_rule_and_decides_nothing(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    r = door(aws, cfg, req(url))
    assert r["statusCode"] == 200 and "WATCH (count only) requests from 203.0.113.77/32" in r["body"]
    assert approval.content_hash(row["proposal"]) in r["body"] and 'method="post"' in r["body"]
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"        # nothing decided
    assert aws.get_item(cfg.ledger_table, "link-used-" + url.rsplit("/", 1)[1].split(".")[0], "USED") is None
    for i in range(3):                                                                      # a mail scanner opening it again changes nothing
        assert door(aws, cfg, req(url, rid=f"scan-{i}"))["statusCode"] == 200
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"
    h = r["headers"]
    assert h["Cache-Control"] == "no-store" and h["Referrer-Policy"] == "no-referrer" and h["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"] and "default-src 'none'" in h["Content-Security-Policy"]
    assert outcomes(aws, cfg).count("viewed") == 4


def test_the_page_escapes_everything_that_came_from_a_log(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    bad = dict(row["proposal"], reason="<script>alert(1)</script> [x](javascript:y)")
    page = links._view_page(dict(row, proposal=bad), "note")["body"]
    assert "<script>" not in page and "javascript:" not in page.replace("[link removed]", "")


# ---- a decision, once ----------------------------------------------------------------------------------------------
def test_a_post_with_the_right_hash_approves_exactly_once(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    r = decide(aws, cfg, url, row)
    assert r["statusCode"] == 200 and "approved" in r["body"]
    new = aws.get_item(cfg.ledger_table, row["pk"], "STATE")
    assert new["state"] == "approved" and new["actor"]["type"] == "person" and check_ledger_record(new) == []
    assert "an approval link" in new["detail"] and "CloudTrail" in new["detail"]
    again = decide(aws, cfg, url, row, rid="req-3")
    assert again["statusCode"] == 404 and again["body"] == links.refused_page()["body"]
    assert door(aws, cfg, req(url))["body"] == links.refused_page()["body"]               # and the page is gone too
    assert outcomes(aws, cfg).count("approved") == 1 and "used" in outcomes(aws, cfg)


def test_a_refuse_decision_works_and_sends_the_proposal_to_discard(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    assert decide(aws, cfg, url, row, "refuse")["statusCode"] == 200
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "refused"


def test_the_single_use_lock_is_one_conditional_write(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    lid = url.rsplit("/", 1)[1].split(".")[0]
    assert aws.put_item(cfg.ledger_table, {"pk": "link-used-" + lid, "sk": "USED"}, if_absent=True)       # someone else won the race
    assert decide(aws, cfg, url, row)["statusCode"] == 404
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"


def test_the_decision_is_bound_to_the_hash_in_the_link_and_in_the_form(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    wrong = door(aws, cfg, req(url, "POST", {"decision": "approve", "content_hash": "0" * 64}))
    assert wrong["statusCode"] == 404
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"
    assert decide(aws, cfg, url, row)["statusCode"] == 200                                   # a bad form did not use the link up
    url2 = mint(aws, cfg, put_waiting(aws, cfg, fields={"address": "203.0.113.78/32"}))
    other = aws.get_item(cfg.ledger_table, make("watch_address", {"address": "203.0.113.78/32"}, "Loud.", "loud_address", [{"table": "addresses", "key": "203.0.113.77"}], T0)["id"], "STATE")
    lid = url2.rsplit("/", 1)[1].split(".")[0]
    rec = aws.get_item(cfg.ledger_table, "link-" + lid, "LINK")
    aws.put_item(cfg.ledger_table, dict(rec, content_hash="1" * 64))                         # a link whose recorded hash is not the proposal's
    assert decide(aws, cfg, url2, other)["statusCode"] == 404
    assert aws.get_item(cfg.ledger_table, other["pk"], "STATE")["state"] == "waiting"


@pytest.mark.parametrize("form", [None, {}, {"decision": "approve"}, {"decision": "maybe", "content_hash": "0" * 64},
                                  {"decision": "approve", "content_hash": "0" * 64, "extra": "1"}, {"decision": "approve", "content_hash": "zz"}])
def test_a_malformed_form_decides_nothing(env, monkeypatch, form):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    assert door(aws, cfg, req(url, "POST", form))["statusCode"] == 404
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"
    big = req(url, "POST", {"decision": "approve", "content_hash": "0" * 64, "pad": "x" * 5000})
    assert door(aws, cfg, big)["statusCode"] == 404


def test_a_base64_body_is_read_and_a_wrong_method_is_refused(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    assert decide(aws, cfg, url, row, b64=True)["statusCode"] == 200
    url2 = mint(aws, cfg, put_waiting(aws, cfg, fields={"address": "203.0.113.79/32"}))
    for m in ("PUT", "DELETE", "HEAD", "get", None):
        assert door(aws, cfg, dict(req(url2), httpMethod=m))["statusCode"] == 404


# ---- everything that is not a valid, live, matching link gets one answer -------------------------------------------
def test_every_kind_of_bad_link_gets_the_same_answer_and_leaves_an_event(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    token = url.rsplit("/", 1)[1]
    lid, sig = token.split(".")
    other_sig = ("A" if sig[0] != "A" else "B") + sig[1:]
    forged_id = "0" * 32
    forged = forged_id + "." + links.sign(b"x" * 40, forged_id)
    right_sig_unknown_id = forged_id + "." + links.sign(KEY.encode(), forged_id)
    cases = {"bad_signature": lid + "." + other_sig, "bad_signature ": forged, "unknown": right_sig_unknown_id,
             "malformed": "nonsense", "malformed ": lid, "malformed  ": lid + "." + sig + "x", "malformed   ": lid.upper() + "." + sig}
    seen = set()
    for i, (label, t) in enumerate(cases.items()):
        e = dict(req(url, rid=f"bad-{i}"), pathParameters={"token": t})
        r = door(aws, cfg, e)
        assert r["statusCode"] == 404 and r["body"] == links.refused_page()["body"], label
        seen.add(label.strip())
    expired = door(aws, cfg, req(url, rid="late"), "2026-12-12T10:16:00Z")
    assert expired["statusCode"] == 404 and expired["body"] == links.refused_page()["body"]
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"
    got = outcomes(aws, cfg)
    assert {"unknown", "expired", "issued"} <= set(got) and len(got) == 4        # the signed refusals are one event each; the six unsigned ones are one summary of the minute (its latest code is "malformed")
    summary = [e for e in link_events(aws, cfg) if e["data"]["outcome"] == "unsigned_refused"][0]
    assert summary["data"]["count"] == "4" and summary["data"]["latest"] == "malformed"        # rewritten at the 1st, 2nd and 4th of six; the metric has the exact count
    assert door(aws, cfg, {})["statusCode"] == 404 and door(aws, cfg, "x")["statusCode"] == 404 and door(aws, cfg, None)["statusCode"] == 404


def test_a_signature_is_checked_before_the_ledger_is_read(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    token = mint(aws, cfg, row).rsplit("/", 1)[1]
    calls = []
    real = Aws.get_item
    monkeypatch.setattr(Aws, "get_item", lambda self, t, pk, sk: calls.append((pk, sk)) or real(self, t, pk, sk))
    door(aws, cfg, dict(req("x/" + token), pathParameters={"token": token[:-1] + ("A" if token[-1] != "A" else "B")}))
    assert [c for c in calls if c[0].startswith("link-") and c[1] in ("LINK", "USED")] == []       # no read about the link itself


def test_events_never_carry_the_token_or_the_hash(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    decide(aws, cfg, url, row)
    door(aws, cfg, dict(req(url), pathParameters={"token": "z" * 20 + "<script>"}))
    text = json.dumps(link_events(aws, cfg))
    assert url.rsplit("/", 1)[1] not in text and url.rsplit("/", 1)[1].split(".")[1] not in text
    assert approval.content_hash(row["proposal"]) not in text and "<script>" not in text and KEY not in text


def test_a_hostile_source_address_and_request_id_cannot_inject(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    e = dict(req("x/nonsense"), requestContext={"requestId": "<b>x</b>\n", "identity": {"sourceIp": "203.0.113.4; rm -rf"}})
    door(aws, cfg, e)
    ev_ = link_events(aws, cfg)[-1]
    text = json.dumps(ev_)
    assert "rm -rf" not in text and "<b>" not in text and ev_["data"]["latest"] == "malformed"
    e2 = dict(req("x/nonsense"), requestContext={"requestId": "<b>x</b>\n", "identity": {"sourceIp": "203.0.113.4; rm -rf"}})
    assert links._caller(e2) == ("unknown", "none")                                  # what the signed refusals would carry


# ---- the kill switch, the policy, rotation, the rate ---------------------------------------------------------------
def test_it_refuses_while_halted_even_with_a_good_link(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    aws.put_parameter(cfg.halt_param, "halted")
    assert door(aws, cfg, req(url))["statusCode"] == 404
    assert decide(aws, cfg, url, row)["statusCode"] == 404
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting" and outcomes(aws, cfg).count("halted") == 1 \
        and [e["data"]["count"] for e in link_events(aws, cfg) if e["data"]["outcome"] == "unsigned_refused"] == ["2"]       # both refusals came before a signature was proven: one summary
    aws.put_parameter(cfg.halt_param, "resumed")
    assert decide(aws, cfg, url, row)["statusCode"] == 200


def test_the_policy_switch_closes_the_door_even_if_installed(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps({"mode": "enforce"}), Overwrite=True)
    assert door(aws, cfg, req(url))["statusCode"] == 404 and "not_enabled" in outcomes(aws, cfg)
    cfg2 = dataclasses.replace(cfg, link_secret_arn="")
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Value=json.dumps(POL), Overwrite=True)
    assert door(aws, cfg2, req(url))["statusCode"] == 404


def test_rotating_the_key_ends_every_outstanding_link(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    boto3.client("secretsmanager").put_secret_value(SecretId=cfg.link_secret_arn, SecretString=json.dumps({"key": KEY2}))
    assert door(aws, cfg, req(url))["statusCode"] == 404 and "bad_signature" in outcomes(aws, cfg)
    assert links.mint(aws, cfg, {"proposal_id": row["pk"]}, T0)["ok"]                         # a fresh link under the new key works


@pytest.mark.parametrize("secret", ["not json", json.dumps({"key": "short"}), json.dumps({"key": KEY, "x": 1}), json.dumps([1])])
def test_a_bad_secret_is_a_closed_door_and_a_high_event(env, monkeypatch, secret):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    boto3.client("secretsmanager").put_secret_value(SecretId=cfg.link_secret_arn, SecretString=secret)
    assert door(aws, cfg, req(url))["statusCode"] == 404
    assert any(e["data"].get("latest") == "secret_unreadable" and e["severity"] == "high" for e in link_events(aws, cfg))
    assert links.mint(aws, cfg, {"proposal_id": row["pk"]}, T0) == {"ok": False, "why": "secret_unreadable"}


def test_the_per_minute_limit_answers_429_and_still_leaves_an_event(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, pol=dict(POL, approval_link={"enabled": True, "max_requests_per_minute": 3}))
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    codes = [door(aws, cfg, req(url, rid=f"r-{i}"))["statusCode"] for i in range(5)]
    assert codes == [200, 200, 200, 429, 429] and outcomes(aws, cfg).count("rate_limited") == 2
    assert door(aws, cfg, req(url, rid="next-minute"), "2026-12-12T10:01:00Z")["statusCode"] == 200       # a new minute, a new count


def test_a_custom_expiry_is_used(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, pol=dict(POL, approval_link={"enabled": True, "expiry_minutes": 2}))
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    assert door(aws, cfg, req(url), "2026-12-12T10:02:00Z")["statusCode"] == 200
    assert door(aws, cfg, req(url), "2026-12-12T10:02:01Z")["statusCode"] == 404


# ---- a link can approve only what mode A could ----------------------------------------------------------------------
def test_a_wide_action_still_needs_mode_a_even_with_a_forged_link_record(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    wide = put_waiting(aws, cfg, "rate_limit")
    lid = "ab" * 16
    aws.put_item(cfg.ledger_table, {"pk": "link-" + lid, "sk": "LINK", "proposal_id": wide["pk"], "content_hash": approval.content_hash(wide["proposal"]),
                                    "created": T0, "expires_at": "2026-12-12T10:15:00Z"})
    url = f"{BASE}/a/{lid}.{links.sign(KEY.encode(), lid)}"                    # even a link signed with the key (as if minted by hand)
    assert decide(aws, cfg, url, wide)["statusCode"] == 404 and "mode_a_only" in outcomes(aws, cfg)
    assert aws.get_item(cfg.ledger_table, wide["pk"], "STATE")["state"] == "waiting"
    aws2, cfg2 = setup(env, monkeypatch, pol=dict(POL, approval_link={"enabled": True, "wide_needs_mode_a": False}))
    row = put_waiting(aws2, cfg2, "rate_limit")
    assert decide(aws2, cfg2, mint(aws2, cfg2, row), row)["statusCode"] == 200       # when the customer allows it, it is the same decision mode A would take


def test_only_a_waiting_proposal_can_be_decided_and_an_approval_alone_blocks_nothing(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, pol=dict(POL, mode="observe"))
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    aws.put_item(cfg.ledger_table, dict(row, state="promoted"))                    # it moved on by another route
    assert decide(aws, cfg, url, row)["statusCode"] == 404
    aws.put_item(cfg.ledger_table, dict(row, state="waiting"))
    assert decide(aws, cfg, url, row, rid="again")["statusCode"] == 200
    stages.apply_stage(aws, cfg, "2026-12-12T10:05:00Z")
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []                  # observe mode: approving through a link blocked nothing
    assert aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "approved"


def test_the_link_shares_mode_as_decision_code(env):
    assert "decide_one" in inspect.getsource(links.handle) and "approval.decide(" not in inspect.getsource(links)
    assert "def pending" in inspect.getsource(approval) and "pending(" not in inspect.getsource(approval.decide_one)      # the door never lists proposals


# ---- the alert: the link goes to people, never to the SIEM -----------------------------------------------------------
def test_the_link_is_in_the_email_text_and_not_in_the_event_that_goes_to_the_siem(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    sent = {}
    monkeypatch.setattr(Aws, "invoke_function", lambda self, name, payload: links.mint(self, cfg, payload, T0))
    monkeypatch.setattr(Aws, "publish", lambda self, topic, message, attributes=None, subject=None: sent.setdefault(topic, []).append(message))
    cfg = dataclasses.replace(cfg, topic_arn="siem-topic", alert_topic_arn="mail-topic")
    event = ev.entity_from_ledger_row(row, "111122223333", "us-east-1")
    assert connectors.is_approval_request(event)
    stages.tell_people(aws, cfg, [event], T0)
    mail, siem = sent["mail-topic"][0], sent["siem-topic"][0]
    token = re.search(r"/a/([0-9a-f]{32}\.[A-Za-z0-9_-]{43})", mail).group(1)
    assert "ANYONE who has this message can use it" in mail and "expires in about 15 minutes" in mail and "aws lambda invoke" in mail
    assert token not in siem and "/a/" not in siem
    assert links.URL_RE.match(links.link_for(aws, cfg, event))


def test_no_link_is_asked_for_when_mode_b_is_not_installed(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    cfg = dataclasses.replace(cfg, link_mint_function="")
    row = put_waiting(aws, cfg)
    monkeypatch.setattr(Aws, "invoke_function", lambda *a: pytest.fail("a function was invoked"))
    assert links.link_for(aws, cfg, ev.entity_from_ledger_row(row, "111122223333", "us-east-1")) is None
    assert "browser" not in connectors.alert_text(ev.entity_from_ledger_row(row, "111122223333", "us-east-1"))


def test_a_failing_mint_leaves_the_command_and_no_link(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    monkeypatch.setattr(Aws, "invoke_function", lambda self, n, p: (_ for _ in ()).throw(RuntimeError("boom")))
    assert links.link_for(aws, cfg, ev.entity_from_ledger_row(row, "111122223333", "us-east-1")) is None
    monkeypatch.setattr(Aws, "invoke_function", lambda self, n, p: {"ok": True, "url": "https://evil.example.com/x"})
    assert links.link_for(aws, cfg, ev.entity_from_ledger_row(row, "111122223333", "us-east-1")) is None


def test_the_handlers_return_proxy_responses(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    monkeypatch.setattr(handlers.config, "from_env", lambda: cfg)
    monkeypatch.setattr(handlers, "Aws", lambda: aws)
    monkeypatch.setattr(handlers, "now_iso", lambda: T0)
    out = handlers.link_mint_handler({"proposal_id": row["pk"]})
    assert out["ok"] and handlers.link_handler(req(out["url"]))["statusCode"] == 200
    assert handlers.link_handler({"nothing": 1})["statusCode"] == 404


# ---- the template: the door exists only when asked for, and is as small as it can be -----------------------------------
T = cfn.load()
R = T["Resources"]
ON = cfn.params_on(T)


def can(role, action, resource):
    from fnmatch import fnmatchcase
    ok = False
    for st in cfn.role_statements(T, role, ON):
        if any(fnmatchcase(action, a) for a in cfn.as_list(st["Action"])) and any(fnmatchcase(resource, r) for r in cfn.as_list(st["Resource"])):
            if st["Effect"] == "Deny":
                return False
            ok = True
    return ok


def test_the_door_is_built_only_when_asked_and_is_throttled_and_guarded():
    assert not cfn.condition("ApprovalLink", T, cfn.defaults(T))
    assert cfn.condition("ApprovalLink", T, {**cfn.defaults(T), "ApprovalLinkEnabled": "true"})            # no ARN given: the template generates the secret
    for k in ("LinkApi", "LinkWebAcl", "LinkWebAclAssociation", "LinkFunction", "LinkMintFunction", "LinkRole", "LinkMintRole", "LinkErrorsAlarm", "LinkMintErrorsAlarm"):
        assert R[k]["Condition"] == "ApprovalLink", k
    ms = R["LinkApi"]["Properties"]["MethodSettings"][0]
    assert ms["ThrottlingRateLimit"] <= 50 and ms["ThrottlingBurstLimit"] <= 100        # see test_the_stage_throttle_has_room_for_real_approvals_among_junk
    rule = R["LinkWebAcl"]["Properties"]["Rules"][0]["Statement"]["RateBasedStatement"]
    assert rule["AggregateKeyType"] == "IP" and rule["Limit"] <= 100
    assert R["LinkWebAcl"]["Properties"]["Scope"] == "REGIONAL"
    ev_ = R["LinkFunction"]["Properties"]["Events"]
    assert {(e["Properties"]["Path"], e["Properties"]["Method"]) for e in ev_.values()} == {("/a/{token}", "GET"), ("/a/{token}", "POST")}
    assert "Events" not in R["LinkMintFunction"]["Properties"]                       # only the normalise function can invoke it
    assert R["NormaliseFunction"]["Properties"]["Environment"]["Variables"]["LINK_MINT_FUNCTION"] == {"Fn::If": ["ApprovalLink", {"Fn::Sub": "${Prefix}-link-mint"}, ""]}
    assert "Rules" not in T or "ApprovalLinkNeedsASecret" not in T["Rules"]                                  # replaced by a generated secret (0.2.1)


SECRET = ON["ApprovalLinkSecretArn"]
FN = "arn:aws:lambda:us-east-1:111122223333:function:example-fw-"


@pytest.mark.parametrize("role", ["LinkRole", "LinkMintRole"])
def test_the_link_roles_read_one_secret_and_touch_no_firewall(role):
    assert can(role, "secretsmanager:GetSecretValue", SECRET)
    assert not can(role, "secretsmanager:GetSecretValue", SECRET.replace("link-AbCdEf", "other-AbCdEf")) and not can(role, "secretsmanager:GetSecretValue", "*")
    for a, r in (("wafv2:UpdateRuleGroup", "*"), ("wafv2:UpdateIPSet", "*"), ("ec2:CreateNetworkAclEntry", "*"), ("bedrock:InvokeModel", "*"), ("iam:PassRole", "*"),
                 ("ssm:PutParameter", "*"), ("dynamodb:Query", "*"), ("dynamodb:DeleteItem", "*"), ("s3:GetObject", "*"), ("lambda:InvokeFunction", FN + "approve"),
                 ("lambda:InvokeFunction", FN + "kill"), ("network-firewall:UpdateRuleGroup", "*")):
        assert not can(role, a, r), (a, r)


def test_only_the_normalise_role_may_invoke_the_mint_function_and_only_that_function():
    assert can("NormaliseRole", "lambda:InvokeFunction", FN + "link-mint")
    assert not can("NormaliseRole", "lambda:InvokeFunction", FN + "kill") and not can("NormaliseRole", "lambda:InvokeFunction", FN + "approve")
    for role in ("ApplyRole", "KillRole", "ScoreRole", "ValidateRole", "ProposeRole", "LinkRole", "SummariseRole", "FirstSeenRole"):
        assert not can(role, "lambda:InvokeFunction", FN + "link-mint"), role
    assert not any(st.get("Sid") == "MintApprovalLinks" for st in cfn.role_statements(T, "NormaliseRole"))        # absent by default


def design_link_roles():
    text = (cfn.ROOT / "docs" / "design.md").read_text()
    i = text.index("### The link roles' permissions")
    return json.loads(re.search(r"```json\n(.*?)\n```", text[i:], re.S).group(1))["Statement"]


@pytest.mark.parametrize("role", ["LinkRole", "LinkMintRole"])
def test_the_link_roles_match_design_section_8(role):
    ours = {s["Sid"]: s for s in cfn.role_statements(T, role, ON) if "Sid" in s}
    for d in design_link_roles():
        o = ours[d["Sid"]]
        assert o["Effect"] == d["Effect"] and cfn.as_list(o["Action"]) == cfn.as_list(d["Action"]) and cfn.as_list(o["Resource"]) == cfn.as_list(d["Resource"]), d["Sid"]
    ledger = {"LedgerReadWrite", "WriteApprovalRecords"} if role == "LinkRole" else {"LedgerRead", "LedgerWriteLinksOnly"}
    assert set(ours) - {d["Sid"] for d in design_link_roles()} == ledger | {"WriteEvents", "OwnLogs"}
    acts = sorted(a for k in ledger - {"WriteApprovalRecords"} for a in cfn.as_list(ours[k]["Action"]))
    assert acts == ["dynamodb:GetItem", "dynamodb:PutItem"]                              # no Query: the door cannot list proposals


# ---- 0.2.1: junk cannot deny real approvals; refusals of unsigned requests are a metric and one summary event a minute -----------------
JUNK = f"{'a' * 32}.{'B' * 43}"                                           # well formed, wrong signature


def junk_req(i, ip=None):
    return {"httpMethod": "GET", "pathParameters": {"token": JUNK}, "body": None, "isBase64Encoded": False,
            "requestContext": {"requestId": f"j-{i}", "identity": {"sourceIp": ip or f"198.51.100.{i % 250 + 1}"}}}


def test_unsigned_junk_does_not_use_up_the_approval_limit(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, pol=dict(POL, approval_link={"enabled": True, "max_requests_per_minute": 3}))
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    for i in range(40):                                                    # forty junk requests from forty addresses, then a real person
        assert door(aws, cfg, junk_req(i))["statusCode"] == 404
    assert door(aws, cfg, req(url, rid="real"))["statusCode"] == 200
    assert door(aws, cfg, req(url, rid="real2"))["statusCode"] == 200
    assert door(aws, cfg, req(url, rid="real3"))["statusCode"] == 200      # three signed requests in the minute still fit
    assert door(aws, cfg, req(url, rid="real4"))["statusCode"] == 429      # the limit counts only requests with a valid signature


def test_one_address_sending_unsigned_junk_is_limited_on_its_own(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, pol=dict(POL, approval_link={"enabled": True, "max_unsigned_per_ip_per_minute": 5}))
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    codes = [door(aws, cfg, junk_req(i, ip="198.51.100.9"))["statusCode"] for i in range(8)]
    assert codes == [404] * 5 + [429] * 3
    assert door(aws, cfg, junk_req(99, ip="198.51.100.10"))["statusCode"] == 404       # another address is not affected
    assert door(aws, cfg, req(url, ip="203.0.113.9"))["statusCode"] == 200
    assert door(aws, cfg, junk_req(1, ip="198.51.100.9"), "2026-12-12T10:01:00Z")["statusCode"] == 404       # a new minute


def test_the_unsigned_limit_is_a_policy_setting_with_a_default_and_a_range():
    assert default_policy()["approval_link"]["max_unsigned_per_ip_per_minute"] == 20
    assert check_policy(dict(default_policy(), approval_link={"max_unsigned_per_ip_per_minute": 0}))
    assert not check_policy(dict(default_policy(), approval_link={"max_unsigned_per_ip_per_minute": 20}))


def test_the_stage_throttle_has_room_for_real_approvals_among_junk():
    ms = R["LinkApi"]["Properties"]["MethodSettings"][0]
    assert ms["ThrottlingRateLimit"] == 20 and ms["ThrottlingBurstLimit"] == 40


def test_a_flood_of_unsigned_requests_is_a_metric_and_one_summary_event_a_minute(env, monkeypatch, capsys):
    aws, cfg = setup(env, monkeypatch, pol=dict(POL, approval_link={"enabled": True, "max_unsigned_per_ip_per_minute": 600}))
    before = len(list(aws.list_keys(cfg.work_bucket, "findings/", None, 100000)))
    for i in range(300):
        door(aws, cfg, junk_req(i))
    after = len(list(aws.list_keys(cfg.work_bucket, "findings/", None, 100000)))
    assert after - before == 1                                           # one object for the whole minute, not one per request
    ev1 = [e for e in link_events(aws, cfg)]
    assert len(ev1) == 1 and ev1[0]["data"]["outcome"] == "unsigned_refused" and int(ev1[0]["data"]["count"]) >= 256
    metrics = [json.loads(ln) for ln in capsys.readouterr().out.splitlines() if ln.startswith("{") and "_aws" in ln]
    assert len(metrics) == 300 and metrics[0]["Outcome"] == "bad_signature"
    door(aws, cfg, junk_req(1), "2026-12-12T10:01:00Z")
    assert len(link_events(aws, cfg)) == 2                               # the next minute has its own one


def test_refusals_after_a_valid_signature_are_still_one_event_each(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    door(aws, cfg, req(url), "2026-12-12T10:16:00Z")                      # expired
    door(aws, cfg, req(url, rid="r2"), "2026-12-12T10:17:00Z")
    assert [e["data"]["outcome"] for e in link_events(aws, cfg) if e["data"]["outcome"] == "expired"] == ["expired", "expired"]


def test_normalise_reads_every_finding_in_the_window_not_the_first_200(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL)
    for i in range(260):
        stages.alerts.emit(aws, cfg, [stages.alerts.alert(f"flood-{i}", "low", f"finding {i}", "d", T0, "x")], T0)
    out = stages.normalise(aws, cfg, "2026-12-12T10:05:00Z")
    assert out["events"] == 260 and out["findings_left"] == 0


def test_findings_left_by_the_time_budget_are_an_event_and_the_next_run_carries_on(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL)
    for i in range(30):
        stages.alerts.emit(aws, cfg, [stages.alerts.alert(f"slow-{i}", "low", f"finding {i}", "d", T0, "x")], T0)
    ticks = iter(range(10 ** 6))
    monkeypatch.setattr(stages.logread, "_clock", lambda: next(ticks) / 4)           # a quarter of a second per look; the budget is 60 s
    monkeypatch.setattr(stages, "FINDINGS_SECONDS", 5.0)
    out = stages.normalise(aws, cfg, "2026-12-12T10:05:00Z")
    assert out["findings_left"] > 0 and out["events"] < 30 + 1
    texts = [aws.get_text(cfg.archive_bucket, k) for k, _ in aws.list_keys(cfg.archive_bucket, "events/", None, 100)]
    assert any("Findings were left unread" in t for t in texts)
    cur = json.loads(aws.get_text(cfg.work_bucket, "cursor/normalise.json"))["since"]
    assert cur != "2026-12-12T10:05:00Z"                                              # the cursor stopped at the last object read


def _fail_once_on_the_approval_write(aws):
    """Inject one DynamoDB failure at the client, on the first call that writes the 'approved' state (whatever API call carries it)."""
    state = {"left": 1}

    def hook(params, **kw):
        items = [params.get("Item")] if "Item" in params else [t.get("Put", {}).get("Item") for t in params.get("TransactItems", [])]
        if state["left"] and any(i and i.get("state") == {"S": "approved"} for i in items):
            state["left"] -= 1
            raise RuntimeError("injected DynamoDB failure")
    aws.c("dynamodb").meta.events.register("before-parameter-build.dynamodb.*", hook)
    return state


def test_a_dynamodb_error_while_deciding_does_not_burn_the_link(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    _fail_once_on_the_approval_write(aws)
    first = decide(aws, cfg, url, row)
    assert first["statusCode"] != 200 and aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "waiting"
    again = decide(aws, cfg, url, row, rid="retry")
    assert again["statusCode"] == 200 and aws.get_item(cfg.ledger_table, row["pk"], "STATE")["state"] == "approved"
    assert door(aws, cfg, req(url, rid="third"))["statusCode"] == 404          # and now it is used, once
    assert aws.get_item(cfg.ledger_table, "link-used-" + url.rsplit("/", 1)[1].split(".")[0], "USED") is not None


def test_two_posts_still_race_for_one_decision(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch)
    row = put_waiting(aws, cfg)
    url = mint(aws, cfg, row)
    assert decide(aws, cfg, url, row)["statusCode"] == 200
    assert decide(aws, cfg, url, row, rid="second")["statusCode"] == 404
    assert outcomes(aws, cfg).count("approved") == 1 and "used" in outcomes(aws, cfg)


def keys_of(st):
    return cfn.as_list(st["Condition"]["ForAllValues:StringLike"]["dynamodb:LeadingKeys"])


def test_the_link_roles_reach_only_the_ledger_keys_they_need():
    """0.2.1: IAM cannot scope a table's items by name, but it can by partition key: LeadingKeys. The door touches link records, counters and markers
    (all `link-...`) and the proposal rows it decides (`p-...`); the mint reads proposals and writes only `link-...`."""
    door_, mint_ = {s["Sid"]: s for s in cfn.role_statements(T, "LinkRole", ON)}, {s["Sid"]: s for s in cfn.role_statements(T, "LinkMintRole", ON)}
    assert keys_of(door_["LedgerReadWrite"]) == ["link-*", "p-*"]
    assert keys_of(mint_["LedgerRead"]) == ["link-*", "p-*"] and cfn.as_list(mint_["LedgerRead"]["Action"]) == ["dynamodb:GetItem"]
    assert keys_of(mint_["LedgerWriteLinksOnly"]) == ["link-*"] and cfn.as_list(mint_["LedgerWriteLinksOnly"]["Action"]) == ["dynamodb:PutItem"]
    text = (cfn.ROOT / "docs" / "design.md").read_text()
    i = text.index("### The link roles' permissions")
    section = text[i:text.index("### The Network Firewall groups")]
    assert "dynamodb:LeadingKeys" in section and "link-*" in section and "p-*" in section


def test_no_ledger_key_the_door_or_the_mint_writes_or_reads_falls_outside_its_prefixes(env, monkeypatch):
    """Every partition key touched while minting, viewing, deciding and being flooded (recorded at the call) is under a prefix the template allows."""
    import fnmatch
    aws, cfg = setup(env, monkeypatch)
    seen = {"put": set(), "get": set()}
    rp, rl, rg = Aws.put_item, Aws.put_items_locked, Aws.get_item
    monkeypatch.setattr(Aws, "put_item", lambda self, t, item, if_absent=False: seen["put"].add(item["pk"]) or rp(self, t, item, if_absent))
    monkeypatch.setattr(Aws, "put_items_locked", lambda self, t, lock, items, extra=(): seen["put"].update([lock["pk"]] + [i["pk"] for i in items] + [i["pk"] for _, i in extra]) or rl(self, t, lock, items, extra))
    monkeypatch.setattr(Aws, "get_item", lambda self, t, pk, sk: seen["get"].add(pk) or rg(self, t, pk, sk))
    row = put_waiting(aws, cfg)
    seen["put"].clear()
    url = mint(aws, cfg, row)
    mint_puts = set(seen["put"])
    assert door(aws, cfg, req(url))["statusCode"] == 200 and decide(aws, cfg, url, row)["statusCode"] == 200
    door(aws, cfg, junk_req(1))
    assert mint_puts and all(fnmatch.fnmatchcase(k, "link-*") for k in mint_puts)                      # the mint writes only link-...
    assert all(fnmatch.fnmatchcase(k, "link-*") or fnmatch.fnmatchcase(k, "p-*") for k in seen["put"] | seen["get"]), seen
    assert any(k.startswith("link-used-") for k in seen["put"]) and any(k.startswith("link-ip-") for k in seen["get"])


# ---- 0.2.1: the signing secret must be strong, or is generated by the template ----------------------------------------------------------------
@pytest.mark.parametrize("key", ["k" * 40, "ab" * 20, "abc" * 14, "0123456789" * 4, "password" * 6, "a" * 31 + "b", "1234567890abcdef" * 3, "x" * 200,
                                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"])
def test_a_weak_or_repeating_secret_is_refused(key):
    with pytest.raises(links.LinkConfigError):
        links.parse_secret(json.dumps({"key": key}))


@pytest.mark.parametrize("key", [KEY, KEY2, "7f3a9c1e5b2d8046a1c3e5f70b9d2468", "Qm9yZyBpcyBhIHJhbmRvbSBlbm91Z2ggdmFsdWUgZm9yIGE"])
def test_a_random_secret_of_32_or_more_characters_is_accepted(key):
    assert links.parse_secret(json.dumps({"key": key})) == key.encode()


def test_a_weak_secret_closes_the_door_and_the_mint(env, monkeypatch):
    aws, cfg = setup(env, monkeypatch, key="k" * 40)
    row = put_waiting(aws, cfg)
    assert links.mint(aws, cfg, {"proposal_id": row["pk"]}, T0) == {"ok": False, "why": "secret_unreadable"}


def test_the_template_generates_the_secret_when_none_is_given():
    p = T["Parameters"]["ApprovalLinkSecretArn"]
    assert p["Default"] == "" and "generates" in p["Description"].lower()
    sec = R["LinkSecret"]
    assert sec["Type"] == "AWS::SecretsManager::Secret" and sec["Condition"] == "GenerateLinkSecret"
    g = sec["Properties"]["GenerateSecretString"]
    assert g["GenerateStringKey"] == "key" and g["SecretStringTemplate"] == "{}" and g["PasswordLength"] >= 43 and g["ExcludePunctuation"] is True
    gen = {**cfn.defaults(T), "ApprovalLinkEnabled": "true"}
    assert cfn.condition("ApprovalLink", T, gen) and cfn.condition("GenerateLinkSecret", T, gen)               # enabled with no ARN: a door, with its own secret
    assert not cfn.condition("GenerateLinkSecret", T, ON) and not cfn.condition("GenerateLinkSecret", T, cfn.defaults(T))      # own ARN, or off: nothing generated
    for role in ("LinkRole", "LinkMintRole"):
        st = {s["Sid"]: s for s in cfn.role_statements(T, role, gen)}
        assert st["OwnSigningSecret"]["Resource"] == "<LinkSecret>"                                          # the generated secret and nothing else
    assert cfn.resolve(T["Globals"]["Function"]["Environment"]["Variables"]["LINK_SECRET_ARN"], T, gen) == "<LinkSecret>"
    assert cfn.resolve(T["Globals"]["Function"]["Environment"]["Variables"]["LINK_SECRET_ARN"], T, cfn.defaults(T)) == ""
