"""The fast lane (design section 19, 0.3.0): a reflex with three fixed triggers, off by default, that blocks ONE address in the block set
and reuses every guard of the slow lane. Moto only; nothing touches a network."""
import base64
import gzip
import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest

import pipe
from reflex import apply as ap
from reflex import enforce, fastlane, standing, stages
from reflex import rulebuilder as rb
from reflex.aws_io import Aws, LockTokenMismatch
from reflex.contracts import check_ledger_record, check_policy, load_policy

BASE = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)
NOW = BASE.strftime("%Y-%m-%dT%H:%M:%SZ")
ATTACKER, OTHER, OFFICE = "198.51.100.9", "198.51.100.10", "203.0.113.50"


class Clock:
    """A test clock: each call is `step` seconds after the last, so the three timestamps of an action differ by known amounts."""

    def __init__(self, step=0.5):
        self.t, self.step = BASE, step

    def __call__(self):
        out = self.t
        self.t += timedelta(seconds=self.step)
        return out


def ms(delta_s=0.0):
    return int((BASE.timestamp() + delta_s) * 1000)


def line(ip=ATTACKER, uri="/.env", age=2.0, headers=(), rid=None, labels=("awswaf:111122223333:rulegroup:example-fw-shadow:reflex:decoy",), extra=None):
    d = {"timestamp": ms(-age), "action": "ALLOW", "terminatingRuleId": "Default_Action",
         "labels": [{"name": n} for n in labels],
         "httpRequest": {"clientIp": ip, "country": "XA", "uri": uri, "args": "", "requestId": rid or f"req-{ip}-{uri}-{age}",
                         "headers": [{"name": "User-Agent", "value": "python-requests/2.31"}, *headers]}}
    d.update(extra or {})
    return json.dumps(d)


def logs_event(*messages, kind="DATA_MESSAGE"):
    body = {"messageType": kind, "owner": "111122223333", "logGroup": "aws-waf-logs-example-fw-fast", "logStream": "s",
            "subscriptionFilters": ["f"], "logEvents": [{"id": str(i), "timestamp": ms(), "message": m} for i, m in enumerate(messages)]}
    return {"awslogs": {"data": base64.b64encode(gzip.compress(json.dumps(body).encode())).decode()}}


def gd_event(ip=ATTACKER, severity=8.0, direction="INBOUND", fid="a1b2c3d4e5f60718293a4b5c6d7e8f90", age=3.0, typ="UnauthorizedAccess:EC2/SSHBruteForce"):
    when = (BASE - timedelta(seconds=age)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"source": "aws.guardduty", "detail-type": "GuardDuty Finding", "time": when,
            "detail": {"id": fid, "type": typ, "severity": severity, "updatedAt": when,
                       "resource": {"instanceDetails": {"instanceId": "i-0123456789abcdef0"}},
                       "service": {"action": {"networkConnectionAction": {"connectionDirection": direction,
                                                                          "remoteIpDetails": {"ipAddressV4": ip}, "remotePortDetails": {"port": 22}}}}}}


def policy(fast="enforce", mode="enforce", **kw):
    p = {"version": 1, "mode": mode, "model": "off", "decoy_paths": {"suggested": [], "confirmed": ["/.env"]}, "fast_lane": {"mode": fast},
         "never_block": [OFFICE + "/32"]}
    p.update(kw)
    return p


def prepare(env, monkeypatch, pol, rule=True):
    """The policy in place, and (by the slow lane's own apply stage code) the standing block rule in the enforce group."""
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    if rule:
        standing.standing_stage(aws, cfg, load_policy(json.dumps(pol)), NOW)
    return aws, cfg


def block_set(aws, cfg):
    return set(aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"])


def rows(aws, cfg, state):
    return aws.query_state(cfg.ledger_table, state)


def run(aws, cfg, event, clock=None):
    return fastlane.fast_handle(aws, cfg, event, clock or Clock())


# ---- off by default, and the observe mode ----------------------------------------------------------------------
def test_off_by_default_reads_nothing_and_writes_nothing(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"version": 1, "mode": "enforce", "model": "off", "decoy_paths": {"confirmed": ["/.env"]}})
    for fn in ("get_ip_set", "update_ip_set", "get_rule_group", "put_item"):
        monkeypatch.setattr(Aws, fn, lambda *a, **k: (_ for _ in ()).throw(AssertionError("touched AWS")))
    out = run(aws, cfg, logs_event(line()))
    assert out["mode"] == "off" and out["blocked"] == out["triggers"] == 0


def test_observe_records_would_have_blocked_with_the_seconds_and_blocks_nothing(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy(fast="observe"))
    out = run(aws, cfg, logs_event(line(age=2.0)))
    assert out["observed"] == 1 and out["blocked"] == 0 and block_set(aws, cfg) == set()
    (r,) = rows(aws, cfg, "fast_observed")
    assert "would have blocked 198.51.100.9/32 (decoy), 2.5 seconds after the request" in r["detail"]
    f = r["fast"]
    assert f["seconds_request_to_write"] == 2.5 and f["seconds_request_to_seen"] == 2.0 and f["seconds_seen_to_write"] == 0.5
    assert check_ledger_record({k: v for k, v in dict(r, pk="p-" + "0" * 10).items() if k != "gsi_state"}) == []        # a known state, a known shape


def test_observe_and_the_halt_flag_and_the_policy_mode_each_stop_the_write(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy(fast="enforce", mode="observe"), rule=False)
    out = run(aws, cfg, logs_event(line()))
    assert out["blocked"] == 0 and out["observed"] == 1 and block_set(aws, cfg) == set()
    assert "the policy mode is observe" in rows(aws, cfg, "fast_observed")[0]["detail"]


def test_the_halt_flag_stops_the_lane(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    boto3.client("ssm").put_parameter(Name=cfg.halt_param, Type="String", Value="halted")
    out = run(aws, cfg, logs_event(line()))
    assert out["blocked"] == 0 and out["observed"] == 1 and block_set(aws, cfg) == set()
    assert "halted" in rows(aws, cfg, "fast_observed")[0]["detail"]


# ---- the three triggers -----------------------------------------------------------------------------------------
def test_a_decoy_hit_is_blocked_with_the_three_timestamps_and_every_ledger_field(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    out = run(aws, cfg, logs_event(line(age=2.0)))
    assert out["blocked"] == 1 and block_set(aws, cfg) == {ATTACKER + "/32"}
    (r,) = rows(aws, cfg, "promoted")
    assert r["kind"] == "watch_address" and r["proposal"]["source"]["name"] == "fast_decoy" and r["proposal"]["fields"] == {"address": ATTACKER + "/32"}
    assert r["pk"].startswith("p-") and r["expires_at"] == "2026-12-13T10:00:00Z" and r["promoted_at"] == NOW        # the policy's 24 h expiry
    f = r["fast"]
    assert f["request_time"] == "2026-12-12T09:59:58.000Z" and f["seen_time"] == "2026-12-12T10:00:00.000Z" and f["write_time"] == "2026-12-12T10:00:00.500Z"
    assert f["seconds_request_to_write"] == 2.5 and f["trigger"] == "decoy"
    assert r["snapshot_key"].startswith("snapshots/example-fw-block/") and r["hash_before"] != r["hash_after"]
    aws.get_text(cfg.snapshot_bucket, r["snapshot_key"])                                                          # the snapshot was written first
    assert ap.last_write(aws, cfg, "example-fw-block") == r["hash_after"]                                         # the drift check will agree
    ok = {k: v for k, v in r.items() if k != "gsi_state"}
    assert check_ledger_record(ok) == [], check_ledger_record(ok)
    assert [e["sk"] for e in aws.query_pk(cfg.ledger_table, r["pk"])].count("STATE") == 1


def test_the_proposal_id_is_the_slow_lanes_own_so_the_two_lanes_never_block_one_address_twice(env, monkeypatch):
    from reflex.heuristics import proposal_id
    aws, cfg = prepare(env, monkeypatch, policy())
    run(aws, cfg, logs_event(line()))
    assert rows(aws, cfg, "promoted")[0]["pk"] == proposal_id("watch_address", {"address": ATTACKER + "/32"})


def test_a_browser_looking_decoy_hit_is_left_to_the_slow_lane(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    for h in ({"name": "Referer", "value": "https://shop.example.com/"}, {"name": "Sec-Fetch-Mode", "value": "no-cors"}, {"name": "Accept", "value": "image/avif,image/webp"}):
        out = run(aws, cfg, logs_event(line(headers=[h], rid=h["name"])))
        assert out["triggers"] == 0
    assert block_set(aws, cfg) == set()


def test_guardduty_high_inbound_blocks_and_nothing_else_does(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    for e in (gd_event(severity=6.9, fid="aaaaaaaa11"), gd_event(direction="OUTBOUND", fid="bbbbbbbb22"), gd_event(ip="not-an-ip", fid="cccccccc33"),
              {"source": "aws.ec2", "detail": {}}, {"source": "aws.guardduty", "detail": {"id": "x"}}, "junk", None):
        assert run(aws, cfg, e)["blocked"] == 0
    out = run(aws, cfg, gd_event(severity=7.0, age=4.0))
    assert out["blocked"] == 1 and block_set(aws, cfg) == {ATTACKER + "/32"}
    r = rows(aws, cfg, "promoted")[0]
    assert r["proposal"]["source"]["name"] == "fast_guardduty" and r["fast"]["trigger"] == "guardduty" and r["fast"]["seconds_request_to_write"] == 4.5


def test_the_guardduty_floor_cannot_be_lowered_below_high():
    assert check_policy(dict(policy(), fast_lane={"mode": "enforce", "guardduty_min_severity": 4.0}))
    assert not check_policy(dict(policy(), fast_lane={"mode": "enforce", "guardduty_min_severity": 8.5}))


def test_a_guardduty_finding_about_an_established_client_is_not_blocked(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    boto3.client("s3").put_object(Bucket=cfg.work_bucket, Key=fastlane.ESTABLISHED_KEY, Body=json.dumps({"updated": NOW, "clients": [ATTACKER]}))
    out = run(aws, cfg, gd_event())
    assert out["established"] == 1 and out["blocked"] == 0
    # a decoy hit is not shielded by the established list unless the customer's setting says so (the slow lane's rule)
    assert run(aws, cfg, logs_event(line()))["blocked"] == 1


def test_honeytokens_a_path_and_a_header_value(env, monkeypatch):
    tok = "k9-Zq4vT8mXw2LpRn"
    pol = policy(fast_lane={"mode": "enforce", "honeytokens": [{"path": "/internal/ledger-7f3a"}, {"header": "x-reflex-key", "value": tok}]})
    aws, cfg = prepare(env, monkeypatch, pol)
    lab = ("awswaf:111122223333:rulegroup:example-fw-shadow:reflex:honeytoken",)
    assert run(aws, cfg, logs_event(line(ip=ATTACKER, uri="/internal/ledger-7f3a", labels=lab)))["blocked"] == 1
    assert run(aws, cfg, logs_event(line(ip=OTHER, uri="/", headers=[{"name": "X-Reflex-Key", "value": tok}], labels=lab)))["blocked"] == 1
    assert block_set(aws, cfg) == {ATTACKER + "/32", OTHER + "/32"}
    assert {r["proposal"]["source"]["name"] for r in rows(aws, cfg, "promoted")} == {"fast_honeytoken"}
    # a nearly right value, a prefix, another header, or the right path with a different case is not the token
    for bad in ({"name": "X-Reflex-Key", "value": tok + "x"}, {"name": "X-Reflex-Key", "value": tok[:-1]}, {"name": "X-Other", "value": tok}):
        assert run(aws, cfg, logs_event(line(ip="198.51.100.20", uri="/", headers=[bad], labels=lab, rid=bad["value"])))["triggers"] == 0
    assert run(aws, cfg, logs_event(line(ip="198.51.100.21", uri="/Internal/ledger-7f3a", labels=lab)))["triggers"] == 0


def test_a_label_alone_blocks_nothing_the_function_matches_the_policys_own_list(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    forged = line(ip=ATTACKER, uri="/not-a-decoy", labels=("awswaf:111122223333:rulegroup:example-fw-shadow:reflex:decoy", "reflex:honeytoken"))
    assert run(aws, cfg, logs_event(forged))["triggers"] == 0 and block_set(aws, cfg) == set()


# ---- hostile input -----------------------------------------------------------------------------------------------
def test_a_forged_record_cannot_block_a_never_block_address(env, monkeypatch):
    pol = policy(never_block=["198.51.100.0/28"], proxy_list=["198.51.100.64/26"], known_good=["198.51.100.128/26"])
    aws, cfg = prepare(env, monkeypatch, pol)
    ips = ["198.51.100.5", "198.51.100.70", "198.51.100.130"]
    for i, ip in enumerate(ips):
        o = run(aws, cfg, logs_event(line(ip=ip, rid=f"r{i}")))
        assert o["never_block"] == 1 and o["blocked"] == 0, ip
    # the WAF never-block set alone (not in the policy) is also honoured: the lane reads it every time
    _, tok = aws.get_ip_set(cfg.never_block_arn)
    aws.update_ip_set(cfg.never_block_arn, ["192.0.2.0/24", "198.51.100.0/28", "198.51.100.64/26", "198.51.100.128/26"], tok)
    assert run(aws, cfg, logs_event(line(ip="192.0.2.77", rid="z")))["never_block"] == 1
    assert block_set(aws, cfg) == set()
    # and the same through GuardDuty
    assert run(aws, cfg, gd_event(ip="198.51.100.5"))["never_block"] == 1


@pytest.mark.parametrize("ip", ["10.1.2.3", "127.0.0.1", "169.254.1.1", "192.168.0.9", "100.64.0.1", "224.0.0.5", "0.0.0.0", "2001:db8::1", "::1"])
def test_private_reserved_and_ipv6_addresses_are_never_blocked(env, monkeypatch, ip):
    aws, cfg = prepare(env, monkeypatch, policy())
    out = run(aws, cfg, logs_event(line(ip=ip)))
    assert out["blocked"] == 0 and block_set(aws, cfg) == set()


def test_a_forged_address_inside_a_header_or_the_path_blocks_only_the_real_client(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    evil = [{"name": "X-Note", "value": '"clientIp":"198.51.100.77","uri":"/.env"'}, {"name": "X-Forwarded-For", "value": OFFICE}]
    m = line(ip=ATTACKER, headers=evil)
    run(aws, cfg, logs_event(m))
    assert block_set(aws, cfg) == {ATTACKER + "/32"}
    # a message that is two records glued together, or text around a record, is not parsed as either
    assert run(aws, cfg, logs_event(m + m, "x" + line(ip=OTHER), line(ip=OTHER) + "tail"))["blocked"] == 0


def test_garbage_envelopes_and_oversize_payloads_are_dropped_not_raised(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    bomb = {"awslogs": {"data": base64.b64encode(gzip.compress(b'{"messageType":"DATA_MESSAGE","x":"' + b"a" * (9 * 1024 * 1024) + b'"}')).decode()}}
    for e in ({"awslogs": {"data": "!!!not base64"}}, {"awslogs": {"data": base64.b64encode(b"not gzip").decode()}}, {"awslogs": {}}, {"awslogs": None}, bomb,
              logs_event(line(), kind="CONTROL_MESSAGE"), logs_event("not json", "[]", "null", "{}", '{"httpRequest":1}', '{"httpRequest":{"clientIp":5}}'),
              {"records": []}, [], 7, "text"):
        assert run(aws, cfg, e)["blocked"] == 0
    assert block_set(aws, cfg) == set()


def test_a_stale_or_future_dated_record_is_refused(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    o1 = run(aws, cfg, logs_event(line(age=301.0, rid="old")))
    o2 = run(aws, cfg, logs_event(line(ip=OTHER, age=-120.0, rid="future")))
    assert o1["stale"] == 1 and o2["stale"] == 1 and block_set(aws, cfg) == set()
    assert run(aws, cfg, logs_event(line(age=299.0, rid="fresh")))["blocked"] == 1


def test_a_replayed_record_blocks_nothing_twice_even_after_the_block_ended(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    ev = logs_event(line(age=2.0, rid="one"))
    assert run(aws, cfg, ev)["blocked"] == 1
    again = run(aws, cfg, ev)
    assert again["blocked"] == 0 and again["replayed"] == 1 and len(rows(aws, cfg, "promoted")) == 1
    # the block ends (expiry runs in the apply stage)...
    enforce.expire(aws, cfg, load_policy(json.dumps(policy())), "2026-12-14T10:00:00Z")
    assert block_set(aws, cfg) == set() and len(rows(aws, cfg, "expired")) == 1
    # ...and the very same record, replayed by anyone, still blocks nothing: the record id is remembered for a day
    assert run(aws, cfg, ev)["replayed"] == 1 and block_set(aws, cfg) == set()
    # a new request from the same address is a new sighting: a new generation, single-use
    o = run(aws, cfg, logs_event(line(age=1.0, rid="two")))
    assert o["blocked"] == 1
    assert sorted(r["pk"] for r in rows(aws, cfg, "promoted"))[0].endswith("-g1") or any(r["pk"].endswith("-g1") for r in rows(aws, cfg, "promoted"))
    assert run(aws, cfg, logs_event(line(age=1.0, rid="three")))["already_blocked"] == 1


def test_a_live_row_stops_a_second_block_of_the_same_address(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    run(aws, cfg, logs_event(line(rid="a")))
    # the address leaves the set by a hand edit, but its row is still live: the generation rule says it is one block
    _, tok = aws.get_ip_set(cfg.block_set_arn)
    aws.update_ip_set(cfg.block_set_arn, [], tok)
    o = run(aws, cfg, logs_event(line(rid="b")))
    assert o["live"] == 1 and o["blocked"] == 0


def test_a_flood_of_decoy_hits_stops_at_the_caps_and_says_so(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    ev = logs_event(*[line(ip=f"198.51.100.{i}", rid=f"f{i}") for i in range(100, 200)])
    out = run(aws, cfg, ev)
    assert out["blocked"] == 20 and out["capped"] == 80 and len(block_set(aws, cfg)) == 20            # blocks_per_hour 20
    assert len(rows(aws, cfg, "promoted")) == 20
    again = run(aws, cfg, logs_event(*[line(ip=f"198.51.101.{i}", rid=f"g{i}") for i in range(1, 30)]))
    assert again["blocked"] == 0 and again["capped"] == 29                                          # the hour's cap counts the slow lane's blocks and the fast lane's together
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any(json.loads(aws.get_text(cfg.work_bucket, k))["type"] == "cap" for k in keys)


def test_the_total_cap_holds(env, monkeypatch):
    pol = policy(caps={"blocks_total": 3})
    aws, cfg = prepare(env, monkeypatch, pol)
    out = run(aws, cfg, logs_event(*[line(ip=f"198.51.102.{i}", rid=f"t{i}") for i in range(1, 8)]))
    assert out["blocked"] == 3 and out["capped"] == 4


def test_without_the_standing_block_rule_it_says_so_and_writes_nothing(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy(), rule=False)
    out = run(aws, cfg, logs_event(line()))
    assert out["no_block_rule"] == 1 and out["blocked"] == 0 and block_set(aws, cfg) == set()
    assert "no standing block rule" in rows(aws, cfg, "fast_observed")[0]["detail"]


def test_a_lock_conflict_with_the_slow_lane_is_retried_and_keeps_the_other_writers_entry(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    real, calls = Aws.update_ip_set, []

    def flaky(self, arn, addresses, token):
        calls.append(list(addresses))
        if len(calls) == 1:                                   # the slow lane wrote first: our token is old
            real(self, arn, ["192.0.2.0/25"], self.get_ip_set(arn)[1])
            raise LockTokenMismatch(arn)
        return real(self, arn, addresses, token)
    monkeypatch.setattr(Aws, "update_ip_set", flaky)
    assert run(aws, cfg, logs_event(line()))["blocked"] == 1
    assert block_set(aws, cfg) == {"192.0.2.0/25", ATTACKER + "/32"} and len(calls) == 2


def test_three_conflicts_in_a_row_give_up_and_say_so_without_marking_drift(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    monkeypatch.setattr(Aws, "update_ip_set", lambda self, arn, addresses, token: (_ for _ in ()).throw(LockTokenMismatch(arn)))
    out = run(aws, cfg, logs_event(line()))
    assert out["conflict"] == 1 and out["blocked"] == 0 and not ap.drift_marker(aws, cfg, "example-fw-block")


def test_a_drift_marker_stops_the_lane_as_it_stops_the_slow_lane(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    aws.put_item(cfg.ledger_table, {"pk": ap._drift_pk("example-fw-block"), "sk": ap.DRIFT_SK, "state": "drift_stopped", "updated": NOW, "detail": "x"})
    out = run(aws, cfg, logs_event(line()))
    assert out["drift"] == 1 and out["blocked"] == 0 and block_set(aws, cfg) == set()


def test_the_function_can_write_nothing_but_the_block_set(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    writes = []
    for fn in ("update_rule_group", "update_ip_set"):
        orig = getattr(Aws, fn)
        monkeypatch.setattr(Aws, fn, lambda self, arn, *a, _o=orig, _f=fn, **k: (writes.append((_f, arn.split("/")[2])), _o(self, arn, *a, **k))[1])
    run(aws, cfg, logs_event(line(), line(ip=OTHER, rid="o")))
    run(aws, cfg, gd_event(ip="198.51.100.30"))
    assert set(writes) == {("update_ip_set", "example-fw-block")}


# ---- the slow lane re-examines every fast-lane block ---------------------------------------------------------------
def test_the_slow_lane_keeps_a_sound_block_and_records_why(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    run(aws, cfg, logs_event(line()))
    out = stages.score_stage(aws, cfg, "2026-12-12T10:20:00Z")
    assert out["fast_kept"] == 1 and out["fast_released_marked"] == 0
    r = rows(aws, cfg, "promoted")[0]
    assert r["review"]["verdict"] == "kept" and "proxies passed" in r["review"]["why"]
    assert stages.score_stage(aws, cfg, "2026-12-12T10:21:00Z").get("fast_kept", 0) == 0          # reviewed once
    assert stages.apply_stage(aws, cfg, "2026-12-12T10:25:00Z")["fast_released"] == 0 and block_set(aws, cfg) == {ATTACKER + "/32"}


def test_the_slow_lane_releases_a_block_that_has_since_been_listed_and_records_why(env, monkeypatch):
    aws, cfg = prepare(env, monkeypatch, policy())
    run(aws, cfg, logs_event(line()))
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Overwrite=True,
                                      Value=json.dumps(policy(known_good=[ATTACKER + "/32"], never_block=[OFFICE + "/32"])))
    stages.score_stage(aws, cfg, "2026-12-12T10:20:00Z")
    assert rows(aws, cfg, "promoted")[0]["review"]["verdict"] == "release"
    out = stages.apply_stage(aws, cfg, "2026-12-12T10:25:00Z")
    assert out["fast_released"] == 1 and block_set(aws, cfg) == set()
    (r,) = rows(aws, cfg, "rolled_back")
    assert r["actor"]["name"] == "fast_lane_review" and "released by the slow lane's review" in r["detail"] and "known-good" in r["detail"]
    assert r["fast"]["trigger"] == "decoy" and r["review"]["verdict"] == "release"          # what the lane did stays on the row


def test_the_slow_lane_releases_an_established_client_named_by_guardduty(env, monkeypatch):
    pol = policy(expiry={"address_hours": 72})
    aws, cfg = pipe.setup(env, monkeypatch, pol, ["waf_history.jsonl"])
    standing.standing_stage(aws, cfg, load_policy(json.dumps(pol)), NOW)
    est = sorted(__import__("reflex.scoring", fromlist=["x"]).established_clients([r for r in (__import__("reflex.waf_summary", fromlist=["x"]).parse_waf_line(x) for x in
                 (pipe.FIX / "waf_history.jsonl").read_text().splitlines()) if r], 3))
    assert est, "the fixture has established clients"
    run(aws, cfg, gd_event(ip=est[0]))                                   # not in the established list yet (the list is built by the score stage)
    assert block_set(aws, cfg) == {est[0] + "/32"}
    stages.score_stage(aws, cfg, "2026-12-13T10:30:00Z")
    r = rows(aws, cfg, "promoted")[0]
    assert r["review"]["verdict"] == "release" and "established" in r["review"]["why"]
    assert stages.apply_stage(aws, cfg, "2026-12-13T10:35:00Z")["fast_released"] == 1 and block_set(aws, cfg) == set()
    # and the list the function reads is now there, so the same finding is refused the next time
    assert est[0] in fastlane.fast_established(aws, cfg)
    out = run(aws, cfg, gd_event(ip=est[0], fid="ffffffff00ffffffff", age=1.0), Clock())
    assert out["established"] == 1 and out["blocked"] == 0


def test_the_established_list_is_rebuilt_at_most_every_six_hours(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, policy(), ["waf_history.jsonl"])
    stages.score_stage(aws, cfg, "2026-12-13T10:00:00Z")
    d = aws.get_json(cfg.work_bucket, fastlane.ESTABLISHED_KEY)
    assert d["updated"] == "2026-12-13T10:00:00Z" and d["clients"]
    assert not fastlane.fast_established_stale(aws, cfg, "2026-12-13T15:59:00Z") and fastlane.fast_established_stale(aws, cfg, "2026-12-13T16:00:00Z")


def test_the_score_stage_does_nothing_new_while_the_lane_is_off(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"version": 1, "mode": "observe", "model": "off"})
    assert stages.score_stage(aws, cfg, "2026-12-13T10:00:00Z") == {"cleared": 0, "scored": 0}
    assert not aws.object_exists(cfg.work_bucket, fastlane.ESTABLISHED_KEY)


# ---- the report -------------------------------------------------------------------------------------------------------
def test_the_weekly_report_gives_the_median_and_worst(env, monkeypatch):
    from reflex import report
    aws, cfg = prepare(env, monkeypatch, policy())
    for i, age in enumerate((1.0, 3.0, 9.0)):
        run(aws, cfg, logs_event(line(ip=f"198.51.100.{40 + i}", age=age, rid=f"w{i}")), Clock())
    st = fastlane.fast_stats(aws, cfg, "2026-12-05T00:00:00Z")
    assert st["blocks"] == 3 and st["blocks_median_worst"] == (3.5, 9.5)
    report.weekly(aws, cfg, "2026-12-14T08:00:00Z")
    f = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    w = [x for x in f if x["type"] == "weekly_report"][0]
    assert w["data"]["fast_lane_blocks_median_s"] == "3.5" and w["data"]["fast_lane_blocks_worst_s"] == "9.5" and "median 3.5 s, worst 9.5 s" in w["desc"]


# ---- the standing rules: WAF's own inline reactions ------------------------------------------------------------------
def shadow_rules(aws, cfg):
    return {r["Name"]: r for r in aws.get_rule_group(cfg.shadow_group_arn)[0].get("Rules", [])}


def enforce_rules(aws, cfg):
    return {r["Name"]: r for r in aws.get_rule_group(cfg.enforce_group_arn)[0].get("Rules", [])}


def stand(aws, cfg, pol, now=NOW):
    return standing.standing_stage(aws, cfg, load_policy(json.dumps(pol)), now)


def test_standing_rules_are_count_in_shadow_and_block_only_in_enforce_when_asked(env, monkeypatch):
    pol = policy(fast="off", inline={"decoys": "count", "rate": "count", "rate_limit": 500, "rate_window_s": 120}, mode="enforce")
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    out = stand(aws, cfg, pol)
    s = shadow_rules(aws, cfg)
    assert rb.decoy_rule_name("/.env") in s and rb.INLINE_RATE in s and out["standing_added"] == 2
    assert all(r["Action"] == {"Count": {}} for r in s.values() if r["Name"] != rb.WATCH_RULE)
    assert s[rb.decoy_rule_name("/.env")]["RuleLabels"] == [{"Name": rb.LABEL_DECOY}]
    rate = s[rb.INLINE_RATE]["Statement"]["AndStatement"]["Statements"][0]["RateBasedStatement"]
    assert rate["Limit"] == 500 and rate["EvaluationWindowSec"] == 120 and rate["AggregateKeyType"] == "IP"
    assert enforce_rules(aws, cfg) == {}                                      # `count` never reaches the enforce group
    assert stand(aws, cfg, pol)["standing_added"] == 0                        # idempotent: nothing written twice


def test_inline_block_writes_the_answering_decoy_and_the_rate_block_in_enforce_mode_only(env, monkeypatch):
    pol = policy(fast="off", inline={"decoys": "block", "rate": "block"})
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    obs = dict(pol, mode="observe")
    boto3.client("ssm").put_parameter(Name=cfg.policy_param, Type="String", Overwrite=True, Value=json.dumps(obs))
    stand(aws, cfg, obs)
    assert enforce_rules(aws, cfg) == {} and rb.INLINE_RATE in shadow_rules(aws, cfg)         # observe: Count only
    stand(aws, cfg, pol)
    e = enforce_rules(aws, cfg)
    assert set(e) == {rb.answer_rule_name("/.env"), rb.INLINE_RATE}
    assert e[rb.INLINE_RATE]["Action"] == {"Block": {}} and "CustomResponse" in e[rb.answer_rule_name("/.env")]["Action"]["Block"]
    assert e[rb.answer_rule_name("/.env")]["RuleLabels"] == [{"Name": rb.LABEL_DECOY}]
    for r in e.values():                                                       # the same self-check as every promotion, and the never-block wrapper
        assert rb.enforce_rule_problems(r, cfg.block_set_arn, cfg.never_block_arn) == []


def test_standing_writes_nothing_while_halted_and_skips_a_rate_rule_over_a_protected_path(env, monkeypatch):
    pol = policy(fast="off", inline={"rate": "block"}, protected_paths=["/checkout"])
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    assert stand(aws, cfg, pol)["standing_added"] == 0 and rb.INLINE_RATE not in shadow_rules(aws, cfg)      # prefix "/" covers /checkout
    pol2 = policy(fast="off", inline={"rate": "count", "rate_path_prefix": "/api"})
    stand(aws, cfg, pol2)
    assert rb.INLINE_RATE in shadow_rules(aws, cfg)
    boto3.client("ssm").put_parameter(Name=cfg.halt_param, Type="String", Value="halted")
    pol3 = policy(fast="enforce", inline={"decoys": "block"})
    assert stand(aws, cfg, pol3) == {"standing_added": 0, "standing_removed": 0, "standing_problem": 0}


def test_the_fast_lane_standing_rules_label_the_honeytokens_and_the_block_rule_appears_only_for_enforce(env, monkeypatch):
    pol = policy(fast_lane={"mode": "enforce", "honeytokens": [{"path": "/internal/ledger-7f3a"}, {"header": "x-reflex-key", "value": "k9-Zq4vT8mXw2LpRn"}]})
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    stand(aws, cfg, pol)
    s = shadow_rules(aws, cfg)
    honey = [r for n, r in s.items() if n.startswith(rb.HONEY_PREFIX)]
    assert len(honey) == 2 and all(r["Action"] == {"Count": {}} and r["RuleLabels"] == [{"Name": rb.LABEL_HONEY}] for r in honey)
    assert rb.decoy_rule_name("/.env") in s                                    # the fast lane's decoy trigger needs the labelled rule
    e = enforce_rules(aws, cfg)
    assert set(e) == {rb.BLOCK_RULE} and e[rb.BLOCK_RULE]["Action"] == {"Block": {}}
    # a honeytoken taken out of the policy leaves the shadow group; the decoy rule stays (it may be the slow lane's too)
    stand(aws, cfg, policy(fast_lane={"mode": "enforce", "honeytokens": [{"path": "/internal/ledger-7f3a"}]}), "2026-12-12T10:05:00Z")
    assert len([n for n in shadow_rules(aws, cfg) if n.startswith(rb.HONEY_PREFIX)]) == 1
    # the lane off: no honeytoken rule is wanted
    stand(aws, cfg, policy(fast="off"), "2026-12-12T10:10:00Z")
    assert not [n for n in shadow_rules(aws, cfg) if n.startswith(rb.HONEY_PREFIX)]


def test_the_apply_stage_runs_the_standing_rules(env, monkeypatch):
    pol = policy(inline={"decoys": "count"})
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    out = stages.apply_stage(aws, cfg, NOW)
    assert out["standing_added"] >= 2 and rb.BLOCK_RULE in enforce_rules(aws, cfg)


# ---- the policy ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [
    {"fast_lane": {"mode": "yes"}}, {"fast_lane": {"mode": "off", "max_age_seconds": 5}}, {"fast_lane": {"honeytokens": [{"path": "/x"}]}},
    {"fast_lane": {"honeytokens": [{"header": "X-Upper", "value": "k9-Zq4vT8mXw2LpRn"}]}}, {"fast_lane": {"honeytokens": [{"header": "x-a", "value": "short"}]}},
    {"fast_lane": {"honeytokens": [{"header": "x-a", "value": "has a space in it ok"}]}}, {"fast_lane": {"honeytokens": [{"path": "/x", "header": "y"}]}},
    {"fast_lane": {"honeytokens": ["/internal/x"] }}, {"fast_lane": {"honeytokens": [{"path": "/internal/%d" % i} for i in range(21)]}},
    {"fast_lane": {"unknown": 1}}, {"inline": {"rate": "maybe"}}, {"inline": {"rate_window_s": 45}}, {"inline": {"rate_limit": 5}},
    {"inline": {"rate_path_prefix": "api"}}, {"inline": {"decoys": True}}])
def test_a_bad_fast_lane_or_inline_setting_is_refused(bad):
    assert check_policy(dict(bad)), bad


def test_the_defaults_leave_everything_off():
    p = load_policy(json.dumps({"version": 1}))
    assert p["fast_lane"]["mode"] == "off" and p["inline"] == {"decoys": "off", "rate": "off", "rate_limit": 1000, "rate_window_s": 300, "rate_path_prefix": "/", "tool_tokens": []}
    assert standing.standing_wanted(__import__("reflex.config", fromlist=["x"]).Config(names=__import__("reflex.names", fromlist=["x"]).Names()), p) == ([], [])


def test_the_lambda_handler_runs_the_lane_end_to_end_and_logs_counts_only(env, monkeypatch, caplog):
    from reflex import config, handlers
    aws, cfg = prepare(env, monkeypatch, policy())
    monkeypatch.setattr(config, "from_env", lambda env=None: cfg)
    monkeypatch.setattr(handlers, "Aws", lambda: aws)
    monkeypatch.setattr(fastlane, "fast_clock", lambda: BASE)
    with caplog.at_level("INFO"):
        out = handlers.fast_handler(logs_event(line(age=0.0)), None)
    assert out["blocked"] == 1 and block_set(aws, cfg) == {ATTACKER + "/32"}
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert '"stage": "fast"' in logged and ATTACKER not in logged and "/.env" not in logged          # counts only: no address, no path in the log


# ---- observe mode keeps one row per address AND trigger kind per hour (found by the lab: a second kind from the same address was hidden) -------
def test_observe_records_each_trigger_kind_of_one_address_and_counts_addresses_and_triggers_apart(env, monkeypatch):
    from reflex import report
    pol = policy(fast="observe", fast_lane={"mode": "observe", "honeytokens": [{"path": "/internal/ledger-7f3a"}]})
    aws, cfg = prepare(env, monkeypatch, pol)
    run(aws, cfg, logs_event(line(uri="/.env", rid="d1")), Clock())
    out = run(aws, cfg, logs_event(line(uri="/internal/ledger-7f3a", rid="h1", age=1.0)), Clock())
    assert out["observed"] == 1                                                      # the honeytoken is not hidden by the decoy row
    run(aws, cfg, logs_event(line(uri="/.env", rid="d2")), Clock())                  # the same kind in the same hour: still one row
    run(aws, cfg, logs_event(line(ip=OTHER, uri="/.env", rid="d3")), Clock())
    st = fastlane.fast_stats(aws, cfg, "2026-12-05T00:00:00Z")
    assert st["observed"] == 3 and st["observed_addresses"] == 2 and st["observed_by_kind"] == {"decoy": 2, "honeytoken": 1}
    report.weekly(aws, cfg, "2026-12-14T08:00:00Z")
    w = [x for x in (json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")) if x["type"] == "weekly_report"][0]
    assert w["data"]["fast_lane_would_have_blocked"] == "3" and w["data"]["fast_lane_would_have_blocked_addresses"] == "2"
    assert "3 would-have-blocked triggers from 2 addresses (decoy 2, honeytoken 1)" in w["desc"]


def test_observe_rows_are_bounded_to_three_per_address_and_hour_in_a_batch(env, monkeypatch):
    pol = policy(fast="observe", fast_lane={"mode": "observe", "honeytokens": [{"path": "/internal/ledger-7f3a"}, {"path": "/internal/other-9b2c"}]})
    aws, cfg = prepare(env, monkeypatch, pol)
    msgs = [line(uri=u, rid=f"b{i}") for i, u in enumerate(["/.env", "/internal/ledger-7f3a", "/internal/other-9b2c"] * 50)]
    out = run(aws, cfg, logs_event(*msgs), Clock())
    assert out["triggers"] == 2 and out["observed"] == 2                         # the two kinds present; each at most once per address and run
    out = run(aws, cfg, logs_event(*msgs), Clock())
    assert len(rows(aws, cfg, "fast_observed")) == 2                             # ...and the hour's rows do not grow
