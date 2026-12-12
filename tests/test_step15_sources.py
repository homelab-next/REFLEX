"""Step 15: GuardDuty as a source (with the unusual-port second opinion), first-seen generalised (new port,
new country, rare destination, the learning period, group keys, known connections), login pressure and rate
tuning, and the weekly report."""
import dataclasses
import gzip
import json

import boto3
import pytest

import cfn
import pipe
from helpers import FIX
from reflex import connectors, events as ev, guardduty, handlers, heuristics, report, stages
from reflex.contracts import check_policy, check_first_seen_record, default_policy, load_policy
from reflex.first_seen import MemoryStore, country_of, load_country_table, process
from reflex.flow import FLOW_FORMAT, summarise_flow
from reflex.waf_summary import summarise_waf

NOW = "2026-12-12T10:16:00Z"


def gd(name):
    return json.loads((FIX / name).read_text())


# ---- GuardDuty parsing: every field is hostile until it matches a pattern ---------------------------------------------
def test_a_finding_becomes_one_small_record():
    r = guardduty.parse_finding(gd("guardduty_inbound.json"))
    assert r == {"id": "11112222333344445555666677778888", "type": "UnauthorizedAccess:EC2/SSHBruteForce", "severity": 5.0,
                 "time": "2026-12-12T10:04:00Z", "instance": "i-0abc1234567890def", "remote_ip": "203.0.113.50",
                 "direction": "INBOUND", "port": 51000}
    assert guardduty.parse_finding(json.dumps(gd("guardduty_unusual_port.json")))["type"] == "Behavior:EC2/NetworkPortUnusual"


@pytest.mark.parametrize("mutate", [
    lambda d: d["detail"].update(type="Bad\nType <script>"),
    lambda d: d["detail"].update(id="../../x"),
    lambda d: d["detail"].update(severity="high"),
    lambda d: d["detail"].update(severity=99),
    lambda d: d.update(source="aws.evil"),
    lambda d: d["detail"].pop("type"),
    lambda d: d["detail"].update(updatedAt="yesterday", createdAt="x") or d.pop("time"),
])
def test_a_finding_that_does_not_match_is_dropped_whole(mutate):
    d = gd("guardduty_inbound.json")
    mutate(d)
    assert guardduty.parse_finding(d) is None
    for junk in (None, "", "not json", "[]", 5, b"\xff"):
        assert guardduty.parse_finding(junk) is None


def test_bad_remote_and_instance_are_dropped_but_the_finding_is_kept():
    d = gd("guardduty_inbound.json")
    d["detail"]["service"]["action"]["networkConnectionAction"]["remoteIpDetails"]["ipAddressV4"] = "999.1.1.1; rm -rf /"
    d["detail"]["resource"]["instanceDetails"]["instanceId"] = "i-<script>"
    r = guardduty.parse_finding(d)
    assert r["remote_ip"] is None and r["instance"] is None
    alert = guardduty.to_alert(r)
    assert "rm -rf" not in json.dumps(alert) and "<script>" not in json.dumps(alert)


def test_the_ingest_function_stores_a_record_and_a_finding_and_drops_poison(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {}, [])
    for k, v in {"WORK_BUCKET": cfg.work_bucket, "PREFIX": "example-fw"}.items():
        monkeypatch.setenv(k, v)
    body = json.dumps(gd("guardduty_inbound.json"))
    out = handlers.guardduty_handler({"Records": [{"body": body}, {"body": "garbage"}, {"body": body}]})
    assert out == {"ingested": 2, "dropped": 1}
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, "guardduty/")]
    assert len(keys) == 1                                           # the same finding twice is one record
    f = json.loads(aws.get_text(cfg.work_bucket, next(k for k, _ in aws.list_keys(cfg.work_bucket, "findings/"))))
    assert f["type"] == "guardduty" and f["severity"] == "medium" and f["data"]["remote"] == "203.0.113.50"
    e = ev.finding_generic(f, "111122223333", "us-east-1")
    assert e["class_uid"] == 2004


# ---- "GuardDuty says so" ---------------------------------------------------------------------------------------------------
def summary_with(ip, requests=40):
    return {"addresses": [{"ip": ip, "requests": requests}], "decoy_hits": [], "actors": [], "login": []}


def test_a_listed_inbound_finding_whose_address_is_in_the_logs_proposes_the_watch_set():
    pol = default_policy()
    rec = guardduty.parse_finding(gd("guardduty_inbound.json"))
    out = heuristics.guardduty_says_so(summary_with("203.0.113.50"), pol, NOW, [rec])
    assert [(p["kind"], p["fields"], p["source"]) for p in out] == [("watch_address", {"address": "203.0.113.50/32"}, {"type": "heuristic", "name": "guardduty"})]
    assert heuristics.guardduty_says_so(summary_with("203.0.113.51"), pol, NOW, [rec]) == []                 # not in the firewall logs
    assert heuristics.guardduty_says_so(summary_with("198.51.100.77"), pol, NOW, [guardduty.parse_finding(gd("guardduty_finding.json"))]) == []   # OUTBOUND: the remote is the victim
    pol["guardduty"]["types"] = []
    assert heuristics.guardduty_says_so(summary_with("203.0.113.50"), pol, NOW, [rec]) == []                 # not a listed type


def test_the_proposal_goes_through_propose_and_validate_like_any_other(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"mode": "observe"}, ["waf_history.jsonl", "waf_decoy_probe.jsonl"])
    rec = dict(guardduty.parse_finding(gd("guardduty_inbound.json")), remote_ip="198.51.100.10")      # an ordinary-looking client with 10 requests
    aws.put_object(cfg.work_bucket, "guardduty/2026-12-12/x.json", json.dumps(rec))
    stages.summarise(aws, cfg, pipe.T1)
    stages.propose(aws, cfg, pipe.T1)
    mine = [r for r in pipe.ledger(aws, cfg, "proposed").values() if r["proposal"]["source"]["name"] == "guardduty"]
    assert [r["proposal"]["fields"] for r in mine] == [{"address": "198.51.100.10/32"}]
    assert stages.validate(aws, cfg, pipe.T1)["rejected"] == 0
    assert mine[0]["pk"] in pipe.ledger(aws, cfg, "validated")


# ---- first-seen, generalised ------------------------------------------------------------------------------------------------
HDR = FLOW_FORMAT.replace("${", "").replace("}", "")


def fl(dst, dp, src="10.0.1.10", inst="i-0abc1234567890def", sp=49152, flags=19, t=0, direction="egress"):
    return (f"2 111122223333 eni-0aaa1111bbbb2222c {src} {dst} {sp} {dp} 6 20 3000 {1797069600 + t} {1797069660 + t} "
            f"ACCEPT OK {inst} {direction} {flags} {src} {dst}")


def rows_of(*lines, policy=None):
    return summarise_flow([HDR, *lines], policy or default_policy())["outbound"]


AFTER = "2026-12-20T10:00:00Z"          # past the 7 days of learning that start at LEARN


def after_learning(store, pol=None):
    process([], store, pol or default_policy(), "2026-12-01T00:00:00Z")      # learning starts long ago


def types(found):
    return sorted(f["type"] for f in found)


def test_ports_above_1023_count_as_openers_only_from_an_ephemeral_source_port():
    ok = rows_of(fl("198.51.100.90", 4444))
    assert [(r["port"], r["source_ip"]) for r in ok] == [(4444, "10.0.1.10")]
    assert rows_of(fl("198.51.100.90", 8080, sp=8080, flags=18)) == []                 # a reply from a service on 8080: not an opener
    assert rows_of(fl("198.51.100.90", 40000)) == []                                    # to an ephemeral port: not read as an opener
    assert rows_of(fl("198.51.100.90", 443, sp=1100, flags=2))                           # a lone SYN is an opener from any source port of 1024 or more
    assert rows_of(fl("198.51.100.90", 443, sp=1100)) == []                              # SYN and ACK together from a non-ephemeral port is ambiguous (v0.1.1): not read as an opener


def test_a_new_port_is_one_finding_and_a_known_port_is_silent():
    st = MemoryStore()
    after_learning(st)
    pol = default_policy()
    f = process(rows_of(fl("198.51.100.90", 8443)), st, pol, AFTER)
    assert types(f) == ["new_port", "rare_destination"] and f[0]["severity"] == "medium"
    assert process(rows_of(fl("198.51.100.90", 8443)), st, pol, AFTER) == []                 # the pair is known now
    f2 = process(rows_of(fl("198.51.100.91", 8443)), st, pol, AFTER)                         # same port, new destination: not a new port
    assert "new_port" not in types(f2)
    f3 = process(rows_of(fl("198.51.100.91", 9000)), st, pol, AFTER)
    assert "new_port" in types(f3)
    for rec_ in st.items.values():
        if "first_seen" in rec_:
            assert rec_["ttl"] > 0


def test_ssh_stays_first_and_alone_and_alerts_on_day_one():
    st = MemoryStore()
    f = process(rows_of(fl("198.51.100.77", 22)), st, default_policy(), "2026-12-12T10:15:00Z")
    assert types(f) == ["first_time_outbound"] and f[0]["data"]["during_learning"] == "true"


def test_nothing_else_alerts_during_the_learning_period_but_everything_is_recorded():
    st = MemoryStore()
    pol = default_policy()
    t = "2026-12-12T10:15:00Z"
    assert process(rows_of(fl("198.51.100.90", 8443), fl("198.51.100.80", 443)), st, pol, t) == []
    assert ("i-0abc1234567890def", "port#8443") in st.items and ("i-0abc1234567890def", "198.51.100.0/24|443") in st.items
    # the same pairs after the learning period are known, not new
    assert process(rows_of(fl("198.51.100.90", 8443)), st, pol, "2026-12-30T00:00:00Z") == []


def test_a_busy_port_is_recorded_by_its_slash_24():
    st = MemoryStore()
    after_learning(st)
    pol = default_policy()
    f = process(rows_of(fl("198.51.100.80", 443)), st, pol, AFTER)
    assert "new_port" in types(f) and ("i-0abc1234567890def", "198.51.100.0/24|443") in st.items
    assert process(rows_of(fl("198.51.100.99", 443)), st, pol, AFTER) == []                  # another address of the same /24: nothing new
    assert types(process(rows_of(fl("203.0.113.8", 443)), st, pol, AFTER)) == ["rare_destination"]    # another /24 is a new pair
    assert all(check_first_seen_record(dict(r, pk=k[0], sk=k[1])) == [] for k, r in st.items.items() if "first_seen" in r)


def test_a_new_country_needs_the_customers_own_table_and_fires_once_per_source_and_country():
    table = load_country_table({"ranges": [["203.0.113.0/24", "XA"], ["198.51.100.0/24", "XB"], ["198.51.100.64/26", "XC"], ["bad", "ZZ"], ["192.0.2.0/24", "toolong"]]})
    assert country_of("203.0.113.9", table) == "XA" and country_of("198.51.100.70", table) == "XC" and country_of("198.51.100.9", table) == "XB"
    assert country_of("192.0.2.1", table) is None and country_of("203.0.113.9", None) is None
    assert load_country_table({"ranges": []}) is None and load_country_table("junk") is None
    st = MemoryStore()
    after_learning(st)
    pol = default_policy()
    f = process(rows_of(fl("203.0.113.9", 8443)), st, pol, AFTER, table)
    assert "new_country" in types(f) and next(x for x in f if x["type"] == "new_country")["data"]["country"] == "XA"
    f2 = process(rows_of(fl("203.0.113.10", 8444)), st, pol, AFTER, table)                   # the same country again: not new
    assert "new_country" not in types(f2)
    pol2 = default_policy()
    pol2["first_seen"]["new_country"] = False
    assert "new_country" not in types(process(rows_of(fl("198.51.100.9", 9443)), st, pol2, AFTER, table))
    # no table: no country finding, and no failure
    assert "new_country" not in types(process(rows_of(fl("198.51.100.40", 7000)), MemoryStore(), pol, AFTER, None))


def test_a_rare_destination_is_one_few_machines_contacted():
    st = MemoryStore()
    after_learning(st)
    pol = default_policy()
    a = process(rows_of(fl("203.0.113.30", 7000)), st, pol, AFTER)
    assert "rare_destination" in types(a)
    other = rows_of(fl("203.0.113.30", 7000, src="10.0.1.11", inst="i-0abc1234567890aaa"))
    b = process(other, st, pol, AFTER)                           # a second machine: two machines now know it, no longer rare
    assert "rare_destination" not in types(b)
    pol["first_seen"]["rare_destination"] = False
    assert "rare_destination" not in types(process(rows_of(fl("203.0.113.31", 7001)), st, pol, AFTER))


def test_connections_the_customer_knows_are_recorded_and_never_alerted():
    st = MemoryStore()
    after_learning(st)
    pol = default_policy()
    pol["first_seen"]["known"] = ["203.0.113.0/24", "198.51.100.7/32|8443"]
    assert process(rows_of(fl("203.0.113.44", 6000), fl("198.51.100.7", 8443), fl("203.0.113.45", 22)), st, pol, AFTER) == []
    assert types(process(rows_of(fl("198.51.100.7", 8444)), st, pol, AFTER)) != []            # the port is part of the entry
    assert check_policy({"first_seen": {"known": ["203.0.113.0/24|99999"]}}) and check_policy({"first_seen": {"known": ["198.51.100.7/32|8443"]}}) == []


def test_group_keys_stop_replaced_machines_looking_new():
    pol = default_policy()
    pol["first_seen"]["groups"] = [{"name": "web", "cidr": "10.0.1.0/24"}]
    st = MemoryStore()
    after_learning(st)
    process(rows_of(fl("203.0.113.60", 7000)), st, pol, AFTER)
    again = rows_of(fl("203.0.113.60", 7000, src="10.0.1.77", inst="i-0fffffffffffffff0"))   # a replacement instance, same range
    assert again[0]["source"] != "i-0abc1234567890def"
    assert process(again, st, pol, AFTER) == [] and ("group#web", "port#7000") in st.items
    pol2 = default_policy()
    pol2["first_seen"]["group_by"] = "subnet"
    st2 = MemoryStore()
    after_learning(st2)
    process(rows_of(fl("203.0.113.60", 7000), policy=pol2), st2, pol2, AFTER)
    assert ("subnet#10.0.1.0/24", "203.0.113.60|7000") in st2.items
    assert process(rows_of(fl("203.0.113.60", 7000, src="10.0.1.99", inst="i-0fffffffffffffff1"), policy=pol2), st2, pol2, AFTER) == []
    for bad in ({"groups": [{"name": "Web Server!", "cidr": "10.0.1.0/24"}]}, {"groups": [{"name": "x", "cidr": "nope"}]}, {"group_by": "tag"}, {"busy_ports": [0]}):
        assert check_policy({"first_seen": bad})


def test_a_flood_of_new_connections_is_one_flood_event_with_counts_and_changes_no_baseline():
    st = MemoryStore()
    after_learning(st)
    meta = st.get_meta()
    lines = [fl(f"203.0.113.{i}", 7000 + i, t=i) for i in range(1, 30)]
    before = dict(st.items)
    f = process(rows_of(*lines), st, default_policy(), AFTER)
    assert len(f) == 1 and f[0]["type"] == "first_seen_flood" and "new_port" in f[0]["data"] and f[0]["data"]["total"].isdigit()
    assert st.get_meta() == meta and st.items == before                  # nothing recorded, learning not restarted
    # a quiet connection after the flood is alerted normally (learning was not restarted, so it is not silenced)
    g = process(rows_of(fl("198.51.100.200", 22)), st, default_policy(), AFTER)
    assert [x["type"] for x in g] == ["first_time_outbound"]


def test_dynamo_backs_the_same_behaviour(env):
    from reflex.first_seen import DynamoStore
    aws, cfg = env
    st = DynamoStore(aws, cfg.first_seen_table)
    after_learning(st)
    a = process(rows_of(fl("203.0.113.30", 7000)), st, default_policy(), AFTER)
    assert types(a) == ["new_port", "rare_destination"]
    b = process(rows_of(fl("203.0.113.30", 7000, src="10.0.1.11", inst="i-0abc1234567890aaa")), st, default_policy(), AFTER)
    assert "rare_destination" not in types(b)
    assert aws.count_pk(cfg.first_seen_table, "dest#203.0.113.30", 10) == 2


# ---- the second opinion --------------------------------------------------------------------------------------------------------
def flow_in_bucket(aws, cfg, lines):
    body = "\n".join([HDR, *lines]) + "\n"
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key="AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/12/a.log.gz", Body=gzip.compress(body.encode()))


def findings(aws, cfg):
    return [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]


def run_first_seen(env, monkeypatch, gd_files, before):
    aws, cfg = pipe.setup(env, monkeypatch, {}, [])
    flow_in_bucket(aws, cfg, [fl("198.51.100.77", 22, t=10)])
    recs = [guardduty.parse_finding(gd(n)) for n in gd_files]
    for i, r in enumerate(recs):
        aws.put_object(cfg.work_bucket, f"guardduty/2026-12-12/{i}.json", json.dumps(r))
    if before:
        stages.summarise(aws, cfg, pipe.T1)
        out = stages.first_seen(aws, cfg, pipe.T1)
    else:
        for r in recs:
            boto3.client("s3").delete_object(Bucket=cfg.work_bucket, Key=f"guardduty/2026-12-12/{recs.index(r)}.json")
        stages.summarise(aws, cfg, pipe.T1)
        out = stages.first_seen(aws, cfg, pipe.T1)
        for i, r in enumerate(recs):
            aws.put_object(cfg.work_bucket, f"guardduty/2026-12-12/{i}.json", json.dumps(r))
        out2 = stages.first_seen(aws, cfg, "2026-12-12T10:30:00Z")
        out = {"findings": out["findings"], "raised": out2["raised"]}
    return aws, cfg, out


@pytest.mark.parametrize("before", [True, False])
def test_guardduty_and_the_first_seen_table_agreeing_raise_the_severity_one_step(env, monkeypatch, before):
    aws, cfg, out = run_first_seen(env, monkeypatch, ["guardduty_unusual_port.json"], before)
    ssh = [f for f in findings(aws, cfg) if f["type"] == "first_time_outbound"]
    assert len(ssh) == 1 and ssh[0]["severity"] == "high" and ssh[0]["data"]["second_opinion"] == "guardduty"
    assert "raised one step" in ssh[0]["desc"]
    assert out["findings"] + out["raised"] >= 1


def test_neither_depends_on_the_other_and_a_different_machine_or_an_old_finding_changes_nothing(env, monkeypatch):
    aws, cfg, _ = run_first_seen(env, monkeypatch, [], True)
    assert [f["severity"] for f in findings(aws, cfg) if f["type"] == "first_time_outbound"] == ["medium"]
    pol = default_policy()
    f = {"type": "first_time_outbound", "severity": "medium", "time": "2026-12-12T10:16:00Z", "desc": "d", "data": {"source": "i-0abc1234567890def"}}
    rec = guardduty.parse_finding(gd("guardduty_unusual_port.json"))
    assert guardduty.second_opinion(f, [rec], pol)["severity"] == "high"
    assert guardduty.second_opinion(dict(f, data={"source": "i-0abc1234567890aaa"}), [rec], pol) is None
    assert guardduty.second_opinion(dict(f, time="2026-12-12T12:30:00Z"), [rec], pol) is None          # more than an hour apart
    assert guardduty.second_opinion(dict(f, type="rare_destination"), [rec], pol) is None
    assert guardduty.second_opinion(dict(f, data={"source": "group#web"}), [rec], pol) is None
    assert guardduty.second_opinion(dict(f, severity="critical"), [rec], pol)["severity"] == "critical"   # the top of the ladder stays there
    assert guardduty.raise_one_step("low") == "medium"


# ---- login pressure and rate tuning ----------------------------------------------------------------------------------------------
def waf_line(ts, ip, uri):
    return json.dumps({"timestamp": ts, "action": "ALLOW", "terminatingRuleId": "Default_Action",
                       "httpRequest": {"clientIp": ip, "country": "US", "uri": uri, "args": "", "headers": [{"name": "User-Agent", "value": "x"}], "httpMethod": "POST"}})


def login_traffic():
    t0 = 1797069600000
    lines = [waf_line(t0 + i * 1000, "203.0.113.50", "/login") for i in range(60)]                 # 60 in a minute
    lines += [waf_line(t0 + i * 90000, "203.0.113.7", "/login") for i in range(3)]                   # an honest client: 3
    lines += [waf_line(t0 + i * 20000, "203.0.113.8", "/login") for i in range(5)]                   # another: 5 in 100 s
    lines += [waf_line(t0 + i * 2000, "203.0.113.9", "/home") for i in range(40)]
    return lines


def test_the_summary_counts_login_requests_in_a_five_minute_window_for_named_paths_only():
    s = summarise_waf(login_traffic(), login_paths=["/login"])
    by = {r["ip"]: r for r in s["login"]}
    assert by["203.0.113.50"]["max_5min"] == 60 and by["203.0.113.7"]["max_5min"] == 3 and by["203.0.113.8"]["max_5min"] == 5
    assert "203.0.113.9" not in by and summarise_waf(login_traffic())["login"] == []


def test_login_pressure_proposes_a_tuned_limit_that_leaves_honest_clients_alone():
    pol = load_policy({"login_paths": ["/login"]})
    s = summarise_waf(login_traffic(), login_paths=["/login"])
    out = heuristics.login_pressure(s, pol, NOW)
    assert len(out) == 1
    p = out[0]
    assert p["kind"] == "rate_limit" and p["fields"] == {"path_prefix": "/login", "limit": 10, "window_s": 300, "count_by": "address"}   # 1.5 x 5 = 8, floored at 10
    assert p["source"]["name"] == "login_pressure" and p["evidence"] == [{"table": "login", "key": "203.0.113.50 /login"}]
    assert heuristics.tune_limit(14, 20) == 20 and heuristics.tune_limit(0, 20) == 10 and heuristics.tune_limit(6, 20) == 10 and heuristics.tune_limit(10, 20) == 15
    # nothing named, nothing proposed; nobody over the line, nothing proposed
    assert heuristics.login_pressure(s, load_policy({}), NOW) == []
    quiet = summarise_waf([l for l in login_traffic() if "203.0.113.50" not in l], login_paths=["/login"])
    assert heuristics.login_pressure(quiet, pol, NOW) == []


def test_login_pressure_validates_only_on_a_customer_named_path_and_real_evidence(env, monkeypatch):
    from reflex import validate as val
    pol = load_policy({"login_paths": ["/login"]})
    s = summarise_waf(login_traffic(), login_paths=["/login"])
    p = heuristics.login_pressure(s, pol, NOW)[0]
    ctx = lambda pol_, s_: val.Context(policy=pol_, summary=s_)       # noqa: E731
    assert val.validate_one(p, ctx(pol, s)) == []
    assert val.validate_one(p, ctx(load_policy({}), s))                                           # the path is not named: refused
    fake = json.loads(json.dumps(p))
    fake["evidence"] = [{"table": "login", "key": "203.0.113.99 /login"}]
    assert val.validate_one(fake, ctx(pol, s))                                                    # an address that is not in the summary
    assert check_policy({"login_paths": ["login"]}) and check_policy({"login_paths": ["/"]}) and check_policy({"login_paths": ["/login"]}) == []


def test_login_pressure_runs_through_the_stages(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"login_paths": ["/login"]}, [])
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=pipe.BASE + "l.log.gz", Body=gzip.compress("\n".join(login_traffic()).encode()))
    stages.summarise(aws, cfg, pipe.T1)
    stages.propose(aws, cfg, pipe.T1)
    assert any(r["proposal"]["source"]["name"] == "login_pressure" for r in pipe.ledger(aws, cfg, "proposed").values())
    assert stages.validate(aws, cfg, pipe.T1)["validated"] >= 1


# ---- the weekly report -----------------------------------------------------------------------------------------------------------------
def test_the_weekly_report_counts_by_state_names_the_tokens_and_suggests_a_limit(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, {"login_paths": ["/login"]}, [])
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=pipe.BASE + "l.log.gz", Body=gzip.compress("\n".join(login_traffic()).encode()))
    stages.summarise(aws, cfg, pipe.T1)
    stages.propose(aws, cfg, pipe.T1)
    aws.put_item(cfg.ledger_table, {"pk": "usage-month-2026-12", "sk": "TOKENS", "tokens": 1234})
    out = report.weekly(aws, cfg, "2026-12-14T08:00:00Z")
    assert out["report"] == 1 and out["proposed"] >= 1
    f = next(x for x in findings(aws, cfg) if x["type"] == "weekly_report")
    assert f["key"].startswith("weekly|2026-W") and f["severity"] == "info" and f["data"]["model_tokens_this_month"] == "1234"
    assert "busiest honest client sent 5" in f["data"]["suggestion_1"] and "limit of 10" in f["data"]["suggestion_1"]
    e = ev.finding_generic(f, "111122223333", "us-east-1")
    assert connectors.passes_floor(e, default_policy())            # people get the report whatever the floor
    assert report.weekly(aws, cfg, "2026-12-14T09:00:00Z")["report"] == 1
    assert len([x for x in findings(aws, cfg) if x["type"] == "weekly_report"]) == 1       # the same week is one event


# ---- the template ----------------------------------------------------------------------------------------------------------------------
T = cfn.load()
R = T["Resources"]


def test_guardduty_findings_reach_a_queue_and_only_that_queue_and_nothing_listens():
    rule = R["GuardDutyRule"]["Properties"]
    assert rule["EventPattern"] == {"source": ["aws.guardduty"], "detail-type": ["GuardDuty Finding"]}
    assert [t["Arn"] for t in rule["Targets"]] == [{"Fn::GetAtt": ["GuardDutyQueue", "Arn"]}]
    pol = R["GuardDutyQueuePolicy"]["Properties"]["PolicyDocument"]["Statement"][0]
    assert pol["Principal"] == {"Service": "events.amazonaws.com"} and pol["Condition"] == {"ArnEquals": {"aws:SourceArn": {"Fn::GetAtt": ["GuardDutyRule", "Arn"]}}}
    assert R["GuardDutyFunction"]["Properties"]["Events"]["Queue"]["Type"] == "SQS"
    assert R["GuardDutyRule"]["Condition"] == "UseGD"
    assert R["ReportFunction"]["Properties"]["Events"]["Timer"]["Properties"]["Schedule"] == "cron(0 8 ? * MON *)"
    assert "REFLEX does not switch GuardDuty on" in T["Parameters"]["UseGuardDuty"]["Description"]
