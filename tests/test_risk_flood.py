"""Flood order under load (risk-design 2.2, 11; 0.4.0): the caps on open and opened episodes keep room for the episodes that matter, a higher score evicts the lowest, and
a flood of cheap same-rule episodes is one event. Moto only; the log read is replaced by a list of observations where the test is about what happens after it."""
import json

import pytest

from reflex import risk, riskadapter, riskepisode
from synth import at, waf_line
from test_risk_function import NOW, TABLE, policy, put_log, rig, risk_events, set_policy, sqs, table      # noqa: F401 - rig is a fixture


def cheap(i, t=10):
    """Two ordinary observations: 50 points, enough to open a medium episode and nothing more."""
    e = f"addr:198.51.100.{i % 250 + 1}"
    return [riskadapter.make_observation(e, "probing", "path scan", at(t), at(t + 5), NOW), riskadapter.make_observation(e, "path_mutation", "path mutation", at(t), at(t + 5), NOW)]


def instance(name="i-0abc"):
    return [riskadapter.make_observation("inst:" + name, "exploit_callback", "to 198.51.100.7:4444", at(30), at(31), NOW)]


def decoy(i=99):
    return [riskadapter.make_observation(f"addr:203.0.113.{i}", "decoy_hit", "/.env", at(30), at(31), NOW)]


def go(rig, monkeypatch, obs, now=NOW):
    aws, cfg, called = rig
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (obs, 0))
    return risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "f" + now, "x")]), now)


def opened(aws):
    return {e["entity"]: e for e in table(aws).open_episodes()}


def test_cheap_episodes_do_not_keep_an_instance_or_a_decoy_episode_out(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(max_open_episodes=10, opens_per_hour=100))
    out = go(rig, monkeypatch, [o for i in range(10) for o in cheap(i)])
    assert out["episodes_opened"] == 8 and out["episodes_dropped"] == 2 and len(opened(aws)) == 8          # a quarter of the room (2 of 10) is held for the kinds that matter
    out2 = go(rig, monkeypatch, instance() + decoy() + decoy(98), at(320))
    ents = opened(aws)
    assert {"inst:i-0abc", "addr:203.0.113.99", "addr:203.0.113.98"} <= set(ents), sorted(ents)
    assert out2["episodes_opened"] == 3 and out2["episodes_evicted"] == 1 and len(ents) == 10


def test_a_plain_episode_keeps_its_place_against_a_plain_one_of_lower_or_equal_score(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(max_open_episodes=10, opens_per_hour=100))
    go(rig, monkeypatch, [o for i in range(10) for o in cheap(i)])
    before = set(opened(aws))
    out = go(rig, monkeypatch, cheap(50), at(320))
    assert set(opened(aws)) == before and out["episodes_opened"] == 0 and out["episodes_dropped"] == 1


def test_a_higher_score_evicts_the_lowest_plain_episode_and_says_so(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(max_open_episodes=10, opens_per_hour=100))
    go(rig, monkeypatch, [o for i in range(10) for o in cheap(i)])
    hot = [riskadapter.make_observation("addr:198.51.100.249", r, "e" + r, at(30), at(31), NOW) for r in ("probing", "path_mutation", "login_pressure")]         # 81: above the cheap ones, below escalate
    out = go(rig, monkeypatch, hot, at(320))
    ents = opened(aws)
    assert "addr:198.51.100.249" in ents and out["episodes_evicted"] == 1 and len(ents) == 8
    closed = [r for r in risk_events(aws, cfg) if r["activity"] == "close" and r.get("evicted")]
    assert len(closed) == 1 and closed[0]["severity"] == "info"


def test_a_flood_of_cheap_same_rule_episodes_is_one_flood_event_not_hundreds(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(max_open_episodes=200, opens_per_hour=100))
    out = go(rig, monkeypatch, [o for i in range(60) for o in cheap(i)] + decoy())
    ents = opened(aws)
    assert "addr:203.0.113.99" in ents and len(ents) <= 1 + riskepisode.FLOOD_KEEP
    assert out["episodes_flooded"] == 60 - riskepisode.FLOOD_KEEP
    flood = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    fl = [f for f in flood if f["type"] == "risk_flood_group"]
    assert len(fl) == 1 and fl[0]["data"]["count"] == str(60 - riskepisode.FLOOD_KEEP)


def test_the_hourly_opening_budget_also_keeps_room_for_the_episodes_that_matter(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(max_open_episodes=200, opens_per_hour=8))
    go(rig, monkeypatch, [o for i in range(5) for o in cheap(i)])                          # 5 cheap ones, under the group-flood size
    out = go(rig, monkeypatch, [o for i in range(10, 15) for o in cheap(i)], at(320))      # 5 more cheap: only 6 of the 8 are for the plain kind
    assert len(opened(aws)) == 6
    go(rig, monkeypatch, decoy() + instance(), at(330))
    assert {"addr:203.0.113.99", "inst:i-0abc"} <= set(opened(aws))


def test_plan_function_is_pure_and_orders_reserved_first():
    lim = {"max_open_episodes": 4, "opens_per_hour": 100}
    c = [{"entity": "a", "score": 90, "reserved": False, "rule": "r"}, {"entity": "b", "score": 10, "reserved": True, "rule": "r"}]
    o = [{"entity": "x", "score": 55, "reserved": False}, {"entity": "y", "score": 60, "reserved": False}, {"entity": "z", "score": 52, "reserved": False}, {"entity": "w", "score": 95, "reserved": True}]
    p = riskepisode.plan_openings(c, o, lim)
    assert [k["entity"] for k in p["keep"]] == ["b", "a"] and sorted(k["victim"] for k in p["keep"]) == ["x", "z"] and p["dropped"] == []


# ---- the hourly write budget has a share per tier, and new entities have their own cap -----------------------------------------------
def loud(n, lo=0, t=10):
    return [riskadapter.make_observation(f"addr:192.0.{(lo + i) // 250 + 2}.{(lo + i) % 250 + 1}", "loud_address", "volume", at(t), at(t + 5), NOW) for i in range(n)]


def test_a_flood_of_new_entities_cannot_starve_an_open_episode_or_a_known_entity(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(write_budget_per_hour=200, max_new_entities_per_run=100, opens_per_hour=100))
    known = cheap(0)
    known_ent = loud(1, 900)[0]["entity"]
    go(rig, monkeypatch, known + loud(1, 900))                                           # one entity with an open episode, one that is only known
    assert "addr:198.51.100.1" in opened(aws)
    for i in range(4):                                                                   # four runs of a hundred new entities each, in the same hour
        go(rig, monkeypatch, loud(100, i * 100), at(310 + i))
    used_by_new = sum(1 for r in aws.scan_table(TABLE) if r["sk"].startswith("o#loud_address"))
    assert used_by_new <= 200 * 0.25 + 1, used_by_new                                   # new entities took their share and no more
    later = [riskadapter.make_observation("addr:198.51.100.1", "loud_address", "volume 2", at(1000), at(1010), NOW),            # the open episode's entity: a new fact
             riskadapter.make_observation(known_ent, "probing", "path scan", at(1000), at(1010), NOW)]                # a known entity: a new fact
    out = go(rig, monkeypatch, later, at(1500))
    assert out["written"] == 2 and out["write_denied"] == 0


def test_new_entities_have_a_cap_per_hour_whatever_the_run_cap(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(write_budget_per_hour=3000, max_new_entities_per_run=100))
    for i in range(6):
        go(rig, monkeypatch, loud(100, i * 100), at(310 + i))
    n = len({r["pk"] for r in aws.scan_table(TABLE) if r["sk"].startswith("o#loud_address")})
    from reflex import riskdata
    assert n <= riskdata.LIMITS["max_new_entities_per_hour"] and n >= riskdata.LIMITS["max_new_entities_per_hour"] - 100


def test_heavy_signals_that_anyone_can_make_are_capped_below_the_deception_ones(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy(write_budget_per_hour=100, max_new_entities_per_run=100, opens_per_hour=100))
    heavy = [riskadapter.make_observation(f"addr:192.0.2.{i % 250 + 1}", "tool_token", f"tok{i}", at(10), at(15), NOW) for i in range(100)]
    go(rig, monkeypatch, heavy)
    out = go(rig, monkeypatch, decoy(), at(320))
    assert out["episodes_opened"] == 1 and out["write_denied"] == 0 and "addr:203.0.113.99" in opened(aws)


# ---- the cluster step is bounded (CPU stall: SequenceMatcher over 5000 addresses took 151 seconds) -----------------------------------
def test_the_cluster_step_is_bounded_in_comparisons_and_in_time_over_thousands_of_similar_addresses():
    import time
    from reflex import riskcluster, riskdetect
    from reflex.contracts import default_policy
    from synth import waf_line
    col = riskdetect.WafCollector(default_policy())
    base = "/search/products/list?category=electronics&sort=price_asc&filter=in_stock&page=1&session=0123456789abcdef0123456789abcdef&token="
    n = 3000
    for i in range(n):
        ip = f"100.{i // 250}.{i % 250}.7"
        col.feed(waf_line(10 + i % 20, ip, base.split("?")[0], args=base.split("?")[1] + f"{i:05d}" + "x" * 60))
    t0 = time.monotonic()
    res = riskcluster.build(col, frozenset(), frozenset())
    took = time.monotonic() - t0
    assert took < 12, took
    assert res["stats"]["cluster_comparisons"] <= riskcluster.MAX_COMPARISONS
    assert res["stats"]["cluster_budget_hit"] in ("comparisons", "time", "")


def test_a_spent_time_budget_skips_the_clusters_and_the_flows_and_says_so(rig, monkeypatch):
    aws, cfg, called = rig
    from reflex import logread
    set_policy(cfg, policy())
    monkeypatch.setattr(logread.Budget, "time_up", lambda self: bool(self.objects_read), raising=False)         # the clock runs out as soon as the first object has been read
    seen = []
    monkeypatch.setattr(risk.riskcluster, "build", lambda *a, **k: seen.append(1) or {"clusters": {}, "bridges": [], "stats": {"cluster_links": 0, "cluster_wide": 0}})
    from synth import waf_line
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "t", waf_line(60, "203.0.113.50", "/.env") + "\n")]), NOW)
    assert seen == [] and out["phases_skipped"] >= 1 and out["batchItemFailures"] == []


# ---- the collector's table is full: what matters still gets a place ----------------------------------------------------------------
def _full_collector(extra_policy=None):
    from reflex import riskdetect
    from reflex.contracts import default_policy
    from synth import BROWSER_HEADERS, BROWSER_UA, waf_line
    p = default_policy()
    p["risk"]["assets"] = [{"hosts": ["shop.example.com"], "path_prefixes": [], "instances": ["i-0abc"]}]
    p["risk"]["list"] = [{"type": "ua_token", "value": "suspectcorp", "class": "suspect", "source": "mine", "observed": "2026-12-12"}]
    col = riskdetect.WafCollector(p, decoys={"/.env"})
    for i in range(riskdetect.MAX_CLIENTS):
        col.feed(waf_line(10 + i % 30, f"100.{i // 250}.{i % 250}.9", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS))
    return col, waf_line, BROWSER_UA


def test_a_full_collector_still_admits_a_token_a_marker_a_label_a_decoy_and_an_instance_reach_and_counts_what_it_gives_up():
    col, waf_line, UA = _full_collector()
    assert len(col.clients) == 5000
    col.feed(waf_line(50, "203.0.113.10", "/", ua="Mozilla/5.0 ArtEx/1.0"))
    col.feed(waf_line(50, "203.0.113.11", "/.env", ua=UA))
    col.feed(waf_line(50, "203.0.113.12", "/", ua=UA, labels=("awswaf:managed:aws:core-rule-set:SizeRestrictions_Body",)))
    col.feed(waf_line(50, "203.0.113.13", "/x", ua=UA, host="shop.example.com"))
    col.feed(waf_line(50, "203.0.113.14", "/", ua="SuspectCorp-Scanner/1"))
    col.feed(waf_line(50, "203.0.113.15", "/", ua=UA))                         # nothing to see: no room
    got = {k[0] for k in col.clients}
    assert {f"203.0.113.{i}" for i in (10, 11, 12, 13, 14)} <= got and "203.0.113.15" not in got
    assert len(col.clients) == 5000 and col.stats["clients_evicted"] == 5 and col.stats["clients_dropped"] == 1 and col.stats["interesting_dropped"] == 0
    o, joins, hits, meta = col.observations("2026-12-12T10:10:00Z")
    assert any(x["rule"] == "tool_token" and x["entity"] == "addr:203.0.113.10" for x in o) and any(x["rule"] == "exploit_attempt" for x in o)


def test_when_every_client_has_shown_something_the_next_interesting_one_is_counted_as_lost():
    from reflex import riskdetect
    from reflex.contracts import default_policy
    from synth import waf_line
    col = riskdetect.WafCollector(default_policy())
    col.max_clients = 20
    for i in range(20):
        col.feed(waf_line(10, f"100.0.0.{i + 1}", "/", ua="ArtEx/1.0"))
    col.feed(waf_line(11, "10.0.1.1", "/", ua="ArtEx/1.0"))
    assert len(col.clients) == 20 and col.stats["interesting_dropped"] == 1 and col.stats["clients_dropped"] == 1


def test_the_function_says_when_the_collector_gave_something_up(rig, monkeypatch):
    aws, cfg, called = rig
    from reflex import riskdetect
    from synth import BROWSER_HEADERS, BROWSER_UA, waf_line
    set_policy(cfg, policy())
    monkeypatch.setattr(riskdetect, "MAX_CLIENTS", 10)
    lines = [waf_line(10 + i, f"100.0.0.{i + 1}", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS) for i in range(30)] + [waf_line(60, "203.0.113.10", "/", ua="ArtEx/1.0")]
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "c", "\n".join(lines) + "\n")]), NOW)
    assert out["collector_clients_dropped"] >= 19 and out["collector_clients_evicted"] == 1
    flood = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert [f for f in flood if f["type"] == "risk_collector_full"]
    assert any(e["entity"] == "addr:203.0.113.10" for e in opened(aws).values())


# ---- crash safety: the alert is written before the episode is saved --------------------------------------------------------------------
def test_a_failed_event_write_saves_no_episode_and_the_retry_sends_it(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy())
    real = type(aws).put_object
    calls = {"n": 0}

    def flaky(self, bucket, key, body, *a, **k):
        if key.startswith("risk/events/") and calls["n"] == 0:
            calls["n"] += 1
            raise RuntimeError("the event write failed")
        return real(self, bucket, key, body, *a, **k)
    monkeypatch.setattr(type(aws), "put_object", flaky)
    keys = [put_log(cfg, "a", "x")]
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (decoy(), 0))
    with pytest.raises(RuntimeError):
        risk.risk_run(aws, cfg, sqs(cfg, keys), NOW)
    assert table(aws).open_episodes() == [] and risk_events(aws, cfg) == []              # the episode was not saved without its alert
    out = risk.risk_run(aws, cfg, sqs(cfg, keys), at(310))
    assert out["episodes_opened"] == 1 and len(risk_events(aws, cfg)) == 1 and len(opened(aws)) == 1


def test_a_crash_after_the_alert_and_before_the_row_repeats_the_alert_and_never_loses_it(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy())
    st = table(aws)
    real = type(st).put_episode
    boom = {"n": 0}

    def crash(self, ep, now):
        if boom["n"] == 0:
            boom["n"] += 1
            raise RuntimeError("crash after the alert")
        return real(self, ep, now)
    monkeypatch.setattr(type(st), "put_episode", crash)
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (decoy(), 0))
    keys = [put_log(cfg, "a", "x")]
    with pytest.raises(RuntimeError):
        risk.risk_run(aws, cfg, sqs(cfg, keys), NOW)
    assert len(risk_events(aws, cfg)) == 1 and opened(aws) == {}
    risk.risk_run(aws, cfg, sqs(cfg, keys), at(310))
    assert len(opened(aws)) == 1 and len(risk_events(aws, cfg)) >= 1                       # at least once: the alert is there, and the episode too


def test_the_same_run_twice_writes_the_same_event_object_once(rig, monkeypatch):
    aws, cfg, called = rig
    set_policy(cfg, policy())
    monkeypatch.setattr(risk, "observations_from_logs", lambda *a, **k: (decoy(), 0))
    keys = [put_log(cfg, "a", "x")]
    risk.risk_run(aws, cfg, sqs(cfg, keys), NOW)
    n = len(risk_events(aws, cfg))
    risk.risk_run(aws, cfg, sqs(cfg, keys), NOW)
    assert len(risk_events(aws, cfg)) == n == 1


# ---- batches: one bad object fails its own message only; a retry is not thrown away as stale -----------------------------------------------------------
def _msgs(cfg, keys, t="2026-12-12T10:04:30.000Z", counts=None):
    ev = sqs(cfg, keys, t=t)
    for r, c in zip(ev["Records"], counts or [None] * len(keys)):
        if c:
            r["attributes"] = {"ApproximateReceiveCount": str(c)}
    return ev


def test_one_object_that_cannot_be_read_fails_its_own_message_and_not_the_batch(rig, monkeypatch):
    from reflex.aws_io import Aws
    aws, cfg, called = rig
    set_policy(cfg, policy())
    ka = put_log(cfg, "a", "\n".join([waf_line(60, "203.0.113.50", "/.env"), waf_line(61, "203.0.113.50", "/backup.zip")]) + "\n")
    kb = put_log(cfg, "b", "bad")
    kc = put_log(cfg, "c", "\n".join([waf_line(60, "203.0.113.51", "/.env"), waf_line(61, "203.0.113.51", "/backup.zip")]) + "\n")
    real = Aws.stream_lines

    def picky(self, bucket, key, max_line=1_000_000, chunk=65536):
        if key == kb:
            raise RuntimeError("a throttled or broken read of one object")
        return real(self, bucket, key, max_line, chunk)
    monkeypatch.setattr(Aws, "stream_lines", picky)
    out = risk.risk_run(aws, cfg, _msgs(cfg, [ka, kb, kc]), NOW)
    assert out["batchItemFailures"] == [{"itemIdentifier": "m1"}], out["batchItemFailures"]
    assert {"addr:203.0.113.50", "addr:203.0.113.51"} <= set(opened(aws))                  # the two good messages were scored and are not retried


def test_an_unreadable_object_is_counted_and_not_retried_because_a_retry_cannot_fix_it(rig):
    aws, cfg, called = rig
    key = "AWSLogs/111122223333/WAFLogs/us-east-1/example-fw-test/2026/12/12/10/broken.log.gz"
    import gzip
    import boto3
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(bytes((i * 7919) % 251 for i in range(20000)))[:200])         # a gzip file cut short
    out = risk.risk_run(aws, cfg, sqs(cfg, [key]), NOW)
    assert out["objects_unreadable"] == 1 and out["batchItemFailures"] == []


def test_a_returned_message_is_allowed_to_be_older_than_a_first_delivery(rig):
    aws, cfg, called = rig
    set_policy(cfg, policy())
    k = put_log(cfg, "a", "\n".join([waf_line(60, "203.0.113.50", "/.env"), waf_line(61, "203.0.113.50", "/backup.zip")]) + "\n")
    old = "2026-12-12T09:50:30.000Z"                                                           # 15 minutes before NOW: stale on a first delivery
    assert risk.risk_run(aws, cfg, _msgs(cfg, [k], t=old, counts=[1]), NOW)["objects_stale"] == 1
    out = risk.risk_run(aws, cfg, _msgs(cfg, [k], t=old, counts=[2]), NOW)
    assert out["objects_stale"] == 0 and out["objects"] == 1 and out["episodes_opened"] == 1


def test_objects_not_reached_for_lack_of_time_go_back_and_only_those(rig, monkeypatch):
    from reflex import riskdata
    aws, cfg, called = rig
    set_policy(cfg, policy())
    ka = put_log(cfg, "a", waf_line(60, "203.0.113.50", "/.env") + "\n")
    kb = put_log(cfg, "b", waf_line(60, "203.0.113.51", "/.env") + "\n")
    monkeypatch.setattr(riskdata, "LIMITS", dict(riskdata.LIMITS, run_seconds=0))
    out = risk.risk_run(aws, cfg, _msgs(cfg, [ka, kb]), NOW)
    assert out["batchItemFailures"] == [{"itemIdentifier": "m0"}, {"itemIdentifier": "m1"}]


# ---- retention: what a long-open episode stands on does not expire under it (0.4.0) ---------------------------------------------------------------------------
def test_cluster_member_rows_are_refreshed_when_the_cluster_is_seen_again_on_a_later_day():
    from reflex import riskstore
    st = riskstore.MemoryStore()
    cres = {"clusters": {"cl:0123456789abcdef": {"members": ["203.0.113.91", "203.0.113.92"], "links": [], "wide": False, "strong": False}}, "bridges": [], "stats": {}}
    risk._cluster_rows(st, cres, "2026-12-12T10:00:00Z", {})
    key = ("e#cl#0123456789abcdef", "m#addr:203.0.113.91")
    t1 = st.rows[key]["ttl"]
    risk._cluster_rows(st, cres, "2026-12-12T11:00:00Z", {})                      # the same day: nothing to rewrite
    assert st.rows[key]["ttl"] == t1
    risk._cluster_rows(st, cres, "2026-12-17T10:00:00Z", {})                      # five days on: the row's life starts again
    assert st.rows[key]["ttl"] > t1


def test_an_open_episode_row_is_rewritten_before_its_ninety_days_run_out():
    old = {"state": "open", "severity": "medium", "quiet_since": None, "last_update_event": None, "receipt": {}, "events": 1, "updated": "2026-12-12T10:00:00Z"}
    new = dict(old, updated="2027-01-05T10:00:00Z")
    assert risk._moved(old, new, "2027-01-05T10:00:00Z") is False
    assert risk._moved(old, dict(new, updated="2027-01-20T10:00:00Z"), "2027-01-20T10:00:00Z") is True                 # 39 days since the row was written
