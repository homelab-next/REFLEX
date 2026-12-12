"""v0.1.1 review fixes: items 1 (proposal generations)."""
import pipe
from pipe import T1, T2
from reflex import apply as ap
from reflex import stages

LOGS = ["waf_history.jsonl", "waf_decoy_probe.jsonl"]
POL = {"decoy_paths": {"confirmed": ["/.env", "/backup.zip"]}}


def test_a_terminal_proposal_can_be_proposed_again_as_a_new_generation(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL, LOGS)
    stages.summarise(aws, cfg, T1)
    n1 = stages.propose(aws, cfg, T1)["proposed"]
    assert n1 >= 3
    first = pipe.ledger(aws, cfg, "proposed")
    for r in first.values():                      # every one ends rejected, as after a reject, expiry or discard
        ap.write_state(aws, cfg, r, "rejected", T1, "validate", "x")
    # the same evidence read again (same summary): not proposed again, it was already judged
    assert stages.propose(aws, cfg, T1)["proposed"] == 0
    # a later window shows the address again: it may be proposed again
    stages.summarise(aws, cfg, T2)
    n2 = stages.propose(aws, cfg, T2)["proposed"]
    assert n2 >= 3
    second = pipe.ledger(aws, cfg, "proposed")
    assert set(second) and not set(second) & set(first)
    assert all(pid.endswith("-g1") and r["proposal"]["id"] == pid for pid, r in second.items())
    # a live proposal is not duplicated
    stages.summarise(aws, cfg, "2026-12-12T10:22:00Z")
    assert stages.propose(aws, cfg, "2026-12-12T10:22:00Z")["proposed"] == 0


def test_a_new_generation_has_its_own_approval_hash(env, monkeypatch):
    from reflex.approval import content_hash
    aws, cfg = pipe.setup(env, monkeypatch, POL, LOGS)
    stages.summarise(aws, cfg, T1)
    stages.propose(aws, cfg, T1)
    old = next(iter(pipe.ledger(aws, cfg, "proposed").values()))
    ap.write_state(aws, cfg, old, "expired", T1, "expire", "x")
    stages.summarise(aws, cfg, T2)
    stages.propose(aws, cfg, T2)
    new = next(r for r in pipe.ledger(aws, cfg, "proposed").values() if r["proposal"]["fields"] == old["proposal"]["fields"])
    assert content_hash(new["proposal"]) != content_hash(old["proposal"])


# ---- item 2: a padded request is still a request ---------------------------------------------------
import json

from reflex.waf_summary import parse_waf_line, summarise_waf


def _line(ip, uri="/x", pad=0, ts=1765533600000):
    hdrs = [{"name": "User-Agent", "value": "curl/8"}]
    if pad:
        hdrs.append({"name": "X-Pad", "value": "A" * pad})
    return json.dumps({"timestamp": ts, "action": "ALLOW", "terminatingRuleId": "Default_Action",
                       "httpRequest": {"clientIp": ip, "country": "XA", "uri": uri, "args": "", "headers": hdrs}})


def test_a_line_over_16kb_is_kept_truncated_and_counted():
    lines = [_line("203.0.113.9", "/.env", pad=20000)] * 7 + [_line("203.0.113.8")] * 3
    s = summarise_waf(lines, ["/.env"])
    assert s["totals"]["requests"] == 10 and s["totals"]["invalid_lines"] == 0
    assert s["totals"]["oversized_lines"] == 7
    assert {(h["ip"], h["path"]) for h in s["decoy_hits"]} == {("203.0.113.9", "/.env")}
    assert all(len(u["ua"]) <= 80 for u in s["user_agents"])


def test_an_enormous_line_is_still_seen_by_address():
    huge = _line("203.0.113.9", "/.env", pad=3_000_000)
    r = parse_waf_line(huge)
    assert r is not None and r["ip"] == "203.0.113.9" and r["oversized"] is True


def test_the_unusable_share_raises_an_event_and_a_count(env, monkeypatch):
    import boto3, gzip
    aws, cfg = pipe.setup(env, monkeypatch, POL)
    body = "\n".join([_line("203.0.113.9", pad=20000)] * 30 + ["not json"] * 30 + [_line("203.0.113.8")] * 40)
    boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=pipe.BASE + "p.log.gz", Body=gzip.compress(body.encode()))
    out = stages.summarise(aws, cfg, T1)
    assert out["waf_invalid_lines"] == 30 and out["waf_oversized_lines"] == 30 and out["waf_unusable_share_pct"] == 60
    alerts = [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert any(a["type"] == "log_quality" and a["data"]["unusable"] == "60" for a in alerts)


# ---- item 3: a reply from a service on a high port is not an outbound SSH ------------------------------
from helpers import FIX
from reflex.contracts import default_policy
from reflex.flow import FLOW_FORMAT, summarise_flow

_HDR = " ".join(f.strip("${}") for f in FLOW_FORMAT.split())


def _flow(src, dst, sp, dp, flags, direction, start=1797069610):
    return (f"2 111122223333 eni-0aaa1111bbbb2222c {src} {dst} {sp} {dp} 6 20 3000 {start} {start + 60} ACCEPT OK "
            f"i-0abc1234567890def {direction} {flags} {src} {dst}")


def _out(lines):
    return [(r["destination"], r["port"]) for r in summarise_flow([_HDR, *lines], default_policy())["outbound"]]


def test_a_syn_from_a_low_attacker_port_to_a_high_service_does_not_make_the_reply_an_outbound_ssh():
    attack = [_flow("203.0.113.9", "10.0.1.10", 22, 8080, 2, "ingress"),            # attacker's SYN, source port 22, to our service on 8080
              _flow("10.0.1.10", "203.0.113.9", 8080, 22, 18, "egress")]            # our SYN-ACK back: aggregated flags show SYN and ACK
    assert _out(attack) == []


def test_a_reply_from_a_service_in_the_ephemeral_range_is_excluded_when_the_service_was_seen_inbound():
    lines = [_flow("203.0.113.9", "10.0.1.10", 22, 40000, 2, "ingress"), _flow("10.0.1.10", "203.0.113.9", 40000, 22, 18, "egress")]
    assert _out(lines) == []
    assert _out(lines[1:]) == [("203.0.113.9", 22)]          # residual: with no inbound record in the window it cannot be told apart


def test_a_real_opener_is_still_seen():
    assert _out([_flow("10.0.1.10", "198.51.100.77", 49152, 22, 19, "egress")]) == [("198.51.100.77", 22)]       # SYN, ACK and FIN aggregated
    assert _out([_flow("10.0.1.10", "198.51.100.77", 8080, 22, 2, "egress")]) == [("198.51.100.77", 22)]          # a lone SYN is an opener from any source port
    assert _out([_flow("10.0.1.10", "198.51.100.77", 8080, 22, 18, "egress")]) == []                              # SYN-ACK from a low port: a reply


# ---- item 6: what a browser embed looks like ---------------------------------------------------------------------
def _hdr_line(ip, extra):
    d = json.loads(_line(ip, "/.env"))
    d["httpRequest"]["headers"] += extra
    return json.dumps(d)


def test_decoy_hits_are_marked_browser_like_by_referer_fetch_headers_or_image_accept():
    cases = {"203.0.113.1": [{"name": "Referer", "value": "https://www.example.com/page"}],
             "203.0.113.2": [{"name": "Sec-Fetch-Dest", "value": "script"}],
             "203.0.113.3": [{"name": "Accept", "value": "image/avif,image/webp,*/*"}],
             "203.0.113.4": [{"name": "Accept", "value": "*/*"}],          # curl
             "203.0.113.5": []}
    s = summarise_waf([_hdr_line(ip, h) for ip, h in cases.items()], ["/.env"])
    by = {h["ip"]: h["browser_like"] for h in s["decoy_hits"]}
    assert by == {"203.0.113.1": 1, "203.0.113.2": 1, "203.0.113.3": 1, "203.0.113.4": 0, "203.0.113.5": 0}


def test_the_heuristic_names_a_browser_like_hit_apart():
    from reflex.contracts import default_policy
    from reflex.heuristics import decoy_hit
    pol = default_policy()
    pol["decoy_paths"]["confirmed"] = ["/.env"]
    s = summarise_waf([_hdr_line("203.0.113.1", [{"name": "Sec-Fetch-Dest", "value": "image"}]), _hdr_line("203.0.113.5", [])], ["/.env"])
    names = {p["fields"]["address"]: p["source"]["name"] for p in decoy_hit(s, pol, T1) if p["kind"] == "watch_address"}
    assert names == {"203.0.113.1/32": "decoy_hit_browser", "203.0.113.5/32": "decoy_hit"}


# ---- item 13: established-client immunity and decoy hits ---------------------------------------------------------
DAY = 86400000


def _recs(ip, hit_ts, quiet_days=3, base=1765533600000):
    lines = [_line(ip, "/home", ts=base + d * DAY) for d in range(quiet_days)] + [_line(ip, "/.env", ts=hit_ts)]
    return [parse_waf_line(x) for x in lines]


def _prop(name):
    from reflex.heuristics import make
    return make("watch_address", {"address": "203.0.113.7/32"}, "r", name, [{"table": "addresses", "key": "203.0.113.7"}], T1)


def test_three_days_of_quiet_traffic_made_a_decoy_hitter_immune_and_now_does_not():
    from reflex.scoring import evaluate
    recs = _recs("203.0.113.7", 1765533600000 + 3 * DAY)
    pol = default_policy()
    assert evaluate(_prop("decoy_hit"), recs, pol)["verdict"] == "pass"                       # immunity never applies to a decoy hit
    assert evaluate(_prop("loud_address"), recs, pol)["verdict"] == "fail"                    # elsewhere it still does (documented limit)
    pol["scoring"]["immunity_applies_to_decoy_hits"] = True                                   # the customer can bring it back
    assert evaluate(_prop("decoy_hit"), recs, pol)["verdict"] == "fail"


# ---- item 9: caps hold across the whole batch; a flood of throwaway addresses cannot fill the watch set --------------
import boto3 as _boto3
import gzip as _gzip


def _flood_logs(env, monkeypatch, pol, n_loud=6):
    aws, cfg = pipe.setup(env, monkeypatch, pol)
    lines = []
    for i in range(n_loud):                                    # loud throwaway addresses (300 requests each)
        lines += [_line(f"203.0.113.{10 + i}", f"/p{j % 7}", ts=1797069600000 + i * 1000 + j) for j in range(310)]
    lines += [_line("203.0.113.99", "/.env", ts=1797069700000)] * 6      # one real decoy hit, last in the file
    _boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=pipe.BASE + "f.log.gz", Body=_gzip.compress("\n".join(lines).encode()))
    stages.summarise(aws, cfg, T1)
    stages.propose(aws, cfg, T1)
    return aws, cfg


def _addresses(aws, cfg, state):
    return {r["proposal"]["fields"]["address"] for r in pipe.ledger(aws, cfg, state).values() if r["kind"] == "watch_address"}


def test_proposals_per_run_holds_across_the_batch_and_the_decoy_hit_goes_first(env, monkeypatch):
    aws, cfg = _flood_logs(env, monkeypatch, dict(POL, caps={"proposals_per_run": 3}))
    out = stages.validate(aws, cfg, T1)
    assert out["validated"] == 3
    got = _addresses(aws, cfg, "validated")
    assert "203.0.113.99/32" in got                    # the one real signal is not crowded out by the flood
    assert len([r for r in pipe.ledger(aws, cfg, "rejected").values() if "proposals per run" in r["detail"]]) >= 3


def test_a_flood_of_throwaway_addresses_cannot_fill_the_watch_cap(env, monkeypatch):
    # headroom is reserved: of a cap of 5, loud and probing addresses may fill the set only to 4 (caps.watch_reserve_share, default 0.2)
    aws, cfg = _flood_logs(env, monkeypatch, dict(POL, caps={"watch_addresses_total": 5, "proposals_per_run": 50}))
    stages.validate(aws, cfg, T1)
    got = _addresses(aws, cfg, "validated")
    assert len(got) == 4 and "203.0.113.99/32" in got                       # the decoy hit first, then three of the six throwaway addresses
    assert sum("headroom" in r["detail"] for r in pipe.ledger(aws, cfg, "rejected").values()) == 3


# ---- plausible: logs are streamed under a budget, and hitting it is never silent -----------------------------------------
def test_stream_lines_matches_whole_object_reading_and_cuts_a_huge_line(env):
    aws, cfg = env
    s3 = _boto3.client("s3")
    text = "alpha\nbeta\r\n" + "x" * 5000 + "\n\nlast-without-newline"
    s3.put_object(Bucket=cfg.work_bucket, Key="t/plain", Body=text.encode())
    s3.put_object(Bucket=cfg.work_bucket, Key="t/gz", Body=_gzip.compress(text.encode()))
    for k in ("t/plain", "t/gz"):
        got = list(aws.stream_lines(cfg.work_bucket, k, max_line=100, chunk=7))
        assert got == ["alpha", "beta", "x" * 100, "", "last-without-newline"], k
    assert list(aws.stream_lines(cfg.work_bucket, "t/gz")) == text.replace("\r", "").split("\n")


def _put_logs(cfg, n_objects, lines_each):
    for i in range(n_objects):
        body = "\n".join(_line(f"203.0.113.{i + 1}", f"/p{j}", ts=1797069600000 + j) for j in range(lines_each))
        _boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=f"{pipe.BASE}o{i:02d}.log.gz", Body=_gzip.compress(body.encode()))


def _findings(aws, cfg):
    return [json.loads(aws.get_text(cfg.work_bucket, k)) for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]


def test_summarise_says_so_when_it_runs_out_of_bytes(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL, [])
    _put_logs(cfg, 6, 40)
    from reflex import logread
    monkeypatch.setattr(logread, "DEFAULT_BYTES", 5000)
    out = stages.summarise(aws, cfg, T1)
    assert out["waf_budget_hit"] == 1 and 0 < out["waf_requests"] < 240                       # read some, said so
    f = [a for a in _findings(aws, cfg) if a["type"] == "log_budget"]
    assert f and f[0]["data"]["reason"] == "bytes" and int(f[0]["data"]["objects_skipped"]) >= 1


def test_summarise_says_so_when_it_runs_out_of_time(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL, [])
    _put_logs(cfg, 4, 10)
    from reflex import logread
    ticks = iter(range(0, 10000, 40))                       # each look at the clock is 40 s later
    monkeypatch.setattr(logread, "_clock", lambda: next(ticks))
    out = stages.summarise(aws, cfg, T1)
    assert out["waf_budget_hit"] == 1
    assert any(a["type"] == "log_budget" and a["data"]["reason"] == "time" for a in _findings(aws, cfg))


def test_a_run_that_reads_everything_raises_no_budget_event(env, monkeypatch):
    aws, cfg = pipe.setup(env, monkeypatch, POL, [])
    _put_logs(cfg, 3, 20)
    out = stages.summarise(aws, cfg, T1)
    assert out["waf_budget_hit"] == 0 and out["waf_requests"] == 60
    assert not [a for a in _findings(aws, cfg) if a["type"] == "log_budget"]


def test_the_breaker_says_so_when_it_cannot_read_the_whole_window(env, monkeypatch):
    import dataclasses
    from reflex import breaker, logread
    aws, cfg = pipe.setup(env, monkeypatch, POL, [])
    cfg = dataclasses.replace(cfg, kill_function="example-fw-kill")
    _put_logs(cfg, 6, 40)
    monkeypatch.setattr(logread, "DEFAULT_BYTES", 5000)
    out = breaker.check(aws, cfg, "2026-12-12T10:30:00Z")
    assert out["tripped"] == 0
    assert any(a["type"] == "log_budget" and "circuit breaker" in a["title"] for a in _findings(aws, cfg))
