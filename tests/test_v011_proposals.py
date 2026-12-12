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
