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
