"""The attack-tool token rule's own brake (risk-design 4.0), read by the standing-rules stage. The risk function writes `risk/brake.json` when a token set to `block`
matched an established client or more than 0.5% of the requests of a run; the standing stage then writes that token as Count only. REFLEX never edits the policy, so
the brake is remembered with a digest of the customer's entry: a person who edits the entry lifts it. Taking a block away is always safe."""
import hashlib
import json

from . import riskdata, risksignals

BRAKE_KEY = "risk/brake.json"


def entry_digest(t):
    return hashlib.sha256(json.dumps(t, sort_keys=True).encode()).hexdigest()[:16]


def raw(aws, cfg):
    try:
        d = aws.get_json(cfg.work_bucket, BRAKE_KEY)
        return d if isinstance(d, dict) else {}
    except Exception:           # noqa: BLE001 - none yet
        return {}


def braked_tokens(aws, cfg, policy):
    """{token key} the brake holds back from block right now: the entry in the policy is still the one that was braked."""
    r = raw(aws, cfg)
    if not r:
        return set()
    cur = risksignals.effective_tokens(riskdata.SIGNALS, policy["inline"].get("tool_tokens"))
    return {k for k, v in r.items() if k in cur and cur[k].get("own") and v.get("digest") == entry_digest({a: b for a, b in cur[k].items() if a != "own"})}
