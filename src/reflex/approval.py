"""APPROVAL, mode A (design section 6): the answer comes back as an authenticated AWS call. Nothing listens
for a connection from outside: a person with the approver role invokes the approve function from the
console or the command line, and AWS checks who they are (CloudTrail names them).

The call carries {decision, proposal_id, content_hash}. The hash must equal the hash of the validated
proposal that is waiting, so what is approved is exactly what was shown. An approval cannot create or
alter a rule: it moves one waiting row to `approved` or `refused`; the promotion code, under its own
role, caps, never-block list and policy, is what then acts, and only when the policy says `enforce`.
Every field of the call is hostile data until it has matched a strict pattern."""
import hmac
import re

from . import apply as ap
from . import rulebuilder as rb
from .contracts import ID_RE, check_proposal
from .events import render_rule, _reason_by
from .untrusted import clean_reason, clean_text

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
DECISIONS = {"approve": "approved", "refuse": "refused"}


def content_hash(proposal):
    return rb.digest(proposal)


def approval_record(pid, proposal, now, who=""):
    return {"pk": pid, "sk": "APPROVAL", "decision": "approved", "content_hash": content_hash(proposal), "at": now, "by": who[:200]}


def view(row):
    """One waiting proposal as a person is shown it: the rule as fixed code renders it, never the
    model's description, and the hash to quote back."""
    p = row["proposal"]
    sc = row.get("score") or {}
    return {"proposal_id": row["pk"], "kind": clean_text(p["kind"], 40), "rule": render_rule(p),
            "reason": clean_reason(p["reason"]), "reason_by": _reason_by(p),
            "score": {"verdict": sc.get("verdict"), "matches": sc.get("matches"),
                      "failures": [clean_text(x, 100) for x in sc.get("failures", [])][:10]},
            "waiting_since": row.get("updated"), "content_hash": content_hash(p)}


def pending(aws, cfg, limit=50):
    return [view(r) for r in aws.query_state(cfg.ledger_table, "waiting", limit=limit)
            if "proposal" in r and not check_proposal(r["proposal"])]


def command(prefix, region, proposal_id, chash, decision):
    """The one command a person runs. Both ids are matched against strict patterns first, so nothing
    from a log can reach a shell line; otherwise no command is given."""
    if not (ID_RE.match(proposal_id) and HASH_RE.match(chash) and decision in DECISIONS
            and re.fullmatch(r"[a-z][a-z0-9-]{2,19}", prefix) and re.fullmatch(r"[a-z0-9-]{4,25}", region)):
        return None
    return (f"aws lambda invoke --function-name {prefix}-approve --region {region} --cli-binary-format raw-in-base64-out "
            f"--payload '{{\"decision\":\"{decision}\",\"proposal_id\":\"{proposal_id}\",\"content_hash\":\"{chash}\"}}' response.json")


def _err(msg):
    return {"ok": False, "error": msg}


def decide(aws, cfg, event, now):
    """event: {"action": "list"} or {"decision": "approve"|"refuse", "proposal_id", "content_hash", "by"?}.
    Returns a small dict; never raises on bad input, never echoes it back."""
    if not isinstance(event, dict):
        return _err("the call must be a JSON object")
    if event.get("action") == "list":
        return {"ok": True, "waiting": pending(aws, cfg)}
    return decide_one(aws, cfg, event, now)


def decide_one(aws, cfg, event, now, lock=None):
    """One decision on one waiting proposal: the part of `decide` that the signed link (mode B) shares, so a link can approve
    only what mode A could. It lists nothing. With `lock` (the signed link's single-use marker) the marker and the two state rows are ONE transaction:
    all written or none, so an error cannot leave a used link with no decision; if the marker already exists nothing is written and the answer says so."""
    if not isinstance(event, dict):
        return _err("the call must be a JSON object")
    decision, pid, chash = event.get("decision"), event.get("proposal_id"), event.get("content_hash")
    if decision not in DECISIONS:
        return _err('decision must be "approve" or "refuse"')
    if not (isinstance(pid, str) and ID_RE.match(pid)) or not (isinstance(chash, str) and HASH_RE.match(chash)):
        return _err("proposal_id or content_hash is not in the expected form")
    row = aws.get_item(cfg.ledger_table, pid, "STATE")
    if row is None or row.get("state") != "waiting" or "proposal" not in row:
        return _err("no proposal with that id is waiting for a person")
    p = row["proposal"]
    if check_proposal(p) or p.get("id") != pid:
        return _err("the stored proposal does not pass its own checks; nothing was changed")
    if not hmac.compare_digest(chash, content_hash(p)):
        return _err("the content hash does not match the waiting proposal; what you were shown is not what is waiting")
    by = clean_reason(event.get("by"), 60)
    who = f"a person (self-declared: {by}; the authenticated caller is in CloudTrail)" if by else "a person (the authenticated caller is in CloudTrail)"
    new = DECISIONS[decision]
    # An approval is a record in its OWN table, which only this function and the approval link may write (IAM). Promotion trusts an `approved`
    # ledger row only when this record exists, carries the hash of the proposal and the same time.
    extra = [(cfg.approvals_table, approval_record(pid, p, now, who))] if new == "approved" else []
    if lock is not None:
        rows = ap.state_rows(row, new, now, "approver", f"{new} by {who}", actor_type="person")
        if not aws.put_items_locked(cfg.ledger_table, lock, rows, extra=extra):
            return {"ok": False, "error": "the single-use lock was already taken", "locked": True}
        return {"ok": True, "proposal_id": pid, "state": new}
    for t, rec in extra:                        # the record first: a ledger row that says approved never exists without it
        aws.put_item(t, rec)
    ap.write_state(aws, cfg, row, new, now, "approver", f"{new} by {who}", actor_type="person")
    return {"ok": True, "proposal_id": pid, "state": new}
