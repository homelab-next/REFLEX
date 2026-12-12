"""APPLY: the only code that writes to a firewall object, and only to the shadow rule
group and the watch IP set. Every write is preceded by a snapshot in S3 and followed by
a ledger row. The lock token makes a hand edit visible: the write fails, the product
stops writing to that object and says so; it never overwrites a person's edit."""
import json

from botocore.exceptions import ClientError

from . import rulebuilder as rb
from .aws_io import Aws, LockTokenMismatch
from .config import Config

DRIFT_SK = "DRIFT"


def _drift_pk(name):
    return "resource-" + name


def drift_marker(aws: Aws, cfg: Config, name):
    r = aws.get_item(cfg.ledger_table, _drift_pk(name), DRIFT_SK)
    return r if r and r.get("state") == "drift_stopped" else None


def record_write(aws: Aws, cfg: Config, name, digest, now):
    """What the product last wrote to one of its objects, as a small object in the work bucket (the kill
    switch has no ledger, so this lives beside it); the drift check compares the live object to it."""
    aws.put_object(cfg.work_bucket, f"lastwrite/{name}.json", json.dumps({"digest": digest, "updated": now}))


def last_write(aws: Aws, cfg: Config, name):
    try:
        return aws.get_json(cfg.work_bucket, f"lastwrite/{name}.json")["digest"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return None
        raise


def state_rows(row, state, now, actor, detail, actor_type="system", **extra):
    """The two rows of a state change: the new current-state row and one history row, carrying over what the old row knew."""
    base = {k: row[k] for k in ("pk", "kind", "proposal", "summary_key", "hash_before", "hash_after",
                                "snapshot_key", "promoted_at", "expires_at", "score", "nacl_entry", "nfw_sid", "fast", "review") if k in row}
    base.update(state=state, actor={"type": actor_type, "name": actor}, updated=now, detail=detail[:500], **extra)
    return [dict(base, sk="STATE"), dict(base, sk=f"EVENT#{now}#{state}")]


def write_state(aws, cfg, row, state, now, actor, detail, actor_type="system", **extra):
    """A new current-state row and one history row, carrying over what the old row knew."""
    for r in state_rows(row, state, now, actor, detail, actor_type, **extra):
        aws.put_item(cfg.ledger_table, r)


def _row(pid, state, kind, actor, now, seq, **extra):
    base = {"pk": pid, "state": state, "kind": kind, "actor": {"type": "system", "name": actor},
            "updated": now}
    base.update(extra)
    return [dict(base, sk="STATE"), dict(base, sk=f"EVENT#{now}#{seq}")]


def _record(aws, cfg, rows):
    for r in rows:
        aws.put_item(cfg.ledger_table, r)


def _snapshot(aws, cfg, resource_name, kind, body, now):
    key = f"snapshots/{resource_name}/{now}-{kind}.json"
    aws.put_object(cfg.snapshot_bucket, key, rb.canonical(body))
    return key


def apply_validated(aws: Aws, cfg: Config, proposals, now):
    """proposals: validated proposal dicts. Returns a list of result dicts (one per proposal)."""
    results = []
    never = cfg.never_block_arn
    names = cfg.names
    todo_rules, todo_addrs = [], []
    for p in proposals:
        try:
            kind, built = rb.build(p, cfg)
        except rb.RuleBuildError as e:
            results.append({"id": p["id"], "state": "apply_failed", "detail": str(e)})
            continue
        (todo_rules if kind == "rule" else todo_addrs).append((p, built))

    # ---- shadow rule group ---------------------------------------------------
    if todo_rules:
        results += _apply_rules(aws, cfg, todo_rules, now)
    if todo_addrs:
        results += _apply_addresses(aws, cfg, todo_addrs, now)
    return results


def _fail_all(aws, cfg, items, now, state, detail, results, resource):
    for i, (p, _) in enumerate(items):
        _record(aws, cfg, _row(p["id"], state, p["kind"], "apply", now, i,
                               proposal_hash=rb.digest(p), detail=detail[:500]))
        results.append({"id": p["id"], "state": state, "detail": detail})


def _apply_rules(aws, cfg, items, now):
    results, name = [], cfg.names.shadow_group
    if drift_marker(aws, cfg, name):
        _fail_all(aws, cfg, items, now, "drift_stopped", f"{name} was changed outside the product; writing is stopped", results, name)
        return results
    group, token = aws.get_rule_group(cfg.shadow_group_arn)
    old_rules = group.get("Rules", [])
    before = rb.digest(old_rules)
    snap = _snapshot(aws, cfg, name, "rulegroup", {"rule_group": group, "digest": before}, now)
    rules = list(old_rules)
    present = {r["Name"] for r in rules}
    nxt = max([r["Priority"] for r in rules], default=-1) + 1
    added = []
    if rb.WATCH_RULE not in present:
        rules.append(rb.build_watch_rule(cfg.watch_set_arn, cfg.never_block_arn, nxt))
        nxt += 1
    for p, rule in items:
        problems = rb.rule_problems(rule, cfg.names, cfg.watch_set_arn, cfg.never_block_arn)
        if problems:       # the builder and its self-check disagree: refuse, never write
            results.append({"id": p["id"], "state": "apply_failed", "detail": "; ".join(problems)})
            _record(aws, cfg, _row(p["id"], "apply_failed", p["kind"], "apply", now, 0, detail="; ".join(problems)[:500]))
            continue
        if rule["Name"] in present:
            results.append({"id": p["id"], "state": "shadow", "detail": "rule already present"})
            continue
        rule = dict(rule, Priority=nxt)
        nxt += 1
        rules.append(rule)
        present.add(rule["Name"])
        added.append((p, rule))
    if not added:
        return results
    try:
        needed = aws.check_capacity(cfg.names.scope, rules)
        if needed > group.get("Capacity", cfg.shadow_capacity):
            raise ValueError(f"capacity: rules need {needed}, the group has {group.get('Capacity')}")
        aws.update_rule_group(cfg.shadow_group_arn, group, rules, token)
    except LockTokenMismatch:
        aws.put_item(cfg.ledger_table, {"pk": _drift_pk(name), "sk": DRIFT_SK, "state": "drift_stopped",
                                        "updated": now, "detail": "lock token mismatch"})
        _fail_all(aws, cfg, added, now, "drift_stopped", f"{name} was changed outside the product; writing is stopped", results, name)
        return results
    except ValueError as e:
        _fail_all(aws, cfg, added, now, "apply_failed", str(e), results, name)
        return results
    after = rb.digest(rules)
    record_write(aws, cfg, name, after, now)
    for i, (p, rule) in enumerate(added):
        _record(aws, cfg, _row(p["id"], "shadow", p["kind"], "apply", now, i, proposal_hash=rb.digest(p),
                               hash_before=before, hash_after=after, snapshot_key=snap,
                               detail=f"rule {rule['Name']} written to {name} (Count)", proposal=p))
        results.append({"id": p["id"], "state": "shadow", "detail": rule["Name"]})
    return results


def _apply_addresses(aws, cfg, items, now):
    results, name = [], cfg.names.watch_set
    if drift_marker(aws, cfg, name):
        _fail_all(aws, cfg, items, now, "drift_stopped", f"{name} was changed outside the product; writing is stopped", results, name)
        return results
    ipset, token = aws.get_ip_set(cfg.watch_set_arn)
    old = list(ipset["Addresses"])
    before = rb.digest(sorted(old))
    snap = _snapshot(aws, cfg, name, "ipset", {"ip_set": {"Name": ipset["Name"], "Addresses": old}, "digest": before}, now)
    new = sorted(set(old) | {cidr for _, cidr in items})
    added = [(p, c) for p, c in items if c not in old]
    for p, c in items:
        if c in old:
            results.append({"id": p["id"], "state": "shadow", "detail": "already in the watch set"})
    if not added:
        return results
    try:
        aws.update_ip_set(cfg.watch_set_arn, new, token)
    except LockTokenMismatch:
        aws.put_item(cfg.ledger_table, {"pk": _drift_pk(name), "sk": DRIFT_SK, "state": "drift_stopped",
                                        "updated": now, "detail": "lock token mismatch"})
        _fail_all(aws, cfg, added, now, "drift_stopped", f"{name} was changed outside the product; writing is stopped", results, name)
        return results
    after = rb.digest(new)
    record_write(aws, cfg, name, after, now)
    for i, (p, c) in enumerate(added):
        _record(aws, cfg, _row(p["id"], "shadow", p["kind"], "apply", now, i, proposal_hash=rb.digest(p),
                               hash_before=before, hash_after=after, snapshot_key=snap,
                               detail=f"{c} added to {name} (watched, never blocked)", proposal=p))
        results.append({"id": p["id"], "state": "shadow", "detail": c})
    return results


def restore_snapshot_doc(aws, cfg, key):
    """Reads a snapshot back (for a person; roll back is not part of this slice)."""
    return json.loads(aws.get_text(cfg.snapshot_bucket, key))
