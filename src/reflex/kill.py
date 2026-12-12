"""THE KILL SWITCH: a separate, tiny function with its own role. It does not use the model, the
queues, the ledger, the policy or any other part of the agent's code path; if the agent is broken,
this still works. It needs only the firewall objects and two buckets.

What it does, in this order (every step leaves the firewall no more able to block than the one before):
 1. writes `halted` to the halt parameter, so promotion refuses until a person changes it;
 2. snapshots the enforce group, the block set and the shadow group (so "resume as before" is a roll back);
 3. turns every rule in the enforce group into a Count rule (from this write on nothing can block);
 4. moves every address in the block set to the watch set and empties the block set;
 5. moves the enforce group's rules (as Count) into the shadow group and empties the enforce group.
If step 5 cannot be done (the shadow group is full, or was edited) the rules stay in the enforce group
as Count rules: they are still not able to block. A hand edit never stops the kill switch: it re-reads
and writes again."""
import json

from botocore.exceptions import ClientError

from . import alerts
from . import rulebuilder as rb
from .aws_io import Aws, LockTokenMismatch
from .config import Config
from .untrusted import clean_text


def _write_group(aws, cfg, arn, name, mutate, now, tag=""):
    """Read, snapshot, write; retried once if the lock token changed under us. Returns the snapshot key."""
    for attempt in (1, 2):
        group, token = aws.get_rule_group(arn)
        old = group.get("Rules", [])
        key = f"snapshots/{name}/{now}-rulegroup-kill{tag}.json"
        aws.put_object(cfg.snapshot_bucket, key, rb.canonical({"rule_group": group, "digest": rb.digest(old)}))
        rules = mutate(list(old))
        try:
            aws.update_rule_group(arn, group, rules, token, bodies=rb.response_bodies(rules))
        except LockTokenMismatch:
            if attempt == 2:
                raise
            continue
        aws.put_object(cfg.work_bucket, f"lastwrite/{name}.json", json.dumps({"digest": rb.digest(rules), "updated": now}))
        return key, group, old
    raise AssertionError("unreachable")


def _write_set(aws, cfg, arn, name, mutate, now):
    for attempt in (1, 2):
        ipset, token = aws.get_ip_set(arn)
        old = sorted(ipset["Addresses"])
        key = f"snapshots/{name}/{now}-ipset-kill.json"
        aws.put_object(cfg.snapshot_bucket, key, rb.canonical(
            {"ip_set": {"Name": ipset["Name"], "Addresses": old}, "digest": rb.digest(old)}))
        new = sorted(mutate(set(old)))
        try:
            aws.update_ip_set(arn, new, token)
        except LockTokenMismatch:
            if attempt == 2:
                raise
            continue
        aws.put_object(cfg.work_bucket, f"lastwrite/{name}.json", json.dumps({"digest": rb.digest(new), "updated": now}))
        return key, old
    raise AssertionError("unreachable")


def kill(aws: Aws, cfg: Config, now, reason="a person pulled the kill switch"):
    n = cfg.names
    out = {"halted": 1, "rules_to_count": 0, "addresses_moved": 0, "rules_moved": 0, "left_in_enforce": 0, "snapshots": []}
    aws.put_parameter(cfg.halt_param, "halted")                                       # 1
    # 3 (and 2): every rule in the enforce group becomes a Count rule, in one write
    key, _, before = _write_group(aws, cfg, cfg.enforce_group_arn, n.enforce_group,
                                  lambda rules: [rb.to_count(r) for r in rules], now)
    out["snapshots"].append(key)
    out["rules_to_count"] = len(before)
    # 4: addresses back to watching
    key, moved = _write_set(aws, cfg, cfg.block_set_arn, n.block_set, lambda s: set(), now)
    out["snapshots"].append(key)
    out["addresses_moved"] = len(moved)
    if moved:
        key, _ = _write_set(aws, cfg, cfg.watch_set_arn, n.watch_set, lambda s: s | set(moved), now)
        out["snapshots"].append(key)
    # 5: the rules (as Count) join the shadow group, and the enforce group is emptied
    movable = [rb.to_count(r) for r in before if r["Name"] != rb.BLOCK_RULE]
    try:
        def join(rules):
            have = {r["Name"] for r in rules}
            nxt = max([r["Priority"] for r in rules], default=-1) + 1
            for r in movable:
                if r["Name"] not in have:
                    rules.append(dict(r, Priority=nxt))
                    nxt += 1
            return rules
        if movable:
            key, *_ = _write_group(aws, cfg, cfg.shadow_group_arn, n.shadow_group, join, now)
            out["snapshots"].append(key)
        key, *_ = _write_group(aws, cfg, cfg.enforce_group_arn, n.enforce_group, lambda rules: [], now, "-emptied")
        out["snapshots"].append(key)
        out["rules_moved"] = len(movable)
    except (ClientError, LockTokenMismatch):
        out["left_in_enforce"] = len(before)           # still Count rules: they cannot block
    alerts.emit(aws, cfg, [alerts.alert(
        f"kill|{now}", "critical", "Kill switch pulled: everything is back to Count",
        f"{clean_text(reason, 120)}. The enforce group and block set were emptied into Count; promotion is refused until a person sets the halt flag again.",
        now, "kill", {"addresses_moved": out["addresses_moved"], "rules_moved": out["rules_moved"], "left_in_enforce": out["left_in_enforce"]})], now)
    return out
