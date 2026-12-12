"""THE KILL SWITCH: a separate, tiny function with its own role. It does not use the model, the
queues, the policy or any other part of the agent's code path; if the agent is broken,
this still works. It needs only the firewall objects and two buckets (and, only for the optional NACL step, one ledger query).

What it does, in this order (every step leaves the firewall no more able to block than the one before; each step
is tried on its own, a failure is reported in `errors` and the alert, and the next step still runs):
 1. snapshots the enforce group, the block set and the shadow group (so "resume as before" is a roll back)
    and turns every rule in the enforce group into a Count rule (from this write on nothing can block);
 2. moves every address in the block set to the watch set and empties the block set;
 3. moves the enforce group's rules (as Count) into the shadow group and empties the enforce group;
 4. when the optional NACL module is installed, deletes REFLEX's own network ACL entries (only those the ledger records and that still match exactly;
    this one step reads and writes the ledger, after every WAF step, and a failure of it cannot stop the next);
 5. last, writes `halted` to the halt parameter, so promotion refuses until a person changes it.
If step 3 cannot be done (the shadow group is full, or was edited) the rules stay in the enforce group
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


def _code(e):
    """A short fixed-form description of a failure: never text the service or a log wrote."""
    if isinstance(e, ClientError):
        return clean_text(e.response.get("Error", {}).get("Code", "ClientError"), 40)
    return type(e).__name__[:40]


def nfw_to_alert(aws, cfg, now):
    """Every drop rule of the product's Network Firewall drop group joins the alert group as an alert rule, then the drop group
    is emptied. The alert write comes first, so a failure part way leaves a rule in both groups, never in neither."""
    from .nfw import nfw_demote, nfw_split, nfw_write
    n = cfg.names
    drop_text, _, _ = aws.nfw_get_group(n.nfw_drop_group)
    lines = nfw_split(nfw_demote(drop_text))
    if not lines:
        return [], 0
    k1 = nfw_write(aws, cfg, n.nfw_alert_group, lambda ls: ls + [x for x in lines if x not in ls], now, "kill")[0]
    k2 = nfw_write(aws, cfg, n.nfw_drop_group, lambda ls: [], now, "kill-emptied")[0]
    return [k1, k2], len(lines)


def nacl_remove_all(aws, cfg, now):
    """Every entry of the optional NACL module that is still exactly what the ledger says REFLEX wrote is deleted now, as the roll back does (an entry
    that is gone or was changed by hand is left alone and marked, never deleted). Returns how many were removed. Taking a deny away is always safe."""
    from . import nacl
    live = aws.describe_nacl_entries(cfg.nacl_id)
    rows = [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500) if r.get("kind") == "nacl_deny" and r.get("nacl_entry")]
    owned, drifted = nacl.nacl_reconcile(aws, cfg, live, rows, now)
    mine = [r for r in rows if r not in drifted]
    return nacl._nacl_remove(aws, cfg, mine, owned, now, "rolled_back", "the kill switch was pulled", "kill")


def kill(aws: Aws, cfg: Config, now, reason="a person pulled the kill switch"):
    """The firewall steps first (every one of them makes the firewall less able to block), the halt flag last. Each step is
    tried on its own: a failure is written down and the next step still runs, so a throttled parameter store or one refused
    write can never leave the other steps undone."""
    n = cfg.names
    out = {"halted": 0, "nacl_removed": 0, "rules_to_count": 0, "addresses_moved": 0, "rules_moved": 0, "left_in_enforce": 0, "snapshots": [], "errors": []}
    before, moved = None, []

    def step(label, fn):
        try:
            return fn()
        except Exception as e:           # noqa: BLE001 - every failure is reported and the kill goes on
            out["errors"].append(f"{label}: {_code(e)}")
            return None

    # every rule in the enforce group becomes a Count rule, in one write (with its snapshot)
    r = step("enforce group to Count", lambda: _write_group(aws, cfg, cfg.enforce_group_arn, n.enforce_group,
                                                              lambda rules: [rb.to_count(x) for x in rules], now))
    if r:
        key, _, before = r
        out["snapshots"].append(key)
        out["rules_to_count"] = len(before)
    # addresses back to watching
    r = step("block set emptied", lambda: _write_set(aws, cfg, cfg.block_set_arn, n.block_set, lambda s: set(), now))
    if r:
        key, moved = r
        out["snapshots"].append(key)
        out["addresses_moved"] = len(moved)
        if moved:
            r2 = step("addresses added to the watch set", lambda: _write_set(aws, cfg, cfg.watch_set_arn, n.watch_set, lambda s: s | set(moved), now))
            if r2:
                out["snapshots"].append(r2[0])
    # the rules (as Count) join the shadow group, and the enforce group is emptied
    if before is not None:
        movable = [rb.to_count(x) for x in before if x["Name"] != rb.BLOCK_RULE]

        def join(rules):
            have = {x["Name"] for x in rules}
            nxt = max([x["Priority"] for x in rules], default=-1) + 1
            for x in movable:
                if x["Name"] not in have:
                    rules.append(dict(x, Priority=nxt))
                    nxt += 1
            return rules
        joined = True
        if movable:
            r = step("rules moved to the shadow group", lambda: _write_group(aws, cfg, cfg.shadow_group_arn, n.shadow_group, join, now))
            joined = bool(r)
            if r:
                out["snapshots"].append(r[0])
        if joined:
            r = step("enforce group emptied", lambda: _write_group(aws, cfg, cfg.enforce_group_arn, n.enforce_group, lambda rules: [], now, "-emptied"))
            if r:
                out["snapshots"].append(r[0])
                out["rules_moved"] = len(movable)
        if not joined or not r:
            out["left_in_enforce"] = len(before)           # still Count rules: they cannot block
    # the optional Network Firewall groups: every drop rule goes back to alert (from the group text alone; no ledger needed)
    if cfg.nfw_enabled:
        r = step("network firewall drop rules to alert", lambda: nfw_to_alert(aws, cfg, now))
        if r:
            out["snapshots"] += r[0]
            out["nfw_returned"] = r[1]
    # the optional NACL module: REFLEX's own deny entries are removed now (they used to wait for the NACL function's next run, up to 15 minutes)
    if cfg.nacl_id:
        r = step("network ACL entries removed", lambda: nacl_remove_all(aws, cfg, now))
        if r is not None:
            out["nacl_removed"] = r
    # the halt flag, last: promotion refuses until a person changes it
    if step("halt parameter written", lambda: aws.put_parameter(cfg.halt_param, "halted") or True):
        out["halted"] = 1
    failed = "; ".join(out["errors"])
    alerts.emit(aws, cfg, [alerts.alert(
        f"kill|{now}", "critical", "Kill switch pulled: everything is back to Count" if not out["errors"] else "Kill switch pulled, with errors: check every step",
        f"{clean_text(reason, 120)}. The enforce group and block set were emptied into Count; promotion is refused until a person sets the halt flag again."
        + (f" Some steps could not be done: {clean_text(failed, 300)}. Look at the firewall objects and the halt parameter by hand." if failed else ""),
        now, "kill", {"addresses_moved": out["addresses_moved"], "rules_moved": out["rules_moved"], "left_in_enforce": out["left_in_enforce"],
                      "halted": out["halted"], "errors": len(out["errors"])})], now)
    return out
