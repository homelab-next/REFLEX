"""THE NACL MODULE (v1.1, optional, off unless the install names a network ACL). One cheap network block, and a blunt one.

What it owns: 8 rule numbers per direction in ONE network ACL the customer names (`NaclId`), starting at `NaclReservedStart`.
What it writes: TCP deny entries, one per approved proposal, and nothing else. It never creates an ACL, never touches an
association, and never replaces or deletes an entry it did not make: an entry is REFLEX's only if the ledger says it wrote
that exact entry at that exact number and the live entry still matches. Anything else in the reserved range (a customer's
entry, or one of ours that was edited by hand) is left alone, and its slot is treated as taken.

The fence is weaker than WAF's, and the README and design section 8 say so: IAM can limit this role to one network ACL but
NOT to a range of rule numbers (no condition key exists for it), so the reserved range is kept by this code and by a person's
approval, not by IAM.

A deny entry is written ONLY after a person approved a proposal, the approval has not lapsed, the policy mode is `enforce`,
the kill switch has not been pulled, and the proposal passes the same refusals as a WAF block. It expires (the customer's
`expiry.address_hours`, or never). Rolling back removes the entries one run made; it never recreates one, because a deny that
comes back from a snapshot would be a deny with no current approval."""
import json

from botocore.exceptions import ClientError

from . import alerts
from . import apply as ap
from . import enforce
from . import rulebuilder as rb
from .aws_io import Aws
from .config import Config
from .contracts import load_policy
from .untrusted import clean_text, is_special_address, overlaps_any, parse_network

SLOTS = 8                    # per direction (the design's suggestion; a NACL holds 20 per direction by default, 40 at most: check)


def nacl_numbers(cfg):
    return range(cfg.nacl_first_rule, cfg.nacl_first_rule + SLOTS)


def nacl_record(p, number):
    f = p["fields"]
    return {"direction": f["direction"], "rule_number": number, "cidr": str(parse_network(f["address"])), "port": f["port"]}


def nacl_matches(live, rec):
    """Is this live entry exactly the one the ledger says REFLEX wrote?"""
    pr = live.get("PortRange") or {}
    return (live.get("RuleNumber") == rec["rule_number"] and bool(live.get("Egress")) == (rec["direction"] == "egress")
            and live.get("RuleAction") == "deny" and str(live.get("Protocol")) == "6" and live.get("CidrBlock") == rec["cidr"]
            and pr.get("From") == rec["port"] and pr.get("To") == rec["port"])


def _nacl_by_key(entries):
    return {(bool(e["Egress"]), e["RuleNumber"]): e for e in entries}


def nacl_refusal(p, policy, never, cfg):
    """The checks of VALIDATE, made again at the moment of writing, against the current policy and never-block set."""
    f = p["fields"]
    if f["nacl_id"] != cfg.nacl_id:
        return "names a network ACL that is not the one installed"
    net = parse_network(f["address"])
    if net is None or net.version != 4:
        return "address does not parse or is not IPv4"
    if net.prefixlen < 24:
        return "range wider than the fixed floor (a /24)"
    if is_special_address(net):
        return "private, loopback, link-local or reserved address"
    if overlaps_any(net, list(policy["never_block"]) + list(policy["proxy_list"]) + list(policy["known_good"]) + list(never)):
        return "overlaps the never-block, proxy or known-good list"
    if not 1 <= f["port"] <= 65535:
        return "port out of range"
    return None


def _nacl_snapshot(aws, cfg, live, owned, now, op):
    """What the reserved range held before a write (only that range: the customer's other entries are not copied)."""
    keep = [e for e in live if e["RuleNumber"] in nacl_numbers(cfg)]
    body = {"nacl_id": cfg.nacl_id, "reserved": keep, "owned": sorted([k[0], k[1]] for k in owned)}
    key = f"snapshots/{cfg.names.nacl_snapshot_name}/{now}-nacl-{op}.json"
    aws.put_object(cfg.snapshot_bucket, key, rb.canonical(body))
    return key, rb.digest(body["reserved"])


def _nacl_code(e):
    return clean_text(e.response.get("Error", {}).get("Code", "ClientError"), 40) if isinstance(e, ClientError) else type(e).__name__[:40]


def nacl_reconcile(aws, cfg, live, rows, now):
    """{(egress, number): row} for every promoted row whose entry is still exactly there. A row whose entry is gone or was
    changed is marked `drift_stopped` and its slot is left alone (it may now be a customer's)."""
    by, owned, drifted = _nacl_by_key(live), {}, []
    for r in rows:
        rec = r["nacl_entry"]
        key = (rec["direction"] == "egress", rec["rule_number"])
        if key in by and nacl_matches(by[key], rec):
            owned[key] = r
        else:
            ap.write_state(aws, cfg, r, "drift_stopped", now, "nacl",
                           f"the entry at rule number {rec['rule_number']} ({rec['direction']}) is gone or was changed outside the product; it is not touched again")
            drifted.append(r)
    return owned, drifted


def _nacl_remove(aws, cfg, rows, owned, now, state, why, op):
    """Delete the entries of these rows, each only after a fresh look shows it is still exactly ours. One snapshot first."""
    if not rows:
        return 0
    fresh = aws.describe_nacl_entries(cfg.nacl_id)
    snap, before = _nacl_snapshot(aws, cfg, fresh, owned, now, op)
    by, n = _nacl_by_key(fresh), 0
    for r in rows:
        rec = r["nacl_entry"]
        key = (rec["direction"] == "egress", rec["rule_number"])
        if key in by and nacl_matches(by[key], rec):
            aws.delete_nacl_entry(cfg.nacl_id, rec["rule_number"], key[0])
            owned.pop(key, None)
            n += 1
            ap.write_state(aws, cfg, r, state, now, "nacl", f"{why}; entry {rec['rule_number']} ({rec['direction']}) removed", hash_before=before)
        else:
            ap.write_state(aws, cfg, r, "drift_stopped", now, "nacl", "the entry was changed outside the product just before it was removed; it was not touched")
    return n


def nacl_expiry(policy, now):
    """An address block's expiry (the customer's choice, or 'never'): a NACL deny is an address block."""
    v = policy["expiry"]["address_hours"]
    return "never" if v == "never" else enforce._iso(enforce._dt(now) + enforce.timedelta(hours=v))


def nacl_stage(aws: Aws, cfg: Config, now):
    """Timer: reconcile, expire, remove everything while halted, discard refused proposals, then write approved denies."""
    out = {"created": 0, "removed": 0, "reused": 0, "drifted": 0, "waiting": 0, "failed": 0}
    if not cfg.nacl_id:
        return out
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    mode = enforce.effective_mode(aws, cfg, policy)
    live = aws.describe_nacl_entries(cfg.nacl_id)
    rows = [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500) if r.get("kind") == "nacl_deny" and r.get("nacl_entry")]
    owned, drifted = nacl_reconcile(aws, cfg, live, rows, now)
    out["drifted"] = len(drifted)
    items = []
    if drifted:
        items.append(alerts.alert(f"nacl-drift|{now[:13]}", "high", "A NACL entry of REFLEX was changed outside the product",
                                  f"{len(drifted)} entr{'y' if len(drifted) == 1 else 'ies'} REFLEX wrote in {cfg.nacl_id} is gone or differs from what was written. "
                                  "REFLEX does not touch it again; look at the ACL.", now, "nacl_drift"))
    live_rows = [r for r in rows if r not in drifted]
    if mode == "halted":                      # taking a block away is always safe: the kill switch empties the reserved range of ours
        out["removed"] += _nacl_remove(aws, cfg, live_rows, owned, now, "rolled_back", "the kill switch was pulled", "halted")
        live_rows = []
    due = [r for r in live_rows if r.get("expires_at") not in (None, "never") and r["expires_at"] <= now]
    out["removed"] += _nacl_remove(aws, cfg, due, owned, now, "expired", "its expiry passed", "expire")
    for r in aws.query_state(cfg.ledger_table, "refused", limit=200):
        if r.get("kind") == "nacl_deny" and "proposal" in r:
            ap.write_state(aws, cfg, r, "discarded", now, "nacl", "a person refused it; nothing had been written to the network ACL")
    approved = [r for r in aws.query_state(cfg.ledger_table, "approved", limit=200)
                if r.get("kind") == "nacl_deny" and "proposal" in r and enforce.approval_valid(r, policy, now) and enforce.approval_recorded(aws, cfg, r)]
    if approved and mode == "enforce":
        out.update(_nacl_promote(aws, cfg, policy, approved, owned, now, items, out))
    alerts.emit(aws, cfg, items, now)
    return out


def _nacl_promote(aws, cfg, policy, approved, owned, now, items, out):
    never, _ = aws.get_ip_set(cfg.never_block_arn)
    ready = []
    for r in sorted(approved, key=lambda r: r["updated"]):
        why = nacl_refusal(r["proposal"], policy, never["Addresses"], cfg)
        if why:
            ap.write_state(aws, cfg, r, "rejected", now, "nacl", "refused at promotion: " + why)
        else:
            ready.append(r)
    if not ready:
        return {}
    # the mode and the halt flag are read again just before writing: a kill switch pulled during this run stops it
    if enforce.effective_mode(aws, cfg, enforce.get_policy_now(aws, cfg, policy)) != "enforce":
        return {}
    live = aws.describe_nacl_entries(cfg.nacl_id)
    snap, before = _nacl_snapshot(aws, cfg, live, owned, now, "promote")
    by = _nacl_by_key(live)
    made = reused = failed = 0
    for r in ready:
        p = r["proposal"]
        egress = p["fields"]["direction"] == "egress"
        slot = next((n for n in nacl_numbers(cfg) if (egress, n) not in by), None)
        if slot is None:                          # full: reuse the oldest entry of ours, and say so
            mine = sorted((o for k, o in owned.items() if k[0] == egress), key=lambda o: o.get("promoted_at", ""))
            if mine:
                oldest = mine[0]
                num = oldest["nacl_entry"]["rule_number"]
                if _nacl_remove(aws, cfg, [oldest], owned, now, "expired", "the slot was reused: all 8 reserved numbers were in use and this was the oldest", "reuse"):
                    by.pop((egress, num), None)
                    slot, reused = num, reused + 1
                    items.append(alerts.alert(f"nacl-reuse|{now}|{num}", "medium", "The NACL slots were full: the oldest REFLEX entry was reused",
                                              f"All {SLOTS} reserved {p['fields']['direction']} rule numbers in {cfg.nacl_id} were in use; the oldest REFLEX entry was removed to make room.",
                                              now, "nacl_slots"))
        if slot is None:
            ap.write_state(aws, cfg, r, "apply_failed", now, "nacl",
                           "no free reserved rule number: every one is taken by an entry that is not REFLEX's; nothing was changed")
            failed += 1
            continue
        rec = nacl_record(p, slot)
        try:
            aws.create_nacl_deny(cfg.nacl_id, slot, egress, rec["cidr"], rec["port"])
        except ClientError as e:                  # create-only: a number that filled up meanwhile is refused by the service, never replaced
            ap.write_state(aws, cfg, r, "apply_failed", now, "nacl", f"the entry could not be created ({_nacl_code(e)}); nothing was replaced")
            failed += 1
            continue
        by[(egress, slot)] = {"Egress": egress, "RuleNumber": slot}
        exp = nacl_expiry(policy, now)
        after = rb.digest(sorted([e for e in aws.describe_nacl_entries(cfg.nacl_id) if e["RuleNumber"] in nacl_numbers(cfg)], key=lambda e: (e["Egress"], e["RuleNumber"])))
        row = dict(r, nacl_entry=rec)
        ap.write_state(aws, cfg, row, "promoted", now, "nacl",
                       f"entry {slot} ({rec['direction']}) denies TCP {rec['cidr']} port {rec['port']} in {cfg.nacl_id} (approved by a person); expires {exp}",
                       hash_before=before, hash_after=after, snapshot_key=snap, promoted_at=now, expires_at=exp, nacl_entry=rec)
        owned[(egress, slot)] = dict(row, promoted_at=now)
        made += 1
    return {"created": made, "reused": reused, "failed": failed}


def nacl_rollback(aws: Aws, cfg: Config, snapshot_key, now):
    """One step back: remove the entries the run that took this snapshot wrote. It never recreates an entry (a deny from a
    snapshot would have no current approval), and it only removes an entry that is still exactly the one the ledger records."""
    parts = snapshot_key.split("/")
    if len(parts) != 3 or parts[0] != "snapshots" or parts[1] != cfg.names.nacl_snapshot_name or ".." in snapshot_key or not cfg.nacl_id:
        raise enforce.RollbackError("not a snapshot of the NACL module")
    snap = json.loads(aws.get_text(cfg.snapshot_bucket, snapshot_key))
    if snap.get("nacl_id") != cfg.nacl_id:
        raise enforce.RollbackError("the snapshot is of another network ACL")
    rows = [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500)
            if r.get("kind") == "nacl_deny" and r.get("nacl_entry") and r.get("snapshot_key") == snapshot_key]
    live = aws.describe_nacl_entries(cfg.nacl_id)
    owned, _ = nacl_reconcile(aws, cfg, live, [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500)
                                          if r.get("kind") == "nacl_deny" and r.get("nacl_entry")], now)
    mine = [r for r in rows if (r["nacl_entry"]["direction"] == "egress", r["nacl_entry"]["rule_number"]) in owned]
    n = _nacl_remove(aws, cfg, mine, owned, now, "rolled_back", f"a person rolled back {snapshot_key}", "rollback")
    return {"removed": n, "rows": len(rows)}
