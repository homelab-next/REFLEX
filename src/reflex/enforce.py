"""PROMOTE, EXPIRE and ROLL BACK: with the shadow writes in apply.py, the only code that writes a
firewall object, and it runs under the apply role, which can touch only the product's own two rule
groups and two IP sets. Nothing here blocks unless the customer's policy says `enforce` and the halt
parameter is not set; with the install default (`observe`) this module makes no firewall call at all.

Every write: a snapshot first, the lock token, a ledger row after, and the same drift rule as the
shadow writes (a hand edit stops writing to that object; the product never overwrites a person)."""
import ipaddress
import json
from datetime import datetime, timedelta, timezone

from . import alerts
from . import apply as ap
from . import rulebuilder as rb
from .aws_io import Aws, LockTokenMismatch
from .config import Config
from .contracts import MODULE_KINDS, default_policy
from .untrusted import clean_text, is_special_address, overlaps_any, parse_network

FMT = "%Y-%m-%dT%H:%M:%SZ"


def _dt(iso):
    return datetime.strptime(iso, FMT).replace(tzinfo=timezone.utc)


def _iso(dt):
    return dt.strftime(FMT)


class Drifted(Exception):
    """The object was changed outside the product; writing to it is stopped."""


def effective_mode(aws: Aws, cfg: Config, policy):
    """The policy's mode, unless the halt parameter (written only by the kill switch) says halted."""
    if cfg.halt_param and aws.get_parameter_or_none(cfg.halt_param) == "halted":
        return "halted"
    return policy["mode"]


# ---- one write to a rule group or an IP set, with snapshot, lock token, drift and digest --------
def _guard(aws, cfg, name):
    if ap.drift_marker(aws, cfg, name):
        raise Drifted(f"{name} was changed outside the product; writing is stopped")


def _drift(aws, cfg, name, now):
    aws.put_item(cfg.ledger_table, {"pk": ap._drift_pk(name), "sk": ap.DRIFT_SK, "state": "drift_stopped",
                                    "updated": now, "detail": "lock token mismatch"})
    raise Drifted(f"{name} was changed outside the product; writing is stopped")


def update_group(aws, cfg, arn, name, mutate, now, op):
    """mutate(list of rules) -> new list. Returns (snapshot key, hash before, hash after)."""
    _guard(aws, cfg, name)
    group, token = aws.get_rule_group(arn)
    old = group.get("Rules", [])
    before = rb.digest(old)
    snap = ap._snapshot(aws, cfg, name, f"rulegroup-{op}", {"rule_group": group, "digest": before}, now)
    rules = mutate(list(old))
    bodies = rb.response_bodies(rules)
    if rb.digest(rules) == before and bodies == (group.get("CustomResponseBodies") or {}):
        return snap, before, before
    needed = aws.check_capacity(cfg.names.scope, rules)
    if needed > group.get("Capacity", 0):
        raise ValueError(f"capacity: rules need {needed}, the group has {group.get('Capacity')}")
    try:
        aws.update_rule_group(arn, group, rules, token, bodies=bodies)
    except LockTokenMismatch:
        _drift(aws, cfg, name, now)
    after = rb.digest(rules)
    ap.record_write(aws, cfg, name, after, now)
    return snap, before, after


def update_set(aws, cfg, arn, name, mutate, now, op):
    _guard(aws, cfg, name)
    ipset, token = aws.get_ip_set(arn)
    old = sorted(ipset["Addresses"])
    before = rb.digest(old)
    snap = ap._snapshot(aws, cfg, name, f"ipset-{op}", {"ip_set": {"Name": ipset["Name"], "Addresses": old}, "digest": before}, now)
    new = sorted(mutate(set(old)))
    if new == old:
        return snap, before, before
    try:
        aws.update_ip_set(arn, new, token)
    except LockTokenMismatch:
        _drift(aws, cfg, name, now)
    after = rb.digest(new)
    ap.record_write(aws, cfg, name, after, now)
    return snap, before, after


# ---- who may be promoted, and by whom -------------------------------------------------------
def route(p, policy):
    """'address', 'decoy' (the agent may do it alone) or 'person'. A rate limit, a fingerprint, a
    wider range or anything a model proposed always waits for a person."""
    a = policy["autonomy"]
    src = p["source"]
    if src["type"] != "heuristic":
        return "person"                    # reading closest to the safety rules: a model's proposal is never blocked alone
    if p["kind"] == "watch_address":
        net = parse_network(p["fields"]["address"])
        if net is None or net.prefixlen < policy["widest_range_v4_prefix"]:
            return "person"
        if src["name"] == "decoy_hit_browser":
            return "person"                # every hit looked like a browser's (a planted link or image could have made it)
        return "address" if a["block_decoy_hit_address" if src["name"] == "decoy_hit" else "promote_address"] else "person"
    if p["kind"] == "decoy_path":
        return "decoy" if a["promote_decoy"] else "person"
    return "person"


def refusal(p, policy, never):
    """The checks VALIDATE made, made again at the moment of blocking, against the current policy
    and the current never-block set."""
    if p["kind"] == "watch_address":
        net = parse_network(p["fields"]["address"])
        if net is None or net.version != 4:
            return "address does not parse or is not IPv4"
        if net.prefixlen < 24:
            return "range wider than the fixed floor (a /24)"
        if is_special_address(net):
            return "private, loopback, link-local or reserved address"
        if overlaps_any(net, list(policy["never_block"]) + list(policy["proxy_list"]) + list(policy["known_good"]) + list(never)):
            return "overlaps the never-block, proxy or known-good list"
    elif p["kind"] == "rate_limit":
        if p["fields"]["limit"] < rb.MIN_RATE_LIMIT or p["fields"]["count_by"] not in ("address", *rb.FINGERPRINT_KEY):
            return "rate limit fields are out of bounds"
        if rb.touches_protected(p["fields"]["path_prefix"], policy["protected_paths"]):
            return "rate limit covers a protected path"
    elif p["kind"] == "decoy_path":
        path = p["fields"]["path"]
        if path not in policy["decoy_paths"]["confirmed"]:
            return "path is no longer on the confirmed decoy list"
        if any(path == q or path.startswith(q.rstrip("/") + "/") for q in policy["protected_paths"]):
            return "path is under a protected path"
    return None


def uncovered(policy, never_addresses):
    """The entries of the policy's never_block, proxy_list and known_good that the WAF never-block IP set does not cover.
    Every rule the product writes excludes only that IP set (the agent may read it but never write it, design section 8),
    so a rule that is not tied to one address (a rate rule, an answering decoy) would still act on a listed address that
    is only in the policy."""
    nets = [n for n in (parse_network(c) for c in never_addresses) if n is not None]
    out = []
    for c in list(policy["never_block"]) + list(policy["proxy_list"]) + list(policy["known_good"]):
        n = parse_network(c)
        if n is not None and not any(n.version == m.version and n.subnet_of(m) for m in nets):
            out.append(str(n))
    return out


def expiry_of(p, policy, now):
    e = policy["expiry"]
    v = e["address_hours"] if p["kind"] == "watch_address" else e["pattern_days"]
    if v == "never":
        return "never"
    return _iso(_dt(now) + (timedelta(hours=v) if p["kind"] == "watch_address" else timedelta(days=v)))


def counts(aws, cfg, now):
    """Blocks made in the last hour and in total, pattern rules in the last day and in total.
    'In total' means in force now; an expired or rolled-back block no longer counts."""
    hour, day = _iso(_dt(now) - timedelta(hours=1)), _iso(_dt(now) - timedelta(days=1))
    c = {"addr_hour": 0, "addr_total": 0, "pat_day": 0, "pat_total": 0}
    for state in ("promoted", "expired", "rolled_back"):
        for r in aws.query_state(cfg.ledger_table, state, limit=500):
            if r.get("kind") == "nacl_deny":          # the NACL module has its own bound (its reserved rule numbers)
                continue
            at = r.get("promoted_at", "")
            addr = r.get("kind") == "watch_address"
            if at >= hour and addr:
                c["addr_hour"] += 1
            if at >= day and not addr:
                c["pat_day"] += 1
            if state == "promoted":
                c["addr_total" if addr else "pat_total"] += 1
    return c


# ---- promote ----------------------------------------------------------------------------------
def person_route(p):
    """What a person's approval releases: the kind decides where it goes."""
    return {"watch_address": "address", "decoy_path": "decoy", "rate_limit": "rate"}.get(p["kind"], "person")


def get_policy_now(aws: Aws, cfg: Config, fallback):
    """The policy as it is now (one more read), or the one in hand if it cannot be read or no longer parses."""
    from .contracts import load_policy
    try:
        return load_policy(aws.get_parameter(cfg.policy_param))
    except Exception:           # noqa: BLE001 - an unreadable policy must never be read as 'enforce'
        return dict(fallback, mode="observe")


def approval_valid(row, policy, now):
    """An approval is a short-lived permission: valid for `expiry.approval_hours` (default 1) from the moment it was given."""
    h = policy["expiry"]["approval_hours"]
    return h == "never" or _dt(now) - _dt(row["updated"]) <= timedelta(hours=h)


def approval_recorded(aws: Aws, cfg: Config, row):
    """Is there a genuine approval record for this `approved` row? The record lives in a table only the approve function and the approval link can
    write; it must carry the hash of the stored proposal and the time of the row. A row some other role wrote with `state: approved` has none."""
    if not cfg.approvals_table or "proposal" not in row:
        return False
    rec = aws.get_item(cfg.approvals_table, row["pk"], "APPROVAL")
    return bool(rec and rec.get("decision") == "approved" and rec.get("at") == row.get("updated")
                and rec.get("content_hash") == rb.digest(row["proposal"]))


def lapse_approvals(aws: Aws, cfg: Config, policy, now):
    """Runs in every mode (it only takes a permission away): an approval older than its hour goes back to waiting, so that
    switching a policy to `enforce` days later cannot fire it. A person approves again; the hash is the same."""
    n = 0
    for r in aws.query_state(cfg.ledger_table, "approved", limit=200):
        if "proposal" in r and not approval_valid(r, policy, now):
            ap.write_state(aws, cfg, r, "waiting", now, "promote",
                           f"the approval of {r['updated']} lapsed after {policy['expiry']['approval_hours']} hour(s); a person must approve again")
            n += 1
    return {"lapsed": n}


def promote(aws: Aws, cfg: Config, policy, now):
    mode = effective_mode(aws, cfg, policy)
    if mode != "enforce":                       # observe (the install default) and halted: not one firewall call
        return {"promoted": 0, "mode": mode}
    rows = [r for r in aws.query_state(cfg.ledger_table, "scored", limit=200)
            if r.get("score", {}).get("verdict") == "pass" and "proposal" in r and r.get("kind") not in MODULE_KINDS]
    approved = [r for r in aws.query_state(cfg.ledger_table, "approved", limit=200)
                if "proposal" in r and r.get("kind") not in MODULE_KINDS and approval_valid(r, policy, now) and approval_recorded(aws, cfg, r)]
    rows = sorted(rows, key=lambda r: r["updated"]) + sorted(approved, key=lambda r: r["updated"])
    if not rows:
        return {"promoted": 0, "mode": mode}
    never, _ = aws.get_ip_set(cfg.never_block_arn)
    c, caps = counts(aws, cfg, now), policy["caps"]
    gap = uncovered(policy, never["Addresses"])
    if gap and any(person_route(r["proposal"]) in ("decoy", "rate") if r["state"] == "approved" else route(r["proposal"], policy) == "decoy"
                   for r in rows):
        events_gap = [alerts.alert(f"never-block-gap|{now[:10]}", "high", "The WAF never-block set does not cover your policy's lists",
                                   f"{len(gap)} entries of never_block, proxy_list or known_good are not in the WAF never-block IP set, so rules not tied "
                                   "to one address (a rate rule, an answering decoy) are held back. Add them to the IP set (only you may edit it).", now, "never_block_gap")]
    else:
        events_gap = []
    addr, decoy, rate, events, waiting = [], [], [], list(events_gap), 0
    for r in rows:
        p = r["proposal"]
        why = refusal(p, policy, never["Addresses"])
        if why:
            ap.write_state(aws, cfg, r, "rejected", now, "promote", "refused at promotion: " + why)
            continue
        where = person_route(p) if r["state"] == "approved" else route(p, policy)
        if where in ("decoy", "rate") and gap:
            ap.write_state(aws, cfg, r, "waiting", now, "promote",
                           f"waits: the WAF never-block set does not cover {len(gap)} entr{'y' if len(gap) == 1 else 'ies'} of the policy's never_block, "
                           "proxy_list or known_good (e.g. " + ", ".join(gap[:3]) + "); put them in the IP set, then approve again")
            waiting += 1
            continue
        if where == "person":
            ap.write_state(aws, cfg, r, "waiting", now, "promote", "waits for a person (not an action the agent may take alone)")
            waiting += 1
        elif where == "address":
            if c["addr_hour"] >= caps["blocks_per_hour"] or c["addr_total"] >= caps["blocks_total"]:
                events.append(alerts.alert(f"cap|address|{now[:13]}", "high", "Cap reached: no more addresses blocked",
                                     "The per-hour or total cap on blocked addresses was reached; the agent stopped.", now, "cap"))
                continue
            c["addr_hour"] += 1
            c["addr_total"] += 1
            addr.append((r, str(parse_network(p["fields"]["address"]))))
        else:
            if c["pat_day"] >= caps["pattern_rules_per_day"] or c["pat_total"] >= caps["pattern_rules_total"]:
                events.append(alerts.alert(f"cap|pattern|{now[:10]}", "high", "Cap reached: no more pattern rules promoted",
                                     "The per-day or total cap on promoted pattern rules was reached; the agent stopped.", now, "cap"))
                continue
            c["pat_day"] += 1
            c["pat_total"] += 1
            (decoy if where == "decoy" else rate).append((r, p["fields"]["path"] if where == "decoy" else rb.rate_rule_name(p["fields"])))
    done = 0
    if addr or decoy or rate:
        # the mode and the halt flag are read again at the moment of writing: a switch pulled during this run stops it
        mode = effective_mode(aws, cfg, get_policy_now(aws, cfg, policy))
        if mode != "enforce":
            return {"promoted": 0, "mode": mode, "waiting": waiting}
        done = _execute(aws, cfg, policy, addr, decoy, rate, now)
    alerts.emit(aws, cfg, events, now)
    return {"promoted": done, "waiting": waiting, "capped": len(events), "mode": mode}


def _fail(aws, cfg, items, now, state, detail):
    for r, _ in items:
        ap.write_state(aws, cfg, r, state, now, "promote", detail)


def _capacity_alert(aws, cfg, err, now):
    """The enforce group cannot take a rule: a finding (not only the ledger state), because capacity is fixed at creation and a person must replace the stack to change it."""
    alerts.emit(aws, cfg, [alerts.alert(f"enforce-capacity|{now[:13]}", "high", "The enforce rule group has no room for a rule",
                                        f"{str(err)[:200]}. Capacity is fixed when the group is created: a rule that was approved did not take effect. Make the stack again with a larger EnforceCapacity, or remove a rule you no longer need.",
                                        now, "enforce_capacity")], now)


def _execute(aws, cfg, policy, addr, decoy, rate, now):
    names, never = cfg.names, cfg.never_block_arn
    block_rule = rb.build_block_rule(cfg.block_set_arn, never)
    answers = {path: rb.build_answer_decoy_rule(path, never, policy["decoy_response"]) for _, path in decoy}
    rates = {name: rb.build_rate_block_rule(r["proposal"]["fields"], never) for r, name in rate}
    for rule in [block_rule, *answers.values(), *rates.values()]:
        bad = rb.enforce_rule_problems(rule, cfg.block_set_arn, never)
        if bad:                         # the builder and its self-check disagree: write nothing
            raise RuntimeError(f"{rule['Name']}: " + "; ".join(bad))

    def add_rules(rules):
        have = {r["Name"] for r in rules}
        nxt = max([r["Priority"] for r in rules], default=-1) + 1
        for rule in ([block_rule] if addr else []) + list(answers.values()) + list(rates.values()):
            if rule["Name"] not in have:
                rules.append(dict(rule, Priority=nxt))
                nxt += 1
        return rules
    items = addr + decoy + rate
    try:
        snap_e, before_e, after_e = update_group(aws, cfg, cfg.enforce_group_arn, names.enforce_group, add_rules, now, "promote")
    except Drifted as e:
        _fail(aws, cfg, items, now, "drift_stopped", str(e))
        return 0
    except ValueError as e:
        _fail(aws, cfg, items, now, "apply_failed", str(e))
        if "capacity" in str(e):
            _capacity_alert(aws, cfg, e, now)
        return 0
    snap_b = before_b = after_b = None
    if addr:
        cidrs = {c for _, c in addr}
        try:
            snap_b, before_b, after_b = update_set(aws, cfg, cfg.block_set_arn, names.block_set, lambda s: s | cidrs, now, "promote")
        except Drifted as e:
            _fail(aws, cfg, addr, now, "drift_stopped", str(e))
            addr = []
    detail_notes = []
    if addr:                                    # the address is blocked; now it no longer needs watching
        try:
            update_set(aws, cfg, cfg.watch_set_arn, names.watch_set, lambda s: s - {c for _, c in addr}, now, "promote")
        except Drifted:
            detail_notes.append("still in the watch set (changed outside the product)")
    if decoy or rate:                           # the answering or blocking rule now stands; the counting rule goes
        drop = {rb.decoy_rule_name(path) for _, path in decoy} | {name for _, name in rate}
        try:
            update_group(aws, cfg, cfg.shadow_group_arn, names.shadow_group, lambda rules: [r for r in rules if r["Name"] not in drop], now, "promote")
        except (Drifted, ValueError):
            detail_notes.append("the counting rule is still in the shadow group")
    done = 0
    for r, what in addr + decoy + rate:
        p = r["proposal"]
        is_addr = p["kind"] == "watch_address"
        exp = expiry_of(p, policy, now)
        by = f" (approved by a person)" if r["state"] == "approved" else ""
        text = (f"{what} blocked in {names.block_set}" if is_addr else
                f"{what} answered by {names.enforce_group} ({policy['decoy_response']})" if p["kind"] == "decoy_path" else
                f"rate rule {what} blocks in {names.enforce_group}")
        ap.write_state(aws, cfg, r, "promoted", now, "promote", text + by + f"; expires {exp}" + ("; " + "; ".join(detail_notes) if detail_notes else ""),
                       hash_before=before_b if is_addr else before_e, hash_after=after_b if is_addr else after_e,
                       snapshot_key=snap_b if is_addr else snap_e, promoted_at=now, expires_at=exp)
        done += 1
    return done


# ---- discard: what failed its score, matched nothing, or a person refused, leaves the shadow group ------------
def discard(aws: Aws, cfg: Config, now):
    """Runs in every mode: it only takes Count rules and watched addresses away. A rule whose score failed or
    matched nothing, and one a person refused, is removed; the ledger keeps the record."""
    rows = [r for r in aws.query_state(cfg.ledger_table, "scored", limit=200)
            if r.get("score", {}).get("verdict") in ("fail", "discard") and "proposal" in r]
    refused = [r for r in aws.query_state(cfg.ledger_table, "refused", limit=200) if "proposal" in r and r.get("kind") not in MODULE_KINDS]
    rows += refused
    if not rows:
        return {"discarded": 0}
    addr = [(r, str(parse_network(r["proposal"]["fields"]["address"]))) for r in rows if r["kind"] == "watch_address"]
    names_ = {}
    for r in rows:
        f = r["proposal"]["fields"]
        if r["kind"] == "decoy_path":
            names_[r["pk"]] = rb.decoy_rule_name(f["path"])
        elif r["kind"] == "rate_limit":
            names_[r["pk"]] = rb.rate_rule_name(f)
    rules = [(r, names_[r["pk"]]) for r in rows if r["pk"] in names_]
    ok = []
    if addr:
        try:
            update_set(aws, cfg, cfg.watch_set_arn, cfg.names.watch_set, lambda s: s - {c for _, c in addr}, now, "discard")
            ok += addr
        except Drifted as e:
            _fail(aws, cfg, addr, now, "drift_stopped", str(e))
    if rules:
        gone = {n for _, n in rules}
        try:
            update_group(aws, cfg, cfg.shadow_group_arn, cfg.names.shadow_group, lambda rs: [x for x in rs if x["Name"] not in gone], now, "discard")
            ok += rules
        except (Drifted, ValueError) as e:
            _fail(aws, cfg, rules, now, "drift_stopped", str(e))
    for r, what in ok:
        why = "a person refused it" if r["state"] == "refused" else "its score: " + "; ".join(r.get("score", {}).get("failures", []))[:200]
        ap.write_state(aws, cfg, r, "discarded", now, "discard", f"{what} removed from the shadow objects: {why}")
    return {"discarded": len(ok)}


# ---- expire -------------------------------------------------------------------------------------
def expire(aws: Aws, cfg: Config, policy, now):
    """Remove what has passed its expiry. Runs in every mode: taking a block away is always safe,
    and the customer's expiry setting (including 'never') was recorded when each block was made."""
    due = [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500)
           if r.get("expires_at") not in (None, "never") and r["expires_at"] <= now]
    if not due:
        return {"expired": 0}
    addr = [(r, str(parse_network(r["proposal"]["fields"]["address"]))) for r in due if r["kind"] == "watch_address"]
    decoy = [(r, r["proposal"]["fields"]["path"]) for r in due if r["kind"] == "decoy_path"]
    rate = [(r, rb.rate_rule_name(r["proposal"]["fields"])) for r in due if r["kind"] == "rate_limit"]
    ok = []
    if addr:
        try:
            update_set(aws, cfg, cfg.block_set_arn, cfg.names.block_set, lambda s: s - {c for _, c in addr}, now, "expire")
            ok += addr
        except Drifted as e:
            _fail(aws, cfg, addr, now, "drift_stopped", str(e))
    if decoy or rate:
        gone = {rb.answer_rule_name(path) for _, path in decoy} | {name for _, name in rate}
        try:
            update_group(aws, cfg, cfg.enforce_group_arn, cfg.names.enforce_group, lambda rules: [r for r in rules if r["Name"] not in gone], now, "expire")
            ok += decoy + rate
        except (Drifted, ValueError) as e:
            _fail(aws, cfg, decoy + rate, now, "drift_stopped", str(e))
    for r, what in ok:
        ap.write_state(aws, cfg, r, "expired", now, "expire", f"{what} removed: its expiry ({r['expires_at']}) passed")
    return {"expired": len(ok)}


def restore_problems(rule, cfg, enforce_group, may_block):
    """What a rule restored from a snapshot must satisfy: the same self-checks as a rule written fresh. Anything not Count
    is a Block rule, allowed only in the enforce group and only while the mode is `enforce` and the kill switch is not pulled."""
    if rule.get("Action") == {"Count": {}}:
        st = rule.get("Statement", {}).get("AndStatement", {}).get("Statements", [])
        refs = [x["IPSetReferenceStatement"]["ARN"] for x in rb._walk(rule) if "IPSetReferenceStatement" in x]
        p = []
        if len(st) != 2 or st[1] != rb._not_never(cfg.never_block_arn):
            p.append("rule is not 'condition AND NOT never-block set'")
        if any(a not in (cfg.watch_set_arn, cfg.block_set_arn, cfg.never_block_arn) for a in refs) or refs.count(cfg.never_block_arn) != 1:
            p.append("rule names an IP set that is not the product's own")
        return p
    if not enforce_group:
        return ["a rule that is not Count cannot be restored into the shadow group"]
    if not may_block:
        return ["a blocking rule cannot be restored while the mode is not enforce or the kill switch is pulled"]
    return rb.enforce_rule_problems(rule, cfg.block_set_arn, cfg.never_block_arn)


# ---- roll back ------------------------------------------------------------------------------------
class RollbackError(ValueError):
    pass


def rollback(aws: Aws, cfg: Config, snapshot_key, now, actor="person"):
    """Restore one snapshot: 'one call to one function'. Only the product's own four objects can be
    restored, whatever the key says. A person asks for this on purpose, so it does not stop for a
    drift marker (and it clears it); it takes a snapshot of what it replaces, so it can be undone."""
    n = cfg.names
    own = {n.shadow_group: ("group", cfg.shadow_group_arn), n.enforce_group: ("group", cfg.enforce_group_arn),
           n.watch_set: ("set", cfg.watch_set_arn), n.block_set: ("set", cfg.block_set_arn)}
    parts = snapshot_key.split("/")
    if len(parts) != 3 or parts[0] != "snapshots" or parts[1] not in own or ".." in snapshot_key:
        raise RollbackError("not a snapshot of one of the product's own objects")
    name = parts[1]
    kind, arn = own[name]
    snap = json.loads(aws.get_text(cfg.snapshot_bucket, snapshot_key))
    # A restore can undo the kill switch, so it is judged like a promotion: by the current policy and the halt flag.
    from .contracts import load_policy
    try:
        policy = load_policy(aws.get_parameter(cfg.policy_param))
    except Exception:           # noqa: BLE001 - an unreadable policy is never read as 'enforce'
        policy = dict(default_policy(), mode="observe")
    mode = effective_mode(aws, cfg, policy)
    never, _ = aws.get_ip_set(cfg.never_block_arn)
    if kind == "group":
        if "rule_group" not in snap:
            raise RollbackError("snapshot is not a rule group")
        rules = rb.from_jsonable(snap["rule_group"]["Rules"])
        if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
            raise RollbackError("snapshot rules are not a list of rules")
        for r in rules:
            bad = restore_problems(r, cfg, name == n.enforce_group, mode == "enforce")
            if bad:
                raise RollbackError(f"rule {clean_text(r.get('Name'), 60)}: " + "; ".join(bad))
        bodies = rb.response_bodies(rules)               # only the fixed response bodies, whatever the snapshot says
        group, token = aws.get_rule_group(arn)
        sn = ap._snapshot(aws, cfg, name, "rulegroup-rollback", {"rule_group": group, "digest": rb.digest(group.get("Rules", []))}, now)
        try:
            aws.update_rule_group(arn, group, rules, token, bodies=bodies)
        except LockTokenMismatch as e:
            raise RollbackError("changed while restoring; try again") from e
        digest = rb.digest(rules)
    else:
        if "ip_set" not in snap:
            raise RollbackError("snapshot is not an IP set")
        addrs = sorted(snap["ip_set"]["Addresses"])
        if name == n.block_set and addrs:
            if mode != "enforce":
                raise RollbackError(f"the block set cannot be restored while the mode is {mode}; resume (or set enforce) first")
            for a in addrs:
                bad = refusal({"kind": "watch_address", "fields": {"address": a}}, policy, never["Addresses"])
                if bad:
                    raise RollbackError(f"{clean_text(a, 50)}: {bad}")
        ipset, token = aws.get_ip_set(arn)
        sn = ap._snapshot(aws, cfg, name, "ipset-rollback", {"ip_set": {"Name": ipset["Name"], "Addresses": sorted(ipset["Addresses"])},
                                                              "digest": rb.digest(sorted(ipset["Addresses"]))}, now)
        try:
            aws.update_ip_set(arn, addrs, token)
        except LockTokenMismatch as e:
            raise RollbackError("changed while restoring; try again") from e
        digest = rb.digest(addrs)
    ap.record_write(aws, cfg, name, digest, now)
    aws.put_item(cfg.ledger_table, {"pk": ap._drift_pk(name), "sk": ap.DRIFT_SK, "state": "cleared", "updated": now,
                                    "detail": "a person restored a snapshot"}) if ap.drift_marker(aws, cfg, name) else None
    marked = 0
    for state in ("promoted", "shadow"):
        for r in aws.query_state(cfg.ledger_table, state, limit=500):
            if r.get("snapshot_key") == snapshot_key:
                ap.write_state(aws, cfg, r, "rolled_back", now, actor, f"{name} restored from {snapshot_key}")
                marked += 1
    return {"restored": name, "undo_snapshot": sn, "rows": marked}
