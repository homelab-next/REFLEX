"""THE NETWORK FIREWALL GROUPS (v1.2, optional, off unless the install asks for them): REFLEX's own two stateful rule groups.

`<name>-nfw-alert` is the shadow (alert rules only) and `<name>-nfw-drop` the enforce group. REFLEX writes ONLY the text of
these two groups, as Suricata-compatible rules built from validated proposals. It never creates, edits or attaches a firewall
or a firewall policy: the customer attaches the two groups to their own policy by hand, and the role has an explicit Deny on
every policy and firewall action. Rule lines are built from a strict pattern per field (an address that parses, a port number, a
domain that matches the domain pattern, the proposal id); no text from a log ever reaches a rule.

Lifecycle: cleared -> alert group (state shadow) -> after the shadow period, waiting -> a person approves -> drop group
(promoted), under the same refusals, caps and mode/halt checks as a WAF block. An egress block is never automatic: the route is
always a person. The kill switch returns every drop rule to alert (the kill function does it from the group text alone, no
ledger). Expiry removes the drop rule. A one-step roll back only removes; it never writes a drop rule back."""
import json
import re

from . import alerts
from . import apply as ap
from . import enforce
from . import rulebuilder as rb
from .aws_io import Aws, LockTokenMismatch
from .config import Config
from .contracts import DOMAIN_RE, ID_RE, NFW_KINDS, load_policy
from .untrusted import clean_text, is_special_address, overlaps_any, parse_network

SID_BASE = 9_100_000          # rule ids REFLEX uses; a collision with a line already in a group is checked for
SID_RE = re.compile(r"\bsid:(\d{1,9});")
REFLEX_MSG = 'msg:"REFLEX '


class NfwError(Exception):
    pass


def nfw_lines(p, sid, action):
    """The rule line(s) of one proposal, built from fields that are matched again here. Raises NfwError on anything off."""
    f, pid = p["fields"], p["id"]
    if action not in ("alert", "drop") or not ID_RE.fullmatch(pid):
        raise NfwError("bad action or id")
    msg = f'msg:"REFLEX {pid}"; sid:%d; rev:1;)'
    if p["kind"] == "nfw_address":
        net = parse_network(f["address"])
        port = f["port"]
        if net is None or net.version != 4 or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 or f["direction"] not in ("egress", "ingress"):
            raise NfwError("bad address, port or direction")
        a, ends = ("$HOME_NET any", f"{net} {port}") if f["direction"] == "egress" else (f"{net} any", f"$HOME_NET {port}")
        return [f"{action} tcp {a} -> {ends} (" + msg % sid]
    if p["kind"] == "nfw_domain":
        d = f["domain"]
        if not isinstance(d, str) or not DOMAIN_RE.fullmatch(d):
            raise NfwError("bad domain")
        return [f'{action} tls $HOME_NET any -> $EXTERNAL_NET any (tls.sni; content:"{d}"; nocase; endswith; ' + msg % sid,
                f'{action} http $HOME_NET any -> $EXTERNAL_NET any (http.host; content:"{d}"; nocase; endswith; ' + msg % (sid + 1)]
    raise NfwError("not a Network Firewall kind")


def nfw_demote(text):
    """The group text with every drop or reject rule as an alert rule (the kill switch calls this on the product's own drop group,
    where anything that can block is returned to alert, whoever wrote it)."""
    out = []
    for ln in text.splitlines():
        head, _, rest = ln.partition(" ")
        out.append("alert " + rest if head in ("drop", "reject") else ln)
    return "\n".join(out)


EMPTY_GROUP = "# REFLEX: no rules in this group"      # a group's text is never empty (the service wants a rule or a comment)


def nfw_split(text):
    return [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def nfw_sid_set(text):
    return {int(m.group(1)) for m in (SID_RE.search(ln) for ln in nfw_split(text)) if m}


def nfw_alert_of(line):
    return "alert " + line[5:] if line.startswith("drop ") else line


def nfw_new_sid(taken):
    n = SID_BASE
    while n in taken or n + 1 in taken:
        n += 2
    return n


def nfw_write(aws, cfg, name, mutate, now, op):
    """Read, snapshot, write one group; retried once if the update token changed under us (a hand edit during the run).
    Fails (nothing written) if the new text would not fit the capacity the group was made with. Returns (snapshot key, old text, new text)."""
    for attempt in (1, 2):
        text, token, cap = aws.nfw_get_group(name)
        key = f"snapshots/{name}/{now}-nfw-{op}.json"
        aws.put_object(cfg.snapshot_bucket, key, rb.canonical({"group": name, "rules": text, "digest": rb.digest(text)}))
        new = mutate(nfw_split(text))
        if cap and len(new) > cap:
            raise NfwError(f"capacity: {len(new)} rules do not fit {cap}")
        body = "\n".join(new) or EMPTY_GROUP
        try:
            aws.nfw_update_group(name, body, token)
        except LockTokenMismatch:
            if attempt == 2:
                raise
            continue
        aws.put_object(cfg.work_bucket, f"lastwrite/{name}.json", json.dumps({"digest": rb.digest(body), "updated": now}))
        return key, text, body
    raise AssertionError("unreachable")


def nfw_refusal(p, policy, never, cfg):
    """The checks of VALIDATE, made again at the moment of writing a drop rule, against the current policy and never-block set."""
    if not cfg.nfw_enabled:
        return "the Network Firewall module is not installed"
    if p["kind"] == "nfw_domain":
        return None if DOMAIN_RE.fullmatch(p["fields"]["domain"]) else "domain does not match the pattern"
    f = p["fields"]
    net = parse_network(f["address"])
    if net is None or net.version != 4:
        return "address does not parse or is not IPv4"
    if net.prefixlen < policy["widest_range_v4_prefix"]:
        return "range is wider than the policy allows"
    if is_special_address(net):
        return "private, loopback, link-local or reserved address"
    if overlaps_any(net, list(policy["never_block"]) + list(policy["proxy_list"]) + list(policy["known_good"]) + list(never)):
        return "overlaps the never-block, proxy or known-good list"
    if not 1 <= f["port"] <= 65535:
        return "port out of range"
    return None


def nfw_expiry(p, policy, now):
    v = policy["expiry"]["address_hours" if p["kind"] == "nfw_address" else "pattern_days"]
    if v == "never":
        return "never"
    delta = enforce.timedelta(hours=v) if p["kind"] == "nfw_address" else enforce.timedelta(days=v)
    return enforce._iso(enforce._dt(now) + delta)


def nfw_code(e):
    from botocore.exceptions import ClientError
    return clean_text(e.response.get("Error", {}).get("Code", "ClientError"), 40) if isinstance(e, ClientError) else type(e).__name__[:40]


def nfw_rows(aws, cfg, state):
    return [r for r in aws.query_state(cfg.ledger_table, state, limit=500) if r.get("kind") in NFW_KINDS and "proposal" in r and r.get("nfw_sid")]


def nfw_count_used(aws, cfg):
    """Rules the two groups hold or will hold, counted from the ledger (lines per proposal: a domain has two)."""
    n = 0
    for s in ("cleared", "shadow", "waiting", "approved", "promoted"):
        n += sum(2 if r.get("kind") == "nfw_domain" else 1 for r in aws.query_state(cfg.ledger_table, s, limit=500) if r.get("kind") in NFW_KINDS)
    return n


def nfw_stage(aws: Aws, cfg: Config, now):
    """Timer (inside the apply function): reconcile, return rules to alert while halted, expire, discard, write cleared rules to
    the alert group, move finished shadows to a person, and write approved rules to the drop group."""
    out = {"alerted": 0, "promoted": 0, "expired": 0, "returned": 0, "drifted": 0, "waiting": 0, "failed": 0}
    if not cfg.nfw_enabled:
        return out
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    mode = enforce.effective_mode(aws, cfg, policy)
    n = cfg.names
    items = []
    atext, _, _ = aws.nfw_get_group(n.nfw_alert_group)
    dtext, _, _ = aws.nfw_get_group(n.nfw_drop_group)
    alines, dlines = set(nfw_split(atext)), set(nfw_split(dtext))
    # 1. reconcile: every rule the ledger says is in a group must be there exactly as written
    for state, group in (("shadow", "a"), ("waiting", "a"), ("approved", "a"), ("promoted", "d")):
        for r in nfw_rows(aws, cfg, state):
            want_a = nfw_lines(r["proposal"], r["nfw_sid"], "alert")
            want_d = nfw_lines(r["proposal"], r["nfw_sid"], "drop")
            if group == "a" and all(x in alines for x in want_a):
                continue
            if group == "d" and all(x in dlines for x in want_d):
                continue
            if group == "d" and all(x in alines for x in want_a):          # the kill switch (or a person) returned it to alert
                ap.write_state(aws, cfg, r, "shadow", now, "nfw", "the rule is back in the alert group (the kill switch, or a person, returned it); a person must approve it again")
                out["returned"] += 1
                continue
            ap.write_state(aws, cfg, r, "drift_stopped", now, "nfw", "the rule in the Network Firewall group is gone or was changed outside the product; it is not touched again")
            out["drifted"] += 1
    if out["drifted"]:
        items.append(alerts.alert(f"nfw-drift|{now[:13]}", "high", "A Network Firewall rule of REFLEX was changed outside the product",
                                  f"{out['drifted']} rule(s) in the two REFLEX groups are gone or differ from what was written. REFLEX does not touch them again; look at the groups.", now, "nfw_drift"))
    live = {}      # state name -> rows, read again after the reconcile wrote
    # 2. halted: whatever is still a drop rule is returned to alert (a drop rule can only be removed, never added, while halted)
    if mode == "halted":
        rows = nfw_rows(aws, cfg, "promoted")
        if rows:
            try:
                nfw_write(aws, cfg, n.nfw_alert_group, lambda ls: ls + [x for r in rows for x in nfw_lines(r["proposal"], r["nfw_sid"], "alert") if x not in ls], now, "halted")
                nfw_write(aws, cfg, n.nfw_drop_group, lambda ls: [x for x in ls if SID_RE.search(x) and int(SID_RE.search(x).group(1)) not in {s for r in rows for s in nfw_sid_set("\n".join(nfw_lines(r["proposal"], r["nfw_sid"], "drop")))}], now, "halted")
                for r in rows:
                    ap.write_state(aws, cfg, r, "shadow", now, "nfw", "the kill switch was pulled: the rule is back in the alert group")
                    out["returned"] += 1
            except Exception as e:      # noqa: BLE001
                out["failed"] += 1
                items.append(alerts.alert(f"nfw-fail|halt|{now[:13]}", "high", "Could not return the Network Firewall drop rules to alert", f"The write failed ({nfw_code(e)}). Look at the drop group.", now, "nfw_fail"))
    # 3. expiry: a drop rule past its time is removed
    due = [r for r in nfw_rows(aws, cfg, "promoted") if r.get("expires_at") not in (None, "never") and r["expires_at"] <= now]
    if due:
        sids = {s for r in due for s in nfw_sid_set("\n".join(nfw_lines(r["proposal"], r["nfw_sid"], "drop")))}
        try:
            nfw_write(aws, cfg, n.nfw_drop_group, lambda ls: [x for x in ls if not (SID_RE.search(x) and int(SID_RE.search(x).group(1)) in sids)], now, "expire")
            for r in due:
                ap.write_state(aws, cfg, r, "expired", now, "nfw", "its expiry passed; the drop rule was removed")
                out["expired"] += 1
        except Exception as e:          # noqa: BLE001
            out["failed"] += 1
            items.append(alerts.alert(f"nfw-fail|expire|{now[:13]}", "high", "Could not remove an expired Network Firewall drop rule", f"The write failed ({nfw_code(e)}).", now, "nfw_fail"))
    # 4. refused by a person: its alert rule goes
    refused = nfw_rows(aws, cfg, "refused")
    if refused:
        sids = {s for r in refused for s in nfw_sid_set("\n".join(nfw_lines(r["proposal"], r["nfw_sid"], "alert")))}
        try:
            nfw_write(aws, cfg, n.nfw_alert_group, lambda ls: [x for x in ls if not (SID_RE.search(x) and int(SID_RE.search(x).group(1)) in sids)], now, "discard")
            for r in refused:
                ap.write_state(aws, cfg, r, "discarded", now, "nfw", "a person refused it; its alert rule was removed")
        except Exception as e:          # noqa: BLE001
            out["failed"] += 1
            items.append(alerts.alert(f"nfw-fail|discard|{now[:13]}", "high", "Could not remove a refused Network Firewall alert rule", f"The write failed ({nfw_code(e)}).", now, "nfw_fail"))
    # 5. cleared: into the alert group (the shadow)
    cleared = [r for r in aws.query_state(cfg.ledger_table, "cleared", limit=200) if r.get("kind") in NFW_KINDS and "proposal" in r]
    if cleared:
        out["alerted"] = _nfw_to_alert(aws, cfg, cleared, now, items, out)
    # 6. shadow period over: waits for a person
    sh = policy["shadow"]
    for r in nfw_rows(aws, cfg, "shadow"):
        need = enforce.timedelta(minutes=sh["min_minutes_address"]) if r["kind"] == "nfw_address" else enforce.timedelta(hours=sh["min_hours_pattern"])
        if enforce._dt(now) - enforce._dt(r["updated"]) >= need:
            ap.write_state(aws, cfg, r, "waiting", now, "nfw", "the shadow period is over; waits for a person. Read the alert log of the group first: this rule is not scored, and an egress block is never automatic")
            out["waiting"] += 1
    # 7. approved: into the drop group
    approved = [r for r in nfw_rows(aws, cfg, "approved") if enforce.approval_valid(r, policy, now) and enforce.approval_recorded(aws, cfg, r)]
    if approved and mode == "enforce":
        out["promoted"] = _nfw_promote(aws, cfg, policy, approved, now, items)
    alerts.emit(aws, cfg, items, now)
    return out


def _nfw_to_alert(aws, cfg, rows, now, items, out):
    text, _, _ = aws.nfw_get_group(cfg.names.nfw_alert_group)
    dtext, _, _ = aws.nfw_get_group(cfg.names.nfw_drop_group)
    taken = nfw_sid_set(text) | nfw_sid_set(dtext)
    plan = []
    for r in rows:
        sid = nfw_new_sid(taken)
        taken |= {sid, sid + 1}
        try:
            plan.append((r, sid, nfw_lines(r["proposal"], sid, "alert")))
        except NfwError as e:
            ap.write_state(aws, cfg, r, "rejected", now, "nfw", "the rule could not be built: " + clean_text(str(e), 80))
    if not plan:
        return 0
    try:
        nfw_write(aws, cfg, cfg.names.nfw_alert_group, lambda ls: ls + [x for _, _, xs in plan for x in xs], now, "alert")
    except Exception as e:              # noqa: BLE001 - capacity, a lost race twice, a refused call: nothing was written
        out["failed"] += 1
        items.append(alerts.alert(f"nfw-fail|alert|{now[:13]}", "high", "Could not write to the Network Firewall alert group",
                                  f"{len(plan)} rule(s) were not written ({nfw_code(e)}). They stay cleared and are tried again.", now, "nfw_fail"))
        return 0
    for r, sid, _ in plan:
        ap.write_state(aws, cfg, r, "shadow", now, "nfw", "in the Network Firewall alert group (alert only: nothing is dropped)", nfw_sid=sid)
    return len(plan)


def _nfw_promote(aws, cfg, policy, approved, now, items):
    never, _ = aws.get_ip_set(cfg.never_block_arn)
    c, caps, ready = enforce.counts(aws, cfg, now), policy["caps"], []
    for r in sorted(approved, key=lambda r: r["updated"]):
        why = nfw_refusal(r["proposal"], policy, never["Addresses"], cfg)
        if why:
            ap.write_state(aws, cfg, r, "rejected", now, "nfw", "refused at promotion: " + why)
        elif c["pat_day"] >= caps["pattern_rules_per_day"] or c["pat_total"] >= caps["pattern_rules_total"]:
            items.append(alerts.alert(f"cap|pattern|{now[:10]}", "high", "Cap reached: no more pattern rules promoted",
                                      "The per-day or total cap on promoted pattern rules was reached; the agent stopped.", now, "cap"))
            break
        else:
            c["pat_day"] += 1
            c["pat_total"] += 1
            ready.append(r)
    if not ready:
        return 0
    # the mode and the halt flag are read again just before writing: a kill switch pulled during this run stops it
    if enforce.effective_mode(aws, cfg, enforce.get_policy_now(aws, cfg, policy)) != "enforce":
        return 0
    n = cfg.names
    adds = [x for r in ready for x in nfw_lines(r["proposal"], r["nfw_sid"], "drop")]
    try:
        key, _, _ = nfw_write(aws, cfg, n.nfw_drop_group, lambda ls: ls + [x for x in adds if x not in ls], now, "promote")
    except Exception as e:              # noqa: BLE001
        items.append(alerts.alert(f"nfw-fail|promote|{now[:13]}", "high", "Could not write to the Network Firewall drop group",
                                  f"{len(ready)} approved rule(s) were not written ({nfw_code(e)}). Nothing changed.", now, "nfw_fail"))
        return 0
    sids = {s for r in ready for s in nfw_sid_set("\n".join(nfw_lines(r["proposal"], r["nfw_sid"], "alert")))}
    try:                                # the alert copy is removed; if this fails the rule is in both groups, which is harmless
        nfw_write(aws, cfg, n.nfw_alert_group, lambda ls: [x for x in ls if not (SID_RE.search(x) and int(SID_RE.search(x).group(1)) in sids)], now, "promoted")
    except Exception:                   # noqa: BLE001
        pass
    for r in ready:
        ap.write_state(aws, cfg, r, "promoted", now, "nfw", "a person approved it: the rule is now a drop rule in the Network Firewall drop group",
                       promoted_at=now, expires_at=nfw_expiry(r["proposal"], policy, now), snapshot_key=key, actor_type="system")
    return len(ready)


def nfw_rollback(aws: Aws, cfg: Config, snapshot_key, now):
    """One step back: the group goes to what the snapshot held, but only by REMOVING rules (a line the snapshot had and the group
    does not now is not written back, because a drop rule from a snapshot would have no current approval)."""
    parts = snapshot_key.split("/")
    n = cfg.names
    if len(parts) != 3 or parts[0] != "snapshots" or parts[1] not in (n.nfw_alert_group, n.nfw_drop_group) or ".." in snapshot_key or not cfg.nfw_enabled:
        raise enforce.RollbackError("not a snapshot of the Network Firewall groups")
    snap = json.loads(aws.get_text(cfg.snapshot_bucket, snapshot_key))
    if snap.get("group") != parts[1] or not isinstance(snap.get("rules"), str):
        raise enforce.RollbackError("the snapshot is not of that group")
    keep = set(nfw_split(snap["rules"]))
    before_text, _, _ = aws.nfw_get_group(parts[1])
    gone = [x for x in nfw_split(before_text) if x not in keep]
    nfw_write(aws, cfg, parts[1], lambda ls: [x for x in ls if x in keep], now, "rollback")
    gone_sids = {int(m.group(1)) for m in (SID_RE.search(x) for x in gone) if m}
    rows = 0
    for state in ("promoted", "shadow", "waiting", "approved"):
        for r in nfw_rows(aws, cfg, state):
            if r["nfw_sid"] in gone_sids:
                ap.write_state(aws, cfg, r, "rolled_back", now, "nfw", f"a person rolled back {snapshot_key}; the rule was removed from its group")
                rows += 1
    return {"removed": len(gone), "rows": rows}
