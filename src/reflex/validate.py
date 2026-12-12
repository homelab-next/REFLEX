"""VALIDATE: nothing malformed or out of bounds becomes a rule. Fixed code only.
The evidence check looks the evidence up in the summary itself; no count claimed by a
proposal is trusted."""
import re
from dataclasses import dataclass, field

from . import contracts, egress, untrusted
from .rulebuilder import MIN_RATE_LIMIT, RULE_WCU_ESTIMATE, rate_rule_name, touches_protected


def _rate_wcu(f):
    """A rate rule keyed by a TLS fingerprint costs far more than one keyed by address (an estimate; see rulebuilder.WCU_TABLE)."""
    return RULE_WCU_ESTIMATE["rate" if f.get("count_by") == "address" else "rate_fingerprint"]
from .scoring import established_clients

PATH_RE = re.compile(r"^/[\x21-\x7e]{1,199}$")


@dataclass
class Context:
    policy: dict
    summary: dict
    never_block: list = field(default_factory=list)      # extra entries read from the IP set
    stored_records: list = None                           # parsed records for the decoy pre-check
    existing_decoys: set = field(default_factory=set)
    existing_watch: set = field(default_factory=set)
    existing_rates: set = field(default_factory=set)       # names of rate rules already in the shadow group
    wcu_used: int = 0
    wcu_capacity: int = 100
    accepted: int = 0                                      # how many this run has accepted so far (the per-run cap spans the whole batch)
    seen: set = field(default_factory=set)
    nacl_id: str = ""                                      # the optional NACL module: the one ACL installed ("" = not installed)
    nfw_enabled: bool = False                              # the optional Network Firewall groups
    nfw_capacity: int = 0
    nfw_used: int = 0                                      # rules already in the two groups, plus accepted this run


# Sources whose watch proposals are not throwaway: they may use the headroom the watch cap keeps back from the rest.
PRIORITY_SOURCES = ("decoy_hit", "decoy_hit_browser", "guardduty")


def _exempt(ctx):
    p = ctx.policy
    return list(p["never_block"]) + list(ctx.never_block) + list(p["proxy_list"])


def _check_address(f, p, ctx, v):
    net = untrusted.parse_network(f["address"])
    if net is None:
        v.append("address does not parse")
        return None
    if net.version != 4:
        v.append("IPv6 is not handled in this slice")
        return None
    if net.prefixlen < ctx.policy["widest_range_v4_prefix"]:
        v.append("range is wider than the policy allows")
    if untrusted.is_special_address(net):
        v.append("private, loopback, link-local or reserved address")
    if untrusted.overlaps_any(net, _exempt(ctx)):
        v.append("overlaps the never-block or proxy list")
    return net


def _evidence_for_address(p, net, ctx):
    floor = ctx.policy["thresholds"]["evidence_floor_requests"]
    s = ctx.summary
    rows = {(r["table"], r["key"]) for r in p["evidence"]}
    ip = str(net.network_address)
    if ("addresses", ip) in rows:
        if any(a["ip"] == ip and a["requests"] >= floor for a in s["addresses"]):
            return True
    t_ = ctx.policy["thresholds"]
    if ("access", ip) in rows:      # the access-log join: the row must be there AND show what is claimed (answer-driven follow-ups or failed logins)
        for a in s.get("access", {}).get("addresses", []):
            if a["ip"] == ip and a["requests"] >= floor and (a["followups"] >= t_["feedback_min_followups"] or a["failed_logins"] >= t_["failed_logins_per_address"]):
                return True
    confirmed = set(ctx.policy["decoy_paths"]["confirmed"])
    for t, k in rows:
        if t == "decoy_hits":
            for h in s["decoy_hits"]:
                if k == f"{h['ip']} {h['path']}" and h["ip"] == ip and h["path"] in confirmed:
                    return True
    return False


def precheck_decoy(path, records, policy):
    """A path any established client has requested can never be a decoy."""
    recs = [r for r in records if r is not None]
    est = established_clients(recs, policy["scoring"]["established_days"])
    if any(r["uri"] == path and r["ip"] in est for r in recs):
        return "pre-check: an established client has requested this path"
    return None


def _evidence_for_rate(f, p, ctx):
    """The actor or address row named in the evidence must exist in the summary, at or above the
    floor, and its own path prefix must be the one proposed. A fingerprint limit needs an actor row
    of the same fingerprint type."""
    floor = ctx.policy["thresholds"]["evidence_floor_requests"]
    s = ctx.summary
    for r in p["evidence"]:
        if r["table"] == "login" and f["count_by"] == "address":       # a customer-named login path, in the summary's own rows
            if f["path_prefix"] in ctx.policy["login_paths"]:
                for a in s.get("login", []):
                    if r["key"] == f"{a['ip']} {a['path']}" and a["path"] == f["path_prefix"] and a["max_5min"] > ctx.policy["login"]["requests_per_5min"]:
                        return True
        elif r["table"] == "actors":
            for a in s["actors"]:
                if a["key"] == r["key"] and a["requests"] >= floor and a.get("top_prefix") == f["path_prefix"]:
                    if f["count_by"] == "address" or f["count_by"] == a["key_type"] + "_path":
                        return True
        elif r["table"] == "addresses" and f["count_by"] == "address":
            for a in s["addresses"]:
                if a["ip"] == r["key"] and a["requests"] >= floor and a.get("top_prefix") == f["path_prefix"]:
                    return True
    return False


def validate_one(p, ctx):
    errs = contracts.check_proposal(p)
    if errs:
        return ["schema: " + e for e in errs]
    v = []
    if p["kind"] not in contracts.SLICE_KINDS + contracts.MODULE_KINDS:
        return [f"kind {p['kind']} is not available in this slice"]
    if untrusted.clean_reason(p["reason"], contracts.MAX_REASON) != p["reason"]:
        v.append("reason contains links, markup or control characters")
    f = p["fields"]
    if p["kind"] in contracts.MODULE_KINDS:
        return v + egress.validate(p, ctx)
    if p["kind"] == "watch_address":
        net = _check_address(f, p, ctx, v)
        if net is not None:
            if not _evidence_for_address(p, net, ctx):
                v.append("evidence check: the address is not in the summary at or above the floor")
            cap = ctx.policy["caps"]["watch_addresses_total"]
            if str(net) in ctx.existing_watch:
                v.append("already in the watch set")
            elif len(ctx.existing_watch) >= cap:
                v.append("cap: watch set is full")
            elif p["source"]["name"] not in PRIORITY_SOURCES and len(ctx.existing_watch) >= int(cap * (1 - ctx.policy["caps"]["watch_reserve_share"])):
                v.append("cap: the rest of the watch set is kept as headroom for decoy hits and GuardDuty")
    elif p["kind"] == "rate_limit":
        pol = ctx.policy
        if not PATH_RE.match(f["path_prefix"]) or f["path_prefix"] == "/":
            v.append("path prefix must be printable, without spaces, and not the root")
        if touches_protected(f["path_prefix"], pol["protected_paths"]):
            v.append("a rate limit may not cover a protected path")
        if f["limit"] < MIN_RATE_LIMIT:
            v.append(f"limit is below the lowest the firewall accepts ({MIN_RATE_LIMIT})")
        if not _evidence_for_rate(f, p, ctx):
            v.append("evidence check: no actor or address in the summary matches this prefix and key")
        name = rate_rule_name(f) if not v else None
        if name in ctx.existing_rates:
            v.append("already in the shadow group")
        elif len(ctx.existing_rates) >= pol["caps"]["shadow_rate_rules_total"]:
            v.append("cap: shadow rate rules are at the limit")
        if ctx.wcu_used + _rate_wcu(f) > ctx.wcu_capacity:
            v.append("capacity: the rule group has no room (estimate)")
    elif p["kind"] == "decoy_path":
        path = f["path"]
        pol = ctx.policy
        if not PATH_RE.match(path) or path == "/":
            v.append("decoy path must be printable, without spaces, and not the root")
        if path not in pol["decoy_paths"]["confirmed"]:
            v.append("path is not on the customer-confirmed decoy list")
        if any(path == q or path.startswith(q.rstrip("/") + "/") for q in pol["protected_paths"]):
            v.append("path is under a protected path")
        if not any(h["path"] == path and h["requests"] >= 1 for h in ctx.summary["decoy_hits"]):
            v.append("evidence check: the path is not in the summary's decoy hits")
        if ctx.stored_records is not None:
            why = precheck_decoy(path, ctx.stored_records, pol)
            if why:
                v.append(why)
        if path in ctx.existing_decoys:
            v.append("already in the shadow group")
        elif len(ctx.existing_decoys) >= pol["caps"]["shadow_decoys_total"]:
            v.append("cap: shadow decoy rules are at the limit")
        if ctx.wcu_used + RULE_WCU_ESTIMATE["decoy"] > ctx.wcu_capacity:
            v.append("capacity: the rule group has no room (estimate)")
    return v


def validate_batch(proposals, ctx):
    """Returns a verdict per proposal. The per-run cap, the watch cap and the capacity estimate are counted on `ctx`, so they hold across
    a whole batch, and across several calls that share one ctx; a flood past proposals_per_run is itself reported."""
    cap = ctx.policy["caps"]["proposals_per_run"]
    verdicts = []
    for p in proposals:
        pid = p.get("id") if isinstance(p, dict) else None
        reasons = validate_one(p, ctx) if isinstance(p, dict) else ["proposal is not an object"]
        if not reasons and pid in ctx.seen:
            reasons = ["duplicate in this run"]
        if not reasons and ctx.accepted >= cap:
            reasons = ["cap: proposals per run exceeded"]
        if not reasons:
            ctx.accepted += 1
            ctx.seen.add(pid)
            if p["kind"] == "decoy_path":
                ctx.existing_decoys.add(p["fields"]["path"])
                ctx.wcu_used += RULE_WCU_ESTIMATE["decoy"]
            elif p["kind"] == "rate_limit":
                ctx.existing_rates.add(rate_rule_name(p["fields"]))
                ctx.wcu_used += _rate_wcu(p["fields"])
            elif p["kind"] in contracts.MODULE_KINDS:
                ctx.nfw_used += 2 if p["kind"] == "nfw_domain" else 1
            else:
                ctx.existing_watch.add(str(untrusted.parse_network(p["fields"]["address"])))
        verdicts.append({"proposal_id": pid, "ok": not reasons, "reasons": reasons})
    return verdicts
