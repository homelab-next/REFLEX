"""The two optional network modules share one front end: a first-time-outbound finding (SSH, section 4 of the design) can become
a PROPOSAL of an egress block, and only where the customer both installed a module and set `egress_enforcement` in the policy.
No block is ever automatic: every proposal made here waits for a person (see enforce.route). Every value in a finding is data
that came from a log: it is matched against a strict pattern before it becomes a field, and the proposal's reason is fixed text."""
import json
import re

from . import contracts
from . import heuristics
from .untrusted import is_special_address, overlaps_any, parse_ip, parse_network

PORT_RE = re.compile(r"^[0-9]{1,5}$")
FINDING_KEY_RE = re.compile(r"^findings/[0-9-]{10}/[0-9a-f]{32}\.json$")


def target_kind(cfg, policy):
    """The proposal kind this install may make from a finding, or None: the module must be installed AND the policy must ask for it."""
    want = policy.get("egress_enforcement", "off")
    if want == "nacl" and cfg.nacl_id:
        return "nacl_deny"
    if want == "nfw" and cfg.nfw_enabled:
        return "nfw_address"
    return None


def candidate(finding):
    """(destination, port) of a first-time-outbound finding, or None. Strict: one IPv4 address (no range, no name) and a port."""
    if not isinstance(finding, dict) or finding.get("type") != "first_time_outbound" or finding.get("category") != "detection":
        return None
    d = finding.get("data")
    if not isinstance(d, dict) or not isinstance(d.get("destination"), str) or not isinstance(d.get("port"), str):
        return None
    ip = parse_ip(d["destination"])
    if ip is None or ":" in ip or not PORT_RE.match(d["port"]) or not 1 <= int(d["port"]) <= 65535:
        return None
    return ip, int(d["port"])


def proposals(aws, cfg, policy, now, since):
    """[(proposal, finding key)] for the first-time-outbound findings written since `since` (a datetime)."""
    kind = target_kind(cfg, policy)
    if kind is None:
        return []
    out = []
    for key, _ in aws.list_keys(cfg.work_bucket, "findings/", since, 200):
        if not FINDING_KEY_RE.match(key):
            continue
        try:
            c = candidate(json.loads(aws.get_text(cfg.work_bucket, key)))
        except ValueError:
            continue
        if c is None:
            continue
        ip, port = c
        fields = {"address": ip + "/32", "direction": "egress", "port": port}
        if kind == "nacl_deny":
            fields["nacl_id"] = cfg.nacl_id
        out.append((heuristics.make(
            kind, fields, f"A first-time outbound connection to {ip} on port {port} was reported (a first-time-outbound finding); this would deny it.",
            "first_time_outbound", [{"table": "findings", "key": key}], now), key))
    return out


def _exempt(ctx):
    p = ctx.policy
    return list(p["never_block"]) + list(ctx.never_block) + list(p["proxy_list"]) + list(p["known_good"])


def validate(p, ctx):
    """Reasons a module proposal is refused (an empty list means it passes). The evidence is the finding itself, read from the work bucket."""
    f, v = p["fields"], []
    if p["kind"] == "nacl_deny" and f["nacl_id"] != ctx.nacl_id:
        v.append("the proposal names a network ACL that is not the one installed")
    if p["kind"] == "nacl_deny" and not ctx.nacl_id:
        v.append("the NACL module is not installed")
    if p["kind"] in contracts.NFW_KINDS and not ctx.nfw_enabled:
        v.append("the Network Firewall module is not installed")
    if p["kind"] in contracts.NFW_KINDS and ctx.nfw_used + (2 if p["kind"] == "nfw_domain" else 1) > ctx.nfw_capacity:
        v.append("capacity: the two Network Firewall groups have no room for another rule")
    if p["kind"] == "nfw_domain":
        return v + ["no heuristic proposes a domain block in this version, and the evidence for one cannot be checked"]
    net = parse_network(f["address"])
    if net is None or net.version != 4:
        return v + ["address does not parse or is not IPv4"]
    if net.prefixlen < ctx.policy["widest_range_v4_prefix"]:
        v.append("range is wider than the policy allows")
    if is_special_address(net):
        v.append("private, loopback, link-local or reserved address")
    if overlaps_any(net, _exempt(ctx)):
        v.append("overlaps the never-block, proxy or known-good list")
    if f["direction"] != "egress":
        v.append("only an outbound (egress) deny can be proposed from a first-time-outbound finding")
    s = ctx.summary if isinstance(ctx.summary, dict) else {}
    c = candidate(s)
    if not (any(r["table"] == "findings" and FINDING_KEY_RE.match(r["key"]) for r in p["evidence"])
            and c == (str(net.network_address), f["port"]) and net.prefixlen == 32):
        v.append("evidence check: no first-time-outbound finding names this address and port")
    return v
