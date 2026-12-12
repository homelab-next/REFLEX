"""The four contracts: proposal, ledger record, first-seen record, policy document.
Each has a checker that returns a list of error strings (empty list = valid)."""
import copy
import ipaddress
import json
import re

from . import riskdata, risksignals
from .untrusted import clean_text, parse_network

# ---- proposal -------------------------------------------------------------
KINDS = ("watch_address", "rate_limit", "decoy_path", "path_match", "header_match", "nacl_deny", "nfw_address", "nfw_domain")
SLICE_KINDS = ("watch_address", "decoy_path", "rate_limit")   # the WAF kinds the product builds
NACL_KINDS = ("nacl_deny",)                                   # v1.1, optional module, always needs a person
NFW_KINDS = ("nfw_address", "nfw_domain")                     # v1.2, optional module
MODULE_KINDS = NACL_KINDS + NFW_KINDS                         # built only by their own module; the WAF code never sees them
NACL_ID_RE = re.compile(r"^acl-[0-9a-f]{8,17}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
HEADER_NAMES = ("user-agent", "referer", "x-forwarded-for", "host", "origin")
SOURCE_TYPES = ("heuristic", "model")
EVIDENCE_TABLES = ("addresses", "paths", "decoy_hits", "actors", "login", "access", "findings", "fast_lane")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{6,63}$")
TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")
MAX_REASON = 240
COUNT_BY = ("address", "ja4_path", "ja3_path")     # the last two: a TLS fingerprint, scoped to a path prefix


def _field_errors(kind, f):
    e = []
    if not isinstance(f, dict):
        return ["fields must be an object"]
    specs = {
        "watch_address": {"address"},
        "decoy_path": {"path", "mode"},
        "rate_limit": {"path_prefix", "limit", "window_s", "count_by"},
        "path_match": {"path", "match"},
        "header_match": {"header", "contains"},
        "nacl_deny": {"nacl_id", "address", "direction", "port"},
        "nfw_address": {"address", "direction", "port"},
        "nfw_domain": {"domain"},
    }[kind]
    if set(f) != specs:
        return [f"fields for {kind} must be exactly {sorted(specs)}, got {sorted(f)}"]
    if kind == "watch_address":
        if not isinstance(f["address"], str) or parse_network(f["address"]) is None:
            e.append("address must be an IP address or CIDR")
    elif kind == "decoy_path":
        if not (isinstance(f["path"], str) and f["path"].startswith("/") and len(f["path"]) <= 200):
            e.append("path must be an exact path starting with / (max 200)")
        if f["mode"] != "count":
            e.append("mode must be 'count' (answering decoys are not in this slice)")
    elif kind == "rate_limit":
        if not (isinstance(f["path_prefix"], str) and f["path_prefix"].startswith("/")):
            e.append("path_prefix must start with /")
        if not (isinstance(f["limit"], int) and not isinstance(f["limit"], bool) and 1 <= f["limit"] <= 100000):
            e.append("limit must be an integer 1..100000")
        if f["window_s"] not in (60, 120, 300, 600):
            e.append("window_s must be 60, 120, 300 or 600")
        if f["count_by"] not in COUNT_BY:
            e.append(f"count_by must be one of {COUNT_BY}")
    elif kind == "path_match":
        if not (isinstance(f["path"], str) and f["path"].startswith("/") and len(f["path"]) <= 200):
            e.append("path must start with / (max 200); no patterns")
        if f["match"] not in ("exact", "prefix"):
            e.append("match must be exact or prefix")
    elif kind in ("nacl_deny", "nfw_address"):
        if not isinstance(f["address"], str) or (n := parse_network(f["address"])) is None or n.version != 4:
            e.append("address must be an IPv4 address or CIDR")
        if f["direction"] not in ("ingress", "egress"):
            e.append("direction must be ingress or egress")
        if not (isinstance(f["port"], int) and not isinstance(f["port"], bool) and 1 <= f["port"] <= 65535):
            e.append("port must be an integer 1..65535")
        if kind == "nacl_deny" and not (isinstance(f["nacl_id"], str) and NACL_ID_RE.match(f["nacl_id"])):
            e.append("nacl_id must look like acl-0123456789abcdef0")
    elif kind == "nfw_domain":
        if not (isinstance(f["domain"], str) and DOMAIN_RE.fullmatch(f["domain"])):
            e.append("domain must be a lower-case host name of at least two labels (letters, digits, hyphens; no wildcard)")
    elif kind == "header_match":
        if f["header"] not in HEADER_NAMES:
            e.append(f"header must be one of {HEADER_NAMES}")
        if not (isinstance(f["contains"], str) and 1 <= len(f["contains"]) <= 100):
            e.append("contains must be a literal string of 1..100 characters")
    return e


def check_proposal(p):
    if not isinstance(p, dict):
        return ["proposal must be an object"]
    e = []
    extra = set(p) - {"id", "kind", "fields", "reason", "source", "evidence", "created"}
    if extra:
        e.append(f"unknown keys {sorted(extra)}")
    if not (isinstance(p.get("id"), str) and ID_RE.match(p["id"])):
        e.append("id must match [a-z0-9-]{7,64}")
    if p.get("kind") not in KINDS:
        e.append(f"kind must be one of {KINDS}")
    else:
        e += _field_errors(p["kind"], p.get("fields"))
    r = p.get("reason")
    if not (isinstance(r, str) and 1 <= len(r) <= MAX_REASON):
        e.append(f"reason must be 1..{MAX_REASON} characters")
    s = p.get("source")
    if not (isinstance(s, dict) and set(s) == {"type", "name"}
            and s["type"] in SOURCE_TYPES and isinstance(s["name"], str) and 1 <= len(s["name"]) <= 80):
        e.append("source must be {type: heuristic|model, name}")
    ev = p.get("evidence")
    if not (isinstance(ev, list) and 1 <= len(ev) <= 5):
        e.append("evidence must be a list of 1..5 rows")
    else:
        for row in ev:
            if not (isinstance(row, dict) and set(row) == {"table", "key"}
                    and row["table"] in EVIDENCE_TABLES
                    and isinstance(row["key"], str) and 1 <= len(row["key"]) <= 200):
                e.append("each evidence row must be {table, key}")
                break
    if not (isinstance(p.get("created"), str) and TS_RE.match(p["created"])):
        e.append("created must be an ISO-8601 UTC time ending in Z")
    return e


# ---- ledger record --------------------------------------------------------
STATES = ("proposed", "validated", "cleared", "rejected", "shadow", "scored", "discarded",
          "drift_stopped", "apply_failed", "waiting", "approved", "refused", "promoted", "expired", "rolled_back", "fast_observed")
ACTOR_TYPES = ("heuristic", "model", "person", "system")


def check_ledger_record(r):
    if not isinstance(r, dict):
        return ["ledger record must be an object"]
    e = []
    allowed = {"pk", "sk", "state", "kind", "actor", "proposal_hash", "hash_before",
               "hash_after", "snapshot_key", "updated", "detail", "score", "proposal", "summary_key", "gsi_state",
               "promoted_at", "expires_at", "nacl_entry", "nfw_sid", "fast", "review", "ttl"}
    if set(r) - allowed:
        e.append(f"unknown keys {sorted(set(r) - allowed)}")
    if not (isinstance(r.get("pk"), str) and ID_RE.match(r["pk"])):
        e.append("pk must be the proposal id")
    if not (isinstance(r.get("sk"), str) and (r["sk"] == "STATE" or r["sk"].startswith("EVENT#"))):
        e.append("sk must be STATE or EVENT#<time>#<n>")
    if r.get("state") not in STATES:
        e.append(f"state must be one of {STATES}")
    if r.get("kind") not in KINDS:
        e.append("kind must be a known kind")
    a = r.get("actor")
    if not (isinstance(a, dict) and a.get("type") in ACTOR_TYPES and isinstance(a.get("name"), str)):
        e.append("actor must be {type, name}")
    for h in ("proposal_hash", "hash_before", "hash_after"):
        if h in r and not (isinstance(r[h], str) and re.fullmatch(r"[0-9a-f]{64}", r[h])):
            e.append(f"{h} must be a sha-256 hex string")
    if not (isinstance(r.get("updated"), str) and TS_RE.match(r["updated"])):
        e.append("updated must be an ISO-8601 UTC time")
    if "detail" in r and not (isinstance(r["detail"], str) and len(r["detail"]) <= 500):
        e.append("detail must be a string of at most 500 characters")
    if "promoted_at" in r and not (isinstance(r["promoted_at"], str) and TS_RE.match(r["promoted_at"])):
        e.append("promoted_at must be an ISO-8601 UTC time")
    if "expires_at" in r and not (r["expires_at"] == "never" or (isinstance(r["expires_at"], str) and TS_RE.match(r["expires_at"]))):
        e.append("expires_at must be an ISO-8601 UTC time or 'never'")
    if "score" in r and not isinstance(r["score"], dict):
        e.append("score must be an object")
    return e


# ---- first-seen record ----------------------------------------------------
def check_first_seen_record(r):
    if not isinstance(r, dict):
        return ["first-seen record must be an object"]
    e = []
    if set(r) != {"pk", "sk", "first_seen", "last_seen", "count", "ttl"}:
        return [f"first-seen keys must be pk, sk, first_seen, last_seen, count, ttl; got {sorted(r)}"]
    if not (isinstance(r["pk"], str) and 1 <= len(r["pk"]) <= 100):
        e.append("pk (source: instance id or ENI id) must be 1..100 characters")
    sk = r["sk"] if isinstance(r["sk"], str) else ""
    if isinstance(r["pk"], str) and r["pk"].startswith("dest#"):          # who has contacted this destination
        if not re.fullmatch(r"[A-Za-z0-9_.:#/-]{1,100}", sk):
            e.append("sk of a destination row must be the source (or group) key")
    elif not re.fullmatch(r"[0-9a-fA-F:.\/]+\|\d{1,5}|port#\d{1,5}|country#[A-Z]{2}", sk):
        e.append("sk must be <destination>|<port>, port#<n> or country#<CC>")
    for k in ("first_seen", "last_seen"):
        if not (isinstance(r[k], str) and TS_RE.match(r[k])):
            e.append(f"{k} must be an ISO-8601 UTC time")
    if not (isinstance(r["count"], int) and r["count"] >= 1):
        e.append("count must be an integer >= 1")
    if not (isinstance(r["ttl"], int) and r["ttl"] > 0):
        e.append("ttl must be epoch seconds")
    return e


# ---- policy document ------------------------------------------------------
def default_policy():
    return {
        "version": 1,
        "mode": "observe",
        "model": "off",
        "never_block": [],
        "known_good": [],
        "proxy_list": [],
        "protected_paths": [],
        "decoy_paths": {"suggested": ["/.env", "/backup.zip", "/admin/debug"], "confirmed": []},
        "thresholds": {"loud_address_requests": 300, "probing_distinct_paths": 25,
                       "evidence_floor_requests": 5,
                       "mutation_min_requests": 8, "mutation_min_score": 0.6, "mutation_min_gap_cv": 0.15,
                       "mutation_max_median_gap_ms": 5000,
                       "rotation_min_addresses": 5, "rotation_min_user_agents": 5, "rotation_min_requests": 20,
                       "rotation_min_path_overlap": 0.6, "rate_limit_requests": 30, "rate_limit_window_s": 300,
                       "feedback_min_errors": 5, "feedback_min_followups": 4, "feedback_min_share": 0.6, "feedback_similarity": 0.6, "feedback_max_gap_s": 10,
                       "failed_logins_per_address": 10, "stuffing_min_addresses": 8, "stuffing_min_failures": 40, "stuffing_max_per_address": 5},
        "caps": {"proposals_per_run": 20, "shadow_decoys_total": 20, "watch_addresses_total": 1000, "watch_reserve_share": 0.2,
                 "shadow_rate_rules_total": 10,
                 "blocks_per_hour": 20, "blocks_total": 200, "pattern_rules_per_day": 2, "pattern_rules_total": 10},
        "widest_range_v4_prefix": 32,
        "shadow": {"min_minutes_address": 15, "min_hours_pattern": 24, "min_matches": 1},
        "scoring": {"established_days": 3, "pattern_established_max_share": 0.001,
                    "breadth_requests_max_share": 0.02, "breadth_clients_max_share": 0.01,
                    "protected_path_max_clients": 5, "immunity_applies_to_decoy_hits": False},
        "expiry": {"address_hours": 24, "pattern_days": 7, "approval_hours": 1},   # approval_hours: how long a person's approval stays valid before it must be given again
        "autonomy": {"promote_address": False, "promote_decoy": True, "block_decoy_hit_address": True},   # a loud address waits for a person; a decoy hit that does not look like a browser's is the one automatic block
        "alerts": {"severity_floor": 4, "max_per_day": 100},          # 4 = High; people see High and above, every approval request and every kill
        "login_paths": [],                                          # customer-named login paths (login-pressure heuristic)
        "login": {"requests_per_5min": 20},
        "heartbeat": {"watch_waf_logs": True, "watch_flow_logs": True, "watch_sensor_logs": True, "stale_minutes": 60},
        "access": {"enabled": False, "failed_statuses": [401, 403], "error_statuses": [403, 404, 500, 502, 503]},   # the join with ALB or CloudFront access logs (answer codes): off until the customer says so
        "sensors": {"enabled": False, "max_findings_per_run": 20},       # the optional sensor module (Suricata eve.json, Zeek logs under sensors/): off until the customer says so
        "decoy_response": "not_found",
        # risk scoring (docs/risk-design.md): OFF until the customer says so here AND installs the template parameter `Risk`. `observe`: observations, scores,
        # episodes and findings; nothing is proposed, nothing is blocked (a risk score only proposes, and in this version it does not even do that).
        # Every number is a starting value, uncalibrated.
        "risk": {"mode": "off", "episodes_per_week": 3,
                 "thresholds": dict(riskdata.THRESHOLDS), "caps": dict(riskdata.CAPS),
                 "half_life_hours": {w: v["half_life_hours"] for w, v in riskdata.WINDOWS.items() if v["half_life_hours"]},
                 "write_budget_per_hour": riskdata.LIMITS["write_budget_per_hour"], "max_open_episodes": riskdata.LIMITS["max_open_episodes"],
                 "opens_per_hour": riskdata.LIMITS["opens_per_hour"], "max_new_entities_per_run": riskdata.LIMITS["max_new_entities_per_run"],
                 "max_queue_age_minutes": riskdata.LIMITS["max_queue_age_minutes"], "points": {},
                 "assets": [],          # the asset map (design 3.4): [{name, hosts, path_prefixes, instances}]: what an exploit that WAF let through reached
                 "list": []},           # the customer's own list (design 4.4): [{type: ja4|ja3|ua_token|address, value, class: suspect|benign, source, observed, note, review_after}]
        # the fast lane (design section 19, added 2026-12-12): a reflex with three fixed triggers; OFF until the customer says so.
        # mode: off, observe (records "would have blocked, N seconds after the request") or enforce (still needs the policy mode `enforce`)
        "fast_lane": {"mode": "off", "max_age_seconds": 300, "decoy": True, "guardduty": True, "honeytoken": True,
                      "guardduty_min_severity": 7.0, "honeytokens": []},       # honeytokens: [{"path": "/x"}, {"header": "x-name", "value": "<12 to 200 chars>"}]
        # WAF's own inline reactions, kept as standing rules by the apply stage: off, count (shadow group, Count) or block (also the enforce group, in enforce mode)
        "inline": {"decoys": "off", "rate": "off", "rate_limit": 1000, "rate_window_s": 300, "rate_path_prefix": "/",
                   "tool_tokens": []},     # the customer's own attack-tool tokens (design 4.0, 17.2); the shipped ones are on count in the signal data and are scored, not written as rules
        "egress_enforcement": "off",          # "off", "nacl" or "nfw": which optional module may be PROPOSED egress blocks from first-time-outbound findings (a person approves each one)
        "approval_link": {"enabled": False, "expiry_minutes": 15, "max_requests_per_minute": 30, "max_unsigned_per_ip_per_minute": 20, "wide_needs_mode_a": True},   # approval mode B: off until the customer says so (and installs it)
        "log_quality": {"unusable_share_max": 0.05, "min_lines": 20},   # alert when more of a window's log lines than this are unparseable or oversized
        "breaker": {"enabled": True, "threshold_share": 0.05, "window_minutes": 10, "min_requests": 50},
        "graph": {"max_steps": 7, "max_seconds": 120, "tokens_in_per_run": 60000, "tokens_out_per_run": 10000,
                  "runs_per_hour": 4, "escalation": False, "escalations_per_day": 5},     # level 2 (design section 4): caps held by the code around the graph
        "model_limits": {"tokens_in_per_run": 12000, "tokens_out_per_run": 2000, "tokens_per_day": 100000,
                         "tokens_per_month": 1500000, "max_proposals": 5, "include_text": False},
        "first_seen": {"learning_days": 7, "port22_alerts_during_learning": True,
                       "forget_days": 90, "max_alerts_per_run": 10,
                       "private_ranges_excluded": True,
                       "new_port": True, "new_country": True, "rare_destination": True, "rare_max_sources": 2,
                       "busy_ports": [80, 443],            # for these the destination is recorded as its /24 (a /64 for IPv6)
                       "group_by": "instance",             # or "subnet": the source is its private /24, for machines that are replaced often
                       "groups": [],                       # [{"name": "web", "cidr": "10.0.1.0/24"}]: sources in a range share one key
                       "known": []},                       # ["203.0.113.0/24", "198.51.100.7/32|8443"]: connections the customer knows; recorded, never alerted
        "guardduty": {"types": ["UnauthorizedAccess:EC2/SSHBruteForce", "UnauthorizedAccess:EC2/RDPBruteForce", "Recon:EC2/Portscan"],
                      "second_opinion_types": ["Behavior:EC2/NetworkPortUnusual", "UnauthorizedAccess:EC2/SSHBruteForce"]},
    }


_POLICY_SHAPE = {
    "version": int, "mode": str, "model": str, "never_block": list, "known_good": list,
    "proxy_list": list, "protected_paths": list, "decoy_paths": dict, "thresholds": dict,
    "caps": dict, "widest_range_v4_prefix": int, "shadow": dict, "scoring": dict,
    "expiry": dict, "first_seen": dict, "model_limits": dict, "autonomy": dict,
    "decoy_response": str, "risk": dict, "fast_lane": dict, "inline": dict, "egress_enforcement": str, "approval_link": dict, "graph": dict, "sensors": dict, "access": dict, "breaker": dict, "alerts": dict, "login_paths": list, "login": dict, "guardduty": dict, "heartbeat": dict,
    "log_quality": dict,
}


GD_TYPE_RE = re.compile(r"^[A-Za-z0-9:/_.!-]{3,100}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def parse_known(entry):
    """'cidr' or 'cidr|port' -> (network, port or None), or None if it is neither."""
    if not isinstance(entry, str) or entry.count("|") > 1:
        return None
    cidr, _, port = entry.partition("|")
    net = parse_network(cidr)
    if net is None or (port and not (port.isdigit() and 1 <= int(port) <= 65535)):
        return None
    return net, (int(port) if port else None)


def _check_first_seen_lists(fs):
    if not isinstance(fs, dict):
        return []
    e = []
    bp = fs.get("busy_ports", [])
    if not (isinstance(bp, list) and len(bp) <= 50 and all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 65535 for x in bp)):
        e.append("first_seen.busy_ports must be a list of ports")
    if fs.get("group_by", "instance") not in ("instance", "subnet"):
        e.append("first_seen.group_by must be instance or subnet")
    gs = fs.get("groups", [])
    if not (isinstance(gs, list) and len(gs) <= 100 and all(isinstance(g, dict) and set(g) == {"name", "cidr"} and isinstance(g["name"], str)
                                                              and NAME_RE.match(g["name"]) and parse_network(g["cidr"]) is not None for g in gs)):
        e.append('first_seen.groups must be a list of {"name": ..., "cidr": ...}')
    kn = fs.get("known", [])
    if not (isinstance(kn, list) and len(kn) <= 500 and all(parse_known(k) is not None for k in kn)):
        e.append('first_seen.known entries must be "cidr" or "cidr|port"')
    return e


def check_policy(doc):
    if not isinstance(doc, dict):
        return ["policy must be an object"]
    e = []
    base = default_policy()
    for k in doc:
        if k not in base:
            e.append(f"unknown policy key {k!r}")
    for k, t in _POLICY_SHAPE.items():
        if k in doc and not isinstance(doc[k], t) or (k in doc and t is int and isinstance(doc[k], bool)):
            e.append(f"{k} must be {t.__name__}")
    if doc.get("mode", "observe") not in ("observe", "enforce", "halted"):
        e.append("mode must be observe, enforce or halted")
    if doc.get("model", "off") not in ("off", "one_agent", "graph"):
        e.append("model must be off, one_agent or graph")
    for k in ("never_block", "known_good", "proxy_list"):
        for c in doc.get(k, []) if isinstance(doc.get(k), list) else []:
            if parse_network(c) is None:
                e.append(f"{k} entry {clean_text(c, 40)!r} is not an address or CIDR")
    for p in doc.get("protected_paths", []) if isinstance(doc.get("protected_paths"), list) else []:
        if not (isinstance(p, str) and p.startswith("/")):
            e.append("protected_paths entries must start with /")
    d = doc.get("decoy_paths")
    if isinstance(d, dict):
        if set(d) - {"suggested", "confirmed"}:
            e.append("decoy_paths keys are suggested and confirmed")
        for lst in ("suggested", "confirmed"):
            for p in d.get(lst, []):
                if not (isinstance(p, str) and p.startswith("/") and len(p) <= 200):
                    e.append(f"decoy_paths.{lst} entries must be paths starting with /")
    for p in doc.get("login_paths", []) if isinstance(doc.get("login_paths"), list) else []:
        if not (isinstance(p, str) and p.startswith("/") and len(p) <= 200 and p != "/"):
            e.append("login_paths entries must be paths starting with / (not the root)")
    e += _check_first_seen_lists(doc.get("first_seen"))
    ac = doc.get("access")
    if isinstance(ac, dict):
        for k in ("failed_statuses", "error_statuses"):
            v = ac.get(k, [])
            if not (isinstance(v, list) and len(v) <= 30 and all(isinstance(x, int) and not isinstance(x, bool) and 100 <= x <= 599 for x in v)):
                e.append(f"access.{k} must be a list of HTTP status codes")
    gd = doc.get("guardduty")
    if isinstance(gd, dict):
        for k, v in gd.items():
            if k not in base["guardduty"]:
                e.append(f"unknown key guardduty.{k}")
            elif not (isinstance(v, list) and all(isinstance(t, str) and GD_TYPE_RE.match(t) for t in v) and len(v) <= 50):
                e.append(f"guardduty.{k} must be a list of finding type names")
    for sect in ("thresholds", "caps", "shadow", "scoring", "expiry", "first_seen", "model_limits", "autonomy", "breaker", "alerts", "login", "heartbeat", "log_quality", "graph", "sensors", "access", "approval_link", "fast_lane", "inline"):
        if isinstance(doc.get(sect), dict):
            for k, v in doc[sect].items():
                if k not in base[sect]:
                    e.append(f"unknown key {sect}.{k}")
                elif isinstance(base[sect][k], (list, str)):
                    continue                    # lists and strings are checked by name above
                elif sect == "expiry":       # the customer's choice, including "never"; zero would mean at once
                    if not (v == "never" or (isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0)):
                        e.append(f"{sect}.{k} must be a positive number or \"never\"")
                elif isinstance(base[sect][k], bool):
                    if not isinstance(v, bool):
                        e.append(f"{sect}.{k} must be a boolean")
                elif not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0:
                    e.append(f"{sect}.{k} must be a non-negative number")
    if doc.get("egress_enforcement", "off") not in ("off", "nacl", "nfw"):
        e.append("egress_enforcement must be off, nacl or nfw")
    al = doc.get("approval_link")
    if isinstance(al, dict):
        if isinstance(al.get("expiry_minutes"), (int, float)) and not isinstance(al.get("expiry_minutes"), bool) and not 1 <= al["expiry_minutes"] <= 60:
            e.append("approval_link.expiry_minutes must be 1..60")
        if isinstance(al.get("max_requests_per_minute"), (int, float)) and not isinstance(al.get("max_requests_per_minute"), bool) and not 1 <= al["max_requests_per_minute"] <= 600:
            e.append("approval_link.max_requests_per_minute must be 1..600")
        if isinstance(al.get("max_unsigned_per_ip_per_minute"), (int, float)) and not isinstance(al.get("max_unsigned_per_ip_per_minute"), bool) and not 1 <= al["max_unsigned_per_ip_per_minute"] <= 600:
            e.append("approval_link.max_unsigned_per_ip_per_minute must be 1..600")
    e += _check_fast_lane(doc)
    e += _check_risk(doc)
    if doc.get("decoy_response", "not_found") not in ("not_found", "inert_page"):
        e.append("decoy_response must be not_found or inert_page")
    if isinstance(doc.get("widest_range_v4_prefix"), int) and not 24 <= doc["widest_range_v4_prefix"] <= 32:
        e.append("widest_range_v4_prefix must be 24..32")
    return e


def _num(v, lo, hi):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi


def _check_risk(doc):
    """The `risk` section. A nested table is checked key by key; `propose` is refused (nothing in this version proposes from a score)."""
    r = doc.get("risk")
    if not isinstance(r, dict):
        return []
    base = default_policy()["risk"]
    e = []
    for k in r:
        if k not in base:
            e.append(f"unknown key risk.{k}")
    m = r.get("mode", "off")
    if m == "propose":
        e.append("risk.mode propose is not built in this version: a risk score does not propose yet (use off or observe)")
    elif m not in ("off", "observe"):
        e.append("risk.mode must be off or observe")
    for k, lo, hi in (("episodes_per_week", 1, 100), ("write_budget_per_hour", 1, 1_000_000), ("max_open_episodes", 1, 10_000), ("opens_per_hour", 1, 1000),
                      ("max_new_entities_per_run", 1, 10_000), ("max_queue_age_minutes", 1, 1440)):
        if k in r and not _num(r[k], lo, hi):
            e.append(f"risk.{k} must be a number from {lo} to {hi}")
    t = r.get("thresholds")
    if t is not None:
        if not (isinstance(t, dict) and set(t) <= {"open", "escalate"}):
            e.append("risk.thresholds keys are open and escalate")
        else:
            op, es = t.get("open", riskdata.THRESHOLDS["open"]), t.get("escalate", riskdata.THRESHOLDS["escalate"])
            if not _num(op, 40, 200) or not _num(es, 40, 400) or (_num(op, 40, 200) and _num(es, 40, 400) and es < op + 20):
                e.append("risk.thresholds.open must be 40..200 and escalate at least open + 20 (at most 400): a lower open could let one observation open an episode")
    c = r.get("caps")
    if c is not None:
        if not (isinstance(c, dict) and set(c) <= set(riskdata.CAPS) and all(_num(v, 1, 500) for v in c.values())):
            e.append(f"risk.caps keys are {sorted(riskdata.CAPS)}, each 1..500")
    h = r.get("half_life_hours")
    if h is not None and not (isinstance(h, dict) and set(h) <= {"24h", "7d"} and all(_num(v, 1, 720) for v in h.values())):
        e.append("risk.half_life_hours keys are 24h and 7d, each 1..720")
    p = r.get("points")
    if p is not None:
        if not (isinstance(p, dict) and len(p) <= 100):
            e.append("risk.points must be an object of rule name to points")
        else:
            for k, v in p.items():
                if k not in riskdata.RULES:
                    e.append(f"risk.points names an unknown rule {clean_text(k, 40)!r}")
                elif not _num(v, 0, 100):
                    e.append(f"risk.points.{k} must be 0..100 (it is cut to the rule's shipped maximum)")
    return e + _check_risk_lists(r)


LIST_TYPES = ("ja4", "ja3", "ua_token", "address", "hassh", "domain")


def _check_risk_lists(r):
    e = []
    a = r.get("assets")
    if a is not None:
        if not (isinstance(a, list) and len(a) <= 50):
            e.append("risk.assets must be a list of at most 50 entries")
        else:
            for x in a:
                ok = isinstance(x, dict) and set(x) <= {"name", "hosts", "path_prefixes", "instances"} and isinstance(x.get("name"), str) and 1 <= len(x["name"]) <= 60 \
                    and all(isinstance(x.get(k, []), list) and len(x.get(k, [])) <= 20 and all(isinstance(v, str) and 1 <= len(v) <= 100 and all(32 < ord(c) < 127 for c in v) for v in x.get(k, []))
                            for k in ("hosts", "path_prefixes", "instances")) and (x.get("hosts") or x.get("path_prefixes")) and x.get("instances")
                if not ok:
                    e.append("each risk.assets entry needs a name, hosts or path_prefixes, and instances (instance ids or group keys), each at most 20 printable values")
                    break
    lst = r.get("list")
    if lst is not None:
        if not (isinstance(lst, list) and len(lst) <= 200):
            e.append("risk.list must be a list of at most 200 entries")
        else:
            for x in lst:
                ok = (isinstance(x, dict) and set(x) <= {"type", "value", "class", "source", "observed", "note", "review_after"} and x.get("type") in LIST_TYPES
                      and isinstance(x.get("value"), str) and 3 <= len(x["value"]) <= 120 and all(32 <= ord(c) < 127 for c in x["value"]) and x.get("class") in ("suspect", "benign")
                      and isinstance(x.get("source"), str) and 1 <= len(x["source"]) <= 200 and isinstance(x.get("observed"), str) and re.fullmatch(r"\d{4}-\d\d-\d\d", x["observed"])
                      and all(isinstance(x.get(k, ""), str) and len(x.get(k, "")) <= 300 for k in ("note", "review_after")))
                if ok and x["type"] == "address":
                    try:
                        ok = ipaddress.ip_address(x["value"]) is not None            # one address only: never a range (design 4.4)
                    except ValueError:
                        ok = False
                if not ok:
                    e.append("each risk.list entry needs type (ja4, ja3, ua_token, address, hassh, domain), value (3..120 printable characters, one address never a range), "
                             "class suspect or benign, source and observed (a date)")
                    break
    return e


HONEY_HEADER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
HONEY_VALUE_RE = re.compile(r"^[\x21-\x7e]{12,200}$")          # a header value that nothing legitimate sends: long, printable, no spaces


def _check_fast_lane(doc):
    e = []
    fl, inl = doc.get("fast_lane"), doc.get("inline")
    if isinstance(fl, dict):
        if fl.get("mode", "off") not in ("off", "observe", "enforce"):
            e.append("fast_lane.mode must be off, observe or enforce")
        ma = fl.get("max_age_seconds", 300)
        if isinstance(ma, (int, float)) and not isinstance(ma, bool) and not 10 <= ma <= 3600:
            e.append("fast_lane.max_age_seconds must be 10..3600")
        sv = fl.get("guardduty_min_severity", 7.0)
        if isinstance(sv, (int, float)) and not isinstance(sv, bool) and not 7.0 <= sv <= 10.0:
            e.append("fast_lane.guardduty_min_severity must be 7.0..10 (GuardDuty's High and above; the floor cannot be lowered)")
        hs = fl.get("honeytokens", [])
        if not (isinstance(hs, list) and len(hs) <= 20):
            e.append("fast_lane.honeytokens must be a list of at most 20 entries")
        else:
            for h in hs:
                if isinstance(h, dict) and set(h) == {"path"}:
                    if not (isinstance(h["path"], str) and h["path"].startswith("/") and 4 <= len(h["path"]) <= 200 and all(33 <= ord(c) <= 126 for c in h["path"])):
                        e.append("a path honeytoken must be a printable path of 4..200 characters starting with /")
                elif isinstance(h, dict) and set(h) == {"header", "value"}:
                    if not (isinstance(h["header"], str) and HONEY_HEADER_RE.match(h["header"]) and isinstance(h["value"], str) and HONEY_VALUE_RE.match(h["value"])):
                        e.append("a header honeytoken needs a lower-case header name and a printable value of 12..200 characters without spaces")
                else:
                    e.append('each honeytoken must be {"path": ...} or {"header": ..., "value": ...}')
    if isinstance(inl, dict):
        for k in ("decoys", "rate"):
            if inl.get(k, "off") not in ("off", "count", "block"):
                e.append(f"inline.{k} must be off, count or block")
        if inl.get("rate_window_s", 300) not in (60, 120, 300, 600):
            e.append("inline.rate_window_s must be 60, 120, 300 or 600")
        rl = inl.get("rate_limit", 1000)
        if isinstance(rl, (int, float)) and not isinstance(rl, bool) and not 10 <= rl <= 100000:
            e.append("inline.rate_limit must be 10..100000")
        tt = inl.get("tool_tokens", [])
        if not (isinstance(tt, list) and len(tt) <= risksignals.MAX_CUSTOMER_TOKENS):
            e.append(f"inline.tool_tokens must be a list of at most {risksignals.MAX_CUSTOMER_TOKENS} entries")
        else:
            for t in tt:
                bad = risksignals.check_token(t)
                if bad:
                    e.append("inline.tool_tokens: " + "; ".join(bad)[:200])
                    break
        pp = inl.get("rate_path_prefix", "/")
        if not (isinstance(pp, str) and pp.startswith("/") and len(pp) <= 200 and all(33 <= ord(c) <= 126 for c in pp)):
            e.append("inline.rate_path_prefix must be a printable path prefix starting with /")
    return e


def load_policy(text):
    """Parse a policy document, fill defaults section by section, refuse a bad one."""
    doc = json.loads(text) if isinstance(text, (str, bytes)) else text
    errs = check_policy(doc)
    if errs:
        raise ValueError("invalid policy: " + "; ".join(errs))
    merged = copy.deepcopy(default_policy())
    for k, v in doc.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k].update(v)
        else:
            merged[k] = v
    return merged
