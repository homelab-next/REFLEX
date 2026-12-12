"""The four contracts: proposal, ledger record, first-seen record, policy document.
Each has a checker that returns a list of error strings (empty list = valid)."""
import copy
import json
import re

from .untrusted import clean_text, parse_network

# ---- proposal -------------------------------------------------------------
KINDS = ("watch_address", "rate_limit", "decoy_path", "path_match", "header_match")
SLICE_KINDS = ("watch_address", "decoy_path", "rate_limit")   # the kinds the product builds so far
HEADER_NAMES = ("user-agent", "referer", "x-forwarded-for", "host", "origin")
SOURCE_TYPES = ("heuristic", "model")
EVIDENCE_TABLES = ("addresses", "paths", "decoy_hits", "actors")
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
          "drift_stopped", "apply_failed", "waiting", "approved", "refused", "promoted", "expired", "rolled_back")
ACTOR_TYPES = ("heuristic", "model", "person", "system")


def check_ledger_record(r):
    if not isinstance(r, dict):
        return ["ledger record must be an object"]
    e = []
    allowed = {"pk", "sk", "state", "kind", "actor", "proposal_hash", "hash_before",
               "hash_after", "snapshot_key", "updated", "detail", "score", "proposal", "summary_key", "gsi_state",
               "promoted_at", "expires_at"}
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
    if not (isinstance(r["sk"], str) and re.fullmatch(r"[0-9a-fA-F:.\/]+\|\d{1,5}", r["sk"])):
        e.append("sk must be <destination>|<port>")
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
                       "rotation_min_path_overlap": 0.6, "rate_limit_requests": 30, "rate_limit_window_s": 300},
        "caps": {"proposals_per_run": 20, "shadow_decoys_total": 20, "watch_addresses_total": 1000,
                 "shadow_rate_rules_total": 10,
                 "blocks_per_hour": 20, "blocks_total": 200, "pattern_rules_per_day": 2, "pattern_rules_total": 10},
        "widest_range_v4_prefix": 32,
        "shadow": {"min_minutes_address": 15, "min_hours_pattern": 24, "min_matches": 1},
        "scoring": {"established_days": 3, "pattern_established_max_share": 0.001,
                    "breadth_requests_max_share": 0.02, "breadth_clients_max_share": 0.01,
                    "protected_path_max_clients": 5},
        "expiry": {"address_hours": 24, "pattern_days": 7},
        "autonomy": {"promote_address": True, "promote_decoy": True, "block_decoy_hit_address": True},
        "alerts": {"severity_floor": 4, "max_per_day": 100},          # 4 = High; people see High and above, every approval request and every kill
        "login_paths": [],                                          # customer-named login paths (login-pressure heuristic)
        "login": {"requests_per_5min": 20},
        "decoy_response": "not_found",
        "breaker": {"enabled": True, "threshold_share": 0.05, "window_minutes": 10, "min_requests": 50},
        "model_limits": {"tokens_in_per_run": 12000, "tokens_out_per_run": 2000, "tokens_per_day": 100000,
                         "tokens_per_month": 1500000, "max_proposals": 5, "include_text": False},
        "first_seen": {"learning_days": 7, "port22_alerts_during_learning": True,
                       "forget_days": 90, "max_alerts_per_run": 10,
                       "private_ranges_excluded": True},
    }


_POLICY_SHAPE = {
    "version": int, "mode": str, "model": str, "never_block": list, "known_good": list,
    "proxy_list": list, "protected_paths": list, "decoy_paths": dict, "thresholds": dict,
    "caps": dict, "widest_range_v4_prefix": int, "shadow": dict, "scoring": dict,
    "expiry": dict, "first_seen": dict, "model_limits": dict, "autonomy": dict,
    "decoy_response": str, "breaker": dict, "alerts": dict, "login_paths": list, "login": dict,
}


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
    for sect in ("thresholds", "caps", "shadow", "scoring", "expiry", "first_seen", "model_limits", "autonomy", "breaker", "alerts", "login"):
        if isinstance(doc.get(sect), dict):
            for k, v in doc[sect].items():
                if k not in base[sect]:
                    e.append(f"unknown key {sect}.{k}")
                elif sect == "expiry":       # the customer's choice, including "never"; zero would mean at once
                    if not (v == "never" or (isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0)):
                        e.append(f"{sect}.{k} must be a positive number or \"never\"")
                elif isinstance(base[sect][k], bool):
                    if not isinstance(v, bool):
                        e.append(f"{sect}.{k} must be a boolean")
                elif not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0:
                    e.append(f"{sect}.{k} must be a non-negative number")
    if doc.get("decoy_response", "not_found") not in ("not_found", "inert_page"):
        e.append("decoy_response must be not_found or inert_page")
    if isinstance(doc.get("widest_range_v4_prefix"), int) and not 24 <= doc["widest_range_v4_prefix"] <= 32:
        e.append("widest_range_v4_prefix must be 24..32")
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
