"""The outbound event: a small pinned profile of OCSF. Nothing here trusts its input:
every string is cut and stripped again before it leaves the account."""
import hashlib
import json
from datetime import datetime, timezone

from . import PRODUCT, VERSION
from .untrusted import clean_reason, clean_text

OCSF_VERSION = "1.3.0"       # pinned; class numbers and field names are marked "check" in the README
SEVERITY = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5, "fatal": 6}
CLASSES = {"detection_finding": (2004, "Detection Finding", 2, "Findings"),
           "entity_management": (3004, "Entity Management", 3, "Identity & Access Management")}
HEURISTIC_SEVERITY = {"decoy_hit": "medium", "probing": "medium", "loud_address": "low",
                      "path_mutation": "medium", "rotating_actor": "medium",
                      "feedback_probing": "medium", "failed_logins": "medium", "credential_stuffing": "medium"}
STATE_ACTIVITY = {"shadow": (1, "Create"), "scored": (3, "Update"), "discarded": (4, "Delete"),
                  "promoted": (3, "Update"), "expired": (4, "Delete"), "rolled_back": (3, "Update"), "waiting": (3, "Update"),
                  "approved": (3, "Update"), "refused": (3, "Update"),
                  "validated": (3, "Update"), "rejected": (99, "Other"),
                  "drift_stopped": (99, "Other"), "apply_failed": (99, "Other")}


def _ms(iso):
    return int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp() * 1000)


def stable_id(*parts):
    return hashlib.sha256("|".join(str(x) for x in parts).encode()).hexdigest()[:32]


def render_rule(p, enforced=False):
    """The rule as fixed code renders it, never the model's or heuristic's own description.
    `enforced` is true for a rule in the enforce group (promoted)."""
    f = p["fields"]
    if enforced and p["kind"] == "decoy_path":
        return (f'ANSWER requests whose URI path is exactly "{clean_text(f["path"], 200)}" with a fixed response '
                "(blocks them; excludes the never-block set)")
    if enforced and p["kind"] == "watch_address":
        return f'BLOCK requests from {clean_text(f["address"], 50)} (excludes the never-block set)'
    if enforced and p["kind"] == "rate_limit":
        return (f'BLOCK clients that send more than {int(f["limit"])} requests per {int(f["window_s"])} s to paths starting with '
                f'"{clean_text(f["path_prefix"], 200)}", counted by {clean_text(f["count_by"], 20)} (excludes the never-block set)')
    if p["kind"] == "decoy_path":
        return f'COUNT requests whose URI path is exactly "{clean_text(f["path"], 200)}" (never blocks; excludes the never-block set)'
    if p["kind"] == "watch_address":
        return f'WATCH (count only) requests from {clean_text(f["address"], 50)} (never blocks; excludes the never-block set)'
    if p["kind"] == "rate_limit":
        return (f'COUNT clients that send more than {int(f["limit"])} requests per {int(f["window_s"])} s to paths starting with '
                f'"{clean_text(f["path_prefix"], 200)}", counted by {clean_text(f["count_by"], 20)} '
                "(never blocks; excludes the never-block set)")
    if p["kind"] == "nacl_deny":
        return (f'DENY TCP {"to" if f["direction"] == "egress" else "from"} {clean_text(f["address"], 50)} port {int(f["port"])}, {clean_text(f["direction"], 8)}, '
                f'by one entry in a reserved rule number of network ACL {clean_text(f["nacl_id"], 30)} (stateless, per subnet: it affects every machine in the '
                "subnets that use this ACL; only a person's approval writes it; it expires)")
    if p["kind"] == "nfw_address":
        return (f'{"DROP" if enforced else "ALERT on (never blocks)"} TCP {clean_text(f["direction"], 8)} traffic {"to" if f["direction"] == "egress" else "from"} '
                f'{clean_text(f["address"], 50)} port {int(f["port"])} in a REFLEX-owned Network Firewall rule group')
    if p["kind"] == "nfw_domain":
        return f'{"DROP" if enforced else "ALERT on (never blocks)"} outbound TLS and HTTP to the host name {clean_text(f["domain"], 100)} in a REFLEX-owned Network Firewall rule group'
    return f'{clean_text(p["kind"], 40)} (not buildable)'


def _chash(p):
    from .rulebuilder import digest      # the hash a person quotes back to approve exactly this proposal
    return digest(p)


def _reason_by(p):
    s = p.get("source", {})
    if s.get("type") == "model":
        return f"model:{clean_text(s.get('name'), 80)} (model-written)"
    return f"heuristic:{clean_text(s.get('name'), 80)}"


def _evidence(p):
    """The evidence rows as they leave the account. A heuristic's keys are addresses and paths read from logs (control
    characters out, length cut); a model chose its own, so they also lose links and markup and the event says they are model text."""
    model = p.get("source", {}).get("type") == "model"
    clean = clean_reason if model else clean_text
    rows = [{"table": clean_text(r.get("table"), 20), "key": clean(r.get("key"), 200)} for r in (p.get("evidence") or [])[:5] if isinstance(r, dict)]
    return rows, ("model-written (unchecked text)" if model else "from the summary (fixed code)")


def _base(cls, time_iso, severity, message, uid, account, region, activity=(1, "Create")):
    cu, cn, cat, catn = CLASSES[cls]
    sev = SEVERITY[severity]
    return {
        "class_uid": cu, "class_name": cn, "category_uid": cat, "category_name": catn,
        "activity_id": activity[0], "activity_name": activity[1], "type_uid": cu * 100 + activity[0],
        "time": _ms(time_iso), "severity_id": sev, "severity": severity.capitalize(),
        "message": clean_reason(message, 240),
        "metadata": {"version": OCSF_VERSION, "uid": uid,
                     "product": {"name": PRODUCT, "vendor_name": PRODUCT, "version": VERSION}},
        "cloud": {"provider": "AWS", "account": {"uid": clean_text(account, 12)}, "region": clean_text(region, 20)},
    }


def finding_from_proposal(p, time_iso, account, region):
    sev = HEURISTIC_SEVERITY.get(p["source"]["name"], "low")
    uid = stable_id("finding", p["id"])
    e = _base("detection_finding", time_iso, sev, p["reason"], uid, account, region)
    ev_rows, ev_by = _evidence(p)
    e["finding_info"] = {"uid": clean_text(p["id"], 70), "title": clean_text(f"{p['source']['name']}: {p['kind']}", 100),
                         "desc": clean_reason(p["reason"]), "types": [clean_text(p["source"]["name"], 60)]}
    e["unmapped"] = {"reflex": {"kind": p["kind"], "rule_text": render_rule(p), "state": "proposed",
                                "reason_by": _reason_by(p), "evidence": ev_rows, "evidence_by": ev_by}}
    return e


def _entity_type(kind):
    return {"nacl_deny": "network_acl_entry", "nfw_address": "network_firewall_rule", "nfw_domain": "network_firewall_rule"}.get(kind, "waf_shadow_rule")


def entity_from_ledger_row(row, account, region):
    """row: a STATE ledger row that carries the proposal."""
    p = row.get("proposal")
    act = STATE_ACTIVITY.get(row["state"], (99, "Other"))
    sev = ("high" if row["state"] in ("drift_stopped", "promoted", "waiting") else
           ("info" if row["state"] in ("shadow", "scored", "validated") else "low"))
    uid = stable_id("entity", row["pk"], row["state"], row.get("hash_after", ""), row["updated"])
    e = _base("entity_management", row["updated"], sev, row.get("detail", row["state"]), uid, account, region, act)
    u = {"state": clean_text(row["state"], 30), "proposal_id": clean_text(row["pk"], 70), "kind": clean_text(row.get("kind"), 30) if row.get("kind") else None,
         "hash_before": clean_text(row["hash_before"], 64) if row.get("hash_before") else None,
         "hash_after": clean_text(row["hash_after"], 64) if row.get("hash_after") else None,
         "actor": clean_text(row["actor"]["name"], 80)}
    if p:
        u["evidence_by"] = _evidence(p)[1]
        u.update({"rule_text": render_rule(p, row["state"] == "promoted"), "reason": clean_reason(p["reason"]), "reason_by": _reason_by(p)})
        if row["state"] == "waiting":
            u["content_hash"] = _chash(p)
        e["entity"] = {"name": clean_text(p["id"], 64), "type": _entity_type(p["kind"])}
    else:
        e["entity"] = {"name": clean_text(row["pk"], 64), "type": _entity_type(row.get("kind"))}
    if row.get("score"):
        u["score"] = {"verdict": row["score"].get("verdict"), "matches": row["score"].get("matches"),
                      "failures": [clean_text(x, 100) for x in row["score"].get("failures", [])][:10],
                      "proxies": row["score"].get("proxies")}
    e["unmapped"] = {"reflex": {k: v for k, v in u.items() if v is not None}}
    return e


def finding_generic(f, account, region):
    """f: {key, time, severity, title, desc, type, data}. For first-seen findings and the
    product's own alerts (category 'self'). Every field is cleaned here."""
    uid = stable_id("finding", f["key"])
    e = _base("detection_finding", f["time"], f["severity"], f["desc"], uid, account, region)
    e["finding_info"] = {"uid": uid, "title": clean_reason(f["title"], 100), "desc": clean_reason(f["desc"]),
                         "types": [clean_reason(f["type"], 60)]}
    e["unmapped"] = {"reflex": {"category": clean_text(f.get("category", "detection"), 20),
                                "data": {clean_text(k, 40): clean_reason(v, 100) for k, v in f.get("data", {}).items()}}}
    return e


def to_json(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"))


def archive_key(time_ms, batch_id):
    t = datetime.fromtimestamp(time_ms / 1000, tz=timezone.utc)
    return f"events/{t:%Y/%m/%d}/{batch_id}.jsonl"


def archive_batch(events, batch_id):
    """Date-named JSON-lines file(s): returns {key: text}. One batch can span a midnight."""
    out = {}
    for e in events:
        out.setdefault(archive_key(e["time"], batch_id), []).append(to_json(e))
    return {k: "\n".join(v) + "\n" for k, v in out.items()}
