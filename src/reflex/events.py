"""The outbound event: a small pinned profile of OCSF. Nothing here trusts its input:
every string is cut and stripped again before it leaves the account."""
import hashlib
import json
import re
from datetime import datetime, timezone

from . import PRODUCT, VERSION, attack, riskdata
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


RISK_ACTIVITY = {"open": (1, "Create"), "escalate": (2, "Update"), "update": (2, "Update"), "close": (3, "Close")}
RISK_STATUS = {"open": (1, "New"), "escalate": (2, "In Progress"), "update": (2, "In Progress"), "close": (4, "Resolved")}     # OCSF status_id values: check against the pinned version
RISK_CONF = {"low": 1, "medium": 2, "high": 3}                                                                                 # OCSF confidence_id: check
RISK_SEVERITY = {"info": "info", "medium": "medium", "high": "high"}


def _num(v, default=0):
    return round(float(v), 2) if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _count(v, lo, hi):
    return min(hi, max(lo, v)) if isinstance(v, int) and not isinstance(v, bool) else lo


def _ids(v, pattern, limit):
    """A short list of ids that match `pattern` exactly: anything else in a stored object is dropped, never shown."""
    return [x for x in v[:limit] if isinstance(x, str) and re.fullmatch(pattern, x)] if isinstance(v, list) else []


def _cluster(c):
    """The cluster's links as the finding shows them (strength, kind, evidence): bounded and cleaned, because stored objects are data."""
    if not isinstance(c, dict):
        return None
    return {"members": _count(c.get("members"), 0, 64), "wide": bool(c.get("wide")),
            "links": [{"strength": clean_text(l.get("strength"), 8), "kind": clean_text(l.get("kind"), 12), "evidence": clean_reason(l.get("evidence"), 160)}
                      for l in (c.get("links") or [])[:10] if isinstance(l, dict)],
            "bridges": [clean_reason(b, 160) for b in (c.get("bridges") or [])[:5]], "proposable_members": _count(c.get("proposable"), 0, 64)}


def finding_risk(rec, account, region):
    """The Detection Finding (2004) for one episode event (risk-design 9.2). `rec` is a stored event record (fixed shape, written by the risk function): it is
    rebuilt field by field here and every string is cut and stripped again, because a stored object is data, never trusted. The episode id is the finding uid
    from open to close, so a SIEM folds the events; `attacks[]` has one entry per distinct mapping; the receipt is bounded to its 20 highest observations."""
    act, status = RISK_ACTIVITY[rec["activity"]], RISK_STATUS[rec["activity"]]
    sev = RISK_SEVERITY.get(rec.get("severity"), "medium")
    rcpt = rec.get("receipt") or {}
    rows = [r for r in (rcpt.get("observations") or [])[:20] if isinstance(r, dict)]
    maps = [{"tactic": r.get("tactic"), "technique": r.get("technique")} for r in rows]
    entity = clean_reason(rec["entity"], 110)
    window = rec["window"] if rec.get("window") in riskdata.WINDOWS else "10m"
    score = _num(rec.get("score"))
    msg = (f"Risk episode {rec['activity']}: {entity} scored {score:g} in the {window} window "
           f"({riskdata.STARTING_VALUES_NOTE.split(':')[0]}); observe only, nothing was proposed or blocked.")
    if rec.get("late_minutes"):
        msg += f" Seen late by {int(rec['late_minutes'])} minutes."
    uid = stable_id("risk", rec["episode"], rec["activity"], rec["time"])
    e = _base("detection_finding", rec["time"], sev, msg, uid, account, region, act)
    conf = max((RISK_CONF.get(r.get("tactic_conf"), 0) for r in rows), default=0)
    e["status_id"], e["status"] = status
    e["risk_score"] = score
    if conf:
        e["confidence_id"] = conf
    e["finding_info"] = {"uid": clean_text(rec["episode"], 40), "title": clean_reason(f"Risk episode for {entity}", 100), "desc": clean_reason(msg),
                         "types": ["risk_episode"], "first_seen_time": _ms(rec["first_seen"]), "last_seen_time": _ms(rec["last_seen"]),
                         "attacks": attack.attack_objects(maps)}
    steps = [{"from": clean_text(s.get("from"), 30), "to": clean_text(s.get("to"), 30), "gap_seconds": int(s.get("gap_seconds", 0)), "fast": bool(s.get("fast")),
              "order_unknown": bool(s.get("order_unknown"))} for s in ((rcpt.get("chain") or {}).get("steps") or [])[:10] if isinstance(s, dict)]
    e["unmapped"] = {"reflex": {"risk": {
        "entity": entity, "member_count": _count(rec.get("member_count"), 1, 64), "window": window, "score": score, "scores": {w: _num(v) for w, v in (rec.get("scores") or {}).items() if w in riskdata.WINDOWS},
        "threshold": {k: _num((rec.get("threshold") or {}).get(k)) for k in ("open", "escalate")}, "baseline_hash": None, "calibrated": False,
        "alone": bool(rec.get("alone")), "linked_episodes": _ids(rec.get("linked"), r"ep-[0-9a-f]{16}", 20), "incident": (_ids([rec.get("incident")], r"inc-[0-9a-f]{16}", 1) or [None])[0], "mode": "observe",
        "cluster": _cluster(rec.get("cluster")),
        "note": riskdata.STARTING_VALUES_NOTE + "; every finding is marked uncalibrated until a person approves a baseline; this finding proposes nothing",
        "receipt": {"sum": _num(rcpt.get("sum")), "multiplier": _num(rcpt.get("multiplier"), 1), "stages": [clean_text(x, 30) for x in (rcpt.get("stages") or [])[:10]],
                    "chain": {"bonus": _num((rcpt.get("chain") or {}).get("bonus")), "steps": steps},
                    "caps_applied": [{"level": clean_text(c.get("level"), 12), "key": clean_text(c.get("key"), 60), "from": _num(c.get("from")), "to": _num(c.get("to"))}
                                     for c in (rcpt.get("caps_applied") or [])[:10] if isinstance(c, dict)],
                    "observations": [{"rule": clean_text(r.get("rule"), 40), "evidence": clean_reason(r.get("evidence"), 120), "tactic": clean_text(r.get("tactic"), 30) if r.get("tactic") else None,
                                      "tactic_confidence": clean_text(r.get("tactic_conf"), 8) if r.get("tactic_conf") else None,
                                      "technique": clean_text(r.get("technique"), 12) if r.get("technique") else None,
                                      "technique_confidence": clean_text(r.get("technique_conf"), 8) if r.get("technique_conf") else None,
                                      "base_points": _num(r.get("base_points")), "habit_factor": _num(r.get("habit_factor"), 1), "decay": _num(r.get("decay"), 1),
                                      "value": _num(r.get("value"))} for r in rows],
                    "observations_omitted": int(rcpt.get("observations_omitted", 0)) if isinstance(rcpt.get("observations_omitted"), int) else 0},
        "evidence_by": "log-derived values, cut and cleaned; not instructions"}}}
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
