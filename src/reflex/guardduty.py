"""GuardDuty as a source. A finding arrives through EventBridge into a queue; this file turns it into one
small validated record and one finding for the SIEM. Every field of the finding is hostile data until it
has matched a strict pattern; whatever does not match is dropped, never repaired.

What the record is used for (design sections 3 and 4):
 - the 'GuardDuty says so' heuristic: a listed finding type that names a remote address which also appears
   in the firewall logs proposes that address for the watch set (the proposal still goes through every check);
 - the second opinion: when GuardDuty and the first-seen table name the same machine within an hour, the
   first-seen finding's severity is raised one step. Neither depends on the other."""
import json
import re
from datetime import datetime, timedelta, timezone

from .contracts import GD_TYPE_RE
from .events import stable_id
from .untrusted import clean_text, parse_ip

ID_RE = re.compile(r"^[A-Za-z0-9]{8,64}$")
INSTANCE_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
FMT = "%Y-%m-%dT%H:%M:%SZ"
LADDER = ["info", "low", "medium", "high", "critical"]
WINDOW = timedelta(hours=1)


def _time(v):
    if not isinstance(v, str):
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d.astimezone(timezone.utc).strftime(FMT)


def severity_name(x):
    """GuardDuty's own scale: 7 to 8.9 high, 4 to 6.9 medium, 1 to 3.9 low."""
    return "high" if x >= 7 else "medium" if x >= 4 else "low"


def parse_finding(body):
    """An EventBridge event (as JSON text or a dict) -> a record, or None. Never raises."""
    try:
        e = json.loads(body) if isinstance(body, (str, bytes)) else body
        if not isinstance(e, dict) or e.get("source") != "aws.guardduty":
            return None
        d = e["detail"]
        fid, typ, sev = d["id"], d["type"], d["severity"]
        if not (isinstance(fid, str) and ID_RE.match(fid) and isinstance(typ, str) and GD_TYPE_RE.match(typ)):
            return None
        if isinstance(sev, bool) or not isinstance(sev, (int, float)) or not 0 <= sev <= 10:
            return None
        when = _time(d.get("updatedAt") or d.get("createdAt") or e.get("time"))
        if when is None:
            return None
        inst = (((d.get("resource") or {}).get("instanceDetails") or {}).get("instanceId"))
        inst = inst if isinstance(inst, str) and INSTANCE_RE.match(inst) else None
        act = (((d.get("service") or {}).get("action") or {}).get("networkConnectionAction") or {})
        remote = parse_ip(((act.get("remoteIpDetails") or {}).get("ipAddressV4"))) if isinstance(act, dict) else None
        direction = act.get("connectionDirection") if isinstance(act, dict) else None
        direction = direction if direction in ("INBOUND", "OUTBOUND") else None
        port = ((act.get("remotePortDetails") or {}).get("port")) if isinstance(act, dict) else None
        port = port if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None
        return {"id": fid, "type": typ, "severity": float(sev), "time": when, "instance": inst,
                "remote_ip": remote, "direction": direction, "port": port}
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return None


def to_alert(rec):
    """The SIEM finding for one record: fixed words and validated values only."""
    where = f" on {rec['instance']}" if rec["instance"] else ""
    remote = f" involving {rec['remote_ip']}" if rec["remote_ip"] else ""
    return {"key": f"guardduty|{rec['id']}", "time": rec["time"], "severity": severity_name(rec["severity"]),
            "title": clean_text(f"GuardDuty: {rec['type']}", 100),
            "desc": clean_text(f"GuardDuty reported {rec['type']}{where}{remote}. REFLEX only relays it.", 240),
            "type": "guardduty", "category": "detection",
            "data": {"finding_id": rec["id"], "type": rec["type"], "instance": rec["instance"] or "", "remote": rec["remote_ip"] or ""}}


def record_key(rec):
    return f"guardduty/{rec['time'][:10]}/{stable_id('gd', rec['id'])}.json"


def ingest(aws, cfg, bodies, now):
    """SQS bodies in; records and findings out. A body that does not parse is counted, not retried."""
    ok = bad = 0
    for b in bodies:
        rec = parse_finding(b)
        if rec is None:
            bad += 1
            continue
        aws.put_object(cfg.work_bucket, record_key(rec), json.dumps(rec))
        a = to_alert(rec)
        aws.put_object(cfg.work_bucket, f"findings/{rec['time'][:10]}/{stable_id('finding', a['key'])}.json", json.dumps(a))
        ok += 1
    return {"ingested": ok, "dropped": bad}


def recent(aws, cfg, now, hours=1):
    """The records of the last hours (read by the propose stage and the first-seen stage)."""
    since = datetime.strptime(now, FMT).replace(tzinfo=timezone.utc) - timedelta(hours=hours)
    out = []
    for k, _ in aws.list_keys(cfg.work_bucket, "guardduty/", since, 200):
        try:
            r = aws.get_json(cfg.work_bucket, k)
        except Exception:               # noqa: BLE001 - a bad object is skipped
            continue
        if isinstance(r, dict) and parse_finding_record(r):
            out.append(r)
    return out


def parse_finding_record(r):
    return (isinstance(r.get("id"), str) and ID_RE.match(r["id"]) and isinstance(r.get("type"), str) and GD_TYPE_RE.match(r["type"])
            and isinstance(r.get("time"), str) and _time(r["time"]) == r["time"])


def raise_one_step(severity):
    i = LADDER.index(severity) if severity in LADDER else 1
    return LADDER[min(i + 1, len(LADDER) - 1)]


def second_opinion(finding, records, policy):
    """A copy of a first-seen finding one step more severe if GuardDuty named the same machine, with a listed
    second-opinion type, within an hour of it; else None. Only a finding about a port can be raised."""
    if finding.get("type") not in ("first_time_outbound", "new_port") or finding.get("data", {}).get("second_opinion"):
        return None
    src = finding["data"].get("source")
    if not (isinstance(src, str) and INSTANCE_RE.match(src)):
        return None                       # a group or an ENI id cannot be matched to GuardDuty's instance id
    t = datetime.strptime(finding["time"], FMT)
    for r in records:
        if r.get("instance") == src and r["type"] in policy["guardduty"]["second_opinion_types"] \
                and abs(datetime.strptime(r["time"], FMT) - t) <= WINDOW:
            data = dict(finding["data"], second_opinion="guardduty")
            return dict(finding, severity=raise_one_step(finding["severity"]), data=data,
                        desc=finding["desc"] + " GuardDuty reported the same machine within the hour; severity raised one step.")
    return None
