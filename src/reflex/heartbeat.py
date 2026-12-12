"""Silence must be noticeable (design section 9). Two small jobs of one scheduled function:

 heartbeat  once a day: one info event, "REFLEX is running", through every connector, so a SIEM or a person
            can tell a quiet day from a dead product. It is written once per day (an object that exists is not
            written again), so the SIEM sees one event, not one per run.
 watchdog   every 15 minutes: if a log source that has delivered before has delivered nothing for an hour
            (the customer's setting), one alert per source per day. WAF logs that have never arrived is also
            said once a day. Flow logs that have never arrived are not: not everyone uses them.

It reads object names only (never log content) and writes to findings/ in the work bucket."""
import json
from datetime import datetime, timedelta, timezone

from . import PRODUCT, VERSION, alerts
from .contracts import load_policy
from .events import stable_id

FMT = "%Y-%m-%dT%H:%M:%SZ"
SOURCES = (("waf", "/WAFLogs/", "WAF logs", "watch_waf_logs"), ("flow", "/vpcflowlogs/", "VPC Flow Logs", "watch_flow_logs"),
           ("sensor", "sensors/", "sensor logs", "watch_sensor_logs"))


def _once(aws, cfg, f, now):
    """Write an alert only if it has not been written under this key: a repeated condition is one event."""
    key = f"findings/{now[:10]}/{stable_id('finding', f['key'])}.json"
    if aws.object_exists(cfg.work_bucket, key):
        return 0
    aws.put_object(cfg.work_bucket, key, json.dumps(f))
    return 1


def heartbeat(aws, cfg, now):
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    f = alerts.alert(f"heartbeat|{now[:10]}", "info", f"{PRODUCT} is running",
                     f"{PRODUCT} {VERSION} ran on {now[:10]}. Mode {policy['mode']}, model {policy['model']}. "
                     "If you stop receiving this, the product has stopped.", now, "heartbeat",
                     {"version": VERSION, "mode": policy["mode"], "model": policy["model"]})
    f["category"] = "self"
    return {"heartbeat": _once(aws, cfg, f, now)}


def watchdog(aws, cfg, now):
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    hb = policy["heartbeat"]
    since = datetime.strptime(now, FMT).replace(tzinfo=timezone.utc) - timedelta(minutes=hb["stale_minutes"])
    acct = cfg.names.account
    out = 0
    for name, marker, label, flag in SOURCES:
        if not hb[flag] or (name == "sensor" and not policy["sensors"]["enabled"]):
            continue
        prefix = marker if name == "sensor" else f"AWSLogs/{acct}{marker}"
        recent = [k for k, _ in aws.list_keys(cfg.log_bucket, prefix, since, 1)]
        if recent:
            continue
        ever = aws.has_key(cfg.log_bucket, prefix)
        if not ever and name != "waf":
            continue
        why = (f"No {label} have arrived for {hb['stale_minutes']} minutes." if ever
               else f"No {label} have ever arrived. Is logging switched on and pointed at the log bucket?")
        out += _once(aws, cfg, alerts.alert(f"nologs|{name}|{now[:10]}", "high", f"No {label} are arriving", why, now, "no_logs",
                                           {"source": name, "stale_minutes": str(hb["stale_minutes"])}), now)
    return {"alerts": out}


def run(aws, cfg, now, event=None):
    task = event.get("task") if isinstance(event, dict) else None
    return heartbeat(aws, cfg, now) if task == "heartbeat" else watchdog(aws, cfg, now)
