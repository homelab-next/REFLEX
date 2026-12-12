"""Scoring without ground truth: four proxies computed from stored logs by fixed code.
(Step 4 uses established_clients for the decoy pre-check; step 5 adds the rest.)"""
from datetime import datetime, timezone


def _day(ts_ms):
    return datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc).date()


def established_clients(records, min_days=3):
    """Addresses seen on at least min_days earlier days (before the day of the latest
    record), on requests that no rule matched: allowed, nothing counted."""
    recs = [r for r in records if r is not None]
    if not recs:
        return set()
    last_day = max(_day(r["ts"]) for r in recs)
    days = {}
    for r in recs:
        if r["action"] == "ALLOW" and not r["counted_rules"] and _day(r["ts"]) < last_day:
            days.setdefault(r["ip"], set()).add(_day(r["ts"]))
    return {ip for ip, d in days.items() if len(d) >= min_days}
