"""The product's own alerts (category 'self'): a small dict written under findings/ in the work bucket
for the normalise stage to turn into an event. Any function that may write there uses this one shape."""
import json

from .events import stable_id


def alert(key, severity, title, desc, now, kind="self", data=None):
    """`key` makes the event stable: the same condition on the same day is one event, not many."""
    return {"key": key, "time": now, "severity": severity, "title": title, "desc": desc, "type": kind,
            "category": "self", "data": data or {}}


def emit(aws, cfg, items, now):
    for f in items:
        aws.put_object(cfg.work_bucket, f"findings/{now[:10]}/{stable_id('finding', f['key'])}.json", json.dumps(f))
