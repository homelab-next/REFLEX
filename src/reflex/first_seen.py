"""First-time outbound connections. First slice: port 22 only, alert only, no rule.
A conditional write ('create only if absent') succeeds only for a new key, and each
success is one finding."""
from datetime import datetime, timedelta, timezone

from .aws_io import Aws
from .contracts import check_first_seen_record

META_PK, META_SK = "__meta__", "learning_start"


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class MemoryStore:
    def __init__(self):
        self.items = {}

    def put_if_absent(self, pk, sk, rec):
        if (pk, sk) in self.items:
            return False
        self.items[(pk, sk)] = dict(rec)
        return True

    def touch(self, pk, sk, now_iso, ttl):
        r = self.items[(pk, sk)]
        r["last_seen"], r["count"], r["ttl"] = now_iso, r["count"] + 1, ttl

    def get_meta(self):
        r = self.items.get((META_PK, META_SK))
        return r["value"] if r else None

    def set_meta(self, value):
        self.items[(META_PK, META_SK)] = {"value": value}


class DynamoStore:
    def __init__(self, aws: Aws, table):
        self.aws, self.table = aws, table

    def put_if_absent(self, pk, sk, rec):
        return self.aws.put_item(self.table, dict(rec, pk=pk, sk=sk), if_absent=True)

    def touch(self, pk, sk, now_iso, ttl):
        self.aws.touch_first_seen(self.table, pk, sk, now_iso, ttl)

    def get_meta(self):
        r = self.aws.get_item(self.table, META_PK, META_SK)
        return r["value"] if r else None

    def set_meta(self, value):
        self.aws.put_item(self.table, {"pk": META_PK, "sk": META_SK, "value": value})


def _finding(row, during_learning, now_iso):
    src, dst = row["source"], row["destination"]
    return {"key": f"first-outbound|{src}|{dst}|22", "time": now_iso, "severity": "medium",
            "title": f"First outbound SSH connection from {src}",
            "desc": f"{src} opened an SSH connection (port 22) to {dst}, which it had never done before."
                    + (" Seen during the learning period." if during_learning else ""),
            "type": "first_time_outbound", "category": "detection",
            "data": {"source": src, "destination": dst, "port": "22", "during_learning": str(during_learning).lower()}}


def process(rows, store, policy, now_iso):
    """rows: the flow summary's outbound rows. Returns findings (event-ready dicts)."""
    fs = policy["first_seen"]
    now = _parse(now_iso)
    start = store.get_meta()
    if start is None:
        store.set_meta(now_iso)
        start = now_iso
    learning = now < _parse(start) + timedelta(days=fs["learning_days"])
    ttl = int((now + timedelta(days=fs["forget_days"])).timestamp())
    new = []
    for r in rows:
        if r["port"] != 22:                    # first slice: SSH only
            continue
        sk = f"{r['destination']}|{r['port']}"
        rec = {"first_seen": now_iso, "last_seen": now_iso, "count": 1, "ttl": ttl}
        assert check_first_seen_record(dict(rec, pk=r["source"], sk=sk)) == []
        if store.put_if_absent(r["source"], sk, rec):
            new.append(r)
        else:
            store.touch(r["source"], sk, now_iso, ttl)
    alertable = new if (not learning or fs["port22_alerts_during_learning"]) else []
    if len(alertable) > fs["max_alerts_per_run"]:
        store.set_meta(now_iso)                # the table forgot (or this is a first flood): learn again
        return [{"key": f"relearning|{now_iso}", "time": now_iso, "severity": "medium",
                 "title": "First-seen table is relearning",
                 "desc": f"{len(alertable)} new SSH destinations in one run; individual alerts were suppressed and learning restarted.",
                 "type": "first_seen_relearning", "category": "self", "data": {"new_pairs": str(len(alertable))}}]
    return [_finding(r, learning, now_iso) for r in alertable]
