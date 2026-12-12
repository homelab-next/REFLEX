"""First-time outbound connections, alert only, no rule. SSH (port 22) first; then, in the design's order,
a new destination port for that machine, a new destination country, a rare destination. A conditional
write ('create only if absent') succeeds only for a new key, and each success can be one finding.

What is stored, all in the one table, all with a time to live:
  (source, "<destination>|<port>")   the pair; for a busy port the destination is its /24
  (source, "port#<n>")               this source has used this destination port
  (source, "country#<CC>")           this source has talked to this country (only with a country table)
  ("dest#<destination>", source)     which sources have contacted this destination (for 'rare')
The source is an instance id or ENI id, or a group key (a named range, or the private /24), so machines
that are replaced often do not look new."""
import ipaddress
from datetime import datetime, timedelta, timezone

from .aws_io import Aws
from .contracts import check_first_seen_record, parse_known
from .untrusted import clean_text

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

    def count(self, pk, limit=10):
        return min(limit, sum(1 for (p, _) in self.items if p == pk))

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

    def count(self, pk, limit=10):
        return self.aws.count_pk(self.table, pk, limit)

    def get_meta(self):
        r = self.aws.get_item(self.table, META_PK, META_SK)
        return r["value"] if r else None

    def set_meta(self, value):
        self.aws.put_item(self.table, {"pk": META_PK, "sk": META_SK, "value": value})


# ---- the country table: the customer's own, because no free one is known to be redistributable (check) ----------
def load_country_table(doc):
    """doc: {"ranges": [["203.0.113.0/24", "XA"], ...]} -> {prefix length: {network int: code}} per IP version.
    Anything malformed is skipped; a table with no valid range means 'no country detection'."""
    out = {4: {}, 6: {}}
    n = 0
    for item in (doc.get("ranges") if isinstance(doc, dict) else None) or []:
        if n >= 200000:
            break
        try:
            cidr, cc = item
            net = ipaddress.ip_network(cidr, strict=True)
        except (ValueError, TypeError):
            continue
        if not (isinstance(cc, str) and len(cc) == 2 and cc.isalpha() and cc.isupper()):
            continue
        out[net.version].setdefault(net.prefixlen, {})[int(net.network_address)] = cc
        n += 1
    return out if n else None


def country_of(ip, table):
    if not table:
        return None
    a = ipaddress.ip_address(ip)
    for plen in sorted(table[a.version], reverse=True):
        shift = a.max_prefixlen - plen
        cc = table[a.version][plen].get((int(a) >> shift) << shift)
        if cc:
            return cc
    return None


# ---- keys -------------------------------------------------------------------------------------------------
def source_key(row, fs):
    """The instance or ENI id, a named group, or the private /24, as the customer's settings say."""
    ip = row.get("source_ip")
    if ip:
        a = ipaddress.ip_address(ip)
        for g in fs["groups"]:
            if a in ipaddress.ip_network(g["cidr"]):
                return "group#" + g["name"]
        if fs["group_by"] == "subnet" and a.version == 4:
            return "subnet#" + str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return row["source"]


def destination_key(destination, port, fs):
    """A busy port is recorded by the destination's /24 (a /64 for IPv6): large services answer from thousands of addresses."""
    if port in fs["busy_ports"]:
        a = ipaddress.ip_address(destination)
        return str(ipaddress.ip_network(f"{destination}/{24 if a.version == 4 else 64}", strict=False))
    return destination


def is_known(destination, port, fs):
    a = ipaddress.ip_address(destination)
    for entry in fs["known"]:
        net, p = parse_known(entry)
        if net.version == a.version and a in net and p in (None, port):
            return True
    return False


# ---- findings --------------------------------------------------------------------------------------------------
def _finding(kind, src, dst, port, now_iso, during_learning, severity, title, desc, extra=None):
    data = {"source": src, "destination": dst, "port": str(port), "during_learning": str(during_learning).lower()}
    data.update(extra or {})
    return {"key": f"{kind}|{src}|{dst}|{port}", "time": now_iso, "severity": severity, "title": clean_text(title, 100),
            "desc": clean_text(desc, 240) + (" Seen during the learning period." if during_learning else ""),
            "type": {"first-outbound": "first_time_outbound"}.get(kind, kind), "category": "detection", "data": data}


def _ssh(src, dst, now_iso, learning):
    f = _finding("first-outbound", src, dst, 22, now_iso, learning, "medium", f"First outbound SSH connection from {src}",
                 f"{src} opened an SSH connection (port 22) to {dst}, which it had never done before.")
    return f


def process(rows, store, policy, now_iso, countries=None):
    """rows: the flow summary's outbound rows. Returns findings (event-ready dicts). Every sighting is
    recorded, in learning or not, known or not; only what is new, not known and past the learning
    period (SSH excepted, when the customer allows) becomes a finding."""
    fs = policy["first_seen"]
    now = _parse(now_iso)
    start = store.get_meta()
    if start is None:
        store.set_meta(now_iso)
        start = now_iso
    learning = now < _parse(start) + timedelta(days=fs["learning_days"])
    ttl = int((now + timedelta(days=fs["forget_days"])).timestamp())
    rec = lambda: {"first_seen": now_iso, "last_seen": now_iso, "count": 1, "ttl": ttl}   # noqa: E731

    def seen(pk, sk):
        """True if this (pk, sk) is new. A sighting of a known one only refreshes it."""
        r = rec()
        assert check_first_seen_record(dict(r, pk=pk, sk=sk)) == [], (pk, sk)
        if store.put_if_absent(pk, sk, r):
            return True
        store.touch(pk, sk, now_iso, ttl)
        return False

    found = []                                  # (finding, is_ssh)
    for r in rows:
        src = source_key(r, fs)
        dst, port = r["destination"], r["port"]
        dkey = destination_key(dst, port, fs)
        pair_new = seen(src, f"{dkey}|{port}")
        port_new = seen(src, f"port#{port}")
        cc = country_of(dst, countries)
        country_new = seen(src, f"country#{cc}") if cc else False
        dest_new = seen("dest#" + dkey, src) if pair_new else False
        if is_known(dst, port, fs) or not pair_new:
            continue
        if port == 22:
            found.append((_ssh(src, dst, now_iso, learning), True))
            continue
        if port_new and fs["new_port"]:
            found.append((_finding("new_port", src, dkey, port, now_iso, learning, "medium", f"{src} used a new destination port: {port}",
                                   f"{src} opened a connection to port {port} (destination {dkey}), a port it had never used before."), False))
        if country_new and fs["new_country"]:
            found.append((_finding("new_country", src, dkey, port, now_iso, learning, "medium", f"{src} reached a new country: {cc}",
                                   f"{src} opened a connection to {dkey} in country {cc}, a country it had never reached before.", {"country": cc}), False))
        if dest_new and fs["rare_destination"] and store.count("dest#" + dkey, fs["rare_max_sources"]) < fs["rare_max_sources"]:
            found.append((_finding("rare_destination", src, dkey, port, now_iso, learning, "low", f"{src} reached a destination few machines use",
                                   f"{src} opened a connection to {dkey}, which fewer than {fs['rare_max_sources']} machines in the account have ever contacted."), False))
    alertable = [f for f, ssh in found if (not learning) or (ssh and fs["port22_alerts_during_learning"])]
    if len(alertable) > fs["max_alerts_per_run"]:
        store.set_meta(now_iso)                # the table forgot (or this is a first flood): learn again
        return [{"key": f"relearning|{now_iso}", "time": now_iso, "severity": "medium",
                 "title": "First-seen table is relearning",
                 "desc": f"{len(alertable)} new first-time connections in one run; individual alerts were suppressed and learning restarted.",
                 "type": "first_seen_relearning", "category": "self", "data": {"new_pairs": str(len(alertable))}}]
    return alertable
