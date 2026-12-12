"""The pivot and exfiltration rules of the burst scorer, over VPC Flow Logs and ALB access logs (risk-design 6, 7.1, 17.4; batch 2, steps D and E):
east-west first connections, internal fan-out, the instance's first connection to a new public destination after an exploit signal reached it (`exploit_callback`,
and the callback-to-prober form), bulk egress, a new destination that receives a large volume, and one client sent a very large response.

Fixed code over hostile lines: addresses are parsed, numbers range-checked, every table is bounded (records, instances, destinations, counter writes) and what a cap
drops is counted. A flow record sums a conversation over an interval: it has no order inside it, so a chain whose stages share a record is stamped "order unknown" by
the scorer (the gap is zero), and a connection's opener is INFERRED from flags and ports exactly as `flow.is_outbound_open` does.

WHERE THERE IS NO BASELINE (the baseline job is a later step) a FIXED, CONSERVATIVE floor is used and the observation says so:
  * `bulk_egress`: the floors (200 MB in 10 minutes, 1 GB in an hour) without "10 times the instance's own 95th percentile". Bytes to destinations the instance has used for
    more than a day are guesswork without that percentile, so they are recorded WITHOUT POINTS (a zero-point row, evidence "no baseline"); bytes to a destination new in the last
    day score 40.
  * `new_destination_volume`: the fixed 200 MB (an hour, new in 24 hours) and 100 MB (a day, new in 30 days); the "20% of the instance's daily outbound" alternative needs a baseline.
  * `large_response`: the 200 MB floor, or 500 distinct paths under one prefix in a run, without "10 times the busiest established client".
  * Everything that needs "never used before" reads the slow lane's first-seen table; while its learning period runs (or has not begun) nothing is scored from it, and the
    counts say how many sightings were left out.
East-west memory (which private pairs an instance has used) lives in the risk table: this function cannot write the first-seen table."""
import ipaddress
from collections import defaultdict

from . import first_seen as fsmod
from . import riskadapter, riskdata, risksignals
import hashlib

from .access import ALB_TYPES, _TOKEN, _status, _ts_iso
from .flow import _int, is_outbound_open, parse_flow_lines, source_id
from .untrusted import clean_text, is_special_address, overlaps_any, parse_ip

MAX_RECORDS = 60000
MAX_INSTANCES = 300
MAX_COUNTER_WRITES = 400
MAX_LOOKUPS = 300
MAX_FANOUT_EVENTS = 4000
BUCKET = 600
FANOUT_ADDRS, FANOUT_PORTS, FANOUT_REJECT_SHARE = 15, 10, 0.5
FLOORS = {"bulk_10m": 200 * 1024 * 1024, "bulk_1h": 1024 * 1024 * 1024, "burst_1h": 200 * 1024 * 1024, "daily_day": 100 * 1024 * 1024, "response": 200 * 1024 * 1024}
RESPONSE_OBJECTS = 500
LISTED_TIMES = 5                 # a listed destination or client is scored only from this many times the fixed floor, and then at half the points: a list says WHO, not that any amount may leave
CALLBACK_AFTER = 600
YOUNG_BURST_SECONDS, YOUNG_DAILY_SECONDS = 86400, 30 * 86400
PROBER_REQUESTS = 3


def _iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(iso):
    from datetime import datetime, timezone
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def _private(ip):
    a = ipaddress.ip_address(ip)
    return a.is_private and not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved)


class Lists:
    """The customer's never-block, known-good and proxy lists (one test for an address). A listed destination or client is left out of the flow and response rules below
    their floors times LISTED_TIMES; above that it is still scored, at half the points, and says so: `known_good` lowers and never silences a very large transfer."""

    def __init__(self, policy):
        self.nets = list(policy["never_block"]) + list(policy["known_good"]) + list(policy["proxy_list"])
        self._c = {}

    def has(self, ip):
        v = self._c.get(ip)
        if v is None:
            try:
                v = self._c[ip] = overlaps_any(ipaddress.ip_network(ip), self.nets)
            except ValueError:
                v = self._c[ip] = False
        return v


def _half(rule):
    return riskdata.RULES[rule]["points"] // 2


class FirstSeenView:
    """A read-only look at the slow lane's first-seen table: whether its learning period is over, and when a (source, destination, port) pair was first seen."""

    def __init__(self, aws, table, policy):
        self.aws, self.table, self.fs = aws, table, policy["first_seen"]
        self.lookups, self.dropped, self._cache, self._meta = 0, 0, {}, "?"

    def learning_over(self, now):
        if self._meta == "?":
            r = self.aws.get_item(self.table, fsmod.META_PK, fsmod.META_SK) if self.table else None
            self._meta = r["value"] if r else None
        if self._meta is None:
            return False
        return _epoch(now) >= _epoch(self._meta) + self.fs["learning_days"] * 86400

    def known_by_customer(self, dst, port):
        return fsmod.is_known(dst, port, self.fs)

    def seen_at(self, source_row, dst, port):
        """The ISO time the pair was first seen, or None if the table has no row (new), or False when the lookup budget is spent (treated as 'cannot say')."""
        key = (source_row["source"], dst, port)
        if key in self._cache:
            return self._cache[key]
        if self.lookups >= MAX_LOOKUPS:
            self.dropped += 1
            return False
        self.lookups += 1
        src = fsmod.source_key(source_row, self.fs)
        r = self.aws.get_item(self.table, src, f"{fsmod.destination_key(dst, port, self.fs)}|{port}") if self.table else None
        v = r["first_seen"] if r and isinstance(r.get("first_seen"), str) else None
        self._cache[key] = v
        return v


class FlowCollector:
    def __init__(self, policy, pack=None):
        self.pack = pack or risksignals.shipped()
        self.ports = {p["port"]: p["kind"] for p in self.pack["sections"].get("pivot_ports", [])}
        self.lists = Lists(policy)
        self.recs, self.stats = [], {"flow_records": 0, "flow_unreadable": 0, "flow_dropped": 0}

    def consume(self, lines, part):
        """Read one flow-log object (its lines) into compact records tagged with `part` (the object's index, used to make a counter write idempotent)."""
        for d in parse_flow_lines(lines):
            if d is None:
                self.stats["flow_unreadable"] += 1
                continue
            if len(self.recs) >= MAX_RECORDS:
                self.stats["flow_dropped"] += 1
                continue
            src, dst = parse_ip(d["srcaddr"]), parse_ip(d["dstaddr"])
            sp, dp = _int(d["srcport"], 0, 65535), _int(d["dstport"], 0, 65535)
            start, end = _int(d["start"], 0, 4102444800), _int(d.get("end", d["start"]), 0, 4102444800)
            byts = _int(d.get("bytes", "0"), 0, 2 ** 50) or 0
            if None in (src, dst, sp, dp, start) or end is None:
                self.stats["flow_unreadable"] += 1
                continue
            self.stats["flow_records"] += 1
            self.recs.append({"d": d, "src": src, "dst": dst, "sp": sp, "dp": dp, "start": start, "end": max(start, end), "bytes": byts, "part": part})

    # ---- analysis ---------------------------------------------------------------------------------------------------------
    def analyse(self):
        """Group the run's records by instance: {sid: {"out": [...], "ew": [...], "fan": [...], "ip": private address}}. Only EGRESS records are read for these rules (the
        instance's own connections); ingress records only tell which ports an interface was seen accepting on, so a reply is not taken for an opener."""
        listening = {(r["d"]["interface-id"], r["dp"]) for r in self.recs if r["d"]["flow-direction"] == "ingress" and r["d"]["protocol"] == "6" and r["d"]["action"] == "ACCEPT"}
        inst = {}
        for r in self.recs:
            d = r["d"]
            if d["flow-direction"] != "egress" or not is_special_address(r["src"]):
                continue
            sid = source_id(d)
            if sid is None:
                continue
            s = inst.get(sid)
            if s is None:
                if len(inst) >= MAX_INSTANCES:
                    self.stats["flow_dropped"] += 1
                    continue
                s = inst[sid] = {"out": [], "ew": [], "fan": [], "ip": r["src"]}
            opener = is_outbound_open(d, listening=listening)
            if not is_special_address(r["dst"]):
                s["out"].append({"dst": r["dst"], "port": r["dp"], "start": r["start"], "end": r["end"], "bytes": r["bytes"], "opener": bool(opener),
                                 "reply": (d["interface-id"], r["sp"]) in listening})
            elif _private(r["dst"]) and (opener or d["action"] == "REJECT") and len(s["fan"]) < MAX_FANOUT_EVENTS:
                s["fan"].append((r["start"], r["dst"], r["dp"], d["action"]))
                if opener and r["dp"] in self.ports:
                    s["ew"].append({"dst": r["dst"], "port": r["dp"], "start": r["start"], "kind": self.ports[r["dp"]]})
        return inst


# ---- the rules ----------------------------------------------------------------------------------------------------------------
def fanout(events, window=BUCKET):
    """(first, last, distinct addresses, rejected share, why) for the busiest 10-minute stretch of private-address attempts that meets the fan-out test, or None."""
    ev = sorted(events)
    best, lo = None, 0
    for hi in range(len(ev)):
        while ev[hi][0] - ev[lo][0] > window:
            lo += 1
        seg = ev[lo:hi + 1]
        addrs = {e[1] for e in seg}
        ports = defaultdict(set)
        for e in seg:
            ports[e[1]].add(e[2])
        rej = sum(1 for e in seg if e[3] == "REJECT") / len(seg)
        many_ports = max((len(v) for v in ports.values()), default=0)
        if (len(addrs) >= FANOUT_ADDRS or many_ports >= FANOUT_PORTS) and rej >= FANOUT_REJECT_SHARE:
            why = f"{len(addrs)} addresses" if len(addrs) >= FANOUT_ADDRS else f"{many_ports} ports on one address"
            cand = (seg[0][0], seg[-1][0], len(addrs), rej, why)
            if best is None or (cand[2], cand[3]) > (best[2], best[3]):
                best = cand
    return best


def callbacks(inst_entity, reach, newdsts, probers, shared_dsts, now):
    # newdsts: [(dst, port, start, end)]: the record covers [start, end] (a 10-minute record says only that the connection began somewhere inside it)
    """`exploit_callback` observations. reach: [(first, last)] times of `reached_by_exploit` on the instance; newdsts: [(dst, port, start)] first connections to a public
    destination this instance never had; probers: {address: payload requests it sent this instance in the last hours}. A destination that 3 or more instances first contacted in
    the same run is a deploy or an update, not a callback (design 6.2)."""
    out = []
    for dst, port, start, end in newdsts:
        near = [r for r in reach if r[0] - 60 <= end and start <= r[1] + CALLBACK_AFTER]
        if not near or dst in shared_dsts:
            continue
        prober = probers.get(dst, 0) >= PROBER_REQUESTS
        rule = "exploit_callback_prober" if prober else "exploit_callback"
        ev = f"to {dst}:{port}" + (", an address that sent it payload requests" if prober else "")
        o = riskadapter.make_observation(inst_entity, rule, ev, _iso(start), _iso(start), now)
        if o:
            out.append(o)
    return out


def callback_to_prober(inst_entity, public_dsts, probers, now):
    """The stronger form needs no new destination: the instance connects out to an address that sent it three or more payload requests (a relay does not count: the
    caller never lists a proxy-listed address as a prober)."""
    out = []
    for dst, port, start in public_dsts:
        if probers.get(dst, 0) >= PROBER_REQUESTS:
            o = riskadapter.make_observation(inst_entity, "exploit_callback_prober", f"to {dst}:{port}, an address that sent it payload requests", _iso(start), _iso(start), now)
            if o:
                out.append(o)
    return out


# ---- ALB access logs (large_response) ---------------------------------------------------------------------------------------------
def parse_alb_bytes(line):
    """(ts seconds, client address, bytes sent, path) from one ALB access-log line, or None. Never raises."""
    try:
        if not isinstance(line, str) or len(line) > 20000:
            return None
        t = _TOKEN.findall(line)
        if len(t) < 14 or t[0] not in ALB_TYPES:
            return None
        ip = parse_ip(t[3].rsplit(":", 1)[0].strip("[]")) if ":" in t[3] else None
        ts, sent, status = _ts_iso(t[1]), _int(t[11], 0, 2 ** 50), _status(t[8])
        req = t[12].strip('"').split(" ")
        if ip is None or ts is None or sent is None or status is None or len(req) < 2:
            return None
        path = clean_text(req[1].split("://", 1)[-1].split("/", 1)[-1] if "://" in req[1] else req[1].lstrip("/"), 200)
        return ts // 1000, ip, sent, "/" + path.split("?", 1)[0]
    except (ValueError, TypeError, AttributeError, IndexError):
        return None


def prefix_of(path):
    segs = [s for s in path.split("/") if s]
    return "/" + "/".join(segs[:1]) if len(segs) > 1 else "/"


def _part(*items):
    return hashlib.sha256(repr(items).encode()).hexdigest()[:20]


class ResponseCollector:
    """`large_response` from ALB access-log lines, one line at a time (no list of lines is kept): one client sent 200 MB or more in the run, or asked for 500 or more
    distinct paths under one prefix. Observations on the client's address. Fixed floors (no baseline): the evidence says so. Bounded to 5000 clients."""

    def __init__(self, policy=None):
        self.per = {}
        self.lists = Lists(policy) if policy is not None else None

    def feed(self, ln):
        r = parse_alb_bytes(ln)
        if r is None:
            return
        ts, ip, sent, path = r
        c = self.per.get(ip)
        if c is None:
            if len(self.per) >= 5000:
                return
            c = self.per[ip] = {"bytes": 0, "first": ts, "last": ts, "paths": {}}
        c["bytes"] += sent
        c["first"], c["last"] = min(c["first"], ts), max(c["last"], ts)
        pre = c["paths"].get(prefix_of(path))
        if pre is None:
            if len(c["paths"]) >= 20:
                return
            pre = c["paths"][prefix_of(path)] = set()
        if len(pre) < RESPONSE_OBJECTS + 1:
            pre.add(path)

    def observations(self, now):
        out = []
        for ip, c in sorted(self.per.items()):
            many = max(((len(v), k) for k, v in c["paths"].items()), default=(0, ""))
            listed = bool(self.lists and self.lists.has(ip))
            mult = LISTED_TIMES if listed else 1
            why = f"; a listed client, {LISTED_TIMES} times the floor: scored at half, a list never silences a very large transfer" if listed else ""
            if c["bytes"] >= FLOORS["response"] * mult:
                ev = f"{c['bytes'] // 1048576} MB sent to one client in a run (fixed floor of 200 MB, no baseline)" + why
            elif many[0] >= RESPONSE_OBJECTS * mult:
                ev = f"{RESPONSE_OBJECTS} or more distinct paths under {many[1]} (fixed floor of {RESPONSE_OBJECTS}, no baseline)" + why
            else:
                continue
            o = riskadapter.make_observation(riskadapter._addr(ip) or "addr:" + ip, "large_response", ev, _iso(c["first"]), _iso(c["last"]), now, points=_half("large_response") if listed else None)
            if o:
                out.append(o)
        return out


def large_responses(lines, now):
    col = ResponseCollector()
    for ln in lines:
        col.feed(ln)
    return col.observations(now)


def observe(aws, store, policy, first_seen_table, lines, joins, now, stats):
    """The flow-log rules for one run: (observations, nothing else). Reads `lines`, writes only small counters in the risk table (bytes by 10 minutes, by destination
    and hour, by destination and day, first east-west pairs, new public destinations), and READS the first-seen table. `joins` is the run's [(instance, entity, ts)]."""
    col = FlowCollector(policy)
    col.consume(lines, 0)
    inst = col.analyse()
    view = FirstSeenView(aws, first_seen_table, policy)
    over = view.learning_over(now)
    stats.update(col.stats)
    stats["flow_instances"], stats["flow_learning"] = len(inst), 0 if over else 1
    now_s = _epoch(now)
    out, writes = [], 0
    lists = col.lists
    first_contact = defaultdict(set)
    for sid, s in inst.items():
        for o in s["out"]:
            if o["opener"]:
                first_contact[(o["dst"], o["port"])].add(sid)
    shared_dsts = {d for (d, _), v in first_contact.items() if len(v) >= 3}
    reach_run = defaultdict(list)
    for sid, ent, ts in joins:
        reach_run[sid].append((ts, ts))
    for sid, s in sorted(inst.items()):
        ent = "inst:" + sid
        row = {"source": sid, "source_ip": s["ip"]}
        # east-west: a private pair on a remote-access or data port this instance never used (memory in the risk table; the learning period is the first-seen table's)
        seen = set()
        for e in sorted(s["ew"], key=lambda e: e["start"]):
            k = f"{e['dst']}|{e['port']}"
            if k in seen or writes >= MAX_COUNTER_WRITES:
                continue
            seen.add(k)
            known = store.counter(ent, "ew#" + k) is not None
            store.add_counter(ent, "ew#" + k, {"n": 1}, _part(sid, k, e["start"]), now, retention_days=30)
            writes += 1
            if not known and over:
                o = riskadapter.make_observation(ent, "east_west_new", f"{e['kind']} to {e['dst']}:{e['port']}", _iso(e["start"]), _iso(e["start"]), now, variant=e["kind"])
                if o:
                    out.append(o)
        f = fanout(s["fan"])
        if f:
            o = riskadapter.make_observation(ent, "internal_fanout", f"{f[4]}, {int(f[3] * 100)}% rejected (fixed floor, no baseline)", _iso(f[0]), _iso(f[1]), now)
            if o:
                out.append(o)
        # public destinations: bytes by 10 minutes, by destination and hour, by destination and day (bytes of a reply to a client are large_response's, not this)
        allmine = [o for o in s["out"] if not o["reply"] and o["bytes"] > 0]
        for listed in (False, True):               # a listed destination is counted on its own (`l` rows) and judged by the higher floors
            mine = [o for o in allmine if lists.has(o["dst"]) == listed]
            agg = defaultdict(int)
            for o in mine:
                agg[("b10", o["start"] // BUCKET)] += o["bytes"]
                agg[("bd", o["start"] // 3600, o["dst"])] += o["bytes"]
                agg[("dd", o["start"] // 86400, o["dst"])] += o["bytes"]
            for k, n in sorted(agg.items(), key=lambda kv: str(kv[0]))[:MAX_COUNTER_WRITES]:
                sk = ("l" if listed else "") + {"b10": "b10#%d", "bd": "bd#%d#%s", "dd": "dd#%d#%s"}[k[0]] % k[1:]
                store.add_counter(ent, sk, {"bytes": n}, _part(sid, k, n, listed), now, retention_days=35)
                writes += 1
            out += _volume(ent, row, mine, store, view, over, now_s, now, listed=listed)
        # a first connection to a public destination: remembered, and tied to an exploit signal that reached this instance
        if over:
            for o in sorted((o for o in s["out"] if o["opener"] and o["dst"] not in shared_dsts and not view.known_by_customer(o["dst"], o["port"]) and not lists.has(o["dst"])),
                            key=lambda o: o["start"])[:50]:
                fs = view.seen_at(row, o["dst"], o["port"])
                if fs is False or (fs is not None and _epoch(fs) < o["start"] - 60):
                    continue
                store.add_counter(ent, f"nd#{o['start']:010d}#{o['dst']}|{o['port']}", {"n": 1, "dur": max(0, o["end"] - o["start"])}, _part(sid, o["dst"], o["port"], o["start"]), now, retention_days=2)
                writes += 1
        out += _callbacks(ent, sid, s, reach_run.get(sid, []), store, now, lists)
    for sid in sorted(set(reach_run) - set(inst)):          # an exploit signal reached an instance with no flow in this run: a callback seen earlier may now be tied to it
        out += _callbacks("inst:" + sid, sid, {"out": []}, reach_run[sid], store, now, lists)
    stats["flow_counter_writes"], stats["flow_lookups_dropped"] = writes, view.dropped
    return out


def _volume(ent, row, mine, store, view, over, now_s, now, listed=False):
    """bulk_egress and new_destination_volume from the stored sums. Destinations the instance has long used are recorded with no points (no 95th percentile to read)."""
    out = []
    pre, mult = ("l", LISTED_TIMES) if listed else ("", 1)
    why = f"; to a listed destination, {LISTED_TIMES} times the floor: scored at half, a list never silences a very large transfer" if listed else ""
    buckets = sorted({o["start"] // BUCKET for o in mine})
    hours = sorted({o["start"] // 3600 for o in mine})
    days = sorted({o["start"] // 86400 for o in mine})
    dsts = sorted({o["dst"] for o in mine})

    def age(dst, port, start):
        fs = view.seen_at(row, dst, port)
        if fs is False or not over:
            return None                      # cannot say: nothing is scored on newness
        return 0.0 if fs is None or _epoch(fs) >= start else start - _epoch(fs)         # no row, or a row the slow lane wrote after this flow: new
    ports = {o["dst"]: o["port"] for o in mine}
    first = {d: min(o["start"] for o in mine if o["dst"] == d) for d in dsts}
    for b in buckets[:30]:
        tot = (store.counter(ent, pre + "b10#%d" % b) or {}).get("bytes", 0)
        hour = sum((store.counter(ent, pre + "b10#%d" % x) or {}).get("bytes", 0) for x in range(b - 5, b + 1))
        if tot < FLOORS["bulk_10m"] * mult and hour < FLOORS["bulk_1h"] * mult:
            continue
        top = sorted(dsts, key=lambda d: -(store.counter(ent, pre + "bd#%d#%s" % (b * BUCKET // 3600, d)) or {}).get("bytes", 0))[:3]
        ages = [age(d, ports[d], first[d]) for d in top]
        young = any(a is not None and a < YOUNG_BURST_SECONDS for a in ages)
        ev = (f"{tot // 1048576} MB in 10 minutes" if tot >= FLOORS["bulk_10m"] * mult else f"{hour // 1048576} MB in an hour") + " to public addresses (fixed floor, no baseline)" + why
        o = riskadapter.make_observation(ent, "bulk_egress", ev if young else ev + "; no points: the destinations are not new and there is no 95th percentile to compare", _iso(b * BUCKET), _iso(min(b * BUCKET + BUCKET - 1, now_s)), now,
                                          points=(_half("bulk_egress") if listed else None) if young else 0)
        if o:
            out.append(o)
    for h in hours[:6]:
        for d in dsts:
            n = (store.counter(ent, pre + "bd#%d#%s" % (h, d)) or {}).get("bytes", 0)
            a = age(d, ports[d], first[d]) if n >= FLOORS["burst_1h"] * mult else None
            if n >= FLOORS["burst_1h"] * mult and a is not None and a < YOUNG_BURST_SECONDS:
                o = riskadapter.make_observation(ent, "new_destination_volume_burst", f"{n // 1048576} MB in an hour to {d}, a destination new in the last day (fixed floor, no baseline)" + why,
                                                  _iso(h * 3600), _iso(min(h * 3600 + 3599, now_s)), now, points=_half("new_destination_volume_burst") if listed else None)
                if o:
                    out.append(o)
    for dy in days[:2]:
        for d in dsts:
            n = (store.counter(ent, pre + "dd#%d#%s" % (dy, d)) or {}).get("bytes", 0)
            a = age(d, ports[d], first[d]) if n >= FLOORS["daily_day"] * mult else None
            if n >= FLOORS["daily_day"] * mult and a is not None and a < YOUNG_DAILY_SECONDS:
                o = riskadapter.make_observation(ent, "new_destination_volume_daily", f"{n // 1048576} MB in a day to {d}, a destination new in the last month (fixed floor, no baseline)" + why,
                                                  _iso(dy * 86400), _iso(min(dy * 86400 + 86399, now_s)), now, points=_half("new_destination_volume_daily") if listed else None)
                if o:
                    out.append(o)
    return out


def _callbacks(ent, sid, s, reach_run, store, now, lists=None):
    """exploit_callback: a first connection to a public destination (stored as `nd#` rows by this run or an earlier one) from an instance an exploit signal reached, in
    either order of arrival; and the form where the destination is an address that sent it payload requests."""
    reach = list(reach_run)
    for o in store.observations(ent):
        if o["rule"] == "reached_by_exploit":
            reach.append((_epoch(o["first"]), _epoch(o["last"])))
    probers = defaultdict(int)
    for sk, c in store.counters(ent, "j#", 200):
        who = sk.split("#", 2)[2]
        if who.startswith("addr:") and "#" not in who:
            probers[who[5:]] += int(c.get("n", 0))
    news = []
    for sk, c in store.counters(ent, "nd#", 50):
        t, dp = sk[3:].split("#", 1)
        dst, port = dp.rsplit("|", 1)
        if lists is not None and lists.has(dst):
            continue                                      # a destination the customer listed (an older row, written before the list had it) is no callback
        news.append((dst, int(port), int(t), int(t) + int(c.get("dur", 0))))
    out = callbacks(ent, reach, news, probers, set(), now) if reach else []
    out += callback_to_prober(ent, [(o["dst"], o["port"], o["start"]) for o in s["out"] if o["opener"] and not (lists is not None and lists.has(o["dst"]))], probers, now)
    return out
