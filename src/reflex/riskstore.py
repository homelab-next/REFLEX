"""The ledger of the risk scorer (risk-design 10.1 and 10.2, build step 4): observations, counters, entity state and episodes, in memory (for the pure
code and the tests) and in one DynamoDB table (`<prefix>-risk`). Both stores give the same answers and the same digest for the same calls; a test runs
every scenario on both.

What makes it safe to read the same log twice, or logs in any order:
  * an observation write is ONE conditional update: `first` is set if absent, `last` is set, the date joins `days`, on the condition that `last` is
    absent or older. A late record fails that condition and makes a second, smaller update that can only move `first` back and add a date;
  * a counter update adds its amount and the log object's id to `parts` on the condition that `parts` does not hold that id, so a replay is skipped;
  * scores are never stored as truth: the state row is a cache, and a lost table makes every entity new.
Every row carries `ttl` (epoch seconds); DynamoDB removes it by itself. Nothing here is read back as an instruction: a row is data."""
import hashlib
import json
from datetime import datetime, timedelta, timezone

from . import riskdata

FMT = "%Y-%m-%dT%H:%M:%SZ"
OBS_FIELDS = ("entity", "rule", "evidence", "tactic", "tactic_conf", "technique", "technique_conf", "class", "points")
MAX_ENTITY_ROWS = 2000


def _epoch_of(iso):
    return datetime.strptime(iso, FMT).replace(tzinfo=timezone.utc).timestamp()


def _ttl(iso, days):
    return int(_epoch_of(iso) + days * 86400)


def entity_pk(entity):
    """`addr:203.0.113.5` -> `e#addr#203.0.113.5` (the design's `e#<type>#<id>`)."""
    return "e#" + entity.replace(":", "#", 1)


def obs_sk(rule, evidence):
    return f"o#{rule}#{hashlib.sha256(evidence.encode()).hexdigest()[:16]}"


def bucket(iso, minutes=None):
    """The ten-minute bucket of a time, as a string: two sightings in one bucket are one write."""
    m = minutes or riskdata.LIMITS["bucket_minutes"]
    t = int(_epoch_of(iso))
    return t - t % (m * 60)


def is_redundant(row, o):
    """True if writing `o` onto the existing observation `row` could change nothing worth a write: same bucket, the first sighting already as early, and the date known."""
    return (row is not None and bucket(row["last"]) == bucket(o["last"]) and row["first"] <= o["first"] and row["last"] >= o["last"]
            and o["last"][:10] in row["days"] and o["first"][:10] in row["days"])


def _row_to_obs(r):
    o = {k: r.get(k) for k in OBS_FIELDS}
    o.update({"first": r["first"], "last": r["last"], "days": sorted(r["days"]), "seen": r["seen"]})
    return o


class MemoryStore:
    """The same behaviour as DynamoStore, in a dict. `writes` counts every write call (the budget counts the same thing)."""

    def __init__(self):
        self.rows, self.writes = {}, 0

    # ---- observations ---------------------------------------------------------------------------------------------
    def put_observation(self, o, retention_days=None):
        """'applied' (a new row, or a newer last), 'late' (an older or equal sighting that moved `first` back or added a date) or 'noop' (`first` did not move; a date may still have been added)."""
        k = (entity_pk(o["entity"]), obs_sk(o["rule"], o["evidence"]))
        ttl = _ttl(o["last"], retention_days or riskdata.OBS_RETENTION_DAYS)
        self.writes += 1
        cur = self.rows.get(k)
        if cur is None or cur["last"] < o["last"]:
            row = dict(cur or {}, **{f: o[f] for f in OBS_FIELDS}, last=o["last"], seen=cur["seen"] if cur else o["seen"],
                       first=cur["first"] if cur else o["first"], ttl=ttl)
            row["days"] = set(cur["days"] if cur else ()) | {o["last"][:10], o["first"][:10]}
            self.rows[k] = row
            if o["first"] < row["first"]:
                self.writes += 1
                row["first"] = o["first"]
            return "applied"
        moved = cur["first"] > o["first"]
        if moved:
            cur["first"] = o["first"]
        cur["days"] |= {o["last"][:10], o["first"][:10]}
        self.writes += 1
        return "late" if moved else "noop"

    def observations(self, entity):
        pk = entity_pk(entity)
        return [_row_to_obs(r) for (p, s), r in sorted(self.rows.items()) if p == pk and s.startswith("o#")][:MAX_ENTITY_ROWS]

    def observation(self, entity, rule, evidence):
        r = self.rows.get((entity_pk(entity), obs_sk(rule, evidence)))
        return _row_to_obs(r) if r else None

    # ---- counters --------------------------------------------------------------------------------------------------
    def add_counter(self, entity, sk, amounts, part, now, retention_days=9):
        """Add `amounts` ({name: number}) and remember log object `part` (an id). False if this part was already added (a replay): nothing changes."""
        k = (entity_pk(entity), sk)
        cur = self.rows.setdefault(k, {"parts": set(), "ttl": _ttl(now, retention_days)})
        self.writes += 1
        if part in cur["parts"]:
            return False
        cur["parts"].add(part)
        for n, v in amounts.items():
            cur[n] = cur.get(n, 0) + v
        cur["ttl"] = max(cur["ttl"], _ttl(now, retention_days))
        return True

    def counter(self, entity, sk):
        r = self.rows.get((entity_pk(entity), sk))
        return None if r is None else {k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items() if k != "ttl"}

    def put_row(self, entity, sk, fields, now, retention_days=8):
        """A small row of plain fields (a cluster member or a link, design 10.1): written whole, so a replay changes nothing."""
        self.writes += 1
        self.rows[(entity_pk(entity), sk)] = dict(fields, ttl=_ttl(now, retention_days))

    def counters(self, entity, prefix, limit=500):
        """[(sk, counter)] of an entity's rows whose sort key starts with `prefix` (a bounded read)."""
        pk = entity_pk(entity)
        return [(s, {k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items() if k != "ttl"})
                for (p, s), r in sorted(self.rows.items()) if p == pk and s.startswith(prefix)][:limit]

    # ---- the write budget ------------------------------------------------------------------------------------------
    def take_budget(self, hour_key, n, limit, now):
        """Take up to `n` of this hour's `limit` writes; returns how many were granted (0 when the hour is used up). Shared by every invocation."""
        k = (f"budget#{hour_key}", "W")
        cur = self.rows.setdefault(k, {"used": 0, "ttl": _ttl(now, 2)})
        grant = max(0, min(n, limit - cur["used"]))
        cur["used"] += grant
        return grant

    # ---- state and episodes ------------------------------------------------------------------------------------------
    def put_state(self, entity, state, now):
        self.writes += 1
        self.rows[(entity_pk(entity), "STATE")] = {"body": json.dumps(state, sort_keys=True), "ttl": _ttl(now, riskdata.STATE_RETENTION_DAYS)}

    def get_state(self, entity):
        r = self.rows.get((entity_pk(entity), "STATE"))
        return json.loads(r["body"]) if r else None

    def put_episode(self, ep, now):
        self.writes += 1
        row = {"body": json.dumps(ep, sort_keys=True), "updated": ep["updated"], "ttl": _ttl(now, riskdata.EPISODE_RETENTION_DAYS)}
        if ep["state"] != "closed":
            row["gsi_open"] = "open"
        self.rows[(f"ep#{ep['id']}", "STATE")] = row

    def get_episode(self, ep_id):
        r = self.rows.get((f"ep#{ep_id}", "STATE"))
        return json.loads(r["body"]) if r else None

    def put_episode_event(self, ep_id, time, body, now):
        self.writes += 1
        self.rows[(f"ep#{ep_id}", f"EVENT#{time}")] = {"body": json.dumps(body, sort_keys=True), "ttl": _ttl(now, riskdata.EPISODE_RETENTION_DAYS)}

    def open_episodes(self, limit=500):
        rows = sorted(((r["updated"], k) for k, r in self.rows.items() if r.get("gsi_open") == "open"))
        return [json.loads(self.rows[k]["body"]) for _, k in rows][:limit]

    # ---- retention and a digest to compare ----------------------------------------------------------------------------
    def expire_rows(self, now):
        t = _epoch_of(now)
        gone = [k for k, r in self.rows.items() if r.get("ttl", 1 << 60) < t]
        for k in gone:
            del self.rows[k]
        return len(gone)

    def ledger_snapshot(self):
        return {f"{p}|{s}": {k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items()} for (p, s), r in self.rows.items()}

    def ledger_digest(self):
        return hashlib.sha256(json.dumps(self.ledger_snapshot(), sort_keys=True, default=str).encode()).hexdigest()


class DynamoStore:
    """The same, in the `<prefix>-risk` table: key `pk`, `sk`; a sparse index `open-index` (hash `gsi_open`, range `updated`) on open episodes only."""

    INDEX = "open-index"

    def __init__(self, aws, table):
        self.aws, self.table, self.writes = aws, table, 0

    def _up(self, pk, sk, update, names=None, values=None, condition=None):
        self.writes += 1
        return self.aws.update_item(self.table, pk, sk, update, names, values, condition)

    # ---- observations ---------------------------------------------------------------------------------------------
    def put_observation(self, o, retention_days=None):
        pk, sk = entity_pk(o["entity"]), obs_sk(o["rule"], o["evidence"])
        ttl = _ttl(o["last"], retention_days or riskdata.OBS_RETENTION_DAYS)
        days = {o["last"][:10], o["first"][:10]}
        names = {"#r": "rule", "#e": "entity", "#ev": "evidence", "#tc": "tactic_conf", "#t": "tactic", "#k": "technique", "#kc": "technique_conf",
                 "#c": "class", "#p": "points", "#f": "first", "#l": "last", "#s": "seen", "#d": "days", "#ttl": "ttl"}
        vals = {":r": o["rule"], ":e": o["entity"], ":ev": o["evidence"], ":tc": o["tactic_conf"], ":t": o["tactic"], ":k": o["technique"],
                ":kc": o["technique_conf"], ":c": o["class"], ":p": o["points"], ":f": o["first"], ":l": o["last"], ":s": o["seen"], ":d": days, ":ttl": ttl}
        step1 = ("SET #r = :r, #e = :e, #ev = :ev, #tc = :tc, #t = :t, #k = :k, #kc = :kc, #c = :c, #p = :p, #f = if_not_exists(#f, :f), #l = :l, "
                 "#s = if_not_exists(#s, :s), #ttl = :ttl ADD #d :d")
        if self._up(pk, sk, step1, names, vals, "attribute_not_exists(#l) OR #l < :l"):
            if o["first"] < o["last"]:         # a range of sightings: the first may be earlier than the stored one
                self._up(pk, sk, "SET #f = :f ADD #d :d", {"#f": "first", "#d": "days"}, {":f": o["first"], ":d": days}, "#f > :f")
            return "applied"
        moved = self._up(pk, sk, "SET #f = :f ADD #d :d", {"#f": "first", "#d": "days"}, {":f": o["first"], ":d": days}, "#f > :f")
        if moved:
            return "late"
        self._up(pk, sk, "ADD #d :d", {"#d": "days"}, {":d": days})
        return "noop"

    def observations(self, entity):
        return [_row_to_obs(r) for r in self.aws.query_sk_prefix(self.table, entity_pk(entity), "o#", MAX_ENTITY_ROWS)]

    def observation(self, entity, rule, evidence):
        r = self.aws.get_item(self.table, entity_pk(entity), obs_sk(rule, evidence))
        return _row_to_obs(r) if r else None

    # ---- counters --------------------------------------------------------------------------------------------------
    def add_counter(self, entity, sk, amounts, part, now, retention_days=9):
        names = {"#parts": "parts", "#ttl": "ttl"}
        vals = {":part": {part}, ":pid": part, ":ttl": _ttl(now, retention_days)}
        sets, adds = ["#ttl = :ttl"], ["#parts :part"]
        for i, (n, v) in enumerate(sorted(amounts.items())):
            names[f"#a{i}"] = n
            vals[f":a{i}"] = v
            adds.append(f"#a{i} :a{i}")
        upd = "SET " + ", ".join(sets) + " ADD " + ", ".join(adds)
        return self._up(entity_pk(entity), sk, upd, names, vals, "attribute_not_exists(#parts) OR NOT contains(#parts, :pid)")

    def counter(self, entity, sk):
        r = self.aws.get_item(self.table, entity_pk(entity), sk)
        return None if r is None else {k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items() if k not in ("ttl", "pk", "sk")}

    def put_row(self, entity, sk, fields, now, retention_days=8):
        names, vals, sets = {"#ttl": "ttl"}, {":ttl": _ttl(now, retention_days)}, ["#ttl = :ttl"]
        for i, (k, v) in enumerate(sorted(fields.items())):
            names[f"#f{i}"], vals[f":f{i}"] = k, v
            sets.append(f"#f{i} = :f{i}")
        self._up(entity_pk(entity), sk, "SET " + ", ".join(sets), names, vals)

    def counters(self, entity, prefix, limit=500):
        return [(r["sk"], {k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items() if k not in ("ttl", "pk", "sk")})
                for r in self.aws.query_sk_prefix(self.table, entity_pk(entity), prefix, limit)]

    # ---- the write budget ------------------------------------------------------------------------------------------
    def take_budget(self, hour_key, n, limit, now):
        pk = f"budget#{hour_key}"
        for _ in range(3):
            cur = self.aws.get_item(self.table, pk, "W")
            used = int(cur["used"]) if cur else 0
            grant = max(0, min(n, limit - used))
            if grant == 0:
                return 0
            ok = self.aws.update_item(self.table, pk, "W", "ADD #u :g SET #ttl = :ttl", {"#u": "used", "#ttl": "ttl"},
                                      {":g": grant, ":ttl": _ttl(now, 2), ":room": limit - grant},
                                      "attribute_not_exists(#u) OR #u <= :room")
            if ok:
                return grant
        return 0

    # ---- state and episodes ------------------------------------------------------------------------------------------
    def put_state(self, entity, state, now):
        self._up(entity_pk(entity), "STATE", "SET #b = :b, #ttl = :ttl", {"#b": "body", "#ttl": "ttl"},
                 {":b": json.dumps(state, sort_keys=True), ":ttl": _ttl(now, riskdata.STATE_RETENTION_DAYS)})

    def get_state(self, entity):
        r = self.aws.get_item(self.table, entity_pk(entity), "STATE")
        return json.loads(r["body"]) if r else None

    def put_episode(self, ep, now):
        names = {"#b": "body", "#u": "updated", "#ttl": "ttl", "#o": "gsi_open"}
        vals = {":b": json.dumps(ep, sort_keys=True), ":u": ep["updated"], ":ttl": _ttl(now, riskdata.EPISODE_RETENTION_DAYS)}
        if ep["state"] != "closed":
            self._up(f"ep#{ep['id']}", "STATE", "SET #b = :b, #u = :u, #ttl = :ttl, #o = :open", names, dict(vals, **{":open": "open"}))
        else:
            self._up(f"ep#{ep['id']}", "STATE", "SET #b = :b, #u = :u, #ttl = :ttl REMOVE #o", names, vals)

    def get_episode(self, ep_id):
        r = self.aws.get_item(self.table, f"ep#{ep_id}", "STATE")
        return json.loads(r["body"]) if r else None

    def put_episode_event(self, ep_id, time, body, now):
        self._up(f"ep#{ep_id}", f"EVENT#{time}", "SET #b = :b, #ttl = :ttl", {"#b": "body", "#ttl": "ttl"},
                 {":b": json.dumps(body, sort_keys=True), ":ttl": _ttl(now, riskdata.EPISODE_RETENTION_DAYS)})

    def open_episodes(self, limit=500):
        rows = self.aws.query_index(self.table, self.INDEX, "gsi_open", "open", limit)
        rows.sort(key=lambda r: r["updated"])
        return [json.loads(r["body"]) for r in rows]

    # ---- a digest to compare (tests and the baseline function only: it scans) -----------------------------------------
    def ledger_snapshot(self):
        out = {}
        for r in self.aws.scan_table(self.table):
            k = f"{r['pk']}|{r['sk']}"
            out[k] = {a: (sorted(v) if isinstance(v, set) else v) for a, v in r.items() if a not in ("pk", "sk")}
        return out

    def ledger_digest(self):
        return hashlib.sha256(json.dumps(self.ledger_snapshot(), sort_keys=True, default=str).encode()).hexdigest()
