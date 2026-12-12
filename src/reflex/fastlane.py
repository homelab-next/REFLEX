"""THE FAST LANE (design section 19, added 2026-12-12): a reflex. No model, no learning, no shadow, a short fixed list of
triggers, acting in seconds. It blocks ONE source address at a time in the block set and never writes a rule.

Three triggers and nothing else:
  decoy      a request for a customer-confirmed decoy path that does not look like a browser's (the v0.1.1 test, the same parser);
  guardduty  a GuardDuty finding of severity High or more, direction INBOUND, naming a valid remote address (via EventBridge);
  honeytoken a customer-listed path or header value that nothing legitimate ever uses.

Every guard of the slow lane's blocks is reused: the never-block, proxy and known-good lists and the WAF never-block set; the
special-address refusal; established clients (the same rule as for decoy hits); the policy mode, the halt flag and its own switch;
the per-hour and total caps (counted together with the slow lane's blocks); expiry; a snapshot, the lock token and a ledger row for
every write; and single-use generations (the same proposal id as the slow lane, a live row blocks nothing twice). A replayed or stale
record blocks nothing. Off by default (`fast_lane.mode: off`): the function returns before it reads anything.

Plain Python except for the AWS calls it makes through `aws_io`. Every value from a log is hostile data until it has matched a strict
pattern or the customer's own list."""
import base64
import hashlib
import json
import statistics
import zlib
from datetime import datetime, timedelta, timezone

from . import alerts
from . import apply as ap
from . import enforce
from . import guardduty
from . import heuristics
from . import rulebuilder as rb
from .aws_io import Aws, LockTokenMismatch
from .config import Config
from .untrusted import clean_text, is_special_address, overlaps_any, parse_ip, parse_network
from .waf_summary import parse_waf_line

FMT = "%Y-%m-%dT%H:%M:%SZ"
MAX_ENVELOPE = 8 * 1024 * 1024           # a subscription payload is cut here after decompression: a bomb is dropped
MAX_EVENTS = 2000                        # log events looked at per invocation
MAX_MESSAGE = 262144                     # a log message longer than this is not parsed
MAX_TRIGGERS = 200                       # triggers acted on in one invocation (the caps are far lower)
SEEN_TTL = 86400                         # a record id is remembered for a day: a replay inside that day blocks nothing
SOURCES = {"decoy": "fast_decoy", "guardduty": "fast_guardduty", "honeytoken": "fast_honeytoken"}
REASONS = {
    "decoy": "A confirmed decoy path was requested by a request that does not look like a browser's; blocked by the fast lane.",
    "guardduty": "GuardDuty reported a High finding about this address attacking the account; blocked by the fast lane.",
    "honeytoken": "A request carried a honeytoken that nothing legitimate uses; blocked by the fast lane.",
}


def fast_clock():
    return datetime.now(timezone.utc)


def _iso_ms(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _iso_dt(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _ms(d):
    return int(d.timestamp() * 1000)


# ---- 1. from an event to triggers (strict; whatever does not match is dropped) ------------------------------
def fast_decode_logs(event):
    """The messages of one CloudWatch Logs subscription payload (base64, gzip, JSON), or []. The decompressed size is capped."""
    try:
        raw = base64.b64decode(event["awslogs"]["data"], validate=True)
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        body = d.decompress(raw, MAX_ENVELOPE)
        if d.unconsumed_tail:
            return []
        env = json.loads(body)
        if not isinstance(env, dict) or env.get("messageType") != "DATA_MESSAGE":
            return []
        return [e["message"] for e in (env.get("logEvents") or [])[:MAX_EVENTS]
                if isinstance(e, dict) and isinstance(e.get("message"), str) and len(e["message"]) <= MAX_MESSAGE]
    except (KeyError, TypeError, ValueError, zlib.error, RecursionError):
        return []


def fast_log_trigger(message, policy):
    """One WAF log message -> {ip, kind, request_ms, id} or None. The path or header must equal what the policy lists; the label a
    rule attached is only what routed the record here, and is not trusted."""
    fl = policy["fast_lane"]
    rec = parse_waf_line(message)
    if rec is None:
        return None
    try:
        d = json.loads(message)
        req = d["httpRequest"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    kind = None
    if fl["decoy"] and rec["uri"] in set(policy["decoy_paths"]["confirmed"]) and not rec["browserish"]:
        kind = "decoy"
    if kind is None and fl["honeytoken"]:
        for h in fl["honeytokens"]:
            if "path" in h and rec["uri"] == h["path"] and not rec["browserish"]:
                kind = "honeytoken"
            elif "header" in h:
                for hd in (req.get("headers") or [])[:200]:
                    if isinstance(hd, dict) and str(hd.get("name", "")).lower() == h["header"] and hd.get("value") == h["value"]:
                        kind = "honeytoken"
                        break
            if kind:
                break
    if kind is None:
        return None
    rid = req.get("requestId") if isinstance(req.get("requestId"), str) and 0 < len(req["requestId"]) <= 128 else ""
    key = f"waf|{rid}|{rec['ts']}|{rec['ip']}|{kind}" if rid else f"waf|{rec['ts']}|{rec['ip']}|{rec['uri']}|{kind}"
    return {"ip": rec["ip"], "kind": kind, "request_ms": rec["ts"], "id": hashlib.sha256(key.encode()).hexdigest()}


def fast_guardduty_trigger(event, policy):
    """A GuardDuty finding -> a trigger, or None: severity at the policy's floor (never below High), direction INBOUND, a valid address."""
    fl = policy["fast_lane"]
    if not fl["guardduty"]:
        return None
    rec = guardduty.parse_finding(event)
    if rec is None or rec["severity"] < max(7.0, float(fl["guardduty_min_severity"])) or rec["direction"] != "INBOUND" or not rec["remote_ip"]:
        return None
    t = datetime.strptime(rec["time"], FMT).replace(tzinfo=timezone.utc)
    return {"ip": rec["remote_ip"], "kind": "guardduty", "request_ms": _ms(t), "id": hashlib.sha256(("gd|" + rec["id"]).encode()).hexdigest()}


def fast_triggers(event, policy):
    if not isinstance(event, dict):
        return []
    if "awslogs" in event:
        return [t for t in (fast_log_trigger(m, policy) for m in fast_decode_logs(event)) if t]
    if event.get("source") == "aws.guardduty":
        t = fast_guardduty_trigger(event, policy)
        return [t] if t else []
    return []


# ---- 2. the guards -----------------------------------------------------------------------------------------
def fast_established(aws, cfg):
    """The established-client list the slow lane's score stage keeps (the function has no log access and must not wait for one)."""
    try:
        d = aws.get_json(cfg.work_bucket, ESTABLISHED_KEY)
        return set(c for c in d.get("clients", []) if isinstance(c, str))
    except Exception:           # noqa: BLE001 - none yet: no one is known to be established
        return set()


ESTABLISHED_KEY = "established/clients.json"
ESTABLISHED_EVERY_HOURS = 6
ESTABLISHED_MAX = 50000


def fast_established_stale(aws, cfg, now):
    try:
        t = datetime.strptime(aws.get_json(cfg.work_bucket, ESTABLISHED_KEY)["updated"], FMT).replace(tzinfo=timezone.utc)
    except Exception:           # noqa: BLE001 - absent or unreadable: due
        return True
    return datetime.strptime(now, FMT).replace(tzinfo=timezone.utc) - t >= timedelta(hours=ESTABLISHED_EVERY_HOURS)


def fast_refresh_established(aws, cfg, recs, policy, now):
    from .scoring import established_clients
    est = sorted(established_clients([r for r in recs if r is not None], policy["scoring"]["established_days"]))[:ESTABLISHED_MAX]
    aws.put_object(cfg.work_bucket, ESTABLISHED_KEY, json.dumps({"updated": now, "clients": est}))
    return len(est)


def fast_address_problem(ip, policy, never_set):
    """None, or why this address may never be blocked by the lane: one public IPv4 address, on none of the customer's lists."""
    net = parse_network(f"{ip}/32") if parse_ip(ip) and ":" not in ip else None
    if net is None:
        return "address"
    if is_special_address(net):
        return "special"
    if overlaps_any(net, list(policy["never_block"]) + list(policy["proxy_list"]) + list(policy["known_good"]) + list(never_set)):
        return "never_block"
    return None


def fast_block_rule_present(aws, cfg):
    """Does the enforce group hold the standing Block rule for the block set? Without it a write to the set stops nothing."""
    rules = aws.get_rule_group(cfg.enforce_group_arn)[0].get("Rules", [])
    return any(r.get("Name") == rb.BLOCK_RULE and r.get("Action") == {"Block": {}} for r in rules)


def fast_write_block(aws, cfg, cidrs, now):
    """Add addresses to the block set in one write: snapshot first, the lock token, a retry if another writer moved it, the drift marker
    honoured. Returns (snapshot key, hash before, hash after) or (None, reason, None)."""
    name = cfg.names.block_set
    if ap.drift_marker(aws, cfg, name):
        return None, "drift", None
    for _ in range(3):
        ipset, token = aws.get_ip_set(cfg.block_set_arn)
        old = sorted(ipset["Addresses"])
        new = sorted(set(old) | set(cidrs))
        before = rb.digest(old)
        if new == old:
            return None, "same", None
        key = f"snapshots/{name}/{now}-ipset-fast-{hashlib.sha256(','.join(sorted(cidrs)).encode()).hexdigest()[:8]}.json"
        aws.put_object(cfg.snapshot_bucket, key, rb.canonical({"ip_set": {"Name": ipset["Name"], "Addresses": old}, "digest": before}))
        try:
            aws.update_ip_set(cfg.block_set_arn, new, token)
        except LockTokenMismatch:
            continue                                  # the slow lane wrote in between: read again and add ours to what is there now
        after = rb.digest(new)
        ap.record_write(aws, cfg, name, after, now)
        return key, before, after
    return None, "conflict", None


def _seen(aws, cfg, trig_id, now):
    """True if this record id was already handled (a replay). One conditional write; it lives a day."""
    ttl = int(datetime.strptime(now, FMT).replace(tzinfo=timezone.utc).timestamp()) + SEEN_TTL
    return not aws.put_item(cfg.ledger_table, {"pk": "fast-seen-" + trig_id[:40], "sk": "SEEN", "updated": now, "ttl": ttl}, if_absent=True)


def _timing(trig, seen_dt, done_dt):
    return {"trigger": trig["kind"], "request_time": _iso_ms(trig["request_ms"]), "seen_time": _iso_dt(seen_dt),
            "write_time": _iso_dt(done_dt) if done_dt else "",
            "seconds_request_to_seen": round((_ms(seen_dt) - trig["request_ms"]) / 1000, 3),
            "seconds_request_to_write": round((_ms(done_dt) - trig["request_ms"]) / 1000, 3) if done_dt else 0.0,
            "seconds_seen_to_write": round((_ms(done_dt) - _ms(seen_dt)) / 1000, 3) if done_dt else 0.0}


# ---- 3. the function ----------------------------------------------------------------------------------------
def fast_handle(aws: Aws, cfg: Config, event, clock=None):
    """One invocation: a batch of log messages or one GuardDuty event. Returns counts only."""
    from .stages import _generation, get_policy        # the stage module is only needed here (single-use generations, the policy)
    clock = clock or fast_clock
    seen_dt = clock()
    now = seen_dt.strftime(FMT)
    policy = get_policy(aws, cfg)
    mode = policy["fast_lane"]["mode"]
    out = {"mode": mode, "triggers": 0, "blocked": 0, "observed": 0, "stale": 0, "replayed": 0, "never_block": 0, "special": 0,
           "established": 0, "already_blocked": 0, "live": 0, "capped": 0, "no_block_rule": 0, "drift": 0, "conflict": 0}
    if mode == "off":
        return out                                    # off by default: nothing read, nothing written
    trigs, seen_kind = [], set()
    for t in fast_triggers(event, policy):           # one trigger per address and kind: an address can show each of the three kinds, and no more
        if (t["ip"], t["kind"]) not in seen_kind and len(trigs) < MAX_TRIGGERS:
            seen_kind.add((t["ip"], t["kind"]))
            trigs.append(t)
    out["triggers"] = len(trigs)
    if not trigs:
        return out
    eff = enforce.effective_mode(aws, cfg, policy)
    why_not = ("the fast lane is in observe mode" if mode == "observe" else "the policy mode is " + eff if eff != "enforce" else "")
    never_addrs = aws.get_ip_set(cfg.never_block_arn)[0]["Addresses"]
    est = None
    ready = []
    now_ms = _ms(seen_dt)
    max_age = policy["fast_lane"]["max_age_seconds"] * 1000
    for t in trigs:
        if now_ms - t["request_ms"] > max_age or t["request_ms"] - now_ms > 60000:
            out["stale"] += 1
            continue
        bad = fast_address_problem(t["ip"], policy, never_addrs)
        if bad:
            out[bad if bad in out else "special"] += 1
            continue
        if t["kind"] == "guardduty" or policy["scoring"]["immunity_applies_to_decoy_hits"]:
            est = fast_established(aws, cfg) if est is None else est
            if t["ip"] in est:
                out["established"] += 1
                continue
        if _seen(aws, cfg, t["id"], now):
            out["replayed"] += 1
            continue
        ready.append(t)
    if not ready:
        return out
    cidr = lambda t: t["ip"] + "/32"                  # noqa: E731
    if why_not:
        for t in ready:
            _observe(aws, cfg, t, seen_dt, clock, why_not, now, out)
        return out
    if not fast_block_rule_present(aws, cfg):
        out["no_block_rule"] += len(ready)
        for t in ready:
            _observe(aws, cfg, t, seen_dt, clock, "the enforce group holds no standing block rule yet (the slow lane's apply stage writes it)", now, out)
        alerts.emit(aws, cfg, [alerts.alert(f"fast-no-rule|{now[:13]}", "high", "The fast lane could not block: no standing block rule",
                                            "The enforce group has no Block rule for the block set, so a block would stop nothing. The apply stage writes it in enforce mode.",
                                            now, "fast_lane")], now)
        return out
    live_set = set(aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"])
    c, caps = enforce.counts(aws, cfg, now), policy["caps"]
    pending, events = [], []
    for t in ready:
        if cidr(t) in live_set or any(cidr(t) == cidr(x) for x, _ in pending):         # (a second kind from an address already being blocked in this run)
            out["already_blocked"] += 1
            continue
        if c["addr_hour"] >= caps["blocks_per_hour"] or c["addr_total"] >= caps["blocks_total"]:
            out["capped"] += 1
            events = [alerts.alert(f"cap|address|{now[:13]}", "high", "Cap reached: no more addresses blocked",
                                   "The per-hour or total cap on blocked addresses was reached; the fast lane stopped and left the rest to the slow lane.", now, "cap")]
            continue
        p = heuristics.make("watch_address", {"address": cidr(t)}, REASONS[t["kind"]], SOURCES[t["kind"]],
                            [{"table": "fast_lane", "key": f"{t['kind']} {t['ip']}"}], now)
        p = _generation(aws, cfg, p, "fast-" + t["id"][:16])
        if p is None:
            out["live"] += 1
            continue
        c["addr_hour"] += 1
        c["addr_total"] += 1
        pending.append((t, p))
    alerts.emit(aws, cfg, events, now)
    if not pending:
        return out
    # the mode and the halt flag are read again at the moment of writing: a switch pulled meanwhile stops it
    if enforce.effective_mode(aws, cfg, enforce.get_policy_now(aws, cfg, policy)) != "enforce":
        out["blocked"] = 0
        return out
    snap, before, after = fast_write_block(aws, cfg, [cidr(t) for t, _ in pending], now)
    if snap is None and before in ("drift", "conflict"):
        out[before] += len(pending)
        alerts.emit(aws, cfg, [alerts.alert(f"fast-{before}|{now[:13]}", "high", "The fast lane could not write the block set",
                                            "The block set was changed outside the product (writing is stopped) or by another writer three times running; "
                                            "the slow lane will look at the addresses.", now, "fast_lane")], now)
        return out
    done_dt = clock()
    for t, p in pending:
        exp = enforce.expiry_of(p, policy, now)
        fast = _timing(t, seen_dt, done_dt)
        row = {"pk": p["id"], "sk": "STATE", "state": "promoted", "kind": "watch_address", "proposal": p,
               "actor": {"type": "system", "name": "fast_lane"}, "updated": now, "summary_key": "fast-" + t["id"][:16],
               "detail": f"{cidr(t)} blocked in {cfg.names.block_set} by the fast lane ({t['kind']}); expires {exp}"[:500],
               "hash_before": before, "hash_after": after, "snapshot_key": snap, "promoted_at": now, "expires_at": exp, "fast": fast}
        aws.put_item(cfg.ledger_table, row)
        aws.put_item(cfg.ledger_table, dict(row, sk=f"EVENT#{now}#promoted"))
        out["blocked"] += 1
    return out


def _observe(aws, cfg, t, seen_dt, clock, why, now, out):
    """Observe mode: no write to WAF. One row per address and trigger kind per hour (so at most three per address and hour, whatever the flood):
    'would have blocked ... N seconds after the request'."""
    done = clock()
    fast = _timing(t, seen_dt, done)
    n = fast["seconds_request_to_write"]
    pk = f"fast-obs-{t['ip'].replace('.', '-')}-{t['kind']}-{now[:13].replace('-', '').replace('T', '')}"
    ttl = int(datetime.strptime(now, FMT).replace(tzinfo=timezone.utc).timestamp()) + 30 * 86400
    row = {"pk": pk, "sk": "STATE", "state": "fast_observed", "kind": "watch_address", "actor": {"type": "system", "name": "fast_lane"}, "updated": now,
           "detail": clean_text(f"would have blocked {t['ip']}/32 ({t['kind']}), {n} seconds after the request; not done because {why}", 500),
           "fast": dict(fast, would_block=t["ip"] + "/32"), "ttl": ttl}
    if aws.put_item(cfg.ledger_table, row, if_absent=True):
        out["observed"] += 1


# ---- 4. the slow lane re-examines every fast-lane block -------------------------------------------------------
def fast_is_block(row):
    return (row.get("kind") == "watch_address" and isinstance(row.get("proposal"), dict)
            and str(row["proposal"].get("source", {}).get("name", "")).startswith("fast_") and isinstance(row.get("fast"), dict))


def fast_unreviewed(aws, cfg):
    return [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500) if fast_is_block(r) and "review" not in r]


def fast_review(aws, cfg, policy, rows, recs, now):
    """The score stage's look at each fast-lane block that has not been reviewed: the four proxies on the log history (the same code as
    a shadow score), plus the policy's lists as they stand now. The verdict and the reasons go on the row; the apply stage releases a
    `release`. Returns (kept, release)."""
    from .scoring import evaluate
    kept = rel = 0
    for r in rows:
        p = r["proposal"]
        ev = evaluate(p, recs, policy, require_matches=False)
        net = parse_network(p["fields"]["address"])
        why = list(ev["failures"])
        if net is not None and overlaps_any(net, list(policy["never_block"]) + list(policy["proxy_list"]) + list(policy["known_good"])):
            why.append("the address is now on the never-block, proxy or known-good list")
        verdict = "release" if why else "kept"
        review = {"at": now, "verdict": verdict, "why": clean_text("; ".join(why) if why else "the proxies passed on the log history", 300)}
        row = {k: v for k, v in r.items() if k != "gsi_state"}              # the index attribute is put back by put_item on the STATE row only
        row.update(review=review, updated=now)
        aws.put_item(cfg.ledger_table, row)
        aws.put_item(cfg.ledger_table, dict(row, sk=f"EVENT#{now}#review"))
        if verdict == "release":
            rel += 1
        else:
            kept += 1
    return kept, rel


def fast_release(aws, cfg, now):
    """The apply stage: a fast-lane block the review marked `release` leaves the block set and its row becomes rolled_back, with the reason.
    Runs in every mode (taking a block away is always safe)."""
    rows = [r for r in aws.query_state(cfg.ledger_table, "promoted", limit=500) if fast_is_block(r) and r.get("review", {}).get("verdict") == "release"]
    if not rows:
        return {"released": 0}
    cidrs = {str(parse_network(r["proposal"]["fields"]["address"])) for r in rows}
    try:
        enforce.update_set(aws, cfg, cfg.block_set_arn, cfg.names.block_set, lambda s: s - cidrs, now, "release")
    except enforce.Drifted as e:
        for r in rows:
            ap.write_state(aws, cfg, r, "drift_stopped", now, "promote", str(e))
        return {"released": 0}
    for r in rows:
        ap.write_state(aws, cfg, r, "rolled_back", now, "fast_lane_review", clean_text("released by the slow lane's review: " + r["review"]["why"], 400))
    return {"released": len(rows)}


# ---- 5. the numbers the weekly report and the measure tool use ------------------------------------------------
def fast_stats(aws, cfg, since):
    """Median and worst seconds from the request to the write (blocks) and to the would-be write (observations), over the window."""
    vals, obs = [], []
    for state in ("promoted", "expired", "rolled_back"):
        for r in aws.query_state(cfg.ledger_table, state, since=since, limit=500):
            if fast_is_block(r) and r["fast"].get("seconds_request_to_write"):
                vals.append(r["fast"]["seconds_request_to_write"])
    addrs, kinds = set(), {}
    for r in aws.query_state(cfg.ledger_table, "fast_observed", since=since, limit=500):
        if r.get("fast", {}).get("seconds_request_to_write"):
            obs.append(r["fast"]["seconds_request_to_write"])
            addrs.add(str(r["fast"].get("would_block", "")))
            k = str(r["fast"].get("trigger", "?"))
            kinds[k] = kinds.get(k, 0) + 1

    def pair(v):
        return (round(statistics.median(v), 2), round(max(v), 2)) if v else None
    return {"blocks": len(vals), "blocks_median_worst": pair(vals), "observed": len(obs), "observed_median_worst": pair(obs),
            "observed_addresses": len(addrs), "observed_by_kind": dict(sorted(kinds.items()))}
