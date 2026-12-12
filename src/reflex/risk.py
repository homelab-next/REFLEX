"""The `risk` function (risk-design 2.2, build step 6): log objects reach it through an S3 notification and a queue, within seconds of delivery; a 5-minute timer
is the safety net (it catches a lost event, folds in the slow lane's own summaries and findings, and closes episodes). It turns what the existing heuristics
and findings say into observations in the risk table, rescores the entities it touched FROM THE STORED LEDGER (never from one run's events), and writes
episode events. In this version it only OBSERVES: it proposes nothing, blocks nothing, and calls no firewall.

OFF unless the template switch (`Risk`, which creates the function and its table) AND the policy (`risk.mode: observe`) are both on. With the policy off it reads nothing.

Hostile data: every log line is parsed by the strict parsers that already exist; a bad line or a bad object is counted and skipped, never raised; text is cleaned
before it leaves. The names of the queue's objects are checked (bucket, prefix, length) before any is opened.

Bounded: one copy at a time (reserved concurrency 1), a time budget per run, a cap on new entities per run, an hourly write budget shared by every run, flood
order (deception and heavy first, then entities with an open episode, then known entities, then new ones by points), and caps on open episodes and episodes
opened per hour. What a cap drops is counted and said once in an event."""
import hashlib
import json
import time
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

from botocore.exceptions import ClientError

from . import access, alerts, heuristics, riskbrake, logread, riskadapter, riskcluster, riskdata, riskdetect, riskepisode, riskflow, risklink, risksignals
from . import riskcontracts as rc
from .aws_io import Aws
from .config import Config
from .contracts import load_policy
from .events import stable_id
from .riskscore import epoch
from .riskstore import DynamoStore, is_redundant
from .untrusted import LINE_ERRORS, clean_text
from .waf_summary import summarise_waf

FMT = "%Y-%m-%dT%H:%M:%SZ"
WAF_MARKER, FLOW_MARKER, ALB_MARKER = "/WAFLogs/", "/vpcflowlogs/", "/elasticloadbalancing/"
MAX_KEY = 1024
RESERVE_SHARE = 0.1             # of the hourly write budget, held back for deception observations alone (the other tiers also have their own share: riskdata.TIER_SHARES)
MAX_ENTITIES_READ = 500         # entities one run reads and scores; the rest are counted as dropped
RETRY_AGE_FACTOR = 3            # a message that came back (a failed or throttled delivery) may be this many times older than a first delivery: the queue's visibility timeout is longer than the first limit
TIMER_LOOKBACK_MINUTES = 30     # how far back the timer looks for the slow lane's summaries and findings when it has no cursor


def _dt(iso):
    return datetime.strptime(iso, FMT).replace(tzinfo=timezone.utc)


def _iso(d):
    return d.astimezone(timezone.utc).strftime(FMT)


def risk_on(cfg, policy):
    """Both switches. The template's (`Risk`, which sets RISK_ENABLED) and the policy's `risk.mode: observe`."""
    return bool(cfg.risk_enabled and cfg.risk_table) and policy["risk"]["mode"] == "observe"


def parse_s3_records(body, bucket, now, max_age_minutes):
    """The objects an SQS body names: [(key, event time ISO or None)], plus counts {refused, stale, test}. The body is hostile: only an S3 event of OUR log
    bucket, for a key under AWSLogs/ with a WAF or flow-log marker, of sane length, is accepted; the rest is counted."""
    out, c = [], {"refused": 0, "stale": 0, "test": 0}
    try:
        d = json.loads(body)
    except (ValueError, RecursionError, TypeError):
        c["refused"] += 1
        return out, c
    if not isinstance(d, dict):
        c["refused"] += 1
        return out, c
    if d.get("Event") == "s3:TestEvent":
        c["test"] += 1
        return out, c
    recs = d.get("Records")
    if not isinstance(recs, list):
        c["refused"] += 1
        return out, c
    for r in recs[:100]:
        try:
            s3 = r["s3"]
            key = unquote_plus(s3["object"]["key"])
            ok = (r.get("eventSource") == "aws:s3" and s3["bucket"]["name"] == bucket and isinstance(key, str) and 0 < len(key) <= MAX_KEY
                  and key.startswith("AWSLogs/") and (WAF_MARKER in key or FLOW_MARKER in key or ALB_MARKER in key) and all(32 <= ord(ch) < 127 for ch in key))
            if not ok:
                c["refused"] += 1
                continue
            t = r.get("eventTime")
            when = None
            if isinstance(t, str) and len(t) >= 19:
                try:
                    when = _iso(datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc))
                except ValueError:
                    when = None
            if when and (_dt(now) - _dt(when)).total_seconds() > max_age_minutes * 60:
                c["stale"] += 1                         # the slow lane still reads it; the burst scorer skips to the newest
                continue
            out.append((key, when))
        except (KeyError, TypeError, AttributeError):
            c["refused"] += 1
    return out, c


def _valid(o, now, lim):
    """The checks on a candidate observation before it is written: a contract-valid row, not from the far future, not older than the late limit."""
    if not isinstance(o, dict) or rc.check_observation(o):
        return "invalid"
    last = _dt(o["last"])
    if (last - _dt(now)).total_seconds() > lim["max_future_minutes"] * 60:
        return "future"
    if (_dt(now) - last).total_seconds() > lim["max_late_days"] * 86400:
        return "too_late"
    return None


def _read_each(aws, cfg, keys, budget, stats):
    """The lines of each key in turn under one budget. An object that no longer exists (a lifecycle rule removed it) is counted and skipped: retrying cannot
    bring it back, and a message that can never succeed must not loop to the dead-letter queue. Any other failure propagates and the batch is retried."""
    for k in keys:
        if budget.hit():
            budget.objects_skipped += 1
            continue
        stats.setdefault("_reached", set()).add(k)
        try:
            yield from logread.read_lines(aws, cfg.log_bucket, [k], budget)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") not in ("NoSuchKey", "404", "NotFound"):
                raise
            stats["objects_missing"] = stats.get("objects_missing", 0) + 1
        except (OSError, EOFError, zlib.error):          # a file that is not a whole gzip stream: reading it again cannot change that, so it is counted and the batch goes on
            stats["objects_unreadable"] = stats.get("objects_unreadable", 0) + 1


BEHAVIOUR_RULES = ("probing", "path_mutation", "feedback_probing", "block_adapt")          # behaviour that, from a client WAF let through, joins it to the instance it reached
ESTABLISHED_KEY = "established/clients.json"          # the list the slow lane's score stage keeps (read only: the function has no log access of its own to learn it)
JOIN_HOURS = 2                                       # how many hourly join counters a callback looks back over


def _established(aws, cfg):
    try:
        d = aws.get_json(cfg.work_bucket, ESTABLISHED_KEY)
        return {c for c in d.get("clients", []) if isinstance(c, str)}
    except Exception:           # noqa: BLE001 - none yet: no one is known to be established
        return set()


def observations_from_logs(aws, cfg, policy, keys, budget, now, stats=None, store=None):
    """The existing heuristics, run over the lines of these WAF objects as one summary, adapted; and, over the same lines (one pass), the inbound rules of the burst
    scorer: attack-tool token, probe marker, client profile, block-then-change, managed-rule labels, and the join of an exploit signal to the instance it reached.
    (Flow objects are read by `riskflow`, in the same call.)"""
    stats = stats if stats is not None else {}
    waf_keys = [k for k in keys if WAF_MARKER in k]
    cand, skipped, joins = [], 0, []
    flow_keys, alb_keys = [k for k in keys if FLOW_MARKER in k], [k for k in keys if ALB_MARKER in k]
    resp, acc = riskflow.ResponseCollector(policy), None
    if alb_keys:                                  # one streaming pass over the access logs: the large-response rule and the answer-code summary; no list of lines is kept
        def alb_tee():
            for ln in _read_each(aws, cfg, alb_keys, budget, stats):
                resp.feed(ln)
                yield ln
        if policy["access"]["enabled"]:
            acc = access.summarise_access(access.records("alb", alb_tee()), policy, policy["login_paths"])
        else:
            for _ in alb_tee():
                pass
    if waf_keys:
        decoys = sorted(set(policy["decoy_paths"]["suggested"]) | set(policy["decoy_paths"]["confirmed"]))
        est = _established(aws, cfg)
        col = riskdetect.WafCollector(policy, established=est, decoys=decoys)

        def tee(lines):
            for ln in lines:
                col.feed(ln)
                yield ln
        s = summarise_waf(tee(_read_each(aws, cfg, waf_keys, budget, stats)), decoys, login_paths=policy["login_paths"])
        if acc is not None:                                    # the answer codes of the same requests: what lets answer-driven probing be seen in the burst path
            s["access"] = acc
        cand, skipped = _from_summary(s, policy, now)
        more, joins, hits, meta = col.observations(now)
        behaving = {o["entity"] for o in cand if o["rule"] in BEHAVIOUR_RULES}          # a client WAF let through whose BEHAVIOUR is flagged is joined like an exploit signal (3.4)
        joins = list(joins) + [(inst, ent, ts) for ent in sorted(behaving) for inst, ts in meta["plain"].get(ent, [])]
        if budget.time_up():                                    # the time budget covers every phase, not only the reading: what costs CPU after it is skipped, counted and said
            stats["phases_skipped"] = stats.get("phases_skipped", 0) + 1
            cres = {"clusters": {}, "bridges": [], "stats": {"cluster_links": 0, "cluster_wide": 0}}
            budget.reason = budget.reason or "time"
        else:
            more += riskdetect.fp_fanout(col, now, est)
            cres = riskcluster.build(col, est, meta["shared"], budget=budget)
            more += riskcluster.observations(cres, now, lambda c: (riskdetect._iso(min(col.ipinfo[a]["first"][0] for a in c["members"])),
                                                                  riskdetect._iso(max(col.ipinfo[a]["last"][0] for a in c["members"]))))
        stats["_clusters"], stats["cluster_links"], stats["cluster_wide"] = cres, cres["stats"]["cluster_links"], cres["stats"]["cluster_wide"]
        stats["cluster_comparisons"], stats["cluster_budget_hit"] = cres["stats"].get("cluster_comparisons", 0), cres["stats"].get("cluster_budget_hit", "")
        cand = list(cand) + more
        stats.update({"waf_" + k: v for k, v in col.stats.items() if k != "waf_lines"})
        if col.stats["clients_dropped"] or col.stats["clients_evicted"]:
            alerts.emit(aws, cfg, [alerts.alert(
                f"risk-collector-full|{now[:13]}", "medium", "The risk scorer's client table was full",
                f"In one run more than {riskdetect.MAX_CLIENTS} different clients sent requests. {col.stats['clients_evicted']} quiet clients were given up to make room for clients that carried an attack-tool name, "
                f"a probe marker, a managed-rule label, a decoy path, a suspect value or a request to one of your instances, and {col.stats['clients_dropped']} requests from other new clients were not scored "
                f"({col.stats['interesting_dropped']} of the kind that matter, when every place already held one). The slow lane still reads every log.", now, "risk_collector_full",
                {"clients_evicted": str(col.stats["clients_evicted"]), "clients_dropped": str(col.stats["clients_dropped"]), "interesting_dropped": str(col.stats["interesting_dropped"])})], now)
        if store is not None:
            cand += _joins(store, joins, now, stats)
            _list_hits(store, policy, hits, now)
            _brake(aws, cfg, policy, col, now, stats)
    if acc is not None and not waf_keys:
        # an access-log file that arrives on its own (it usually does, later than the WAF object): the answer codes alone are enough for the answer-driven rules
        s = summarise_waf([], sorted(set(policy["decoy_paths"]["suggested"]) | set(policy["decoy_paths"]["confirmed"])), login_paths=policy["login_paths"])
        s["access"] = acc
        cand, skipped = _from_summary(s, policy, now)
    if (flow_keys or joins) and store is not None and budget.time_up():
        stats["phases_skipped"] = stats.get("phases_skipped", 0) + 1
        budget.reason = budget.reason or "time"
    elif (flow_keys or joins) and store is not None:
        cand = list(cand) + riskflow.observe(aws, store, policy, cfg.first_seen_table, _read_each(aws, cfg, flow_keys, budget, stats), joins, now, stats)
    if alb_keys:
        cand = list(cand) + resp.observations(now)
    return cand, skipped


def _joins(store, joins, now, stats):
    """The inbound-to-instance join (design 3.4): an exploit signal that WAF let through, matched to an instance by the customer's asset map, becomes
    `reached_by_exploit` on that instance, and a counter of how many such requests each inbound entity sent it this hour (the callback-to-prober form reads it)."""
    agg, out = {}, []
    for inst, ent, ts in joins:
        a = agg.setdefault((inst, ent), [ts, ts, 0])
        a[0], a[1], a[2] = min(a[0], ts), max(a[1], ts), a[2] + 1
    for (inst, ent), (lo, hi, n) in sorted(agg.items()):
        iso = riskdetect._iso
        o = riskadapter.make_observation("inst:" + inst, "reached_by_exploit", "from " + ent, iso(lo), iso(hi), now)
        if o:
            out.append(o)
        hour = iso(hi)[:13]
        store.add_counter("inst:" + inst, f"j#{hour}#{ent}", {"n": n}, f"{lo}-{hi}-{n}", now, retention_days=2)
    stats["joins"] = len(agg)
    return out


def _list_hits(store, policy, hits, now):
    """The last-hit date of a customer-list entry: one small row a day (a counter whose part is the day, so a repeat in the day is skipped)."""
    for typ, val in sorted(hits)[:50]:
        h = hashlib.sha256(f"{typ}|{val}".encode()).hexdigest()[:16]
        store.add_counter("list:" + h, f"hit#{now[:10]}", {"n": 1}, now[:10], now, retention_days=400)


def list_last_hit(store, typ, val):
    """The last day a customer-list entry matched, or None (read for the weekly report's "stale: review" line)."""
    h = hashlib.sha256(f"{typ}|{val}".encode()).hexdigest()[:16]
    days = [sk[4:] for sk, _ in store.counters("list:" + h, "hit#", 500)]
    return max(days) if days else None


def _brake(aws, cfg, policy, col, now, stats):
    """The tool-token rule's own brake (design 4.0, 0.4.0): a customer token set to `block` goes back to count when it matched HONEST traffic: an established client, or
    BRAKE_MIN_ADDRS distinct entities that otherwise send ordinary requests (`WafCollector.honest_matchers`). It never trips on the number of requests, or on clients that only
    send the token: whoever sends a token can make any amount of those, and so could turn the customer's `block` off at will. REFLEX never edits the policy: the standing stage reads
    `risk/brake.json` and writes the token as Count only while the entry is unchanged (a person who edits the entry lifts the brake: that is how it is re-armed). A change
    is an alert that says what was seen and how to put the block back."""
    brake = riskbrake.braked_tokens(aws, cfg, policy)
    new = {}
    for tk, t in col.tokens.items():
        if not t["own"] or t["action"] != "block" or tk in brake:
            continue
        honest = col.honest_matchers(tk)
        est = [e for e, w in honest.items() if w == "established"]
        why = "an established client matched it" if est else (f"{len(honest)} distinct addresses with otherwise ordinary traffic matched it" if len(honest) >= riskdetect.BRAKE_MIN_ADDRS else None)
        if why:
            new[tk] = {"since": now, "why": why, "digest": riskbrake.entry_digest({k: v for k, v in t.items() if k != "own"})}
    if new:
        cur = riskbrake.raw(aws, cfg)
        cur.update(new)
        aws.put_object(cfg.work_bucket, riskbrake.BRAKE_KEY, json.dumps(cur, sort_keys=True))
        stats["tool_token_braked"] = len(new)
        alerts.emit(aws, cfg, [alerts.alert(
            f"tool-token-brake|{sorted(new)[0]}|{now[:13]}", "high", "An attack-tool token went back to count",
            "A token set to block matched honest traffic (an established client, or several addresses that otherwise send ordinary requests), so it was returned to count: " + "; ".join(
                f"{clean_text(tk.split('|', 2)[2], 40)}: {v['why']}" for tk, v in sorted(new.items()))[:200] +
            ". Requests from clients that only send the token never trip it. To put the block back, edit the entry in the policy (any change to it, even its note, re-arms the block) after a person has looked.",
            now, "tool_token_brake", {"tokens": str(len(new))})], now)


def _from_summary(s, policy, now):
    props = heuristics.level0_proposals(s, policy, now, ())
    return riskadapter.from_proposals(props, s, now)


def observations_from_slow_lane(aws, cfg, policy, since, now):
    """The timer's fold-in: the slow lane's latest WAF summaries (so rules that need the whole window run) and its findings (first-seen, GuardDuty, sensor).
    The same fold keys as the live path, so nothing is counted twice. Returns (observations, skipped, finding_objects_read)."""
    obs, skipped, n = [], 0, 0
    for k, _ in aws.list_keys(cfg.work_bucket, "summaries/waf/", since, 50):
        try:
            o, sk = _from_summary(aws.get_json(cfg.work_bucket, k), policy, now)
            obs += o
            skipped += sk
        except LINE_ERRORS + (ValueError,):
            skipped += 1
    for k, _ in aws.list_keys(cfg.work_bucket, "findings/", since, 500):
        n += 1
        try:
            f = aws.get_json(cfg.work_bucket, k)
            if isinstance(f, dict) and f.get("category") == "detection":
                obs += riskadapter.from_finding(f, now)
        except LINE_ERRORS + (ValueError,):
            skipped += 1
    return obs, skipped, n


def risk_run(aws: Aws, cfg: Config, event, now, store=None):
    """One invocation: an SQS batch of S3 events, or the timer. Returns counts (ints) and, for an SQS batch, `batchItemFailures`."""
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    if not risk_on(cfg, policy):
        return {"skipped_off": 1, "batchItemFailures": []}
    rp, lim = policy["risk"], dict(riskdata.LIMITS)
    for k in ("write_budget_per_hour", "max_open_episodes", "opens_per_hour", "max_new_entities_per_run", "max_queue_age_minutes"):
        lim[k] = rp[k]
    settings = riskdata.settings_of(rp)
    store = store or DynamoStore(aws, cfg.risk_table)
    t0 = time.monotonic()
    out = {k: 0 for k in ("objects", "objects_stale", "objects_refused", "flow_objects", "candidates", "invalid", "future", "too_late", "folded_skipped", "written",
                          "write_denied", "objects_missing", "new_entities_dropped", "entities_scored", "events", "episodes_opened", "episodes_dropped", "episodes_evicted", "episodes_flooded", "normalise_called", "phases_skipped")}
    failures = []
    recs = (event or {}).get("Records") if isinstance(event, dict) else None
    is_sqs = isinstance(recs, list) and bool(recs)
    cand, hour = [], now[:13]
    wstats = {}

    if is_sqs:
        keys, by_msg = [], {}
        recs = [r for r in recs if isinstance(r, dict)]            # a record that is not an object is not a message
        for r in recs:
            try:
                retry = int(((r.get("attributes") or {}).get("ApproximateReceiveCount")) or 1) > 1
            except (TypeError, ValueError):
                retry = False
            ks, c = parse_s3_records(r.get("body", ""), cfg.log_bucket, now, lim["max_queue_age_minutes"] * (RETRY_AGE_FACTOR if retry else 1))
            out["objects_stale"] += c["stale"]
            out["objects_refused"] += c["refused"]
            by_msg[r.get("messageId")] = [k for k, _ in ks]
            keys += [k for k, _ in ks]
        keys = list(dict.fromkeys(keys))[:200]
        out["objects"] = len(keys)
        out["flow_objects"] = sum(1 for k in keys if FLOW_MARKER in k)
        budget = logread.Budget(max_seconds=lim["run_seconds"]).start()
        try:
            stats = wstats
            cand, skipped = observations_from_logs(aws, cfg, policy, keys, budget, now, stats, store=store)
        except Exception:                       # noqa: BLE001 - an unexpected failure (not a bad line): find the message that causes it; only that one is retried
            cand, skipped, failures = [], 0, []
            wstats.clear()
            for mid, ks in by_msg.items():
                if not mid or not ks:
                    continue
                ms = {}
                try:
                    c, sk = observations_from_logs(aws, cfg, policy, ks, budget, now, ms, store=store)
                except Exception:               # noqa: BLE001
                    failures.append({"itemIdentifier": mid})
                    continue
                cand += c
                skipped += sk
                for k, v in ms.items():
                    if k == "_reached":
                        wstats.setdefault("_reached", set()).update(v)
                    elif k == "_clusters":
                        wstats["_clusters"] = {"clusters": {**((wstats.get("_clusters") or {}).get("clusters") or {}), **v["clusters"]}, "bridges": ((wstats.get("_clusters") or {}).get("bridges") or []) + v["bridges"],
                                               "stats": v["stats"]}
                    elif isinstance(v, int) and not isinstance(v, bool):
                        wstats[k] = wstats.get(k, 0) + v
            out["batch_isolated"] = 1
        out["objects_missing"] = wstats.get("objects_missing", 0)
        out["objects_unreadable"] = wstats.get("objects_unreadable", 0)
        out["phases_skipped"] = wstats.get("phases_skipped", 0)
        out["cluster_comparisons"] = wstats.get("cluster_comparisons", 0)
        out["collector_clients_dropped"] = wstats.get("waf_clients_dropped", 0)
        out["collector_clients_evicted"] = wstats.get("waf_clients_evicted", 0)
        if budget.reason:                       # the run could not read everything: the messages of the objects it did not reach go back to the queue
            reached = wstats.get("_reached") or set()
            late = [{"itemIdentifier": m} for m, ks in by_msg.items() if m and any(k not in reached for k in ks)]
            failures = failures + [f for f in late if f not in failures]
            alerts.emit(aws, cfg, [e for e in (logread.budget_event(budget, "risk function", now),) if e], now)
    else:
        cur = _cursor(aws, cfg, now)
        since = max(cur, _dt(now) - timedelta(minutes=TIMER_LOOKBACK_MINUTES))
        cand, skipped, n = observations_from_slow_lane(aws, cfg, policy, since, now)
        out["findings_read"] = n
    out["candidates"] = len(cand)

    # keep only what is valid, and only one row per fold key
    seen, obs = set(), []
    for o in cand:
        bad = _valid(o, now, lim)
        if bad:
            out[bad] += 1
            continue
        k = (o["entity"], o["rule"], o["evidence"])
        if k not in seen:
            seen.add(k)
            obs.append(o)
    by_entity = {}
    for o in obs:
        by_entity.setdefault(o["entity"], []).append(o)
    if len(by_entity) > MAX_ENTITIES_READ:       # a flood of entities: read the ones that matter most (deception and heavy first, then by points)
        ranked = sorted(by_entity, key=lambda e: (not any(o["class"] in ("deception", "heavy") for o in by_entity[e]), -max(o["points"] for o in by_entity[e]), e))
        for e in ranked[MAX_ENTITIES_READ:]:
            del by_entity[e]
            out["new_entities_dropped"] += 1

    open_eps = {e["entity"]: e for e in store.open_episodes(lim["max_open_episodes"] + 50)}
    existing = {e: store.observations(e) for e in sorted(by_entity)}

    # flood order: tier 0 deception and heavy; 1 entity with an open episode; 2 known entity; 3 new entity (at most max_new_entities_per_run, best first)
    plan = []
    for e, os_ in by_entity.items():
        have = {(r["rule"], r["evidence"]): r for r in existing[e]}
        for o in os_:
            if is_redundant(have.get((o["rule"], o["evidence"])), o):
                out["folded_skipped"] += 1
                continue
            tier = 0 if o["class"] == "deception" else 1 if o["class"] == "heavy" else 2 if e in open_eps else 3 if existing[e] else 4
            plan.append((tier, -o["points"], e, o["rule"], o["evidence"], o))
    plan.sort(key=lambda p: p[:5])
    new_ents = []
    for p in plan:
        if p[0] == 4 and p[2] not in new_ents:
            new_ents.append(p[2])
    per_run = new_ents[:lim["max_new_entities_per_run"]]
    g_new = store.take_budget("newent#" + hour, len(per_run), lim["max_new_entities_per_hour"], now) if per_run else 0         # new entities per hour, whatever the run cap
    allowed_new = set(per_run[:g_new])
    kept = [p for p in plan if p[0] != 4 or p[2] in allowed_new]
    out["new_entities_dropped"] += len(new_ents) - len(allowed_new)
    B = lim["write_budget_per_hour"]
    reserve = int(B * RESERVE_SHARE)
    sh = riskdata.TIER_SHARES
    allow = []
    # tier 0 (deception) may use the whole hour; the others use the hour less the reserve, and each its own share
    for tier, share_key in ((0, None), (1, "heavy"), (2, "open"), (3, "known"), (4, "new")):
        mine = [p for p in kept if p[0] == tier]
        if not mine:
            continue
        n = len(mine)
        if share_key:
            n = store.take_budget(f"{hour}#{share_key}", n, max(1, int(B * sh[share_key])), now)
        n = store.take_budget(hour, n, B if tier == 0 else B - reserve, now) if n else 0
        allow += mine[:n]
    out["write_denied"] = len(kept) - len(allow)
    touched = set()
    for p in allow:
        store.put_observation(p[5])
        out["written"] += 1
        touched.add(p[2])

    member_of, cluster_info = _cluster_rows(store, wstats.get("_clusters"), now, out)
    for e in list(touched):                       # a touched address that joined a cluster earlier (a stored pointer) makes its cluster touched too
        if e.startswith("addr:") and "#" not in e and e not in member_of:
            ptr = (store.get_state(e) or {}).get("cluster")
            if ptr:
                member_of[e] = ptr
    touched |= {member_of[e] for e in touched if e in member_of}

    # score from the stored rows: the entities just written, and every entity with an open episode (decay and close)
    if not is_sqs:
        touched |= set(open_eps)
    else:
        touched |= {e for e in open_eps if e in by_entity}
        touched |= set(by_entity)                 # every entity this batch named, written or folded: a retry after a crash finds its observations already stored and must still score them
    events, opening, active = [], {}, {}

    def score(e, ep, link=None):
        rows = _cluster_union(store, e) if e.startswith("cl:") else store.observations(e)
        res = riskepisode.evaluate_entity(e, rows, now, settings, episode=ep, link=link)
        if e in member_of and ep is None:
            res = dict(res, episode=None, events=[])          # an address that belongs to a cluster has no episode of its own: its cluster has
        if e.startswith("cl:") and res["episode"] is not None:
            info = _cluster_receipt(store, e, cluster_info, member_of)
            res["episode"]["receipt"] = dict(res["episode"].get("receipt") or {}, cluster=info)
            for rec in res["events"]:
                rec.update(cluster=info, member_count=info["members"])
        return res
    for e in sorted(touched):
        res = score(e, open_eps.get(e))
        out["entities_scored"] += 1
        if res["episode"] is not None and open_eps.get(e) is None:
            opening[e] = res
        elif res["episode"] is not None and (res["events"] or _moved(open_eps[e], res["episode"], now)):
            active[e] = res
        prev = store.get_state(e)
        st = riskepisode.state_row(e, res["results"], res["scores"], res["episode"], prev, now)
        st["cluster"] = member_of.get(e, st["cluster"])
        if prev is None or st["peaks"] != prev["peaks"] or st["episode"] != prev["episode"] or st["cluster"] != prev["cluster"]:
            store.put_state(e, st, now)
    # the join of an inbound actor to the instance it reached (design 3.4): one incident, both episodes name each other, the join escalates both. Done before anything
    # is stored or sent, so that every event of either episode carries the incident from its first
    eps = dict(open_eps)
    eps.update({e: r["episode"] for e, r in {**active, **opening}.items()})
    for inbound, inst, incident in risklink.pairs(store, eps, member_of):
        for ent, other in ((inst, inbound), (inbound, inst)):
            if eps[ent].get("incident") == incident:
                continue
            res = score(ent, open_eps.get(ent), link={"incident": incident, "linked": [eps[other]["id"]]})
            if ent in opening:
                opening[ent] = res
            else:
                active[ent] = res
            eps[ent] = res["episode"]
    for res in active.values():
        _persist(aws, cfg, store, res, now, events)
    cands, by_ent = [], {}
    for e, r in opening.items():
        rcpt = r["results"][r["fired"] or "10m"]["receipt"]["observations"]
        top = max(rcpt, key=lambda x: (x["value"], x["rule"]))["rule"] if rcpt else "?"
        cands.append({"entity": e, "score": max(r["scores"].values()), "reserved": riskepisode.is_reserved(e, r["episode"]), "rule": top})
        by_ent[e] = r
    plan = riskepisode.plan_openings(cands, [{"entity": e, "score": max((ep.get("scores") or {0: 0}).values()), "reserved": riskepisode.is_reserved(e, ep)}
                                              for e, ep in open_eps.items() if ep.get("state") != "closed"], lim)
    keep, dropped = plan["keep"], len(plan["dropped"])
    res_h = int(lim["opens_per_hour"] * riskepisode.RESERVE_SHARE)
    kr, kp = [k for k in keep if k["reserved"]], [k for k in keep if not k["reserved"]]
    gr = store.take_budget("opens-" + hour, len(kr), lim["opens_per_hour"], now) if kr else 0
    gp = store.take_budget("opens-" + hour, len(kp), lim["opens_per_hour"] - res_h, now) if kp else 0
    granted = kr[:gr] + kp[:gp]
    dropped += len(keep) - len(granted)
    th = settings["thresholds"]
    for k in granted:
        if k["victim"]:                               # the lowest plain open episode makes room for a higher one
            old = open_eps[k["victim"]]
            closed = dict(old, state="closed", severity="info", updated=now, events=old["events"] + 1)
            rec = riskepisode.evict_record(closed, now, th)
            _emit(aws, cfg, rec, now)                      # the event first, then the row: a crash between them repeats the alert, never loses it
            store.put_episode(closed, now)
            store.put_episode_event(closed["id"], f"{now}#close", {"activity": "close", "score": rec["score"]}, now)
            events.append(rec)
            vs = store.get_state(k["victim"])
            if vs:
                store.put_state(k["victim"], dict(vs, episode=None), now)
            out["episodes_evicted"] += 1
        _persist(aws, cfg, store, by_ent[k["entity"]], now, events)
        out["episodes_opened"] += 1
    for rule, ents in sorted(plan["flooded"].items()):
        out["episodes_flooded"] += len(ents)
        alerts.emit(aws, cfg, [alerts.alert(
            f"risk-flood-group|{rule}|{hour}", "medium", "A flood of one kind of low-value episode was grouped",
            f"{len(ents)} entities reached the open threshold in one run on the same rule ({clean_text(rule, 40)}) and none else; the best {riskepisode.FLOOD_KEEP} opened their own episodes and the rest are this "
            f"one event (first of them: {', '.join(clean_text(x, 50) for x in sorted(ents)[:5])}). Their observations are in the ledger. Starting values, uncalibrated.", now, "risk_flood_group",
            {"rule": clean_text(rule, 40), "count": str(len(ents))})], now)
    out["episodes_dropped"] = dropped
    if dropped or out["new_entities_dropped"] or out["write_denied"] or out["objects_stale"] or out["episodes_evicted"]:
        alerts.emit(aws, cfg, [alerts.alert(
            f"risk-flood|{hour}", "high", "The risk scorer dropped some of what it saw",
            f"In this hour the risk scorer left out {out['new_entities_dropped']} new entities, {out['write_denied']} observations (hourly write budget) and "
            f"{dropped} episodes (limits on open and on opened per hour), and skipped {out['objects_stale']} log objects older than {lim['max_queue_age_minutes']} minutes. "
            "Deception and heavy observations are kept first. The slow lane still reads every log. Starting values, uncalibrated.", now, "risk_flood",
            {"new_entities_dropped": str(out["new_entities_dropped"]), "observations_denied": str(out["write_denied"]), "episodes_dropped": str(dropped),
             "objects_stale": str(out["objects_stale"])})], now)
    out["events"] = len(events)
    if events and cfg.normalise_function:
        try:
            aws.invoke_event(cfg.normalise_function, {"reason": "risk episode"})      # the event leaves in seconds, not at the next timer
            out["normalise_called"] = 1
        except Exception:                        # noqa: BLE001 - the next timer of normalise sends it
            pass
    if not is_sqs:
        aws.put_object(cfg.work_bucket, "risk/cursor.json", json.dumps({"since": now}))
    out["seconds"] = int(time.monotonic() - t0)
    out["skipped"] = skipped
    out["batchItemFailures"] = failures
    return out


def _cluster_rows(store, cres, now, out):
    """Write the members and links of the clusters this run found (rows are skipped when they are there already) and say which cluster each member belongs to.
    Returns ({addr entity: cluster entity}, {cluster entity: {links, bridges, wide}})."""
    member_of, info = {}, {}
    for cid, c in sorted(((cres or {}).get("clusters") or {}).items()):
        have = {sk: r for sk, r in store.counters(cid, "m#", 100)}
        info[cid] = {"links": c["links"], "wide": c["wide"], "bridges": [b["evidence"] for b in cres["bridges"] if cid in (b["from"], b["to"])]}
        for ip in c["members"]:
            ent = riskadapter._addr(ip)
            if ent is None:
                continue
            member_of[ent] = cid
            if "m#" + ent not in have or have["m#" + ent].get("day") != now[:10]:          # a row is refreshed once a day, so a cluster seen for weeks keeps its members
                store.put_row(cid, "m#" + ent, {"address": ent, "day": now[:10]}, now)
                out["cluster_rows"] = out.get("cluster_rows", 0) + 1
        for l in c["links"][:20]:
            sk = "l#" + hashlib.sha256((l["key"] + "|" + "|".join(l["between"])).encode()).hexdigest()[:16]
            store.put_row(cid, sk, {"kind": l["kind"], "strength": l["strength"], "evidence": l["evidence"]}, now)
    return member_of, info


def _members(store, cid):
    return [sk[2:] for sk, _ in store.counters(cid, "m#", riskcluster.MAX_MEMBERS + 1)]


def _cluster_union(store, cid):
    """A cluster's observations: its own, and its members', each (rule, evidence) counted once with the widest first and last."""
    merged = {}
    for o in store.observations(cid) + [o for m in _members(store, cid) for o in store.observations(m)]:
        k = (o["rule"], o["evidence"])
        cur = merged.get(k)
        if cur is None:
            merged[k] = dict(o, entity=cid)
        else:
            cur["first"], cur["last"] = min(cur["first"], o["first"]), max(cur["last"], o["last"])
            cur["days"] = sorted(set(cur["days"]) | set(o["days"]))
    return [merged[k] for k in sorted(merged)]


def _cluster_receipt(store, cid, info, member_of):
    """What the finding shows of a cluster: its size, its links with their evidence, bridges seen, and which members pay their own way (15 points of their own)."""
    mem = _members(store, cid)
    mine = info.get(cid) or {"links": [], "wide": False, "bridges": []}
    pays = 0
    for m in mem[:riskcluster.MAX_MEMBERS]:
        if sum(o["points"] for o in store.observations(m)) >= 15:
            pays += 1
    links = list(mine["links"]) or [{"kind": sk[:1], "strength": r.get("strength"), "evidence": r.get("evidence")} for sk, r in store.counters(cid, "l#", 10)]
    return {"members": len(mem), "wide": bool(mine["wide"]) or len(mem) >= riskcluster.MAX_MEMBERS, "links": links[:10], "bridges": mine["bridges"][:5], "proposable": pays}


ROW_REFRESH_DAYS = 30            # an episode row lives 90 days from its last write: one that has not been written for this long is written again, hot or not


def _moved(old, new, now=None):
    """Has anything but the cached scores changed (or has the row gone 30 days unwritten, so its 90-day life would run out under a live episode)? Only then is the episode
    row written again (a write is a cost the budget bounds)."""
    if now is not None and old.get("updated") and epoch(now) - epoch(old["updated"]) >= ROW_REFRESH_DAYS * 86400:
        return True
    return any(old.get(k) != new.get(k) for k in ("state", "severity", "quiet_since", "last_update_event", "receipt", "events"))


def _emit(aws, cfg, rec, now):
    """The event object, under a name that is the same for the same event (the same episode, activity and time): writing it twice is writing it once."""
    aws.put_object(cfg.work_bucket, f"risk/events/{now[:10]}/{stable_id('risk', rec['episode'], rec['activity'], rec['time'])}.json", json.dumps(rec, sort_keys=True))


def _persist(aws, cfg, store, res, now, events):
    """Crash-safe order (0.4.0): the events go out FIRST, then the episode row and its event rows. A crash after the events and before the row makes the retry open the
    episode again (a repeated alert, with a later time), never a lost one; a crash before the events changes nothing. The event object's name is stable, so a replay of the
    same event overwrites it."""
    ep = res["episode"]
    for rec in res["events"]:
        _emit(aws, cfg, rec, now)
    store.put_episode(ep, now)
    for rec in res["events"]:
        store.put_episode_event(ep["id"], f"{rec['time']}#{rec['activity']}", {"activity": rec["activity"], "score": rec["score"]}, now)
        events.append(rec)


def _cursor(aws, cfg, now):
    try:
        return _dt(aws.get_json(cfg.work_bucket, "risk/cursor.json")["since"])
    except Exception:           # noqa: BLE001 - first run, or an unreadable cursor: the lookback applies
        return _dt(now) - timedelta(minutes=TIMER_LOOKBACK_MINUTES)
