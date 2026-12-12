"""The pipeline, one function per scheduled stage. Plain Python over the one AWS file.
Hand-off between stages is through the work bucket and the ledger, never by calling
another stage. The chain is: summarise, first_seen, propose, validate, score
(replay of new proposals, then scoring of shadow rules), apply, normalise."""
import json
from datetime import datetime, timedelta, timezone

from . import apply as apply_mod
from . import enforce
from . import events as ev
from . import first_seen as fs
from . import access, agent, alerts, egress, fastlane, graph, guardduty, heuristics, links, logread, nfw, sensor, standing, validate as val
from . import connectors as conn
from . import rulebuilder as rb
from .aws_io import Aws
from .config import Config
from .contracts import MODULE_KINDS, NACL_KINDS, NFW_KINDS, check_proposal, load_policy
from .flow import summarise_flow
from .scoring import replay, score
from .waf_summary import parse_waf_line, summarise_waf


def _dt(iso):
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def get_policy(aws: Aws, cfg: Config):
    return load_policy(aws.get_parameter(cfg.policy_param))


def _read_lines(aws, cfg, since, marker, limit=None, budget=None):
    """Log lines of the window, streamed under a budget (see logread). No object is skipped for its size any more: a
    big or padded object is read until the budget is used, and the caller says so if it was."""
    keys = [k for k, size in aws.list_keys(cfg.log_bucket, "AWSLogs/", since, limit or cfg.max_log_objects) if marker in k]
    yield from logread.read_lines(aws, cfg.log_bucket, keys, budget or logread.Budget())


def _recent_summaries(aws, cfg, kind, since_dt):
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, f"summaries/{kind}/", since_dt, 50)]
    return [(k, aws.get_json(cfg.work_bucket, k)) for k in keys]


_write_state = apply_mod.write_state


def summarise_access_logs(aws, cfg, since, budget, policy):
    """The join with ALB and CloudFront access logs (optional): the answer codes the WAF logs lack, as a bounded table that goes into the WAF summary."""
    budget.start()

    def recs():
        yield from access.records("alb", _read_lines(aws, cfg, since, access.ALB_MARKER, budget=budget))
        keys = [k for k, _ in aws.list_keys(cfg.log_bucket, access.CLOUDFRONT_PREFIX, since, cfg.max_log_objects)]
        for i, k in enumerate(keys):
            if budget.hit():
                budget.objects_skipped += len(keys) - i
                return
            yield from access.records("cloudfront", logread.read_lines(aws, cfg.log_bucket, [k], budget))
    return access.summarise_access(recs(), policy, policy["login_paths"])


def summarise_sensors(aws, cfg, since, budget, policy):
    """The optional sensor module: each object under sensors/ is read by the kind its NAME says (never by its content), under the
    same budget as the other logs. An object whose name says nothing is skipped and counted."""
    budget.start()
    keys = [k for k, _ in aws.list_keys(cfg.log_bucket, sensor.PREFIX, since, cfg.max_log_objects)]

    def recs():
        for i, k in enumerate(keys):
            if budget.hit():
                budget.objects_skipped += len(keys) - i
                return
            kind = sensor.classify(k)
            if kind is None:
                continue
            yield from sensor.records(kind, logread.read_lines(aws, cfg.log_bucket, [k], budget))
    return sensor.summarise_sensor(recs(), policy)


# ---- 1. summarise ---------------------------------------------------------------
# The four sources are read one after another inside one function with a 120 s timeout, so their time budgets share it (the lab's memory run
# measured a flood of 700,000 lines at about 112 s of CPU on a 512 MB function when each source had its own 90 s): 45 + 15 + 20 + 20 = 100 s.
SUMMARISE_SECONDS = {"waf": 45.0, "flow": 15.0, "access": 20.0, "sensor": 20.0}
def summarise(aws, cfg, now):
    policy = get_policy(aws, cfg)
    since = _dt(now) - timedelta(minutes=cfg.window_minutes)
    decoys = sorted(set(policy["decoy_paths"]["suggested"]) | set(policy["decoy_paths"]["confirmed"]))
    wb, fb = logread.Budget(max_seconds=SUMMARISE_SECONDS["waf"]), logread.Budget(max_seconds=SUMMARISE_SECONDS["flow"])
    waf = summarise_waf(_read_lines(aws, cfg, since, "/WAFLogs/", budget=wb), decoys, login_paths=policy["login_paths"])
    flow = summarise_flow(_read_lines(aws, cfg, since, "/vpcflowlogs/", budget=fb), policy, now)
    ab, access_requests = logread.Budget(max_seconds=SUMMARISE_SECONDS["access"]), 0
    if policy["access"]["enabled"]:
        waf["access"] = summarise_access_logs(aws, cfg, since, ab, policy)           # the join: one summary holds both views of the same requests
        access_requests = waf["access"]["totals"]["requests"]
    sb, sensor_rows = logread.Budget(max_seconds=SUMMARISE_SECONDS["sensor"]), 0
    if policy["sensors"]["enabled"]:
        ssum = summarise_sensors(aws, cfg, since, sb, policy)
        aws.put_object(cfg.work_bucket, f"summaries/sensor/{now}.json", json.dumps(ssum))
        flow["outbound"] = sorted(flow["outbound"] + ssum["outbound"], key=lambda r: (r["first_ts"], r["source"], r["destination"], r["port"]))
        sensor_rows = len(ssum["outbound"])
    alerts.emit(aws, cfg, [e for e in (logread.budget_event(wb, "WAF summary", now), logread.budget_event(fb, "flow summary", now),
                                       logread.budget_event(sb, "sensor summary", now), logread.budget_event(ab, "access-log summary", now)) if e], now)
    aws.put_object(cfg.work_bucket, f"summaries/waf/{now}.json", json.dumps(waf))
    aws.put_object(cfg.work_bucket, f"summaries/flow/{now}.json", json.dumps(flow))
    t = waf["totals"]
    unusable = t["invalid_lines"] + t["oversized_lines"]
    lines = t["requests"] + t["invalid_lines"]
    lq = policy["log_quality"]
    share = unusable / lines if lines else 0.0
    if lines >= lq["min_lines"] and share > lq["unusable_share_max"]:
        alerts.emit(aws, cfg, [alerts.alert(
            f"log-quality|{now[:13]}", "high", "Many log lines could not be read normally",
            f"{t['invalid_lines']} of {lines} WAF log lines in this window were unreadable and {t['oversized_lines']} were over the size limit "
            f"(kept, with their long fields cut). Padding requests to hide them is a known evasion; look at the source.", now, "log_quality",
            {"unusable": str(round(share * 100)), "invalid": str(t["invalid_lines"]), "oversized": str(t["oversized_lines"])})], now)
    return {"waf_requests": t["requests"], "flow_rows": len(flow["outbound"]), "sensor_rows": sensor_rows, "sensor_budget_hit": int(bool(sb.reason)), "access_requests": access_requests, "access_budget_hit": int(bool(ab.reason)), "waf_invalid_lines": t["invalid_lines"],
            "waf_oversized_lines": t["oversized_lines"], "waf_unusable_share_pct": round(share * 100),
            "waf_budget_hit": int(bool(wb.reason)), "flow_budget_hit": int(bool(fb.reason))}


# ---- 2. first seen ----------------------------------------------------------------
def _countries(aws, cfg):
    """The customer's own address-to-country table, if they put one at config/countries.json in the work bucket."""
    try:
        return fs.load_country_table(aws.get_json(cfg.work_bucket, "config/countries.json"))
    except Exception:           # no table (or an unreadable one): country detection is off
        return None


def first_seen(aws, cfg, now, store=None):
    policy = get_policy(aws, cfg)
    store = store or fs.DynamoStore(aws, cfg.first_seen_table)
    countries = _countries(aws, cfg) if policy["first_seen"]["new_country"] else None
    gd = guardduty.recent(aws, cfg, now)
    n = raised = 0
    for key, summary in _recent_summaries(aws, cfg, "flow", _dt(now) - timedelta(minutes=cfg.window_minutes)):
        for f in fs.process(summary["outbound"], store, policy, now, countries):
            f = guardduty.second_opinion(f, gd, policy) or f          # GuardDuty agrees: one step more severe
            uid = ev.stable_id("finding", f["key"])
            aws.put_object(cfg.work_bucket, f"findings/{now[:10]}/{uid}.json", json.dumps(f))
            n += 1
    if policy["sensors"]["enabled"]:       # sensor alerts and notices: findings only, never a rule
        for key, summary in _recent_summaries(aws, cfg, "sensor", _dt(now) - timedelta(minutes=cfg.window_minutes)):
            for f in sensor.findings(summary, policy, now):
                aws.put_object(cfg.work_bucket, f"findings/{now[:10]}/{ev.stable_id('finding', f['key'])}.json", json.dumps(f))
                n += 1
    # a finding from the last hour that GuardDuty has only now caught up with: rewritten under the same id, one step more severe
    for k, _ in aws.list_keys(cfg.work_bucket, "findings/", _dt(now) - timedelta(hours=1), 200):
        try:
            old = aws.get_json(cfg.work_bucket, k)
            new = guardduty.second_opinion(old, gd, policy) if isinstance(old, dict) and "data" in old and "severity" in old else None
        except Exception:       # noqa: BLE001 - not one of ours; leave it
            continue
        if new:
            aws.put_object(cfg.work_bucket, k, json.dumps(new))
            raised += 1
    return {"findings": n, "raised": raised}


# ---- 3. propose (level 0: heuristics; level 1: plus one small model, if the customer turned it on) ----
class LedgerUsage:
    """Token counts per day and per month, kept as plain rows in the ledger table (no stage but
    propose writes them). Reserved concurrency of one makes read-then-write safe."""

    def __init__(self, aws, cfg):
        self.aws, self.cfg = aws, cfg

    def _get(self, pk):
        r = self.aws.get_item(self.cfg.ledger_table, pk, "TOKENS")
        return int(r["tokens"]) if r else 0

    def used(self, day, month):
        return self._get("usage-day-" + day), self._get("usage-month-" + month)

    def add(self, day, month, tokens):
        for pk in ("usage-day-" + day, "usage-month-" + month):
            self.aws.put_item(self.cfg.ledger_table, {"pk": pk, "sk": "TOKENS", "tokens": self._get(pk) + int(tokens)})

    def count(self, name):
        """A small counter (graph runs this hour, escalations today)."""
        return self._get("usage-" + name)

    def bump(self, name):
        self.aws.put_item(self.cfg.ledger_table, {"pk": "usage-" + name, "sk": "TOKENS", "tokens": self._get("usage-" + name) + 1})


def model_level(policy, cfg):
    """1 (one agent) or 2 (the graph) only when the customer's policy says so AND a model id was given at install."""
    if cfg.model_id in ("", "none"):
        return 0
    return {"one_agent": 1, "graph": 2}.get(policy["model"], 0)


def escalation(policy, cfg, invoke=None):
    """(invoke, model id) for the optional stronger model, or None. Off unless the policy says so AND the install named a model
    (the propose role may call that one model and no other)."""
    if not policy["graph"]["escalation"] or cfg.escalation_model_id in ("", "none"):
        return None
    if invoke is None:
        from .model import bedrock_invoke
        invoke = lambda system, user, max_tokens: bedrock_invoke(cfg.escalation_model_id, system, user, max_tokens, region=cfg.names.region)  # noqa: E731
    return invoke, cfg.escalation_model_id


def propose(aws, cfg, now, invoke=None, usage=None, escalate_invoke=None):
    policy = get_policy(aws, cfg)
    level = model_level(policy, cfg)
    if level and invoke is None:
        from .model import bedrock_invoke
        invoke = lambda system, user, max_tokens: bedrock_invoke(cfg.model_id, system, user, max_tokens, region=cfg.names.region)  # noqa: E731
    usage = usage or LedgerUsage(aws, cfg)
    esc = escalation(policy, cfg, escalate_invoke) if level == 2 else None
    gd = guardduty.recent(aws, cfg, now)
    n = 0
    for key, summary in _recent_summaries(aws, cfg, "waf", _dt(now) - timedelta(minutes=cfg.window_minutes)):
        proposals = heuristics.propose(summary, policy, now, gd)
        alerts.emit(aws, cfg, heuristics.access_alerts(summary, policy, now), now)
        if level:
            if level == 2:
                extra, events = graph.propose(summary, policy, now, proposals, invoke, cfg.model_id, usage, esc)
            else:
                extra, events = agent.propose(summary, policy, now, proposals, invoke, cfg.model_id, usage)
            have = {p["id"] for p in proposals}
            proposals += [p for p in extra if p["id"] not in have]       # the model adds; it never removes
            alerts.emit(aws, cfg, events, now)
        n += _enqueue(aws, cfg, proposals, key, now)
    for p, fkey in egress.proposals(aws, cfg, policy, now, _dt(now) - timedelta(minutes=cfg.window_minutes)):
        n += _enqueue(aws, cfg, [p], fkey, now)          # an optional module's proposal: it waits for a person (enforce.route)
    return {"proposed": n}


def _enqueue(aws, cfg, proposals, key, now):
    n = 0
    for p in proposals:
        p = _generation(aws, cfg, p, key)
        if p is None:
            continue
        row = {"pk": p["id"], "sk": "STATE", "state": "proposed", "kind": p["kind"], "proposal": p,
               "actor": {"type": p["source"]["type"], "name": p["source"]["name"]}, "updated": now,
               "summary_key": key, "detail": p["reason"]}
        if aws.put_item(cfg.ledger_table, row, if_absent=True):
            aws.put_item(cfg.ledger_table, dict(row, sk=f"EVENT#{now}#proposed"))
            n += 1
    return n


# A proposal's id is the hash of what it proposes, plus a generation suffix. The first time the id is
# "p-<hash>"; once that row has ended (rejected, expired, discarded, refused, rolled back, failed) the same
# thing, seen in a LATER window, is proposed again as "p-<hash>-g1", "-g2" and so on. A new generation is a
# new id, so an approval (which quotes the hash of one proposal) is single-use per generation.
TERMINAL = ("rejected", "discarded", "expired", "rolled_back", "refused", "apply_failed")
MAX_GENERATIONS = 200


def _generation(aws, cfg, p, summary_key):
    """The proposal under the id of its live generation, or None if one is live or was judged on this very summary."""
    base = p["id"]
    for g in range(MAX_GENERATIONS):
        pid = base if g == 0 else f"{base}-g{g}"
        row = aws.get_item(cfg.ledger_table, pid, "STATE")
        if row is None:
            return p if g == 0 else dict(p, id=pid)
        if row.get("state") not in TERMINAL or row.get("summary_key") == summary_key:
            return None
    return None


def guardduty_stage(aws, cfg, bodies, now):
    return guardduty.ingest(aws, cfg, bodies, now)


# ---- 4. validate ------------------------------------------------------------------------
def validate(aws, cfg, now):
    policy = get_policy(aws, cfg)
    rows = aws.query_state(cfg.ledger_table, "proposed")
    # decoy hits and GuardDuty first: when a cap bites, a flood of throwaway addresses must not crowd out the real signal
    rows.sort(key=lambda r: (r["proposal"]["source"]["name"] not in val.PRIORITY_SOURCES if isinstance(r.get("proposal"), dict)
                             and isinstance(r["proposal"].get("source"), dict) else True, r.get("updated", "")))
    never, _ = aws.get_ip_set(cfg.never_block_arn)
    shadow = aws.query_state(cfg.ledger_table, "shadow", limit=policy["caps"]["watch_addresses_total"] + 500)
    existing_decoys = {r["proposal"]["fields"]["path"] for r in shadow if r.get("kind") == "decoy_path"}
    existing_watch = {r["proposal"]["fields"]["address"] for r in shadow if r.get("kind") == "watch_address"}
    existing_rates = {rb.rate_rule_name(r["proposal"]["fields"]) for r in shadow if r.get("kind") == "rate_limit"}
    wcu = (rb.RULE_WCU_ESTIMATE["watch"] + rb.RULE_WCU_ESTIMATE["decoy"] * len(existing_decoys)
           + sum(val._rate_wcu(r["proposal"]["fields"]) for r in shadow if r.get("kind") == "rate_limit" and rb.rate_rule_name(r["proposal"]["fields"]) in existing_rates))
    try:                                            # the standing rules the policy asks for also take room (honeytokens, attack-tool tokens, the site-wide rate rule): they are not in the ledger. Computed from the policy: this stage may not read the group
        want_shadow, _ = standing.standing_wanted(cfg, policy, frozenset())
        rates = sum(val._rate_wcu(r["proposal"]["fields"]) for r in shadow if r.get("kind") == "rate_limit" and rb.rate_rule_name(r["proposal"]["fields"]) in existing_rates)
        wcu = max(wcu, rb.RULE_WCU_ESTIMATE["watch"] + sum(rb.estimate_wcu(r) for r in want_shadow) + rates)
    except Exception:                               # noqa: BLE001 - the estimate from the ledger stands
        pass
    summaries, ok = {}, 0
    shared = dict(existing_decoys=existing_decoys, existing_watch=existing_watch, existing_rates=existing_rates, wcu_used=wcu, accepted=0, seen=set(), nfw_used=nfw.nfw_count_used(aws, cfg) if cfg.nfw_enabled else 0)
    for row in rows:
        p = row["proposal"]
        key = row.get("summary_key", "")
        if key not in summaries:
            summaries[key] = aws.get_json(cfg.work_bucket, key) if key else None
        if summaries[key] is None or check_proposal(p):
            _write_state(aws, cfg, row, "rejected", now, "validate", "no summary or schema failure")
            continue
        ctx = val.Context(policy=policy, summary=summaries[key], never_block=list(never["Addresses"]), wcu_capacity=cfg.shadow_capacity,
                          nacl_id=cfg.nacl_id, nfw_enabled=cfg.nfw_enabled, nfw_capacity=cfg.nfw_capacity, **shared)
        verdict = val.validate_batch([p], ctx)[0]       # one ctx state for the whole run: the caps count the batch, not the proposal
        shared["wcu_used"], shared["accepted"], shared["nfw_used"] = ctx.wcu_used, ctx.accepted, ctx.nfw_used
        if verdict["ok"]:
            _write_state(aws, cfg, row, "validated", now, "validate", "passed validation")
            ok += 1
        else:
            _write_state(aws, cfg, row, "rejected", now, "validate", "; ".join(verdict["reasons"]))
    return {"validated": ok, "rejected": len(rows) - ok}


# ---- 5. score: replay new proposals, then score shadow rules ----------------------------------
MAX_RECORDS = 150000          # parsed records kept in memory: a record whose fields are all padded to their limits is about 3.5 KB
SCORE_BYTES = 120 * 1024 * 1024   # so the byte budget is the tight one (the lab: 410 MB peak on padded lines with the default 300 MB, 20% headroom under 512 MB)


def _records(aws, cfg, now):
    since = _dt(now) - timedelta(hours=cfg.lookback_hours)
    b = logread.Budget(max_bytes=SCORE_BYTES, max_lines=MAX_RECORDS)       # parsed records are kept in memory, so these are the tight budgets
    recs = [parse_waf_line(x) for x in _read_lines(aws, cfg, since, "/WAFLogs/", cfg.max_log_objects, b)]
    ev_ = logread.budget_event(b, "scoring stage", now)
    if ev_:
        alerts.emit(aws, cfg, [ev_], now)
    return recs


def score_stage(aws, cfg, now):
    policy = get_policy(aws, cfg)
    validated = aws.query_state(cfg.ledger_table, "validated")
    shadow = aws.query_state(cfg.ledger_table, "shadow")
    fast_on = policy["fast_lane"]["mode"] != "off"
    fast_rows = fastlane.fast_unreviewed(aws, cfg) if fast_on else []       # the slow lane looks at every fast-lane block (design section 19)
    est_due = fast_on and fastlane.fast_established_stale(aws, cfg, now)    # the list the fast lane reads, because it has no log access
    if not (validated or shadow or fast_rows or est_due):
        return {"cleared": 0, "scored": 0}
    recs = _records(aws, cfg, now)
    reviewed = fastlane.fast_review(aws, cfg, policy, fast_rows, recs, now) if fast_rows else (0, 0)
    if est_due:
        fastlane.fast_refresh_established(aws, cfg, recs, policy, now)
    cleared = scored = 0
    for row in validated:
        p = row["proposal"]
        if p["kind"] in NACL_KINDS:           # a network ACL has no Count mode, so there is no shadow: it goes straight to a person
            _write_state(aws, cfg, row, "waiting", now, "score", "waits for a person: a network ACL deny has no Count mode, and is never automatic")
            continue
        if p["kind"] in NFW_KINDS:            # replay needs WAF logs; the shadow is the alert group, scored from the firewall's alert logs
            _write_state(aws, cfg, row, "cleared", now, "score", "no replay for a network rule; it goes to the alert group")
            cleared += 1
            continue
        why = val.precheck_decoy(p["fields"]["path"], recs, policy) if p["kind"] == "decoy_path" else None
        r = replay(p, recs, policy)
        if why or r["verdict"] == "fail":
            _write_state(aws, cfg, row, "rejected", now, "score",
                         "replay: " + "; ".join(([why] if why else []) + r["failures"]), score=r)
        else:
            _write_state(aws, cfg, row, "cleared", now, "score", "replay passed", score=r)
            cleared += 1
    for row in shadow:
        if row["proposal"]["kind"] in MODULE_KINDS:
            continue
        r = score(row["proposal"], recs, _dt(row["updated"]), _dt(now), policy)
        if r["verdict"] != "wait":
            _write_state(aws, cfg, row, "scored", now, "score",
                         f"shadow score: {r['verdict']} ({r['matches']} matches); a pass waits for promotion by policy",
                         score=r)
            scored += 1
    return {"cleared": cleared, "scored": scored, "fast_kept": reviewed[0], "fast_released_marked": reviewed[1]}


# ---- 6. apply -------------------------------------------------------------------------------
def apply_stage(aws, cfg, now):
    """Expiry and discard first (taking a block or a failed Count rule away is always safe), then the shadow writes, then promotion,
    which does nothing at all unless the policy says enforce and the kill switch has not been pulled."""
    policy = get_policy(aws, cfg)
    expired = enforce.expire(aws, cfg, policy, now)["expired"]
    discarded = enforce.discard(aws, cfg, now)["discarded"]
    enforce.lapse_approvals(aws, cfg, policy, now)
    released = fastlane.fast_release(aws, cfg, now)["released"]            # a fast-lane block the review marked `release` leaves the block set
    stand = standing.standing_stage(aws, cfg, policy, now)                  # WAF's own inline reactions, kept in place from the policy
    rows = aws.query_state(cfg.ledger_table, "cleared")
    props = [r["proposal"] for r in rows if not check_proposal(r["proposal"]) and r["proposal"]["id"] == r["pk"] and r["proposal"]["kind"] not in MODULE_KINDS]
    results = apply_mod.apply_validated(aws, cfg, props, now) if props else []
    promo = enforce.promote(aws, cfg, policy, now)
    net = nfw.nfw_stage(aws, cfg, now) if cfg.nfw_enabled else {}
    return {"applied": sum(1 for r in results if r["state"] == "shadow"), "results": len(results),
            "expired": expired, "discarded": discarded, "promoted": promo["promoted"], "waiting": promo.get("waiting", 0), "nfw": net,
            "fast_released": released, **stand}


# ---- 7. normalise: ledger and findings to OCSF events, archive, fan-out -----------------------------
SCAN_STATES = ("proposed", "validated", "cleared", "rejected", "shadow", "scored", "drift_stopped", "apply_failed",
               "waiting", "approved", "refused", "discarded", "promoted", "expired", "rolled_back")
EMIT_ENTITY = ("rejected", "shadow", "scored", "drift_stopped", "apply_failed", "waiting", "approved", "refused",
               "discarded", "promoted", "expired", "rolled_back")


FINDINGS_SECONDS = 60.0       # the normalise function's own time budget for reading finding files (its timeout is 120 s)


RISK_EVENTS_PER_RUN = 500


def normalise(aws, cfg, now):
    cur = "cursor/normalise.json"
    try:
        since = aws.get_json(cfg.work_bucket, cur)["since"]
    except Exception:           # first run (the object does not exist yet)
        since = "1970-01-01T00:00:00Z"
    acct, region = cfg.names.account, cfg.names.region
    events = []
    for state in SCAN_STATES:
        for row in aws.query_state(cfg.ledger_table, state, since=since, limit=200):
            p = row.get("proposal")
            if p and p.get("created", "") >= since:      # the agent found something: once, when it was proposed
                events.append(ev.finding_from_proposal(p, p["created"], acct, region))
            if state in EMIT_ENTITY:
                events.append(ev.entity_from_ledger_row(row, acct, region))
    # every finding object of the window, never a silent cut: read oldest first under a time budget; what is left is said in an event, and the
    # cursor stops at the last object read so the next run carries on from there (a repeat is the same stable id, so it is one event)
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, "findings/", _dt(since), 10 ** 9)]
    budget = logread.Budget(max_seconds=FINDINGS_SECONDS).start()
    done = bad = 0
    for k in keys:
        if budget.hit():
            break
        done += 1
        try:
            events.append(ev.finding_generic(aws.get_json(cfg.work_bucket, k), acct, region))
        except Exception:       # noqa: BLE001 - an object that is not one of ours, or damaged, is counted and skipped
            bad += 1
    left = len(keys) - done
    # risk episode events (the optional risk function writes them under risk/events/): each is rebuilt field by field and cleaned, never passed on as stored
    rkeys = [k for k, _ in aws.list_keys(cfg.work_bucket, "risk/events/", _dt(since), 10 ** 9)]
    rdone = 0
    for k in rkeys[:RISK_EVENTS_PER_RUN]:
        rdone += 1
        try:
            events.append(ev.finding_risk(aws.get_json(cfg.work_bucket, k), acct, region))
        except Exception:       # noqa: BLE001 - a risk object that is damaged or not ours is counted and skipped
            bad += 1
    rleft = len(rkeys) - rdone
    left += rleft
    if left or bad:
        events.append(ev.finding_generic(alerts.alert(
            f"normalise-unread|{now[:13]}", "high", "Findings were left unread" if left else "Some finding files could not be read",
            f"The normalise run read {done + rdone - bad} of {len(keys) + len(rkeys)} finding files in its window; {left} were left for the next run (it carries on from the last one read) "
            f"and {bad} could not be read as findings. Nothing was dropped silently.", now, "findings_unread",
            {"read": str(done - bad), "left": str(left), "unreadable": str(bad)}), acct, region))
    next_since = now
    if left - rleft:
        next_since = aws.object_time(cfg.work_bucket, keys[done - 1]) if done else since
    if rleft:
        next_since = min(next_since, aws.object_time(cfg.work_bucket, rkeys[rdone - 1]))
    seen, uniq = set(), []
    for e in events:
        if e["metadata"]["uid"] not in seen:
            seen.add(e["metadata"]["uid"])
            uniq.append(e)
    for key, text in ev.archive_batch(uniq, now.replace(":", "")).items():
        aws.put_object(cfg.archive_bucket, key, text)
    people = tell_people(aws, cfg, uniq, now)
    aws.put_object(cfg.work_bucket, cur, json.dumps({"since": next_since}))
    return {"events": len(uniq), "alerts": people, "findings_left": left}


def tell_people(aws, cfg, events, now):
    """Publish every event to the fan-out topic (the SIEM connectors take all of them; Slack and Teams
    take only those marked `alert`), and a plain-text message to the email topic. Only events past the
    severity floor, plus every approval request and kill-switch event, are marked. A daily cap (a
    customer setting) bounds the rest: past it one 'alert cap reached' event is sent and the others
    are left to the SIEM. Priority events are never capped."""
    policy = get_policy(aws, cfg)
    cap, day = policy["alerts"]["max_per_day"], now[:10]
    ckey = f"cursor/alerts-{day}.json"
    try:
        sent = int(aws.get_json(cfg.work_bucket, ckey)["count"])
    except Exception:           # nothing sent today yet
        sent = 0
    n = 0
    for e in events:
        mark = conn.passes_floor(e, policy)
        if mark and not conn.is_priority(e):
            if sent >= cap:
                mark = False
                if sent == cap:
                    sent += 1
                    capev = ev.finding_generic(alerts.alert(f"alert-cap|{day}", "high", "Alert cap reached for today",
                                                            f"{cap} alerts reached people today; the rest went to the SIEM only.", now, "alert_cap"),
                                               cfg.names.account, cfg.names.region)
                    _send(aws, cfg, capev, True)
            else:
                sent += 1
        _send(aws, cfg, e, mark, links.link_for(aws, cfg, e) if mark else None, policy["approval_link"]["expiry_minutes"])
        n += mark
    aws.put_object(cfg.work_bucket, ckey, json.dumps({"count": sent}))
    return n


def _send(aws, cfg, event, mark, link=None, link_minutes=15):
    if cfg.topic_arn:
        attrs = {"alert": {"DataType": "String", "StringValue": "yes"}} if mark else {"alert": {"DataType": "String", "StringValue": "no"}}
        aws.publish(cfg.topic_arn, ev.to_json(event), attributes=attrs)
    if mark and cfg.alert_topic_arn:
        aws.publish(cfg.alert_topic_arn, conn.alert_text(event, cfg.names.prefix, link, link_minutes), subject=conn.subject(event))
