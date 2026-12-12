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
from . import agent, heuristics, validate as val
from . import rulebuilder as rb
from .aws_io import Aws
from .config import Config
from .contracts import check_proposal, load_policy
from .flow import summarise_flow
from .scoring import replay, score
from .waf_summary import parse_waf_line, summarise_waf

MAX_OBJECT_BYTES = 50 * 1024 * 1024


def _dt(iso):
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def get_policy(aws: Aws, cfg: Config):
    return load_policy(aws.get_parameter(cfg.policy_param))


def _read_lines(aws, cfg, since, marker, limit=None):
    keys = [k for k, size in aws.list_keys(cfg.log_bucket, "AWSLogs/", since, limit or cfg.max_log_objects)
            if marker in k and size <= MAX_OBJECT_BYTES]
    for k in keys:
        yield from aws.get_text(cfg.log_bucket, k).splitlines()


def _recent_summaries(aws, cfg, kind, since_dt):
    keys = [k for k, _ in aws.list_keys(cfg.work_bucket, f"summaries/{kind}/", since_dt, 50)]
    return [(k, aws.get_json(cfg.work_bucket, k)) for k in keys]


_write_state = apply_mod.write_state


# ---- 1. summarise ---------------------------------------------------------------
def summarise(aws, cfg, now):
    policy = get_policy(aws, cfg)
    since = _dt(now) - timedelta(minutes=cfg.window_minutes)
    decoys = sorted(set(policy["decoy_paths"]["suggested"]) | set(policy["decoy_paths"]["confirmed"]))
    waf = summarise_waf(_read_lines(aws, cfg, since, "/WAFLogs/"), decoys)
    flow = summarise_flow(_read_lines(aws, cfg, since, "/vpcflowlogs/"), policy, now)
    aws.put_object(cfg.work_bucket, f"summaries/waf/{now}.json", json.dumps(waf))
    aws.put_object(cfg.work_bucket, f"summaries/flow/{now}.json", json.dumps(flow))
    return {"waf_requests": waf["totals"]["requests"], "flow_rows": len(flow["outbound"])}


# ---- 2. first seen ----------------------------------------------------------------
def first_seen(aws, cfg, now, store=None):
    policy = get_policy(aws, cfg)
    store = store or fs.DynamoStore(aws, cfg.first_seen_table)
    n = 0
    for key, summary in _recent_summaries(aws, cfg, "flow", _dt(now) - timedelta(minutes=cfg.window_minutes)):
        for f in fs.process(summary["outbound"], store, policy, now):
            uid = ev.stable_id("finding", f["key"])
            aws.put_object(cfg.work_bucket, f"findings/{now[:10]}/{uid}.json", json.dumps(f))
            n += 1
    return {"findings": n}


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


def model_level(policy, cfg):
    """1 only when the customer's policy says one_agent AND a model id was given at install."""
    return 1 if policy["model"] == "one_agent" and cfg.model_id not in ("", "none") else 0


def write_findings(aws, cfg, events, now):
    for f in events:
        uid = ev.stable_id("finding", f["key"])
        aws.put_object(cfg.work_bucket, f"findings/{now[:10]}/{uid}.json", json.dumps(f))


def propose(aws, cfg, now, invoke=None, usage=None):
    policy = get_policy(aws, cfg)
    level = model_level(policy, cfg)
    if level and invoke is None:
        from .model import bedrock_invoke
        invoke = lambda system, user, max_tokens: bedrock_invoke(cfg.model_id, system, user, max_tokens, region=cfg.names.region)  # noqa: E731
    usage = usage or LedgerUsage(aws, cfg)
    n = 0
    for key, summary in _recent_summaries(aws, cfg, "waf", _dt(now) - timedelta(minutes=cfg.window_minutes)):
        proposals = heuristics.propose(summary, policy, now)
        if level:
            extra, events = agent.propose(summary, policy, now, proposals, invoke, cfg.model_id, usage)
            have = {p["id"] for p in proposals}
            proposals += [p for p in extra if p["id"] not in have]       # the model adds; it never removes
            write_findings(aws, cfg, events, now)
        for p in proposals:
            row = {"pk": p["id"], "sk": "STATE", "state": "proposed", "kind": p["kind"], "proposal": p,
                   "actor": {"type": p["source"]["type"], "name": p["source"]["name"]}, "updated": now,
                   "summary_key": key, "detail": p["reason"]}
            if aws.put_item(cfg.ledger_table, row, if_absent=True):
                aws.put_item(cfg.ledger_table, dict(row, sk=f"EVENT#{now}#proposed"))
                n += 1
    return {"proposed": n}


# ---- 4. validate ------------------------------------------------------------------------
def validate(aws, cfg, now):
    policy = get_policy(aws, cfg)
    rows = aws.query_state(cfg.ledger_table, "proposed")
    never, _ = aws.get_ip_set(cfg.never_block_arn)
    shadow = aws.query_state(cfg.ledger_table, "shadow", limit=500)
    existing_decoys = {r["proposal"]["fields"]["path"] for r in shadow if r.get("kind") == "decoy_path"}
    existing_watch = {r["proposal"]["fields"]["address"] for r in shadow if r.get("kind") == "watch_address"}
    existing_rates = {rb.rate_rule_name(r["proposal"]["fields"]) for r in shadow if r.get("kind") == "rate_limit"}
    wcu = (rb.RULE_WCU_ESTIMATE["watch"] + rb.RULE_WCU_ESTIMATE["decoy"] * len(existing_decoys)
           + rb.RULE_WCU_ESTIMATE["rate"] * len(existing_rates))
    summaries, ok = {}, 0
    for row in rows:
        p = row["proposal"]
        key = row.get("summary_key", "")
        if key not in summaries:
            summaries[key] = aws.get_json(cfg.work_bucket, key) if key else None
        if summaries[key] is None or check_proposal(p):
            _write_state(aws, cfg, row, "rejected", now, "validate", "no summary or schema failure")
            continue
        ctx = val.Context(policy=policy, summary=summaries[key], never_block=list(never["Addresses"]),
                          existing_decoys=set(existing_decoys), existing_watch=set(existing_watch),
                          existing_rates=set(existing_rates), wcu_used=wcu, wcu_capacity=cfg.shadow_capacity)
        verdict = val.validate_batch([p], ctx)[0]
        if verdict["ok"]:
            _write_state(aws, cfg, row, "validated", now, "validate", "passed validation")
            ok += 1
        else:
            _write_state(aws, cfg, row, "rejected", now, "validate", "; ".join(verdict["reasons"]))
    return {"validated": ok, "rejected": len(rows) - ok}


# ---- 5. score: replay new proposals, then score shadow rules ----------------------------------
def _records(aws, cfg, now):
    since = _dt(now) - timedelta(hours=cfg.lookback_hours)
    return [parse_waf_line(x) for x in _read_lines(aws, cfg, since, "/WAFLogs/", cfg.max_log_objects)]


def score_stage(aws, cfg, now):
    policy = get_policy(aws, cfg)
    validated = aws.query_state(cfg.ledger_table, "validated")
    shadow = aws.query_state(cfg.ledger_table, "shadow")
    if not (validated or shadow):
        return {"cleared": 0, "scored": 0}
    recs = _records(aws, cfg, now)
    cleared = scored = 0
    for row in validated:
        p = row["proposal"]
        why = val.precheck_decoy(p["fields"]["path"], recs, policy) if p["kind"] == "decoy_path" else None
        r = replay(p, recs, policy)
        if why or r["verdict"] == "fail":
            _write_state(aws, cfg, row, "rejected", now, "score",
                         "replay: " + "; ".join(([why] if why else []) + r["failures"]), score=r)
        else:
            _write_state(aws, cfg, row, "cleared", now, "score", "replay passed", score=r)
            cleared += 1
    for row in shadow:
        r = score(row["proposal"], recs, _dt(row["updated"]), _dt(now), policy)
        if r["verdict"] != "wait":
            _write_state(aws, cfg, row, "scored", now, "score",
                         f"shadow score: {r['verdict']} ({r['matches']} matches); nothing is promoted in this slice",
                         score=r)
            scored += 1
    return {"cleared": cleared, "scored": scored}


# ---- 6. apply -------------------------------------------------------------------------------
def apply_stage(aws, cfg, now):
    """Expiry first (taking a block away is always safe), then the shadow writes, then promotion,
    which does nothing at all unless the policy says enforce and the kill switch has not been pulled."""
    policy = get_policy(aws, cfg)
    expired = enforce.expire(aws, cfg, policy, now)["expired"]
    rows = aws.query_state(cfg.ledger_table, "cleared")
    props = [r["proposal"] for r in rows if not check_proposal(r["proposal"]) and r["proposal"]["id"] == r["pk"]]
    results = apply_mod.apply_validated(aws, cfg, props, now) if props else []
    promo = enforce.promote(aws, cfg, policy, now)
    return {"applied": sum(1 for r in results if r["state"] == "shadow"), "results": len(results),
            "expired": expired, "promoted": promo["promoted"], "waiting": promo.get("waiting", 0)}


# ---- 7. normalise: ledger and findings to OCSF events, archive, fan-out -----------------------------
SCAN_STATES = ("proposed", "validated", "cleared", "rejected", "shadow", "scored", "drift_stopped", "apply_failed",
               "waiting", "promoted", "expired", "rolled_back")
EMIT_ENTITY = ("rejected", "shadow", "scored", "drift_stopped", "apply_failed", "waiting", "promoted", "expired", "rolled_back")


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
    for k, _ in aws.list_keys(cfg.work_bucket, "findings/", _dt(since), 200):
        events.append(ev.finding_generic(aws.get_json(cfg.work_bucket, k), acct, region))
    seen, uniq = set(), []
    for e in events:
        if e["metadata"]["uid"] not in seen:
            seen.add(e["metadata"]["uid"])
            uniq.append(e)
    for key, text in ev.archive_batch(uniq, now.replace(":", "")).items():
        aws.put_object(cfg.archive_bucket, key, text)
    if cfg.topic_arn:
        for e in uniq:
            aws.publish(cfg.topic_arn, ev.to_json(e))
    aws.put_object(cfg.work_bucket, cur, json.dumps({"since": now}))
    return {"events": len(uniq)}
