"""Lambda entry points. Thin: build the AWS wrapper and the config from the environment,
run one stage, return counts only (never bodies or secrets)."""
import json
import logging

from . import approval, breaker, checks, config, connectors, enforce, fastlane, heartbeat, kill, links, nacl, nfw, report, risk, siem, stages, webhook
from .untrusted import clean_text
from .aws_io import Aws, now_iso

log = logging.getLogger()
log.setLevel(logging.INFO)


def _run(stage):
    def handler(event=None, context=None):
        cfg = config.from_env()
        out = stage(Aws(), cfg, now_iso())
        log.info(json.dumps({"stage": stage.__name__, **{k: v for k, v in out.items() if isinstance(v, int)}}))
        return out
    handler.__name__ = stage.__name__ + "_handler"
    return handler


summarise_handler = _run(stages.summarise)
first_seen_handler = _run(stages.first_seen)
propose_handler = _run(stages.propose)
validate_handler = _run(stages.validate)
score_handler = _run(stages.score_stage)
_apply_timer = _run(stages.apply_stage)


def apply_handler(event=None, context=None):
    """The timer runs the stage. A person restores a snapshot with {"action": "rollback", "snapshot_key": "..."}
    (one call to one function). Nothing else in the event is read."""
    if isinstance(event, dict) and event.get("action") == "rollback":
        cfg = config.from_env()
        key = str(event.get("snapshot_key", ""))
        if key.startswith((f"snapshots/{cfg.names.nfw_alert_group}/", f"snapshots/{cfg.names.nfw_drop_group}/")):
            out = nfw.nfw_rollback(Aws(), cfg, key, now_iso())            # the optional Network Firewall groups: removes only
            log.info(json.dumps({"stage": "nfw_rollback", **out}))
            return out
        out = enforce.rollback(Aws(), cfg, key, now_iso())
        log.info(json.dumps({"stage": "rollback", "rows": out["rows"]}))
        return out
    return _apply_timer(event, context)


_nacl_timer = _run(nacl.nacl_stage)


def nacl_handler(event=None, context=None):
    """The optional NACL module (its own function and role). The timer runs the stage; a person undoes one step with
    {"action": "rollback", "snapshot_key": "..."} (it removes REFLEX's own entries of that run and recreates nothing)."""
    if isinstance(event, dict) and event.get("action") == "rollback":
        out = nacl.nacl_rollback(Aws(), config.from_env(), str(event.get("snapshot_key", "")), now_iso())
        log.info(json.dumps({"stage": "nacl_rollback", **out}))
        return out
    return _nacl_timer(event, context)


normalise_handler = _run(stages.normalise)
check_handler = _run(checks.check_stage)
breaker_handler = _run(breaker.check)


def kill_handler(event=None, context=None):
    """The kill switch. Invoked by a person, by the circuit breaker, or by the blocked-requests alarm (through
    SNS); reads only the environment. Nothing in an alarm message is read: its arrival is the whole signal."""
    if isinstance(event, dict) and event.get("Records") and event["Records"][0].get("EventSource") == "aws:sns":
        reason = "the blocked-requests alarm fired"
    else:
        reason = clean_text(event.get("reason"), 120) if isinstance(event, dict) and event.get("reason") else "a person pulled the kill switch"
    out = kill.kill(Aws(), config.from_env(), now_iso(), reason)
    log.info(json.dumps({"stage": "kill", **{k: v for k, v in out.items() if isinstance(v, int)}}))
    return out


def unwrap(body):
    """An SQS body is either the event itself or an SNS envelope around it."""
    d = json.loads(body)
    if isinstance(d, dict) and d.get("Type") == "Notification" and isinstance(d.get("Message"), str):
        return d["Message"]
    return body


def deliver(event, aws=None, sender=webhook.default_sender):
    """SQS-triggered. Returns partial-batch failures so only failed messages are retried."""
    cfg = config.from_env()
    aws = aws or Aws()
    secret = aws.get_secret(cfg.webhook_secret_arn)
    failures = []
    for rec in event.get("Records", []):
        try:
            webhook.deliver(unwrap(rec["body"]), secret, sender)
        except webhook.ConfigError:
            raise                               # retrying cannot help; the dead-letter queue and alarm will show it
        except Exception as e:                  # noqa: BLE001 - any failure means "retry this message"
            log.warning(json.dumps({"deliver": "failed", "error": type(e).__name__}))
            failures.append({"itemIdentifier": rec["messageId"]})
    return {"batchItemFailures": failures}


def deliver_handler(event, context=None):
    return deliver(event)


def approve_handler(event=None, context=None):
    """Approval mode A: invoked by a person with the approver role (console or command line). No inbound door."""
    cfg = config.from_env()
    out = approval.decide(Aws(), cfg, event, now_iso())
    log.info(json.dumps({"stage": "approve", "ok": int(bool(out.get("ok")))}))
    return out


def _chat(kind, secret_arn_of):
    def deliver_chat(event, aws=None, sender=webhook.default_sender):
        cfg = config.from_env()
        aws = aws or Aws()
        secret = aws.get_secret(secret_arn_of(cfg))
        failures = []
        for rec in event.get("Records", []):
            try:
                connectors.deliver_chat(kind, unwrap(rec["body"]), secret, cfg.names.prefix, sender)
            except webhook.ConfigError:
                raise
            except Exception as e:                  # noqa: BLE001
                log.warning(json.dumps({"deliver": kind + " failed", "error": type(e).__name__}))
                failures.append({"itemIdentifier": rec["messageId"]})
        return {"batchItemFailures": failures}
    deliver_chat.__name__ = "deliver_" + kind
    return deliver_chat


deliver_slack = _chat("slack", lambda c: c.slack_secret_arn)
deliver_teams = _chat("teams", lambda c: c.teams_secret_arn)


def deliver_splunk(event, aws=None, sender=webhook.default_sender):
    """SQS-triggered. Splunk HEC, one event per request; only the failed messages are retried."""
    cfg = config.from_env()
    aws = aws or Aws()
    secret = aws.get_secret(cfg.splunk_secret_arn)
    failures = []
    for rec in event.get("Records", []):
        try:
            siem.deliver_hec(unwrap(rec["body"]), secret, sender)
        except webhook.ConfigError:
            raise
        except Exception as e:                  # noqa: BLE001
            log.warning(json.dumps({"deliver": "splunk failed", "error": type(e).__name__}))
            failures.append({"itemIdentifier": rec["messageId"]})
    return {"batchItemFailures": failures}


def deliver_elastic(event, aws=None, sender=webhook.body_sender):
    """SQS-triggered. Elastic or OpenSearch: one bulk call for the whole batch; the items the answer says failed are retried, the rest are done."""
    cfg = config.from_env()
    aws = aws or Aws()
    secret = aws.get_secret(cfg.elastic_secret_arn)
    recs = event.get("Records", [])
    if not recs:
        return {"batchItemFailures": []}
    try:
        bad = siem.deliver_bulk([unwrap(r["body"]) for r in recs], secret, sender)
    except webhook.ConfigError:
        raise
    except Exception as e:                      # noqa: BLE001 - the call itself failed: every message is retried
        log.warning(json.dumps({"deliver": "elastic failed", "error": type(e).__name__}))
        bad = list(range(len(recs)))
    return {"batchItemFailures": [{"itemIdentifier": recs[i]["messageId"]} for i in bad]}


def splunk_handler(event, context=None):
    return deliver_splunk(event)


def elastic_handler(event, context=None):
    return deliver_elastic(event)


def slack_handler(event, context=None):
    return deliver_slack(event)


def teams_handler(event, context=None):
    return deliver_teams(event)


def guardduty_handler(event, context=None):
    """SQS-triggered: GuardDuty findings that EventBridge put in the queue. A body that does not parse is dropped and
    counted, never retried (a poison message cannot loop); the queue's own redrive covers a failure to write."""
    cfg = config.from_env()
    bodies = [rec["body"] for rec in (event or {}).get("Records", [])]
    out = stages.guardduty_stage(Aws(), cfg, bodies, now_iso())
    log.info(json.dumps({"stage": "guardduty", **out}))
    return out


def fast_handler(event=None, context=None):
    """The fast lane (design section 19): a reflex. Run by a CloudWatch Logs subscription (records that carry a trigger label) or by the
    GuardDuty EventBridge rule. Off unless the policy says `fast_lane.mode` observe or enforce. Returns and logs counts only."""
    out = fastlane.fast_handle(Aws(), config.from_env(), event)
    log.info(json.dumps({"stage": "fast", **{k: v for k, v in out.items() if isinstance(v, int)}}))
    return out


def risk_handler(event=None, context=None):
    """The optional risk scorer (0.4.0). Run by the queue that the log bucket's object-created notifications fill (a batch of S3 events), and by a 5-minute timer
    (the safety net). Off unless the template parameter Risk and the policy's risk.mode say so. Observe only: it proposes and blocks nothing. Counts only are logged."""
    out = risk.risk_run(Aws(), config.from_env(), event, now_iso())
    log.info(json.dumps({"stage": "risk", **{k: v for k, v in out.items() if isinstance(v, int)}}))
    if isinstance(event, dict) and event.get("Records"):
        return {"batchItemFailures": out["batchItemFailures"]}          # SQS: only the messages to retry
    return {k: v for k, v in out.items() if isinstance(v, int)}


report_handler = _run(report.weekly)


def heartbeat_handler(event=None, context=None):
    """Two schedules, one function: {"task": "heartbeat"} daily, anything else is the log watchdog."""
    out = heartbeat.run(Aws(), config.from_env(), now_iso(), event)
    log.info(json.dumps({"stage": "heartbeat", **out}))
    return out


def link_handler(event=None, context=None):
    """Approval mode B (optional, behind API Gateway): the signed link. GET shows, POST decides, once. Every refusal is the same page."""
    out = links.handle(Aws(), config.from_env(), event, now_iso())
    log.info(json.dumps({"stage": "link", "status": out["statusCode"]}))
    return out


def link_mint_handler(event=None, context=None):
    """Invoked only by the normalise function: makes one link for one waiting proposal id. Reads everything else from the ledger."""
    out = links.mint(Aws(), config.from_env(), event, now_iso())
    log.info(json.dumps({"stage": "link_mint", "ok": int(bool(out.get("ok")))}))
    return out
