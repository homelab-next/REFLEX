"""Lambda entry points. Thin: build the AWS wrapper and the config from the environment,
run one stage, return counts only (never bodies or secrets)."""
import json
import logging

from . import config, stages, webhook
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
apply_handler = _run(stages.apply_stage)
normalise_handler = _run(stages.normalise)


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
