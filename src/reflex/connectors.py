"""Alerts to people: the severity floor, the plain-text message (email through SNS) and the Slack and
Teams payloads (HTTPS, the incoming-webhook URL kept in Secrets Manager: the URL is itself a password).
Every field of an event is re-cleaned here; a message is built from fixed words and cleaned fields only.
Senders are injected, so tests never touch a network."""
import json

from . import approval
from .untrusted import clean_reason, clean_text
from .webhook import ConfigError, DeliveryError, check_url, default_sender

PRIORITY_TYPES = ("kill", "breaker")          # always reach a person, whatever the floor and the daily cap


def reflex(event):
    return (event.get("unmapped") or {}).get("reflex") or {}


def event_types(event):
    return (event.get("finding_info") or {}).get("types") or []


def is_approval_request(event):
    r = reflex(event)
    return event.get("class_uid") == 3004 and r.get("state") == "waiting"


def is_priority(event):
    """Every approval request and every kill-switch event (the circuit breaker is one)."""
    return is_approval_request(event) or any(t in PRIORITY_TYPES for t in event_types(event))


def passes_floor(event, policy):
    """People get High and above by default (the customer's number), plus the priority events and the
    heartbeat and weekly report, which exist to be seen. SIEM connectors receive everything."""
    if is_priority(event) or any(t in ("heartbeat", "weekly_report") for t in event_types(event)):
        return True
    return int(event.get("severity_id", 0)) >= policy["alerts"]["severity_floor"]


def subject(event):
    s = clean_text(f"REFLEX {event.get('severity', '')}: {(event.get('finding_info') or {}).get('title') or event.get('message', '')}", 90)
    return "".join(c for c in s if 32 <= ord(c) < 127).strip() or "REFLEX alert"


def alert_text(event, prefix="example-fw", link=None, link_minutes=15):
    """The plain-text body. For an approval request it includes the exact commands, and the signed link if approval mode B made one."""
    r = reflex(event)
    cloud = event.get("cloud") or {}
    lines = [f"REFLEX {clean_text(event.get('severity'), 12)}: {clean_reason((event.get('finding_info') or {}).get('title') or event.get('message'), 120)}",
             f"Account {clean_text((cloud.get('account') or {}).get('uid'), 12)}, region {clean_text(cloud.get('region'), 20)}",
             clean_reason(event.get("message"), 240)]
    if r.get("rule_text"):
        lines.append("Rule (as fixed code renders it): " + clean_reason(r["rule_text"], 300))
    if r.get("reason"):
        lines.append(f"Reason ({clean_reason(r.get('reason_by'), 100)}): " + clean_reason(r["reason"], 240))
    sc = r.get("score")
    if isinstance(sc, dict):
        lines.append(f"Score: {clean_text(sc.get('verdict'), 20)}, {clean_text(sc.get('matches'), 10)} matches")
    if is_approval_request(event):
        pid, h = clean_text(r.get("proposal_id"), 80), clean_text(r.get("content_hash"), 64)
        region = clean_text((cloud.get("region")), 25)
        a, b = (approval.command(prefix, region, pid, h, d) for d in ("approve", "refuse"))
        if a and b:
            lines += ["", "This rule waits for a person. To approve exactly this rule:", a, "To refuse it:", b,
                      f"Waiting proposals are listed with: aws lambda invoke --function-name {prefix}-approve --region {region} "
                      "--cli-binary-format raw-in-base64-out --payload '{\"action\":\"list\"}' response.json"]
        else:
            lines.append("This rule waits for a person; the ids were not in the expected form, so no command is given. List the waiting proposals with the approve function.")
        if link:
            lines += ["", f"Or, in a browser (approval mode B; the link works once and expires in about {int(link_minutes)} minutes; ANYONE who has this message can use it, so do not forward it). "
                      "Opening it only shows the rule and two buttons; nothing is decided until you press one:", clean_text(link, 300)]
    return "\n".join(lines)


def slack_payload(event, prefix="example-fw"):
    return {"text": subject(event) + "\n" + alert_text(event, prefix)}


def teams_payload(event, prefix="example-fw"):
    """A message with one adaptive card (what Teams' Workflows webhooks accept). **Check** against the current Teams docs."""
    body = [{"type": "TextBlock", "text": subject(event), "weight": "Bolder", "wrap": True},
            {"type": "TextBlock", "text": alert_text(event, prefix), "wrap": True}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}}]}


def parse_chat_secret(text):
    try:
        d = json.loads(text)
    except (ValueError, TypeError) as e:
        raise ConfigError("chat secret is not JSON") from e
    if not isinstance(d, dict) or not isinstance(d.get("url"), str) or set(d) - {"url"}:
        raise ConfigError('chat secret must be {"url": "https://..."}')
    return check_url(d["url"])


PAYLOADS = {"slack": slack_payload, "teams": teams_payload}


def deliver_chat(kind, event_json, secret_text, prefix="example-fw", sender=default_sender):
    """Send one event to Slack or Teams. Raises DeliveryError on anything but a 2xx, so the queue retries."""
    url = parse_chat_secret(secret_text)
    event = json.loads(event_json)
    body = json.dumps(PAYLOADS[kind](event, prefix)).encode()
    status = sender(url, body, {"Content-Type": "application/json", "User-Agent": "REFLEX-" + kind})
    if not 200 <= status < 300:
        raise DeliveryError(f"receiver answered {status}")
    return status
