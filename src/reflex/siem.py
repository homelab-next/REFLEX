"""The two commercial SIEM connectors that run in the account: Splunk HEC and Elastic or OpenSearch (HTTPS, outbound only; design section 7).
The URL and the credential come from one Secrets Manager secret each (never the template, an environment variable or a log). Every secret field
is checked against a strict pattern before it is used, so a stray newline or quote in a secret cannot become a header or a JSON key. The event is
already cleaned (events.py); it is sent as it is. Senders are injected, so tests never touch a network."""
import json
import re

from .webhook import ConfigError, DeliveryError, check_url, default_sender

TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{8,512}$")
INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,59}$")
USER_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")
PASSWORD_RE = re.compile(r"^[\x21-\x7e]{8,256}$")        # printable, no spaces or control characters


def _doc(text, allowed):
    try:
        d = json.loads(text)
    except (ValueError, TypeError) as e:
        raise ConfigError("secret is not JSON") from e
    if not isinstance(d, dict) or not isinstance(d.get("url"), str):
        raise ConfigError("secret must be a JSON object with a url")
    extra = set(d) - allowed
    if extra:
        raise ConfigError(f"unknown secret fields {sorted(extra)}")
    check_url(d["url"])
    return d


def _field(d, key, rx, default=None, required=False):
    v = d.get(key, default)
    if v is None and not required:
        return None
    if not (isinstance(v, str) and rx.match(v)):
        raise ConfigError(f"secret field {key} is missing or not in the allowed form")
    return v


# ---- Splunk HEC -------------------------------------------------------------------------------------------------------------
def parse_hec_secret(text):
    """{"url": "https://...:8088/services/collector/event", "token": "...", "index": "optional", "sourcetype": "optional"}"""
    d = _doc(text, {"url", "token", "index", "sourcetype"})
    return {"url": d["url"], "token": _field(d, "token", TOKEN_RE, required=True), "index": _field(d, "index", INDEX_RE),
            "sourcetype": _field(d, "sourcetype", NAME_RE, "reflex:event")}


def hec_body(event, secret):
    """One HEC event document. `time` is in seconds (HEC's own unit); the event is the OCSF event unchanged."""
    doc = {"time": round(int(event["time"]) / 1000, 3), "host": "reflex", "source": "reflex", "sourcetype": secret["sourcetype"], "event": event}
    if secret["index"]:
        doc["index"] = secret["index"]
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def deliver_hec(event_json, secret_text, sender=default_sender):
    """Send one event to Splunk HEC. Raises DeliveryError on anything but a 2xx, so the queue retries."""
    s = parse_hec_secret(secret_text)
    status = sender(s["url"], hec_body(json.loads(event_json), s), {"Content-Type": "application/json", "User-Agent": "REFLEX-splunk",
                                                                      "Authorization": "Splunk " + s["token"]})
    status = status[0] if isinstance(status, tuple) else status
    if not 200 <= status < 300:
        raise DeliveryError(f"receiver answered {status}")
    return status


# ---- Elastic or OpenSearch ----------------------------------------------------------------------------------------------------
def parse_search_secret(text):
    """{"url": "https://host:9200", "index": "reflex-events", "api_key": "..."} or {"url", "index", "username", "password"}"""
    d = _doc(text, {"url", "index", "api_key", "username", "password"})
    key, user, pw = d.get("api_key"), d.get("username"), d.get("password")
    if (key is None) == (user is None and pw is None):
        raise ConfigError("give either api_key, or username and password")
    out = {"url": d["url"].rstrip("/"), "index": _field(d, "index", INDEX_RE, required=True), "auth": None}
    if key is not None:
        out["auth"] = "ApiKey " + _field(d, "api_key", TOKEN_RE, required=True)
    else:
        import base64
        out["auth"] = "Basic " + base64.b64encode(f"{_field(d, 'username', USER_RE, required=True)}:{_field(d, 'password', PASSWORD_RE, required=True)}".encode()).decode()
    return out


def bulk_body(events, secret):
    """The bulk-insert body: one action line and one document line per event, the event's own uid as the document id so a delivery that is
    repeated overwrites the same document instead of adding another."""
    out = []
    for e in events:
        out.append(json.dumps({"index": {"_index": secret["index"], "_id": e["metadata"]["uid"]}}, separators=(",", ":")))
        out.append(json.dumps(e, sort_keys=True, separators=(",", ":")))
    return ("\n".join(out) + "\n").encode()


def bulk_failures(response_body, n):
    """Indexes of the items a bulk answer says failed. A bulk call can answer 200 and still refuse some items."""
    try:
        d = json.loads(response_body)
    except (ValueError, TypeError):
        return list(range(n))
    if not isinstance(d, dict) or not d.get("errors"):
        return []
    items = d.get("items")
    if not isinstance(items, list) or len(items) != n:
        return list(range(n))
    bad = []
    for i, it in enumerate(items):
        r = next(iter(it.values()), {}) if isinstance(it, dict) else {}
        if not (isinstance(r, dict) and isinstance(r.get("status"), int) and 200 <= r["status"] < 300):
            bad.append(i)
    return bad


def deliver_bulk(event_jsons, secret_text, sender):
    """Send several events in one bulk call. Returns the indexes that failed (empty if all went in). Raises DeliveryError if the call itself
    failed. `sender` returns a status, or (status, body) so a 200 that refused some items is noticed."""
    s = parse_search_secret(secret_text)
    events = [json.loads(x) for x in event_jsons]
    res = sender(s["url"] + "/_bulk", bulk_body(events, s), {"Content-Type": "application/x-ndjson", "User-Agent": "REFLEX-elastic", "Authorization": s["auth"]})
    status, body = res if isinstance(res, tuple) else (res, b'{"errors": false}')
    if not 200 <= status < 300:
        raise DeliveryError(f"receiver answered {status}")
    return bulk_failures(body, len(events))
