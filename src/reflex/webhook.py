"""The HTTPS webhook connector. HTTPS only. The URL and the optional signing secret
come from one Secrets Manager secret, never from the template or an environment variable."""
import hashlib
import hmac
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


class DeliveryError(Exception):
    """Delivery failed; the queue should retry."""


class ConfigError(ValueError):
    """The webhook secret is unusable. Retrying cannot help."""


def parse_secret(text):
    try:
        d = json.loads(text)
    except (ValueError, TypeError) as e:
        raise ConfigError("webhook secret is not JSON") from e
    if not isinstance(d, dict) or not isinstance(d.get("url"), str):
        raise ConfigError('webhook secret must be {"url": ..., "secret": ...}')
    check_url(d["url"])
    sec = d.get("secret")
    if sec is not None and not (isinstance(sec, str) and len(sec) >= 16):
        raise ConfigError("signing secret must be a string of at least 16 characters")
    return d["url"], sec


def check_url(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https":
        raise ConfigError("webhook URL must be https")
    if not u.hostname or u.username or u.password:
        raise ConfigError("webhook URL needs a host and no embedded credentials")
    return url


def sign(secret, timestamp, body):
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return "v1=" + mac


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def default_sender(url, body, headers, timeout=10, ssl_context=None):
    """The real sender: HTTPS only, certificate verified, no redirects followed."""
    check_url(url)
    ctx = ssl_context or ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError) as e:
        raise DeliveryError(f"network error: {type(e).__name__}") from e


def body_sender(url, body, headers, timeout=10, ssl_context=None, max_body=65536):
    """Like default_sender, but returns (status, the first bytes of the answer): a bulk call can answer 200 and still refuse items."""
    check_url(url)
    ctx = ssl_context or ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read(max_body)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError) as e:
        raise DeliveryError(f"network error: {type(e).__name__}") from e


def deliver(event_json, secret_text, sender=default_sender, now=time.time):
    """Send one event. Raises DeliveryError on anything but a 2xx, so the queue retries."""
    url, secret = parse_secret(secret_text)
    body = event_json.encode() if isinstance(event_json, str) else event_json
    ts = str(int(now()))
    headers = {"Content-Type": "application/json", "User-Agent": "REFLEX-webhook",
               "X-Reflex-Timestamp": ts}
    if secret:
        headers["X-Reflex-Signature"] = sign(secret, ts, body)
    status = sender(url, body, headers)
    if not 200 <= status < 300:
        raise DeliveryError(f"receiver answered {status}")
    return status
