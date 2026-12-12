"""APPROVAL, mode B (design section 6): the OPT-IN signed, expiring approve link. It is an INBOUND DOOR, so it is off unless the install
creates it (`ApprovalLinkEnabled`) AND the policy says `approval_link.enabled`, and it is built so that what it can do is a strict subset
of mode A:

 * a link is `<32 hex id>.<43-character HMAC-SHA256 signature of that id>`: the URL holds an opaque random id and a signature, nothing of the
   proposal. The signing key lives in Secrets Manager and is the customer's to rotate (rotating it kills every outstanding link);
 * the signature is checked, in constant time, BEFORE any ledger read; a wrong token, an unknown id, an expired link, a used link, a proposal
   that is no longer waiting and a proposal that changed all get the same answer, so an outsider learns nothing from the difference;
 * the record behind the id holds the proposal id, the hash of the proposal as it was when the link was made, and the expiry (default 15
   minutes, at most 60). The hash must still match the waiting proposal and the form that is posted;
 * opening the link (GET) only SHOWS the rule as fixed code renders it, its score and two buttons; only a POST of that form acts, and it
   acts once: a conditional write of a "used" marker is the single-use lock, and it is written in the SAME transaction as the decision, so an error leaves no used link without a decision;
 * the decision goes through the same function mode A uses (`approval.decide_one`), so it can approve only a proposal that is waiting,
   with the exact hash, and an approval releases nothing by itself (the promotion code and its caps, lists and policy do the rest);
 * it refuses while the kill switch says `halted`; it is rate limited (API Gateway throttle, a WAF rate rule on the stage, a per-minute counter here that counts only requests with a valid
   signature, and a separate per-address limit on requests that fail the signature check, so junk cannot use up the real approvals); the widest actions still need mode A (`approval_link.wide_needs_mode_a`, on by default);
 * every use and every refused use is written as an outbound event (the alert path to the SIEM): a refusal names a short fixed code, never
   the text of the request. Every field of the request is hostile data until it has matched a strict pattern."""
import base64
import hashlib
import hmac
import html
import json
import math
import re
import secrets
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

from . import alerts
from . import approval
from .aws_io import Aws
from .config import Config
from .contracts import check_proposal, load_policy
from .events import render_rule
from .untrusted import clean_reason, clean_text, parse_ip, parse_network

ID_RE = re.compile(r"^[0-9a-f]{32}$")
SIG_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
TOKEN_RE = re.compile(r"^[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$")
REQ_RE = re.compile(r"^[A-Za-z0-9=_.-]{1,40}$")
URL_RE = re.compile(r"^https://[A-Za-z0-9.-]{4,120}/[A-Za-z0-9_-]{1,64}/a/[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$")
FMT = "%Y-%m-%dT%H:%M:%SZ"
MAX_BODY = 2048
DOMAIN = b"reflex-approval-link-v1|"


class LinkConfigError(ValueError):
    pass


def _dt(iso):
    return datetime.strptime(iso, FMT).replace(tzinfo=timezone.utc)


def _iso(dt):
    return dt.strftime(FMT)


def _weak(key):
    """True for a key that cannot be 32 random bytes encoded: a repeated character or a repeated block ('abab...', '0123456789' x 4), too few
    distinct characters, or a low Shannon entropy per character. A screen, not a proof (a person's pattern can pass it); the template's generated
    secret always passes."""
    if (key + key).find(key, 1) < len(key):                    # the whole key is a shorter block repeated
        return True
    n = len(key)
    counts = Counter(key)
    if len(counts) < 10 or max(counts.values()) > n / 4:
        return True
    entropy = -sum(c / n * math.log2(c / n) for c in counts.values())
    return entropy < 3.0


def parse_secret(text):
    """The signing secret: {"key": "<32 to 200 characters of high entropy>"} and nothing else (a weak or repeating key is refused)."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError, RecursionError) as e:
        raise LinkConfigError("the link secret is not JSON") from e
    if not isinstance(d, dict) or set(d) != {"key"} or not isinstance(d["key"], str) or not 32 <= len(d["key"]) <= 200:
        raise LinkConfigError('the link secret must be {"key": "<at least 32 characters>"}')
    if _weak(d["key"]):
        raise LinkConfigError("the link secret is not random enough (use 32 or more random bytes, encoded; or let the template generate it)")
    return d["key"].encode()


def sign(key, link_id):
    return base64.urlsafe_b64encode(hmac.new(key, DOMAIN + link_id.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()


def verify(key, token):
    """(link id) if the token is well formed and its signature is right, else None. Constant-time compare."""
    if not isinstance(token, str) or not TOKEN_RE.match(token):
        return None
    link_id, sig = token.split(".", 1)
    return link_id if hmac.compare_digest(sig.encode(), sign(key, link_id).encode()) else None


def needs_mode_a(p, policy):
    """The widest actions go through mode A even when mode B is on: a range, a rate limit, a network ACL or firewall rule."""
    if not policy["approval_link"]["wide_needs_mode_a"]:
        return False
    if p["kind"] == "decoy_path":
        return False
    if p["kind"] == "watch_address":
        net = parse_network(p["fields"]["address"])
        return net is None or net.prefixlen != net.max_prefixlen
    return True


def _is_halted(aws, cfg):
    return bool(cfg.halt_param) and aws.get_parameter_or_none(cfg.halt_param) == "halted"


def _read_key(aws, cfg):
    return parse_secret(aws.get_secret(cfg.link_secret_arn))


def _waiting(aws, cfg, pid):
    """The waiting row of a proposal that still passes its own checks, or None."""
    row = aws.get_item(cfg.ledger_table, pid, "STATE") if isinstance(pid, str) and approval.ID_RE.match(pid) else None
    if row is None or row.get("state") != "waiting" or "proposal" not in row:
        return None
    p = row["proposal"]
    return row if not check_proposal(p) and p.get("id") == pid else None


# ---- minting (invoked by the normalise function, never by the door) ------------------------------------------------
def mint(aws: Aws, cfg: Config, event, now):
    """{"proposal_id": ...} -> {"ok": True, "url": ..., "expires_at": ...} or {"ok": False, "why": <fixed code>}. Everything is read from the
    ledger: the caller supplies only an id."""
    pid = event.get("proposal_id") if isinstance(event, dict) else None
    policy = load_policy(aws.get_parameter(cfg.policy_param))
    al = policy["approval_link"]
    if not (al["enabled"] and cfg.link_secret_arn and cfg.link_base_url):
        return {"ok": False, "why": "not_enabled"}
    if _is_halted(aws, cfg):
        return {"ok": False, "why": "halted"}
    row = _waiting(aws, cfg, pid)
    if row is None:
        return {"ok": False, "why": "not_waiting"}
    if needs_mode_a(row["proposal"], policy):
        return {"ok": False, "why": "mode_a_only"}
    try:
        key = _read_key(aws, cfg)
    except Exception:           # noqa: BLE001 - a missing or malformed secret: no link, and the alert still carries the command
        return {"ok": False, "why": "secret_unreadable"}
    link_id = secrets.token_hex(16)
    expires = _iso(_dt(now) + timedelta(minutes=al["expiry_minutes"]))
    aws.put_item(cfg.ledger_table, {"pk": "link-" + link_id, "sk": "LINK", "proposal_id": pid, "content_hash": approval.content_hash(row["proposal"]),
                                    "created": now, "expires_at": expires, "ttl": int(_dt(now).timestamp()) + 86400})
    url = f"{cfg.link_base_url.rstrip('/')}/a/{link_id}.{sign(key, link_id)}"
    if not URL_RE.match(url):
        return {"ok": False, "why": "bad_base_url"}
    alerts.emit(aws, cfg, [alerts.alert(f"link|issued|{link_id}", "info", "An approval link was issued",
                                        f"A link for proposal {clean_text(pid, 70)} was issued; it works once and expires at {expires}.", now, "approval_link",
                                        {"outcome": "issued", "proposal_id": clean_text(pid, 70), "expires_at": expires})], now)
    return {"ok": True, "url": url, "expires_at": expires}


# ---- the door ------------------------------------------------------------------------------------------------------
HEADERS = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
           "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
           "Strict-Transport-Security": "max-age=31536000"}


def _page(status, title, body_html):
    doc = f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(title)}</title></head><body>{body_html}</body></html>"
    return {"statusCode": status, "headers": dict(HEADERS), "body": doc}


def refused_page():
    """One answer for everything that is not a valid, live, matching link."""
    return _page(404, "REFLEX", "<p>This link is not valid.</p>")


def _view_page(row, token_note):
    v = approval.view(row)
    rule, reason = html.escape(v["rule"]), html.escape(v["reason"])
    sc = v["score"]
    body = ("<h1>REFLEX: approve or refuse one rule</h1>"
            "<p>Nothing has been decided. Opening this page changes nothing; the buttons below do.</p>"
            f"<p><b>Rule, as fixed code renders it:</b><br>{rule}</p>"
            f"<p>Kind: {html.escape(v['kind'])}. Score: {html.escape(str(sc.get('verdict')))}, {html.escape(str(sc.get('matches')))} matches. "
            f"Waiting since {html.escape(str(v['waiting_since']))}.</p>"
            f"<p>Reason, for reading only ({html.escape(v['reason_by'])}): {reason}</p>"
            f"<p>Content hash: <code>{html.escape(v['content_hash'])}</code></p>"
            "<form method=\"post\" action=\"\"><input type=\"hidden\" name=\"content_hash\" value=\"" + html.escape(v["content_hash"]) + "\">"
            "<button name=\"decision\" value=\"approve\" type=\"submit\">Approve</button> "
            "<button name=\"decision\" value=\"refuse\" type=\"submit\">Refuse</button></form>"
            f"<p>{html.escape(token_note)}</p>")
    return _page(200, "REFLEX approval", body)


def _form(event):
    """The POSTed fields, or None: at most 2 KB, exactly the keys decision and content_hash, each once."""
    body = event.get("body") or ""
    if not isinstance(body, str) or len(body) > MAX_BODY * 2:
        return None
    if event.get("isBase64Encoded"):
        try:
            body = base64.b64decode(body, validate=True).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            return None
    if len(body) > MAX_BODY:
        return None
    try:
        q = parse_qs(body, keep_blank_values=True, strict_parsing=True, max_num_fields=4)
    except ValueError:
        return None
    if set(q) != {"decision", "content_hash"} or any(len(v) != 1 for v in q.values()):
        return None
    d, h = q["decision"][0], q["content_hash"][0]
    return (d, h) if d in approval.DECISIONS and approval.HASH_RE.match(h) else None


def _caller(event):
    rc = event.get("requestContext") if isinstance(event.get("requestContext"), dict) else {}
    ident = rc.get("identity") if isinstance(rc.get("identity"), dict) else {}
    req = rc.get("requestId")
    return parse_ip(ident.get("sourceIp")) or "unknown", (req if isinstance(req, str) and REQ_RE.match(req) else "none")


def _event(aws, cfg, now, outcome, ip, req, pid=None, severity="medium", title=None, note=""):
    """Every use and every refused use leaves the account as an event. Only fixed codes and strictly matched values go in."""
    t = title or f"An approval link request was refused ({outcome})"
    data = {"outcome": outcome, "source_ip": ip, "request": req}
    if pid:
        data["proposal_id"] = clean_text(pid, 70)
    alerts.emit(aws, cfg, [alerts.alert(f"link|{outcome}|{now}|{req}", severity, t, (note or t) + f" From {ip}.", now, "approval_link", data)], now)


def _count(aws, cfg, pk, now, add=1):
    """A per-minute counter in the ledger (the door runs one copy at a time, so read-then-write is exact). Returns the new count; add=0 only reads."""
    row = aws.get_item(cfg.ledger_table, pk, "COUNT")
    n = (int(row["n"]) if row else 0) + add
    if add:
        aws.put_item(cfg.ledger_table, {"pk": pk, "sk": "COUNT", "n": n, "ttl": int(_dt(now).timestamp()) + 3600})
    return n


def _unsigned_refusal(aws, cfg, now, outcome, severity="medium", title=None):
    """A request refused BEFORE its signature was proven (or one that failed it) is anyone on the internet, so it is a metric (a CloudWatch
    embedded-metric line in the function's log, which needs no permission beyond its own log group) and at most one summary event a minute,
    never one stored object per request: a flood cannot fill the findings/ prefix and push real findings out of a normalise run."""
    print(json.dumps({"_aws": {"Timestamp": int(_dt(now).timestamp() * 1000), "CloudWatchMetrics": [{"Namespace": "REFLEX", "Dimensions": [["Outcome"]],
                      "Metrics": [{"Name": "LinkRefusedUnsigned", "Unit": "Count"}]}]}, "Outcome": outcome, "LinkRefusedUnsigned": 1}))
    n = _count(aws, cfg, "link-junk-" + now[:16], now)
    if n & (n - 1) == 0:                       # the 1st, 2nd, 4th, 8th... of the minute rewrite the same one object, so its count lags by less than half between rewrites; the metric has the exact count
        t = title or "Approval link requests were refused (not signed, or the signature was wrong)"
        alerts.emit(aws, cfg, [alerts.alert(f"link|unsigned|{now[:16]}|{severity}", severity, t,
                                            f"{n} requests to the approval link door were refused in the minute {now[:16]}Z before a valid signature was shown; the latest reason was "
                                            f"{outcome}. The counts by reason are in the CloudWatch metric REFLEX/LinkRefusedUnsigned.", now, "approval_link",
                                            {"outcome": "unsigned_refused", "count": str(n), "latest": outcome})], now)
    return n


def handle(aws: Aws, cfg: Config, event, now):
    """An API Gateway proxy event in, a proxy response out. Never raises on bad input and never echoes any of it."""
    if not isinstance(event, dict):
        return refused_page()
    ip, req = _caller(event)

    def refuse(outcome, pid=None, status=None, note="", signed=False):
        if signed:
            _event(aws, cfg, now, outcome, ip, req, pid, note=note)
        else:
            _unsigned_refusal(aws, cfg, now, outcome)
        r = refused_page()
        if status:
            r["statusCode"] = status
        return r
    try:
        policy = load_policy(aws.get_parameter(cfg.policy_param))
    except Exception:           # noqa: BLE001 - an unreadable policy is a closed door
        return refuse("policy_unreadable")
    al = policy["approval_link"]
    ip_pk = f"link-ip-{now[:16]}-{ip}"
    if _count(aws, cfg, ip_pk, now, 0) >= al["max_unsigned_per_ip_per_minute"]:       # this address has already sent its share of unsigned junk
        return refuse("ip_limited", status=429)
    if not (al["enabled"] and cfg.link_secret_arn):
        return refuse("not_enabled")
    if _is_halted(aws, cfg):
        return refuse("halted", note="Refused: the kill switch has been pulled.")
    method = event.get("httpMethod")
    params = event.get("pathParameters") if isinstance(event.get("pathParameters"), dict) else {}
    token = params.get("token")
    if method not in ("GET", "POST") or not isinstance(token, str) or not TOKEN_RE.match(token):
        _count(aws, cfg, ip_pk, now)
        return refuse("malformed")
    try:
        key = _read_key(aws, cfg)
    except Exception:           # noqa: BLE001 - a missing or malformed secret is a closed door, and a High event
        _unsigned_refusal(aws, cfg, now, "secret_unreadable", severity="high", title="The approval link secret could not be read")
        return refused_page()
    link_id = verify(key, token)
    if link_id is None:                                    # before any ledger read about the link
        _count(aws, cfg, ip_pk, now)
        return refuse("bad_signature")
    if _count(aws, cfg, "link-rate-" + now[:16], now) > al["max_requests_per_minute"]:       # only a request with a valid signature counts toward the approval limit
        return refuse("rate_limited", status=429, signed=True)
    link = aws.get_item(cfg.ledger_table, "link-" + link_id, "LINK")
    if link is None:
        return refuse("unknown", signed=True)
    pid = link.get("proposal_id")
    if now > link.get("expires_at", ""):
        return refuse("expired", pid, signed=True)
    if aws.get_item(cfg.ledger_table, "link-used-" + link_id, "USED") is not None:
        return refuse("used", pid, signed=True)
    row = _waiting(aws, cfg, pid)
    if row is None or not hmac.compare_digest(link.get("content_hash", ""), approval.content_hash(row["proposal"])):
        return refuse("not_waiting_or_changed", pid, signed=True)
    if needs_mode_a(row["proposal"], policy):
        return refuse("mode_a_only", pid, note="Refused: this kind of action must be approved with the AWS call (mode A).", signed=True)
    if method == "GET":
        _event(aws, cfg, now, "viewed", ip, req, pid, "info", "An approval link was opened (nothing was decided)")
        return _view_page(row, f"This link works once and expires at {link['expires_at']}.")
    form = _form(event)
    if form is None or not hmac.compare_digest(form[1], link["content_hash"]):
        return refuse("bad_form", pid, signed=True)
    lock = {"pk": "link-used-" + link_id, "sk": "USED", "used_at": now, "ttl": int(_dt(now).timestamp()) + 86400}
    try:                                                   # the single-use marker and the decision are ONE transaction: an error burns no link
        out = approval.decide_one(aws, cfg, {"decision": form[0], "proposal_id": pid, "content_hash": form[1], "by": "an approval link"}, now, lock=lock)
    except Exception:           # noqa: BLE001 - a ledger error: nothing was written, the link is still good, and the person is told to try again
        _event(aws, cfg, now, "decision_error", ip, req, pid, "high", "An approval link decision failed with a ledger error (nothing was changed; the link still works)")
        r = refused_page()
        r["statusCode"] = 503
        return r
    if out.get("locked"):
        return refuse("used", pid, signed=True)            # lost the race: the single-use lock is a conditional write
    if not out.get("ok"):
        return refuse("decision_refused", pid, signed=True)
    _event(aws, cfg, now, "approved" if form[0] == "approve" else "refused_by_person", ip, req, pid, "high",
           f"A person {'approved' if form[0] == 'approve' else 'refused'} a proposal through an approval link",
           f"The approval link for proposal {clean_text(pid, 70)} was used to {form[0]} it; the usual limits still apply.")
    return _page(200, "REFLEX", f"<p>Recorded: {html.escape(out['state'])}. This link cannot be used again.</p>")


def link_for(aws: Aws, cfg: Config, event):
    """For an approval-request event, a fresh link from the mint function, or None (mode B not installed, mint refused, anything wrong).
    The link goes only into the plain-text alert to people, never into the event that goes to the SIEM."""
    from .connectors import is_approval_request, reflex
    pid = reflex(event).get("proposal_id") if cfg.link_mint_function and is_approval_request(event) else None
    if not (isinstance(pid, str) and approval.ID_RE.match(pid)):
        return None
    try:
        out = aws.invoke_function(cfg.link_mint_function, {"proposal_id": pid})
    except Exception:           # noqa: BLE001 - no link is the safe answer; the command in the alert still works
        return None
    url = out.get("url") if isinstance(out, dict) and out.get("ok") else None
    return url if isinstance(url, str) and URL_RE.match(url) else None
