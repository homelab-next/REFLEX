#!/usr/bin/env python3
"""The optional forwarder (design section 7, "A SIEM on a private network"). A small program a customer runs on any machine inside their own
network, next to a SIEM that a Lambda function cannot reach. It makes only OUTBOUND calls: HTTPS to the archive bucket with read-only
credentials (the stack's ForwarderReadPolicy), and then it either appends one JSON line per event to a local file (for a Wazuh agent) or sends
syslog with CEF lines over TLS to the SIEM. Nothing listens. It knows nothing about any one customer's setup.

Standard library only and a single file, so it can be copied to a machine and read before it is run (a test checks that it imports nothing else).
No other REFLEX module is needed, and no AWS library: the two S3 calls it makes (list and get) are signed here (Signature Version 4).

    REFLEX_FORWARDER_CONFIG=forwarder.json AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... python3 forwarder.py

forwarder.json:
    {"bucket": "example-fw-archive-111122223333", "region": "us-east-1", "state_file": "/var/lib/reflex-forwarder/state.json", "interval_s": 60,
     "output": {"type": "wazuh_file", "path": "/var/log/reflex/events.json"}}
  or "output": {"type": "syslog", "host": "siem.example.test", "port": 6514, "ca_file": "/etc/ssl/siem-ca.pem"}

It remembers the last archive object it finished (events/ keys sort by time) and gives each object to the output whole, so a crash can repeat one object:
every event carries a stable id (metadata.uid) for the SIEM to drop repeats. Every line it reads is treated as hostile data: it must be one JSON object of
bounded size, and what is written is re-serialised or escaped, never copied raw."""
import datetime
import gzip
import hashlib
import hmac
import html
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_LINE = 65536
MAX_OBJECTS_PER_RUN = 500
MAX_OBJECT_BYTES = 64 * 1024 * 1024
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
CEF_SEVERITY = {0: 0, 1: 1, 2: 3, 3: 5, 4: 7, 5: 9, 6: 10}              # OCSF severity_id 0..6 to CEF 0..10
SYSLOG_SEVERITY = {0: 6, 1: 6, 2: 5, 3: 4, 4: 3, 5: 2, 6: 1}             # to syslog severity (6 info, 4 warning, 3 error, 2 critical, 1 alert)
VERSION = "1"


class ForwarderError(Exception):
    """Something the program cannot go on with. The message is fixed words and never text from a log."""


# ---- Signature Version 4, for the two S3 calls ------------------------------------------------------------------------------
def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4(method, host, path, query, region, creds, now, payload_hash=EMPTY_SHA, service="s3"):
    """Headers (including Authorization) for one request. `query` is a dict; `now` a datetime in UTC."""
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
    if creds.get("token"):
        headers["x-amz-security-token"] = creds["token"]
    signed = ";".join(sorted(headers))
    canon_q = "&".join(f"{urllib.parse.quote(k, safe='~')}={urllib.parse.quote(str(v), safe='~')}" for k, v in sorted(query.items()))
    canon_h = "".join(f"{k}:{headers[k].strip()}\n" for k in sorted(headers))
    canon = "\n".join([method, urllib.parse.quote(path, safe="/~"), canon_q, canon_h, signed, payload_hash])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + creds["secret"]).encode(), day), region), service), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = f"AWS4-HMAC-SHA256 Credential={creds['key']}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return headers


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def default_http(url, headers, timeout=30, max_bytes=MAX_OBJECT_BYTES):
    """GET over HTTPS only, certificate verified, no redirects. Returns (status, body)."""
    if not url.startswith("https://"):
        raise ForwarderError("only https is used")
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={k: v for k, v in headers.items() if k != "host"}, method="GET")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read(max_bytes + 1)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError) as e:
        raise ForwarderError("network error: " + type(e).__name__) from e


class S3:
    """The two read calls the forwarder needs. `http(url, headers) -> (status, body)` is injectable; tests never touch a network."""

    def __init__(self, bucket, region, creds, http=default_http, clock=lambda: datetime.datetime.now(datetime.timezone.utc)):
        if not (BUCKET_RE.match(bucket) and REGION_RE.match(region)):
            raise ForwarderError("bucket or region is not in the expected form")
        self.bucket, self.region, self.creds, self.http, self.clock = bucket, region, creds, http, clock
        if "." in bucket:                                   # a dot breaks the wildcard certificate of the virtual-hosted name
            self.host, self.base = f"s3.{region}.amazonaws.com", f"/{bucket}"
        else:
            self.host, self.base = f"{bucket}.s3.{region}.amazonaws.com", ""

    def _fetch(self, path, query):
        full = self.base + path
        h = sigv4("GET", self.host, full, query, self.region, self.creds, self.clock())
        q = "&".join(f"{urllib.parse.quote(k, safe='~')}={urllib.parse.quote(str(v), safe='~')}" for k, v in sorted(query.items()))
        status, body = self.http(f"https://{self.host}{urllib.parse.quote(full, safe='/~')}" + ("?" + q if q else ""), h)
        if status != 200:
            raise ForwarderError(f"the bucket answered {status}")
        return body

    def list_archive(self, prefix, start_after="", limit=MAX_OBJECTS_PER_RUN):
        """Keys under the prefix after `start_after`, in the order S3 gives them (by name), at most `limit`."""
        out, token = [], None
        while len(out) < limit:
            q = {"list-type": "2", "prefix": prefix, "max-keys": str(min(1000, limit - len(out)))}
            if token:
                q["continuation-token"] = token
            elif start_after:
                q["start-after"] = start_after
            body = self._fetch("/", q).decode("utf-8", "replace")
            out += [html.unescape(k) for k in re.findall(r"<Key>([^<]{1,1024})</Key>", body)]
            m = re.search(r"<NextContinuationToken>([^<]{1,2048})</NextContinuationToken>", body)
            if not (re.search(r"<IsTruncated>true</IsTruncated>", body) and m):
                break
            token = html.unescape(m.group(1))
        return [k for k in out[:limit] if k.endswith((".jsonl", ".jsonl.gz"))]

    def get(self, key):
        return self._fetch("/" + key, {})


# ---- reading events ------------------------------------------------------------------------------------------------------------
def read_events(body, key):
    """The events of one archive object (JSON lines, optionally gzip). A line that is not a JSON object with a metadata.uid is skipped and counted."""
    if key.endswith(".gz") or body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except (OSError, EOFError) as e:
            raise ForwarderError("an archive object would not decompress") from e
    events, skipped = [], 0
    for ln in body.decode("utf-8", "replace").splitlines():
        if not ln.strip():
            continue
        try:
            e = json.loads(ln) if len(ln) <= MAX_LINE else None
        except ValueError:
            e = None
        if isinstance(e, dict) and isinstance((e.get("metadata") or {}).get("uid"), str) and isinstance(e.get("time"), int):
            events.append(e)
        else:
            skipped += 1
    return events, skipped


# ---- outputs ---------------------------------------------------------------------------------------------------------------------
def _clean(v, n=1024):
    return CONTROL.sub(" ", str(v))[:n]


def cef_header(v):
    return _clean(v, 120).replace("\\", "\\\\").replace("|", "\\|")


def cef_value(v, n=1024):
    return _clean(v, n).replace("\\", "\\\\").replace("=", "\\=")


def cef_line(e):
    """One CEF line (the widely accepted ArcSight layout) from an OCSF event. Every value is cleaned, then escaped as CEF requires, so a value cannot
    end the header early or start another extension key."""
    r = (e.get("unmapped") or {}).get("reflex") or {}
    fi = e.get("finding_info") or {}
    cloud = e.get("cloud") or {}
    sev = e.get("severity_id") if isinstance(e.get("severity_id"), int) else 0
    types = fi.get("types") or []
    sig = types[0] if types and isinstance(types[0], str) else (r.get("state") or e.get("class_name") or "event")
    name = fi.get("title") or e.get("message") or "REFLEX event"
    ext = [("rt", e.get("time")), ("msg", e.get("message")), ("externalId", e["metadata"]["uid"]), ("cat", e.get("class_name")),
           ("cs1Label", "ruleKind"), ("cs1", r.get("kind")), ("cs2Label", "state"), ("cs2", r.get("state")),
           ("cs3Label", "ruleText"), ("cs3", r.get("rule_text")), ("cs4Label", "reasonBy"), ("cs4", r.get("reason_by")),
           ("cs5Label", "account"), ("cs5", (cloud.get("account") or {}).get("uid")), ("cs6Label", "region"), ("cs6", cloud.get("region"))]
    body = " ".join(f"{k}={cef_value(v)}" for k, v in ext if v not in (None, ""))
    product = ((e.get("metadata") or {}).get("product") or {})
    return "CEF:0|%s|%s|%s|%s|%s|%d|%s" % (cef_header(product.get("vendor_name") or "REFLEX"), cef_header(product.get("name") or "REFLEX"),
                                           cef_header(product.get("version") or VERSION), cef_header(sig), cef_header(name), CEF_SEVERITY.get(sev, 0), body)


def syslog_frame(e, hostname="reflex-forwarder"):
    """An RFC 5424 message in an RFC 5425 octet-counted frame. Facility local0 (16); the syslog severity follows the event's."""
    sev = e.get("severity_id") if isinstance(e.get("severity_id"), int) else 0
    ts = datetime.datetime.fromtimestamp(max(0, min(int(e["time"]), 4102444800000)) / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    host = hostname if HOST_RE.match(hostname) else "reflex-forwarder"
    msg = f"<{16 * 8 + SYSLOG_SEVERITY.get(sev, 6)}>1 {ts} {host} reflex - - - {cef_line(e)}".encode("utf-8", "replace")
    return str(len(msg)).encode() + b" " + msg


class WazuhFileSink:
    """One JSON line per event appended to a file that a Wazuh agent reads (a localfile of log_format json). The event is re-serialised, so no raw
    text from the archive can add a line."""

    def __init__(self, path):
        if not (isinstance(path, str) and path):
            raise ForwarderError("the output file needs a path")
        self.path = path

    def send(self, events):
        data = "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, data.encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def close(self):
        pass


def tls_context(ca_file=None):
    """TLS only: certificate and host name verified, TLS 1.2 or later. There is no plain-text option."""
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class SyslogSink:
    """Syslog with CEF over TLS. `connect(host, port) -> object with sendall and close` is injectable."""

    def __init__(self, host, port, ca_file=None, connect=None, hostname=None):
        if not (isinstance(host, str) and HOST_RE.match(host) and isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535):
            raise ForwarderError("the syslog output needs a host name and a port")
        self.host, self.port, self.hostname, self.sock = host, port, hostname or socket.gethostname(), None
        self.connect = connect or (lambda h, p: tls_context(ca_file).wrap_socket(socket.create_connection((h, p), timeout=15), server_hostname=h))

    def send(self, events):
        frames = b"".join(syslog_frame(e, self.hostname) for e in events)
        if self.sock is None:
            self.sock = self.connect(self.host, self.port)
        try:
            self.sock.sendall(frames)
        except OSError as ex:
            self.close()
            raise ForwarderError("the syslog connection failed: " + type(ex).__name__) from ex

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# ---- the run ------------------------------------------------------------------------------------------------------------------------
def load_state(path):
    try:
        with open(path) as f:
            d = json.load(f)
        return d["last_key"] if isinstance(d, dict) and isinstance(d.get("last_key"), str) else ""
    except (OSError, ValueError, KeyError):
        return ""


def save_state(path, last_key):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"last_key": last_key}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def run_once(s3, sink, state_path, prefix="events/"):
    """List what is new, hand each object to the output whole, and remember it only after the output took it. An object that fails stops the run
    (nothing after it is read), so nothing is skipped; the next run starts at it again."""
    last = load_state(state_path)
    keys = s3.list_archive(prefix, last)
    n_events = n_skipped = done = 0
    for k in keys:
        if k <= last:
            continue
        body = s3.get(k)
        events, skipped = read_events(body, k)
        if events:
            sink.send(events)
        save_state(state_path, k)
        last, done, n_events, n_skipped = k, done + 1, n_events + len(events), n_skipped + skipped
    return {"objects": done, "events": n_events, "skipped_lines": n_skipped}


def make_sink(out):
    if not isinstance(out, dict):
        raise ForwarderError("the config needs an output")
    if out.get("type") == "wazuh_file":
        return WazuhFileSink(out.get("path"))
    if out.get("type") == "syslog":
        return SyslogSink(out.get("host"), out.get("port"), out.get("ca_file"))
    raise ForwarderError("the output type is wazuh_file or syslog")


def credentials(env=None):
    e = os.environ if env is None else env
    k, s = e.get("AWS_ACCESS_KEY_ID", ""), e.get("AWS_SECRET_ACCESS_KEY", "")
    if not (k and s):
        raise ForwarderError("set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (read-only credentials for the archive bucket)")
    return {"key": k, "secret": s, "token": e.get("AWS_SESSION_TOKEN", "")}


def main(argv=None, env=None, sleep=time.sleep, http=None):
    env = os.environ if env is None else env
    path = (argv or sys.argv[1:] or [env.get("REFLEX_FORWARDER_CONFIG", "")])[0]
    try:
        with open(path) as f:
            cfg = json.load(f)
        s3 = S3(cfg["bucket"], cfg["region"], credentials(env), http=http or default_http)
        sink = make_sink(cfg.get("output"))
        state, interval = cfg["state_file"], max(15, int(cfg.get("interval_s", 60)))
    except (OSError, ValueError, KeyError, TypeError, ForwarderError) as e:
        print("forwarder: cannot start: " + (str(e) if isinstance(e, ForwarderError) else type(e).__name__), file=sys.stderr)
        return 2
    while True:
        try:
            out = run_once(s3, sink, state)
            print(json.dumps({"forwarded": out}), flush=True)
        except ForwarderError as e:
            print("forwarder: " + str(e), file=sys.stderr, flush=True)
        sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
