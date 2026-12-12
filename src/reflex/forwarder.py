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

It remembers the archive objects it finished, by name, for the last few days of the archive's date folders (events/YYYY/MM/DD/), and gives each object to the
output whole, so a crash can repeat one object:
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
import zlib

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


class PoisonedObject(ForwarderError):
    """One archive object that cannot be read (damaged, not gzip, too large when unpacked). It is skipped with an error line; the run goes on."""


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

    def list_archive(self, prefix, start_after="", limit=None, skip=None):
        """Keys under the prefix after `start_after`, in the order S3 gives them (by name). `skip(key)` says a key is already done: it is passed over and
        does not count toward `limit`, so a long run of known objects can never hide a new one. At most `limit` keys are returned."""
        limit = limit or MAX_OBJECTS_PER_RUN
        out, token = [], None
        while len(out) < limit:
            q = {"list-type": "2", "prefix": prefix, "max-keys": "1000"}
            if token:
                q["continuation-token"] = token
            elif start_after:
                q["start-after"] = start_after
            body = self._fetch("/", q).decode("utf-8", "replace")
            out += [k for k in (html.unescape(k) for k in re.findall(r"<Key>([^<]{1,1024})</Key>", body))
                    if k.endswith((".jsonl", ".jsonl.gz")) and not (skip and skip(k))]
            m = re.search(r"<NextContinuationToken>([^<]{1,2048})</NextContinuationToken>", body)
            if not (re.search(r"<IsTruncated>true</IsTruncated>", body) and m):
                break
            token = html.unescape(m.group(1))
        return out[:limit]

    def get(self, key):
        return self._fetch("/" + key, {})


# ---- reading events ------------------------------------------------------------------------------------------------------------
def _gunzip(body, limit):
    """gzip (one member or several) unpacked with a hard cap on the OUTPUT, so a small object cannot become gigabytes."""
    out, total = [], 0
    while body:
        d = zlib.decompressobj(31)
        try:
            chunk = d.decompress(body, limit - total + 1)
        except zlib.error as e:
            raise PoisonedObject("an archive object would not decompress") from e
        total += len(chunk)
        if total > limit or d.unconsumed_tail:
            raise PoisonedObject("an archive object is too large when unpacked")
        if not d.eof:
            raise PoisonedObject("an archive object would not decompress")
        out.append(chunk)
        body = d.unused_data
    return b"".join(out)


def _usable(e):
    """An event that every output can format: checked by formatting it, so a field of the wrong type anywhere is a skipped line, not a stopped run."""
    try:
        if not (isinstance(e, dict) and isinstance((e.get("metadata") or {}).get("uid"), str) and isinstance(e.get("time"), int)):
            return False
        cef_line(e)
        syslog_frame(e)
        json.dumps(e, sort_keys=True, separators=(",", ":"))
        return True
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError, OSError):
        return False


def read_events(body, key):
    """The events of one archive object (JSON lines, optionally gzip). A line that is not a JSON object with a metadata.uid, or that an output could not
    format, is skipped and counted. An object that will not unpack, or is too large, raises PoisonedObject."""
    if len(body) > MAX_OBJECT_BYTES:
        raise PoisonedObject("an archive object is too large")
    if key.endswith(".gz") or body[:2] == b"\x1f\x8b":
        body = _gunzip(body, MAX_OBJECT_BYTES)
    events, skipped = [], 0
    for ln in body.decode("utf-8", "replace").splitlines():
        if not ln.strip():
            continue
        try:
            e = json.loads(ln) if len(ln) <= MAX_LINE else None
        except (ValueError, RecursionError):
            e = None
        if _usable(e):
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
DAYS_BACK = 2           # how many days before the newest day seen a run looks again, for an object written late into an earlier day's folder


def load_state(path):
    """(last_key, done): the last key finished (kept for a person to read, and the only memory of an older forwarder), and the set of keys finished
    that are still inside the window a run looks at."""
    try:
        with open(path) as f:
            d = json.load(f)
        last = d["last_key"] if isinstance(d, dict) and isinstance(d.get("last_key"), str) else ""
        done = {k for k in d.get("done", []) if isinstance(k, str)} if isinstance(d, dict) and isinstance(d.get("done", []), list) else set()
        return last, done, isinstance(d, dict) and "done" not in d
    except (OSError, ValueError, KeyError):
        return "", set(), False


def save_state(path, last_key, done=()):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"last_key": last_key, "done": sorted(done)}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _day(key):
    """The YYYY/MM/DD of an archive key (events/YYYY/MM/DD/...), or None."""
    m = re.match(r"^[^/]+/(\d{4})/(\d{2})/(\d{2})/", key)
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    except ValueError:
        return None


def _window_start(prefix, keys, today):
    """Where the next listing starts: the folder DAYS_BACK days before the newest day finished. That day is capped at today, so a key with a date far in
    the future (which sorts last) cannot move the window past the real events. The archive's layout (a folder per event date, a file per run) is what
    this relies on, not the order of the names."""
    days = [d for d in map(_day, keys) if d]
    if not days:
        return ""
    newest = min(max(days), today)
    return f"{prefix}{(newest - datetime.timedelta(days=DAYS_BACK)):%Y/%m/%d}/"


def run_once(s3, sink, state_path, prefix="events/"):
    """List what is new, hand each object to the output whole, and remember it only after the output took it. An output failure stops the run (nothing
    after it is read), so nothing is skipped; the next run starts at it again. An object that cannot be read at all (poisoned) is skipped with an error
    line and counted as done. Finished keys are remembered by name for the last few days of the archive's date folders, not as "the last key in order",
    so a key that sorts late (or an object written late into an earlier folder) cannot make a later real event be skipped."""
    last, done, legacy = load_state(state_path)
    old_last = last if legacy else ""                       # a state file from an older forwarder: everything up to its last key is done, as it then meant
    today = s3.clock().date()
    start = _window_start(prefix, list(done) + ([last] if last else []), today)
    start = min(start, old_last) if start and old_last else start
    keys = s3.list_archive(prefix, start, skip=lambda k: k in done or (old_last and k <= old_last))
    n_events = n_skipped = n_done = n_poisoned = 0
    for k in keys:
        try:
            events, skipped = read_events(s3.get(k), k)
        except PoisonedObject as e:
            print(f"forwarder: skipped a poisoned archive object ({str(e)}): {CONTROL.sub(' ', k)[:200]}", file=sys.stderr, flush=True)
            events, skipped = [], 0
            n_poisoned += 1
        if events:
            sink.send(events)
        done.add(k)
        last = k
        floor = _window_start(prefix, done, today)
        done = {x for x in done if x >= floor}
        save_state(state_path, last, done)
        n_done, n_events, n_skipped = n_done + 1, n_events + len(events), n_skipped + skipped
    out = {"objects": n_done, "events": n_events, "skipped_lines": n_skipped}
    if n_poisoned:
        out["poisoned"] = n_poisoned
    return out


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
