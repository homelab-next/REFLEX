"""SUMMARISE for VPC Flow Logs: one row per outbound connection opened from inside.
Fields are read by name from the file's own header line, then parsed strictly."""
import ipaddress
import re
from collections import OrderedDict
from datetime import datetime, timezone

from .untrusted import is_special_address, parse_ip

# The custom format the template asks for (order is free; the header names the fields).
FLOW_FORMAT = ("${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} "
               "${protocol} ${packets} ${bytes} ${start} ${end} ${action} ${log-status} ${instance-id} "
               "${flow-direction} ${tcp-flags} ${pkt-srcaddr} ${pkt-dstaddr}")
REQUIRED = {"interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol", "start", "action",
            "log-status", "flow-direction", "tcp-flags"}
INSTANCE_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
ENI_RE = re.compile(r"^eni-[0-9a-f]{8,17}$")
SYN = 2
MAX_ROWS = 500


def _int(v, lo=0, hi=2 ** 32):
    if isinstance(v, str) and v.isdigit() and len(v) <= 12:
        n = int(v)
        if lo <= n <= hi:
            return n
    return None


def parse_flow_lines(lines):
    """Yield records (dicts) or None for each data line. The header line is found in the
    stream; with no header the records are not trusted."""
    header = None
    for ln in lines:
        if not isinstance(ln, str):
            yield None
            continue
        toks = ln.split()
        if toks and toks[0] == "version":
            header = toks if REQUIRED <= set(toks) and len(toks) < 80 else None
            continue
        if header is None or len(toks) != len(header):
            yield None
            continue
        d = dict(zip(header, toks))
        if d["log-status"] != "OK":
            yield None
            continue
        yield d


def source_id(d):
    inst = d.get("instance-id", "-")
    if INSTANCE_RE.match(inst):
        return inst
    eni = d["interface-id"]
    return eni if ENI_RE.match(eni) else None


EPHEMERAL = 32768        # Linux's ephemeral ports start here (Windows' at 49152); a reply from a service leaves from below it


def is_outbound_open(d, port=None):
    """True only for a connection the inside machine opened: egress, TCP, accepted, the SYN flag seen,
    a high source port and a destination port outside the ephemeral range. Replies to inbound connections
    leave from the service port, so they match only if the service listens in the ephemeral range, which
    is rare and is the one thing this misses. (Check: aggregated flags cannot tell a reply from an opener
    by themselves; the ports do.) A destination port of 1024 or more (a new service on 8080, a shell on
    4444) is accepted only when the source port is ephemeral, so a reply from such a service is not read as an opener."""
    flags, sp, dp = _int(d["tcp-flags"], 0, 255), _int(d["srcport"], 0, 65535), _int(d["dstport"], 0, 65535)
    if None in (flags, sp, dp) or d["flow-direction"] != "egress" or d["protocol"] != "6":
        return False
    if d["action"] != "ACCEPT" or not flags & SYN or sp < 1024:
        return False
    if dp >= 1024 and not (sp >= EPHEMERAL and dp < EPHEMERAL):
        return False
    return port is None or dp == port


def summarise_flow(lines, policy, now_iso=None):
    rows, invalid, total = OrderedDict(), 0, 0
    overflow = 0
    exclude_private = policy["first_seen"]["private_ranges_excluded"]
    for d in parse_flow_lines(lines):
        if d is None:
            invalid += 1
            continue
        total += 1
        src, dst = parse_ip(d["srcaddr"]), parse_ip(d["dstaddr"])
        sid = source_id(d)
        if not (src and dst and sid) or not is_outbound_open(d):
            continue
        if not is_special_address(src):          # the machine inside has a private address
            continue
        if exclude_private and is_special_address(dst):
            continue
        port = int(d["dstport"])
        start = _int(d["start"], 0, 4102444800)
        if start is None:
            continue
        key = (sid, dst, port)
        if key in rows:
            rows[key]["count"] += 1
            rows[key]["first_ts"] = min(rows[key]["first_ts"], start)
        elif len(rows) >= MAX_ROWS:
            overflow += 1
        else:
            rows[key] = {"source": sid, "source_ip": src, "destination": dst, "port": port, "count": 1, "first_ts": start}
    out = sorted(rows.values(), key=lambda r: (r["first_ts"], r["source"], r["destination"], r["port"]))
    for r in out:
        r["first_seen_at"] = datetime.fromtimestamp(r["first_ts"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"kind": "flow_summary", "version": 1, "totals": {"records": total, "invalid_lines": invalid},
            "outbound": out, "overflow": overflow,
            "note": "All values came from logs; addresses and ids were validated, nothing else is kept."}
