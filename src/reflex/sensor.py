"""The optional sensor module (design section 2, option ii): Suricata `eve.json` and Zeek logs (conn, dns, http, ssl,
notice) that the customer's own sensor ships to the `sensors/` prefix of the log bucket. REFLEX only READS them; it does
not run or manage the sensor, and the sensor is out of the traffic path.

Every value in these files is hostile data (an attacker chooses a DNS name, a URI, a certificate name, a signature
message through the traffic the sensor saw). So: addresses are parsed, numbers are range-checked, text is cut and stripped, nothing is
interpreted, tables are bounded, and a line that does not fit is counted and dropped.

What comes out is the same two things the rest of the product already works with:
  * `outbound` rows in the shape the flow summary uses, so the first-seen detections work on them unchanged. A Zeek conn record names its
    originator itself, and `history` (upper case = the originator's packets) says who sent the SYN, so the opener is known, which flow logs cannot say;
  * a bounded `sensor_summary` document, and from it findings (Suricata alerts, Zeek notices) for the SIEM and for people.
No model reads any of it, and nothing here can become a rule: a sensor finding is an alert."""
import hashlib
import itertools
import json
import re
from collections import Counter, OrderedDict
from datetime import datetime, timezone

from .untrusted import LINE_ERRORS, clean_reason, is_digits, clean_text, is_special_address, parse_ip

PREFIX = "sensors/"
ZEEK_KINDS = ("conn", "dns", "http", "ssl", "notice")
CAPS = {"alerts": 50, "notices": 30, "dns": 30, "http": 30, "ssl": 30, "outbound": 300, "tracked": 5000, "line_bytes": 16384}
OPENER_STATES = {"S0", "S1", "SF", "REJ", "RSTO", "RSTR", "S2", "S3", "RSTOS0", "SH"}      # states that imply the originator sent a SYN
JA3_RE = re.compile(r"^[0-9a-f]{32}$")
JA4_RE = re.compile(r"^[a-z0-9_]{10,64}$")
SEVERITY = {1: "high", 2: "medium", 3: "low"}


def classify(key):
    """'suricata', 'zeek:<kind>' or None, from the object's name alone (never from its content)."""
    base = key.rsplit("/", 1)[-1].lower()
    if base.startswith("eve") and ".json" in base:
        return "suricata"
    head = base.split(".", 1)[0]
    if head in ZEEK_KINDS and (".log" in base):
        return "zeek:" + head
    return None


# ---- parsing: one line in, a small dict of strictly checked values out (or None) -----------------------------
def _int(v, lo=0, hi=2 ** 31):
    if isinstance(v, bool):
        return None
    if is_digits(v):
        v = int(v)
    if isinstance(v, int) and lo <= v <= hi:
        return v
    return None


def _epoch(v):
    try:
        if isinstance(v, str) and not v.isascii():
            return None
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return None
    return int(f) if 0 < f < 4102444800 else None


def _iso_epoch(s):
    if not isinstance(s, str) or len(s) > 40:
        return None
    t = s.replace("Z", "+0000")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return int(datetime.strptime(t, fmt).astimezone(timezone.utc).timestamp())
        except ValueError:
            continue
    return None


def _zeek_tsv(lines):
    header = None
    for ln in lines:
        if not isinstance(ln, str) or not ln:
            continue
        if ln.startswith("#"):
            if ln.startswith("#fields\t"):
                toks = ln.split("\t")[1:]
                header = toks if 0 < len(toks) < 100 else None
            continue
        if header is None:
            yield None
            continue
        vals = ln.split("\t")
        if len(vals) != len(header):
            yield None
            continue
        yield {k: (None if v == "-" else ("" if v == "(empty)" else v)) for k, v in zip(header, vals)}


def _json_lines(lines):
    for ln in lines:
        if not isinstance(ln, str) or len(ln) > CAPS["line_bytes"] * 4:
            yield None
            continue
        try:
            d = json.loads(ln)
        except (ValueError, RecursionError):
            yield None
            continue
        yield d if isinstance(d, dict) else None


def _zeek_lines(lines):
    """Zeek writes JSON (one object per line) or tab-separated text with a header; either is read."""
    first = None
    buf = []
    for ln in lines:
        if first is None and isinstance(ln, str) and ln.strip():
            first = ln
        buf.append(ln)
        if first is not None:
            break
    rest = itertools.chain(buf, lines)
    return _json_lines(rest) if first and first.lstrip().startswith("{") else _zeek_tsv(rest)


def _common(d, src_key, dst_key, sport_key, dport_key):
    return {"src": parse_ip(d.get(src_key)) if isinstance(d.get(src_key), str) else None,
            "dst": parse_ip(d.get(dst_key)) if isinstance(d.get(dst_key), str) else None,
            "sport": _int(d.get(sport_key), 0, 65535), "dport": _int(d.get(dport_key), 0, 65535)}


def parse_suricata(d):
    t = d.get("event_type")
    base = _common(d, "src_ip", "dest_ip", "src_port", "dest_port")
    base["ts"] = _iso_epoch(d.get("timestamp"))
    if t == "alert" and isinstance(d.get("alert"), dict):
        a = d["alert"]
        return dict(base, type="alert", signature=clean_text(a.get("signature"), 100), sid=_int(a.get("signature_id"), 0, 2 ** 31) or 0,
                    severity=_int(a.get("severity"), 1, 3) or 3, category=clean_text(a.get("category"), 60))
    if t == "flow" and str(d.get("proto", "")).upper() == "TCP":
        tcp = d.get("tcp") if isinstance(d.get("tcp"), dict) else {}
        return dict(base, type="conn", opener=tcp.get("syn") is True)      # Suricata's flow source is the initiator
    if t == "dns" and isinstance(d.get("dns"), dict) and d["dns"].get("type") in (None, "query", "answer", "request", "response"):
        q = d["dns"]
        qs = q.get("queries")      # Suricata 7+ (dns version 3) writes the name under dns.queries[]; older versions put rrname on dns
        if q.get("rrname") is None and isinstance(qs, list) and qs and isinstance(qs[0], dict):
            q = dict(q, rrname=qs[0].get("rrname"), rrtype=qs[0].get("rrtype"))
        return dict(base, type="dns", query=clean_text(q.get("rrname"), 100).lower(), qtype=clean_text(q.get("rrtype"), 10),
                    rcode=clean_text(q.get("rcode"), 20))
    if t == "http" and isinstance(d.get("http"), dict):
        h = d["http"]
        return dict(base, type="http", host=clean_text(h.get("hostname"), 80).lower(), uri=clean_text(h.get("url"), 120),
                    status=_int(h.get("status"), 0, 999))
    if t == "tls" and isinstance(d.get("tls"), dict):
        s = d["tls"]
        ja3 = (s.get("ja3") or {}).get("hash") if isinstance(s.get("ja3"), dict) else None
        return dict(base, type="ssl", server_name=clean_text(s.get("sni"), 100).lower(), ja3=ja3 if isinstance(ja3, str) and JA3_RE.match(ja3) else "",
                    ja4=s.get("ja4") if isinstance(s.get("ja4"), str) and JA4_RE.match(s["ja4"]) else "")
    return {"type": "other"}               # another event type (stats, anomaly, files...): valid, and not used


def parse_zeek(kind, d):
    base = _common(d, "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p")
    base["ts"] = _epoch(d.get("ts"))
    if kind == "conn":
        hist, state = d.get("history"), d.get("conn_state")
        hist = hist if isinstance(hist, str) and re.fullmatch(r"[A-Za-z]{0,30}", hist) else ""
        opener = hist.startswith("S") if hist else (state in OPENER_STATES)      # upper case: sent by the originator
        return dict(base, type="conn", opener=bool(opener) and str(d.get("proto")) == "tcp")
    if kind == "dns":
        return dict(base, type="dns", query=clean_text(d.get("query"), 100).lower(), qtype=clean_text(d.get("qtype_name"), 10),
                    rcode=clean_text(d.get("rcode_name"), 20))
    if kind == "http":
        return dict(base, type="http", host=clean_text(d.get("host"), 80).lower(), uri=clean_text(d.get("uri"), 120), status=_int(d.get("status_code"), 0, 999))
    if kind == "ssl":
        ja3, ja4 = d.get("ja3"), d.get("ja4")
        return dict(base, type="ssl", server_name=clean_text(d.get("server_name"), 100).lower(),
                    ja3=ja3 if isinstance(ja3, str) and JA3_RE.match(ja3) else "", ja4=ja4 if isinstance(ja4, str) and JA4_RE.match(ja4) else "")
    if kind == "notice":
        note = clean_text(d.get("note"), 60)
        if not re.fullmatch(r"[A-Za-z0-9_:]{1,60}", note):
            note = "unrecognised"
        return dict(base, type="notice", note=note, msg=clean_text(d.get("msg"), 160), src=parse_ip(d.get("src")) or base["src"],
                    dst=parse_ip(d.get("dst")) or base["dst"])
    return None


def _safe(fn, *args):
    """One hostile line may raise anything in a parser; it is then a counted bad line and the stage goes on."""
    try:
        return fn(*args)
    except LINE_ERRORS:
        return None


def records(kind, lines):
    """Yield (record or None) for each line of one object of a known kind ('suricata' or 'zeek:<kind>')."""
    if kind == "suricata":
        for d in _json_lines(lines):
            yield _safe(parse_suricata, d) if d is not None else None
    else:
        zk = kind.split(":", 1)[1]
        for d in _zeek_lines(iter(lines)):
            yield _safe(parse_zeek, zk, d) if d is not None else None


# ---- the summary ------------------------------------------------------------------------------------------
def summarise_sensor(recs, policy):
    """recs: an iterable of records (or None for a line that did not parse). Returns the bounded sensor summary."""
    invalid = ignored = 0
    by_type = Counter()
    alerts, notices, dns, http, ssl, out = OrderedDict(), OrderedDict(), Counter(), Counter(), Counter(), OrderedDict()
    nx = Counter()
    overflow = Counter()
    exclude_private = policy["first_seen"]["private_ranges_excluded"]
    last = {}
    for r in recs:
        if r is None:
            invalid += 1
            continue
        t = r["type"]
        if t == "other":
            ignored += 1
            continue
        by_type[t] += 1
        if t == "alert":
            k = (r["sid"] or hashlib.sha256(r["signature"].encode()).hexdigest()[:8], r["src"] or "-", r["dst"] or "-", r["dport"] or 0)
            if k in alerts:
                alerts[k]["count"] += 1
            elif len(alerts) < CAPS["tracked"]:
                alerts[k] = {"signature": r["signature"], "sid": r["sid"], "severity": r["severity"], "category": r["category"], "src": r["src"],
                             "dst": r["dst"], "port": r["dport"], "count": 1, "ts": r["ts"]}
            else:
                overflow["alerts"] += 1
        elif t == "notice":
            k = (r["note"], r["src"] or "-", r["dst"] or "-")
            if k in notices:
                notices[k]["count"] += 1
            elif len(notices) < CAPS["tracked"]:
                notices[k] = {"note": r["note"], "msg": r["msg"], "src": r["src"], "dst": r["dst"], "count": 1, "ts": r["ts"]}
            else:
                overflow["notices"] += 1
        elif t == "conn" and r["opener"]:
            src, dst, port = r["src"], r["dst"], r["dport"]
            if not (src and dst and port is not None and r["ts"]) or not is_special_address(src):
                continue
            if exclude_private and is_special_address(dst):
                continue
            k = ("sensor-" + src, dst, port)
            if k in out:
                out[k]["count"] += 1
                out[k]["first_ts"] = min(out[k]["first_ts"], r["ts"])
            elif len(out) < CAPS["outbound"]:
                out[k] = {"source": k[0], "source_ip": src, "destination": dst, "port": port, "count": 1, "first_ts": r["ts"]}
            else:
                overflow["outbound"] += 1
        elif t == "dns" and r["query"]:
            if len(dns) < CAPS["tracked"] or (r["query"], r["qtype"]) in dns:
                dns[(r["query"], r["qtype"])] += 1
                if r["rcode"].upper() == "NXDOMAIN":
                    nx[r["query"]] += 1
            else:
                overflow["dns"] += 1
        elif t == "http" and r["host"]:
            if len(http) < CAPS["tracked"] or (r["host"], r["uri"], r["status"]) in http:
                http[(r["host"], r["uri"], r["status"])] += 1
            else:
                overflow["http"] += 1
        elif t == "ssl":
            if len(ssl) < CAPS["tracked"] or (r["server_name"], r["ja3"], r["ja4"]) in ssl:
                ssl[(r["server_name"], r["ja3"], r["ja4"])] += 1
            else:
                overflow["ssl"] += 1
    rows = sorted(out.values(), key=lambda x: (x["first_ts"], x["source"], x["destination"], x["port"]))
    for x in rows:
        x["first_seen_at"] = datetime.fromtimestamp(x["first_ts"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    top = lambda c, n: c.most_common(n)      # noqa: E731
    return {
        "kind": "sensor_summary", "version": 1, "totals": {"records": sum(by_type.values()), "invalid_lines": invalid, "ignored": ignored, "by_type": dict(sorted(by_type.items()))},
        "alerts": sorted(alerts.values(), key=lambda a: (a["severity"], -a["count"], a["sid"], str(a["src"])))[:CAPS["alerts"]],
        "notices": sorted(notices.values(), key=lambda a: (-a["count"], a["note"], str(a["src"])))[:CAPS["notices"]],
        "outbound": rows,
        "dns": [{"query": q, "qtype": t, "count": n, "nxdomain": nx.get(q, 0)} for (q, t), n in sorted(dns.items(), key=lambda kv: (-kv[1], kv[0]))[:CAPS["dns"]]],
        "http": [{"host": h, "uri": u, "status": s, "count": n} for (h, u, s), n in sorted(http.items(), key=lambda kv: (-kv[1], str(kv[0])))[:CAPS["http"]]],
        "ssl": [{"server_name": s, "ja3": j3, "ja4": j4, "count": n} for (s, j3, j4), n in sorted(ssl.items(), key=lambda kv: (-kv[1], kv[0]))[:CAPS["ssl"]]],
        "overflow": dict(overflow),
        "note": "All values came from sensor logs; addresses were parsed, numbers range-checked and text cut and stripped, and nothing is interpreted.",
    }


# ---- findings -----------------------------------------------------------------------------------------------
def _iso(ts, fallback):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else fallback


def findings(summary, policy, now):
    """Suricata alerts and Zeek notices as event-ready findings (alert only: no sensor finding is ever a rule). Over the per-run cap one flood
    finding says how many were left to the sensor's own logs. Text is built from fixed words and the cleaned fields."""
    cap = policy["sensors"]["max_findings_per_run"]
    items = []
    for a in summary.get("alerts", []):
        sev = SEVERITY.get(a["severity"], "low")
        who = f"{a['src'] or 'an unparsed address'} to {a['dst'] or 'an unparsed address'}" + (f" port {a['port']}" if a["port"] else "")
        items.append({"key": f"sensor-alert|{a['sid']}|{a['src']}|{a['dst']}|{a['port']}|{now[:10]}", "time": now, "severity": sev,
                      "title": clean_reason("Sensor alert: " + a["signature"], 100),
                      "desc": clean_reason(f"The sensor's Suricata raised an alert ({a['count']} times in this window) from {who}. Category: {a['category']}.", 240),
                      "type": "sensor_alert", "category": "detection",
                      "data": {"source": a["src"] or "-", "destination": a["dst"] or "-", "port": str(a["port"] or 0), "sid": str(a["sid"]), "count": str(a["count"])}})
    for n in summary.get("notices", []):
        items.append({"key": f"sensor-notice|{n['note']}|{n['src']}|{n['dst']}|{now[:10]}", "time": now, "severity": "medium",
                      "title": clean_reason("Sensor notice: " + n["note"], 100),
                      "desc": clean_reason(f"The sensor's Zeek raised a notice ({n['count']} times in this window) about {n['src'] or 'an unparsed address'} to "
                                         f"{n['dst'] or 'an unparsed address'}. Message: {n['msg']}", 240),
                      "type": "sensor_notice", "category": "detection",
                      "data": {"source": n["src"] or "-", "destination": n["dst"] or "-", "note": n["note"], "count": str(n["count"])}})
    if len(items) <= cap:
        return items
    kept = items[:cap]
    kept.append({"key": f"sensor-flood|{now[:13]}", "time": now, "severity": "medium", "title": "Sensor flood: more alerts than the per-run limit",
                 "desc": f"The sensor reported {len(items)} distinct alerts and notices in one window; the first {cap} are findings and {len(items) - cap} were left in the sensor's own logs.",
                 "type": "sensor_flood", "category": "self", "data": {"total": str(len(items)), "kept": str(cap)}})
    return kept
