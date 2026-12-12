"""The adapter (risk-design build step 5): what the existing heuristics and findings already say becomes observations, so the release adds value with no new
detection. Fixed code only. Every value read from a log is hostile: an address is parsed, a path or key is cut and cleaned, an unknown shape is skipped
and counted, and one bad row never stops the rest.

Two rules keep a score honest:
  * the evidence key is FIXED per rule (a constant, a decoy path, a login path, a fingerprint key), never a count or a time, so the same behaviour seen
    again folds into the same observation and adds nothing;
  * a row that names no entity, or a rule the registry does not know, is dropped and counted: nothing is guessed."""
from . import attack, riskdata
from .untrusted import clean_text, is_special_address, parse_ip

GUARDDUTY_FAMILIES = (          # a static, ordered map from a finding type to an ATT&CK family of attack.py (type names: check against GuardDuty)
    ("BruteForce", "brute_force"), ("Portscan", "portscan"), ("NetworkPortUnusual", "unusual_port"), ("CryptoCurrency", "mining"),
    ("DNSDataExfiltration", "dns_exfiltration"), ("InstanceCredentialExfiltration", "instance_credentials"), ("C&CActivity", "command_and_control"),
    ("Exfiltration:S3", "s3_exfiltration"))
SENSOR_SEVERITY = {"high": "high", "medium": "medium", "low": "low"}


def make_observation(entity, rule, evidence, first, last, now, variant=None, points=None):
    """One observation for `entity` and `rule`, or None if the rule is unknown. The ATT&CK mapping, class and points come from the registry; a rule whose
    points depend on the case (a profile combination, a vulnerability class) passes them, never above the rule's shipped maximum."""
    r = riskdata.RULES.get(rule)
    if r is None or not isinstance(entity, str):
        return None
    ev = clean_text(evidence, riskdata.MAX_EVIDENCE).strip() or "-"
    m = attack.mapping(r["attack"], variant or _variant(rule, r))
    pts = r["points"] if points is None else min(points, r["max"])
    return {"entity": entity, "rule": rule, "evidence": ev, **m, "class": r["class"], "points": pts, "first": first, "last": last,
            "days": sorted({first[:10], last[:10]}), "seen": now}


def _variant(rule, r):
    return r["variant"]


def _addr(ip):
    p = parse_ip(ip) if isinstance(ip, str) else None
    return None if p is None else "addr:" + (_v6_net(p) if ":" in p else p)


def _v6_net(p):
    """An IPv6 client is one entity per /64 (design 2.2)."""
    import ipaddress
    return str(ipaddress.ip_network(p + "/64", strict=False).network_address) + "/64"


def _times(summary, ip):
    """(first, last) of an address in a summary: its own row if it has one, else the summary's window. None if neither."""
    for a in summary.get("addresses", []):
        if isinstance(a, dict) and a.get("ip") == ip and a.get("first") and a.get("last"):
            return a["first"], a["last"]
    for a in (summary.get("access") or {}).get("addresses", []):             # an access-log row carries its own first and last time
        if isinstance(a, dict) and a.get("ip") == ip and a.get("first") and a.get("last"):
            return a["first"], a["last"]
    w = summary.get("window") or {}
    if w.get("start") and w.get("end"):
        return w["start"], w["end"]
    return None


def _actor_addresses(summary, key):
    for a in summary.get("actors", []):
        if isinstance(a, dict) and a.get("key") == key:
            return list(a.get("address_list") or [])
    return []


def from_proposals(proposals, summary, now):
    """Observations from one window's heuristic proposals. Returns (observations, skipped): `skipped` counts proposals that named no usable entity."""
    out, skipped = {}, 0
    for p in proposals:
        try:
            name = p["source"]["name"]
            if p["kind"] == "decoy_path" or name == "guardduty":
                continue                                  # a decoy path is not an entity; GuardDuty comes in through its own finding
            rule = name if name in riskdata.RULES else None
            if rule is None:
                skipped += 1
                continue
            ips, evid = [], None
            for row in p["evidence"]:
                t, key = row["table"], str(row["key"])
                if t in ("addresses", "access"):
                    ips.append(key.split(" ")[0])
                elif t in ("decoy_hits", "login"):
                    ips.append(key.split(" ")[0])
                    evid = evid or (key.split(" ", 1)[1] if " " in key else None)
                elif t == "actors":
                    ips += _actor_addresses(summary, key)
                    evid = evid or key
            ips = [i for i in dict.fromkeys(ips) if isinstance(i, str)]
            if rule in ("decoy_hit", "decoy_hit_browser", "login_pressure", "credential_stuffing", "rotating_actor"):
                evid = evid or "-"
            else:
                evid = {"loud_address": "volume", "probing": "path scan", "path_mutation": "path mutation", "feedback_probing": "answer-driven",
                        "failed_logins": "failed logins"}.get(rule, "-")
            if p["kind"] == "rate_limit" and rule == "login_pressure":
                evid = p["fields"].get("path_prefix", evid)
            if not ips:
                skipped += 1
                continue
            for ip in ips:
                ent = _addr(ip)
                t = _times(summary, ip) if ent else None
                if ent is None or t is None:
                    skipped += 1
                    continue
                o = make_observation(ent, rule, evid, t[0], t[1], now)
                if o:
                    out[(o["entity"], o["rule"], o["evidence"])] = o
        except (KeyError, TypeError, AttributeError, ValueError):
            skipped += 1
    return [out[k] for k in sorted(out)], skipped


def _guardduty_family(t):
    for sub, fam in GUARDDUTY_FAMILIES:
        if sub in t:
            return fam
    return None


def from_finding(f, now):
    """Observations from one generic finding (first-seen, GuardDuty or sensor, as written under findings/). [] for a finding it does not know."""
    try:
        typ, data, when = f["type"], f.get("data") or {}, f["time"]
        if not (isinstance(when, str) and len(when) == 20):
            return []
        if typ == "first_time_outbound" or typ in ("new_port", "new_country", "rare_destination"):
            src, dst, port = clean_text(data.get("source"), 90), clean_text(data.get("destination"), 60), clean_text(data.get("port"), 6)
            kind = str(f.get("key", "")).split("|", 1)[0]
            rule = {"first-outbound": "first_outbound_ssh", "new_port": "new_port", "new_country": "new_country", "rare_destination": "rare_destination"}.get(kind)
            if rule is None or not src:
                return []
            o = make_observation("inst:" + src, rule, {"new_port": f"port {port}"}.get(rule, f"{dst}|{port}"), when, when, now)
            return [o] if o else []
        if typ == "guardduty":
            sev = {"high": "guardduty_high", "medium": "guardduty_medium", "low": "guardduty_low"}.get(f.get("severity"))
            if sev is None:
                return []
            gtype = clean_text(data.get("type"), 80)
            fam = _guardduty_family(gtype)
            ents = []
            if data.get("instance"):
                ents.append("inst:" + clean_text(data["instance"], 60))
            rem = data.get("remote")
            if rem and parse_ip(rem) and not is_special_address(rem):
                ents.append(_addr(rem))
            out = []
            for e in ents:
                o = make_observation(e, sev, gtype or "-", when, when, now)
                if o:
                    if fam:
                        o.update(attack.mapping("guardduty", fam))
                    out.append(o)
            return out
        if typ in ("sensor_alert", "sensor_notice"):
            src, dst = data.get("source"), data.get("destination")
            ent = next((_addr(x) for x in (src, dst) if isinstance(x, str) and parse_ip(x) and not is_special_address(x)), None)
            if ent is None and isinstance(src, str) and parse_ip(src):
                ent = "inst:" + parse_ip(src)
            if ent is None:
                return []
            if typ == "sensor_notice":
                o = make_observation(ent, "sensor_notice", clean_text(data.get("note"), 100), when, when, now)
            else:
                rule = {"high": "sensor_alert_high", "medium": "sensor_alert_medium", "low": "sensor_alert_low"}.get(f.get("severity"))
                o = make_observation(ent, rule, "sid " + clean_text(data.get("sid"), 12), when, when, now) if rule else None
            return [o] if o else []
    except (KeyError, TypeError, AttributeError, ValueError):
        return []
    return []
