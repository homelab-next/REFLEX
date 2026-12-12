"""The small static ATT&CK table (risk-design section 9): which detection maps to which tactic and technique, and how sure
that mapping is. Tactic and technique confidence are kept apart, because flow evidence often shows the tactic (data is leaving)
without the technique (how). Only a tactic at `medium` or above counts for breadth and for chain steps. "None" means no
technique (or no tactic) is claimed.

No runtime dependency and no download: ids and names are written here, and a test checks every one against a pinned list of
the ATT&CK version named in `ATTACK_VERSION` (ids, names, tactics; kept with the tests). The mapping of a detection to a
technique, the confidences and the reasons are this product's own wording.

ATT&CK is a registered trademark of The MITRE Corporation. The ids and names below are used under MITRE's terms; the copyright
notice and the licence text are reproduced in the file `NOTICE` at the root of this repository.

The table holds rows for detections that are not built yet (they are data for the steps that build them); a test checks only
that every built rule has a row and that every id and tactic of every row exists in the pinned version."""
from .untrusted import clean_text

ATTACK_VERSION = "20.1"        # check for a newer version at build time: tactic names changed in recent versions
CONFIDENCE = {"low": 1, "medium": 2, "high": 3}
MIN_CONFIDENCE = "medium"      # a tactic needs at least this to count for breadth and chain

# tactic (the pinned data's short name) -> (TA number, display name). The TA numbers are MITRE's published ids.
# TA0040 (Impact) is not named in the pinned local data: check it (it is used only by the T1496 rows).
TACTICS = {
    "reconnaissance": ("TA0043", "Reconnaissance"),
    "initial-access": ("TA0001", "Initial Access"),
    "credential-access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"),
    "lateral-movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"),
    "command-and-control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"),
    "impact": ("TA0040", "Impact"),
}

# technique id -> name (the name is checked against the pinned list)
TECHNIQUES = {
    "T1595": "Active Scanning", "T1595.002": "Vulnerability Scanning", "T1595.003": "Wordlist Scanning",
    "T1594": "Search Victim-Owned Websites", "T1078": "Valid Accounts", "T1078.004": "Cloud Accounts", "T1190": "Exploit Public-Facing Application",
    "T1090": "Proxy", "T1110": "Brute Force", "T1110.001": "Password Guessing", "T1110.004": "Credential Stuffing",
    "T1071": "Application Layer Protocol", "T1071.004": "DNS", "T1572": "Protocol Tunneling", "T1571": "Non-Standard Port",
    "T1021": "Remote Services", "T1552": "Unsecured Credentials", "T1021.001": "Remote Desktop Protocol", "T1021.002": "SMB/Windows Admin Shares", "T1021.004": "SSH", "T1021.006": "Windows Remote Management",
    "T1210": "Exploitation of Remote Services", "T1046": "Network Service Discovery",
    "T1041": "Exfiltration Over C2 Channel", "T1048": "Exfiltration Over Alternative Protocol",
    "T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol", "T1030": "Data Transfer Size Limits", "T1567": "Exfiltration Over Web Service",
    "T1213": "Data from Information Repositories", "T1496": "Resource Hijacking", "T1530": "Data from Cloud Storage",
    "T1552.005": "Cloud Instance Metadata API", "T1105": "Ingress Tool Transfer", "T1580": "Cloud Infrastructure Discovery",
    "T1526": "Cloud Service Discovery",
}


def _r(tactic, tc, tech=None, kc=None, why=""):
    return {"tactic": tactic, "tactic_conf": tc, "technique": tech, "technique_conf": kc, "why": why}


# (mapping key, variant) -> row. The variant is None for the default. A row of the design's table is one key (or several variants).
ROWS = {
    ("decoy_hit", None): _r("reconnaissance", "high", "T1595.003", "medium", "a decoy such as a secrets file may be a credential hunt"),
    ("hint_follow", None): _r("reconnaissance", "high", "T1594", "low", "no technique describes reading a planted hint"),
    ("honeytoken", None): _r("initial-access", "medium", "T1078", "low", "an attempt to use a found credential"),
    ("loud_address", None): _r("reconnaissance", "low", "T1595", "low", "may be a flood or a busy client"),
    ("probing", None): _r("reconnaissance", "high", "T1595.003", "medium"),
    ("answer_driven", None): _r("reconnaissance", "medium", "T1595.002", "medium", "the line between probing and exploiting is not visible in logs"),
    ("exploit_attempt", "not_run"): _r("reconnaissance", "medium", "T1595.002", "medium"),
    ("exploit_attempt", None): _r("initial-access", "medium", "T1190", "medium", "an attempt; success is not seen"),
    ("reached_by_exploit", None): _r("initial-access", "medium", "T1190", "low", "the same, on the instance"),
    ("profile", None): _r(None, None, None, None, "they describe a client, not a technique"),
    ("rotating", None): _r("command-and-control", "low", "T1090", "low", "ATT&CK's proxy technique is about a victim's traffic; here it is the attacker's own addresses"),
    ("login_pressure", None): _r("credential-access", "medium", "T1110", "medium"),
    ("failed_logins", None): _r("credential-access", "medium", "T1110.001", "medium"),
    ("credential_stuffing", None): _r("credential-access", "medium", "T1110.004", "medium", "logs do not hold the password, so spraying (T1110.003) looks the same"),
    ("exploit_callback", None): _r("command-and-control", "medium", "T1071", "low", "the protocol is unknown; it may be a tool download (T1105)"),
    ("first_outbound_ssh", None): _r("command-and-control", "low", "T1572", "low", "one new SSH connection does not say why"),
    ("new_port", None): _r("command-and-control", "low", "T1571", "low", "flow logs give the port, not the protocol on it"),
    ("new_country", None): _r(None, None),
    ("rare_destination", None): _r(None, None),
    ("east_west_new", "ssh"): _r("lateral-movement", "medium", "T1021.004", "medium"),
    ("east_west_new", "rdp"): _r("lateral-movement", "medium", "T1021.001", "medium"),
    ("east_west_new", "smb"): _r("lateral-movement", "medium", "T1021.002", "medium"),
    ("east_west_new", "winrm"): _r("lateral-movement", "medium", "T1021.006", "medium"),
    ("east_west_new", "database"): _r("lateral-movement", "low", "T1210", "low", "may be an ordinary query path used by an intruder"),
    ("hassh_new", None): _r("lateral-movement", "low", "T1021.004", "low"),
    ("internal_fanout", None): _r("discovery", "medium", "T1046", "medium"),
    ("bulk_egress", None): _r("exfiltration", "medium", "T1041", "low", "the channel is unknown"),
    ("new_destination_volume", "burst"): _r("exfiltration", "medium", "T1048", "low", "may be a web service (T1567)"),
    ("new_destination_volume", "daily"): _r("exfiltration", "low", "T1030", "low"),
    ("large_response", None): _r("collection", "medium", "T1213", "low", "ATT&CK has no clean entry for data pulled through the application's own answers"),
    ("dns_tunnel", None): _r("exfiltration", "medium", "T1048.003", "medium", "T1071.004 DNS when little is carried out"),
    # GuardDuty, by finding family (a static per-type map: REFLEX did not see the evidence)
    ("guardduty", "brute_force"): _r("credential-access", "low", "T1110", "low", "REFLEX did not see the evidence"),
    ("guardduty", "command_and_control"): _r("command-and-control", "low", "T1071", "low", "REFLEX did not see the evidence"),
    ("guardduty", "dns_exfiltration"): _r("exfiltration", "low", "T1048.003", "low", "REFLEX did not see the evidence"),
    ("guardduty", "unusual_port"): _r("command-and-control", "low", "T1571", "low", "REFLEX did not see the evidence"),
    ("guardduty", "mining"): _r("impact", "low", "T1496", "low", "REFLEX did not see the evidence"),
    ("guardduty", "s3_exfiltration"): _r("collection", "low", "T1530", "low", "REFLEX did not see the evidence"),
    ("guardduty", "instance_credentials"): _r("credential-access", "low", "T1552.005", "low", "REFLEX did not see the evidence"),
    ("guardduty", "portscan"): _r("discovery", "low", "T1046", "low", "REFLEX did not see the evidence"),
    ("guardduty", None): _r(None, None, None, None, "a type with no entry in the static map"),
    ("sensor", None): _r(None, None, None, None, "the rule's own metadata decides, if its id is in this table; none is read yet"),
    ("tool_token", None): _r("reconnaissance", "medium", "T1595.002", "low", "the name says which tool, not what it was doing"),
    ("block_adapt", None): _r("initial-access", "medium", "T1190", "medium", "a developer fixing a blocked request by hand looks the same, once or twice"),
    ("indicator", None): _r(None, None, None, None, "someone else's judgement"),
    ("callback_service", "webhook"): _r("exfiltration", "low", "T1567", "low", "check against the pinned data"),
    ("callback_service", "tunnel"): _r("command-and-control", "low", "T1572", "low"),
    ("model_fetch", None): _r("command-and-control", "low", "T1105", "low", "a download, not yet a use"),
    ("model_fetch", "run"): _r("impact", "low", "T1496", "low", "the machine is then used to run it"),
    ("ct_enum", None): _r("discovery", "medium", "T1580", "low"),
    ("ct_service_enum", None): _r("discovery", "medium", "T1526", "low"),
    ("ct_credentials", None): _r("initial-access", "medium", "T1078.004", "low"),
}


def lookup(key, variant=None):
    """The row for (key, variant), else the key's default row, else None. Never raises."""
    return ROWS.get((key, variant)) or ROWS.get((key, None))


def mapping(key, variant=None):
    """The mapping to stamp on an observation: {tactic, tactic_conf, technique, technique_conf}; all None where nothing is claimed."""
    r = lookup(key, variant)
    if r is None:
        return {"tactic": None, "tactic_conf": None, "technique": None, "technique_conf": None}
    return {k: r[k] for k in ("tactic", "tactic_conf", "technique", "technique_conf")}


def counts_for_chain(conf):
    """True if a tactic of this confidence may count for breadth and chain."""
    return CONFIDENCE.get(conf, 0) >= CONFIDENCE[MIN_CONFIDENCE]


def check_table(pin):
    """Errors for every row whose ids or tactics are not in the pinned list `pin` ({attack_version, tactics, techniques: {id: [name, [tactics]]}}),
    and for tactics or techniques this module names but the pin does not. An empty list means the table is right."""
    e = []
    if pin.get("attack_version") != ATTACK_VERSION:
        e.append(f"pinned list is version {pin.get('attack_version')}, the table says {ATTACK_VERSION}")
    for t in TACTICS:
        if t not in pin["tactics"]:
            e.append(f"tactic {t} is not in the pinned version")
    for tid, name in TECHNIQUES.items():
        p = pin["techniques"].get(tid)
        if p is None:
            e.append(f"{tid} is not in the pinned version")
        elif p[0] != name:
            e.append(f"{tid} is named {p[0]!r} in the pinned version, {name!r} here")
    for (key, variant), r in sorted(ROWS.items(), key=lambda x: (x[0][0], x[0][1] or "")):
        if r["tactic"] is not None and r["tactic"] not in TACTICS:
            e.append(f"{key}/{variant}: tactic {r['tactic']} is not a tactic of this table")
        if (r["tactic"] is None) != (r["tactic_conf"] is None) or (r["technique"] is None) != (r["technique_conf"] is None):
            e.append(f"{key}/{variant}: a tactic or technique and its confidence go together")
        for c in (r["tactic_conf"], r["technique_conf"]):
            if c is not None and c not in CONFIDENCE:
                e.append(f"{key}/{variant}: confidence {c!r} is not low, medium or high")
        if r["technique"] is not None:
            if r["technique"] not in TECHNIQUES:
                e.append(f"{key}/{variant}: {r['technique']} is not in this module's technique names")
            else:
                p = pin["techniques"].get(r["technique"])
                if p is not None and r["tactic"] is not None and r["tactic"] not in p[1]:
                    e.append(f"{key}/{variant}: {r['technique']} does not belong to tactic {r['tactic']} in the pinned version")
    return e


def attack_objects(maps):
    """OCSF `finding_info.attacks[]` entries for the distinct (tactic, technique) pairs in `maps` (dicts as `mapping` returns, with
    the technique's name resolved here). One entry per distinct pair, sorted. Every string is ours, but is cleaned all the same."""
    seen, out = set(), []
    for m in maps:
        tac, tech = m.get("tactic"), m.get("technique")
        if tac not in TACTICS or (tech is not None and tech not in TECHNIQUES):
            continue
        if (tac, tech) in seen:
            continue
        seen.add((tac, tech))
        uid, name = TACTICS[tac]
        o = {"tactic": {"uid": uid, "name": name}, "version": ATTACK_VERSION}
        if tech:
            base = tech.split(".")[0]
            if base != tech:
                o["technique"] = {"uid": base, "name": clean_text(TECHNIQUES.get(base, ""), 100)}
                o["sub_technique"] = {"uid": tech, "name": clean_text(TECHNIQUES[tech], 100)}
            else:
                o["technique"] = {"uid": tech, "name": clean_text(TECHNIQUES[tech], 100)}
        out.append(o)
    return sorted(out, key=lambda o: (o["tactic"]["uid"], o.get("technique", {}).get("uid", ""), o.get("sub_technique", {}).get("uid", "")))
