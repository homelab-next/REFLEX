"""The data of the risk scorer (risk-design sections 1, 4.4, 9 and 10.5): the rule registry with its points, the windows, the caps, the
"follows" table and the signal data pack. Data, not logic: a later step adds a rule by adding one entry to `RULES` (and its row to the
ATT&CK table in `attack.py`); nothing in the scorer names a rule.

EVERY NUMBER HERE IS A STARTING VALUE, UNCALIBRATED. None has met real traffic. Findings and docs say so wherever they show one
(`STARTING_VALUES_NOTE`) until a person approves a baseline (a later step)."""

from . import risksignals

STARTING_VALUES_NOTE = "starting values, uncalibrated: no points value or threshold here has met real traffic"

# ---- classes ------------------------------------------------------------------------------------------------------------
CLASSES = ("deception", "heavy", "normal")          # the class decides two things: whether the habit discount may apply (normal only) and
                                                    # whether a signal may open an episode alone (a rule marked `alone`)

# ---- the rule registry --------------------------------------------------------------------------------------------------
# points: the base value. max: the most a customer may raise it to (they may always lower it). alone: opens an episode whatever the threshold;
# a customer may not add a rule to the alone list. attack/variant: the row of the ATT&CK table the observation is stamped with.
# `label` is a short fixed phrase for findings (never text from a log).
def _rule(points, cls, attack, variant=None, alone=False, label="", max_points=None):
    return {"points": points, "class": cls, "alone": alone, "attack": attack, "variant": variant, "label": label,
            "max": max_points if max_points is not None else int(points * 1.5)}


RULES = {
    # the existing heuristics (design section 9: "become observations"; the design names no points for them, these are this build's starting values)
    "decoy_hit": _rule(60, "deception", "decoy_hit", alone=True, label="a decoy path was requested by a request that does not look like a browser's"),
    "decoy_hit_browser": _rule(15, "normal", "decoy_hit", label="a decoy path was requested by a request that looks like a browser's (may be a planted link)"),
    "loud_address": _rule(10, "normal", "loud_address", label="one address sent far more requests than usual"),
    "probing": _rule(25, "normal", "probing", label="one address asked for many distinct paths no other client asked for"),
    "path_mutation": _rule(25, "normal", "answer_driven", label="requests that are each a small edit of the one before, quickly"),
    "feedback_probing": _rule(25, "normal", "answer_driven", label="after answers that said no, the next request was a small edit of the failed one"),
    "rotating_actor": _rule(20, "normal", "rotating", label="one client fingerprint used many addresses for the same paths"),
    "login_pressure": _rule(15, "normal", "login_pressure", label="many requests to a login path from one address"),
    "failed_logins": _rule(15, "normal", "failed_logins", label="one address failed to log in many times"),
    "credential_stuffing": _rule(25, "normal", "credential_stuffing", label="many addresses failed to log in a few times each on one login path"),
    "first_outbound_ssh": _rule(15, "normal", "first_outbound_ssh", label="the first outbound SSH connection from this machine"),
    "new_port": _rule(8, "normal", "new_port", label="a destination port this machine never used"),
    "new_country": _rule(8, "normal", "new_country", label="a country this machine never reached"),
    "rare_destination": _rule(5, "normal", "rare_destination", label="a destination few machines use"),
    # GuardDuty (design 7.4): High 40 heavy and alone, Medium 20 heavy, Low 8
    "guardduty_high": _rule(40, "heavy", "guardduty", alone=True, label="GuardDuty reported a High finding"),
    "guardduty_medium": _rule(20, "heavy", "guardduty", label="GuardDuty reported a Medium finding"),
    "guardduty_low": _rule(8, "normal", "guardduty", label="GuardDuty reported a Low finding"),
    # the optional sensor (design 7.4): 30 heavy, 15, 5
    "sensor_alert_high": _rule(30, "heavy", "sensor", label="the sensor raised a high-severity alert"),
    "sensor_alert_medium": _rule(15, "normal", "sensor", label="the sensor raised a medium-severity alert"),
    "sensor_alert_low": _rule(5, "normal", "sensor", label="the sensor raised a low-severity alert"),
    "sensor_notice": _rule(15, "normal", "sensor", label="the sensor raised a notice"),
    # ---- step 7: the client profile and the names (design 4.0, 4.3, 17.2, 17.3). The names are brittle; the profile traits are medium and never open an episode alone.
    "tool_token": _rule(50, "heavy", "tool_token", alone=True, label="the user agent carries the name of an attack tool", max_points=75),
    "probe_marker": _rule(45, "heavy", "tool_token", alone=True, label="the request carries a framework's own probe marker or header", max_points=70),
    "probe_marker_weak": _rule(20, "normal", "tool_token", label="the request carries an unsigned token or asks for an AI assistant's file", max_points=49),
    "ua_tls_mismatch": _rule(15, "normal", "profile", label="a browser user agent on the TLS handshake of a script library", max_points=30),
    "platform_shift": _rule(8, "normal", "profile", label="one TLS fingerprint claimed several platforms in minutes", max_points=16),
    "script_ua": _rule(5, "normal", "profile", label="a script or library user agent asked for a page", max_points=10),
    "fp_fanout": _rule(10, "normal", "profile", label="one rare TLS fingerprint came from many addresses or tools in minutes", max_points=20),
    "indicator": _rule(15, "normal", "indicator", label="a value on the customer's own list of suspect values", max_points=30),
    "profile_combo": _rule(45, "normal", "profile", label="several different client-profile traits from one client in minutes", max_points=49),
    "ai_agent_attack": _rule(8, "normal", "profile", label="a person's own AI agent was seen with attack traffic from the same client", max_points=16),
    "rotation_continuity": _rule(20, "normal", "rotating", label="addresses were joined into one actor by a strong link", max_points=40),
    # ---- step 8 of the batch (B): the other inbound rules
    "block_adapt": _rule(35, "normal", "block_adapt", label="after WAF blocked a request, the same client came back to the route with a changed shape", max_points=49),
    "exploit_attempt": _rule(8, "normal", "exploit_attempt", label="a request matched a managed rule group's exploit label", max_points=40),
    # ---- step 10: pivoting (design 6.2, 17.4)
    "reached_by_exploit": _rule(15, "normal", "reached_by_exploit", label="a request with an exploit signal that WAF let through reached this instance", max_points=30),
    "exploit_callback": _rule(45, "heavy", "exploit_callback", alone=True, label="after an exploit signal reached it, this instance opened a connection it never had", max_points=70),
    "exploit_callback_prober": _rule(60, "heavy", "exploit_callback", alone=True, label="this instance connected out to an address that sent it payload requests", max_points=90),
    "east_west_new": _rule(20, "normal", "east_west_new", variant="ssh", label="a first connection to a private address on a remote-access or data port", max_points=40),
    "internal_fanout": _rule(25, "normal", "internal_fanout", label="this instance tried many private addresses or ports it never contacted", max_points=49),
    # ---- step 11: exfiltration (design 7.1); fixed floors, no baseline
    "bulk_egress": _rule(40, "normal", "bulk_egress", label="far more bytes than the fixed floor left this instance for public addresses", max_points=49),
    "new_destination_volume_burst": _rule(45, "heavy", "new_destination_volume", variant="burst", alone=True, label="a destination new in the last day received a large volume in an hour", max_points=70),
    "new_destination_volume_daily": _rule(12, "normal", "new_destination_volume", variant="daily", label="a destination new in the last month received a large volume in a day", max_points=24),
    "large_response": _rule(25, "normal", "large_response", label="one client was sent far more bytes than the fixed floor, or fetched very many objects", max_points=49),
}

# ---- the windows (design 1.2) --------------------------------------------------------------------------------------------
# seconds: the window's length on EVENT time. half_life_hours: the decay of an observation's value by the age of its last sighting (None: none).
WINDOWS = {
    "10m": {"seconds": 600, "half_life_hours": None},       # primary: the fast chain
    "1h": {"seconds": 3600, "half_life_hours": None},
    "24h": {"seconds": 86400, "half_life_hours": 12},        # second net
    "7d": {"seconds": 604800, "half_life_hours": 84},        # second net: catches one signal a day
}

# ---- caps, breadth, chain (design 1.3) -----------------------------------------------------------------------------------
CAPS = {"rule": 40, "technique": 50, "tactic": 60, "chain": 45}
STAGE_MIN_POINTS = 8                                          # a tactic counts as a stage (breadth, chain) with at least this many points after caps
BREADTH = {1: 1.0, 2: 1.25, 3: 1.5, 4: 1.75}                  # four or more x1.75
CHAIN_STEP = 8
CHAIN_FAST_STEP = 15
CHAIN_FAST_SECONDS = 600
HABIT_FACTOR = 0.25

# which tactic may follow which (design 1.3). A handful of technique-level entries may add steps this table lacks: TECHNIQUE_FOLLOWS is where they go
# (it is empty: the design names none, and none is invented here).
FOLLOWS = {
    "reconnaissance": {"initial-access"},
    "initial-access": {"command-and-control", "discovery", "credential-access"},
    "command-and-control": {"discovery", "exfiltration"},
    "credential-access": {"lateral-movement", "initial-access"},
    "discovery": {"lateral-movement", "exfiltration"},
    "lateral-movement": {"collection", "exfiltration"},
    "collection": {"exfiltration"},
}
TECHNIQUE_FOLLOWS = {}          # {(technique, technique): True}, checked before the tactic table

# ---- thresholds and limits (design 1.5, 1.6, 2.2, 10.5) ------------------------------------------------------------------
# Before any baseline is approved these apply to every window and every finding says "uncalibrated".
THRESHOLDS = {"open": 50, "escalate": 90}
CLOSE_SHARE = 0.6                  # an episode closes when every window is below this share of `open` ...
CLOSE_AFTER_HOURS = 24             # ... for this long
UPDATE_MINUTES = 15                # at most one update event per episode in this time
LIMITS = {"max_open_episodes": 200, "opens_per_hour": 20, "write_budget_per_hour": 3000, "max_new_entities_per_run": 100,
          "max_queue_age_minutes": 10, "run_seconds": 90, "max_future_minutes": 10, "max_late_days": 7, "bucket_minutes": 10,
          "max_new_entities_per_hour": 300}
# The share of the hourly write budget each tier of the flood order may use (0.4.0), and the share held back for deception. A tier takes from its own share AND from the shared total,
# so no kind of observation can use the whole hour: a flood of new entities, or of signals anyone can send, leaves the rest of the order its room.
TIER_SHARES = {"heavy": 0.4, "open": 0.4, "known": 0.3, "new": 0.2}
OBS_RETENTION_DAYS = 8             # an observation row is kept this long after `last`
STATE_RETENTION_DAYS = 15
EPISODE_RETENTION_DAYS = 90
MAX_EVIDENCE = 120                 # a cleaned evidence key is cut here

# ---- the signal data pack (design 4.4): data with a version, never code --------------------------------------------------
# Later steps add their sections (script-class tool names, model-hub domains, pivot ports...). A customer may replace the pack through the
# `/<prefix>/signals` parameter; `check_signals` is the shape such a replacement must have.
SIGNALS = risksignals.shipped()      # src/reflex/signals.json: reviewed data, each value with source, date and confidence
SIGNAL_SECTIONS = risksignals.SECTIONS


def points_of(rule, risk_policy=None):
    """The base points of `rule` after the customer's `risk.points` override: lowered freely, raised only up to the rule's shipped maximum.
    A rule that is not in the registry has no points (an unknown rule is never scored)."""
    r = RULES.get(rule)
    if r is None:
        return 0
    over = (risk_policy or {}).get("points", {}).get(rule)
    if isinstance(over, (int, float)) and not isinstance(over, bool) and over >= 0:
        return min(over, r["max"])
    return r["points"]


def thresholds_of(risk_policy=None):
    t = (risk_policy or {}).get("thresholds") or {}
    return {k: t.get(k, v) for k, v in THRESHOLDS.items()}


def check_registry(rules=None, open_threshold=None):
    """Errors in a rule registry. The safety rule it holds: a rule that is not `alone` can never open an episode by itself at the starting
    threshold (its points, at their shipped maximum, stay under `open`), so a single ordinary observation is never an episode."""
    rules = RULES if rules is None else rules
    op = THRESHOLDS["open"] if open_threshold is None else open_threshold
    e = []
    for name, r in sorted(rules.items()):
        if not (isinstance(name, str) and name.replace("_", "").isalnum() and name == name.lower()):
            e.append(f"rule name {name!r} must be lower-case letters, digits and underscores")
        if set(r) != {"points", "class", "alone", "attack", "variant", "label", "max"}:
            e.append(f"{name}: keys are wrong: {sorted(r)}")
            continue
        if r["class"] not in CLASSES:
            e.append(f"{name}: class must be one of {CLASSES}")
        if not (isinstance(r["points"], (int, float)) and not isinstance(r["points"], bool) and 0 < r["points"] <= 100):
            e.append(f"{name}: points must be 1..100")
        if not (isinstance(r["max"], (int, float)) and r["max"] >= r["points"]):
            e.append(f"{name}: max must be at least the points")
        if not isinstance(r["alone"], bool):
            e.append(f"{name}: alone must be true or false")
        if r["alone"] and r["class"] == "normal":
            e.append(f"{name}: a normal rule may not be alone (only deception and heavy signals open an episode by themselves)")
        if not r["alone"] and isinstance(r["max"], (int, float)) and r["max"] >= op:
            e.append(f"{name}: a rule that is not alone must stay under the open threshold ({op}) even at its maximum, so one observation never opens an episode")
        if not (isinstance(r["label"], str) and 1 <= len(r["label"]) <= 160):
            e.append(f"{name}: label must be 1..160 characters of fixed text")
    return e


def check_signals(doc):
    """The shape of a signal pack (the shipped one or a customer's replacement). Unknown sections are refused; every token and marker is checked."""
    return risksignals.check_pack(doc)


def settings_of(risk_policy=None):
    """The scorer's settings: the customer's `risk` section over the shipped values, section by section (a customer who sets one cap keeps the others)."""
    rp = risk_policy or {}
    caps = {**CAPS, **{k: v for k, v in (rp.get("caps") or {}).items() if k in CAPS}}
    hl = {w: v["half_life_hours"] for w, v in WINDOWS.items() if v["half_life_hours"]}
    hl.update({k: v for k, v in (rp.get("half_life_hours") or {}).items() if k in hl})
    return {"caps": caps, "half_life_hours": hl, "points": dict(rp.get("points") or {}), "thresholds": thresholds_of(rp)}
