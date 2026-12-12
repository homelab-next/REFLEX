"""The signal data pack (risk-design 4.4, 17.1): tool names, probe markers, TLS client families, script-class names, people's own AI agents, pivot ports.
DATA, NOT CODE: `signals.json` ships with the release; nothing here pulls anything. Every value keeps its source, the date it was observed and a
confidence. A customer's own tokens come from the policy (`inline.tool_tokens`); the two are merged by `effective_tokens`.

The tool-token and probe-marker values, and the JA4 cipher parts, are a reviewed subset of the MIT-licensed ThreatDefence set (commit a14be114); the copyright
notice and the licence text are in `NOTICE` and in the `licence` key of the file itself, so that a copy of either carries them. No address list is shipped.

A value read from a log is hostile, a value in this file is reviewed text: both are still length-limited here."""
import json
import re
from functools import lru_cache
from pathlib import Path

MATCHES = ("exact", "starts_with", "contains", "word")
CASES = ("sensitive", "insensitive")
ACTIONS = ("off", "count", "block")
CONF = ("low", "medium", "high")
WORD_RE = re.compile(r"[A-Za-z0-9_]+")
MAX_TOKEN = 60
MIN_TOKEN = 4
MAX_CUSTOMER_TOKENS = 20                       # one WAF rule each in the shadow group, so the count is small
DATE_RE = re.compile(r"^\d{4}-\d\d-\d\d$")
# ordinary words (browser, platform and runtime names): never a token, whatever the match kind (design 4.0)
ORDINARY = frozenset({"mozilla", "chrome", "chromium", "safari", "firefox", "edge", "opera", "windows", "linux", "macintosh", "android", "iphone", "ipad",
                      "python", "java", "node", "nodejs", "ruby", "perl", "golang", "dotnet", "curl", "wget", "apple", "webkit", "gecko", "khtml", "like",
                      "compatible", "version", "applewebkit", "mobile", "linux x86_64", "x11", "win64", "x64"})
SECTIONS = ("tool_tokens", "probe_markers", "ja4_families", "script_ua", "ai_agents", "pivot_ports")
FILE = Path(__file__).with_name("signals.json")


@lru_cache(maxsize=1)
def shipped():
    return json.loads(FILE.read_text())


def _printable(s, lo, hi):
    return isinstance(s, str) and lo <= len(s) <= hi and all(32 <= ord(c) < 127 for c in s)


def check_token(e, shipped_entry=False):
    """Errors in one tool-token entry: {token, match, case, [action,] source, observed, [confidence, note]}."""
    if not isinstance(e, dict):
        return ["a token entry must be an object"]
    errs = []
    want = {"token", "match", "case", "source", "observed"}
    allowed = want | {"action", "confidence", "note"}
    if not (want <= set(e) <= allowed):
        errs.append(f"token entry keys must include {sorted(want)} and may add action, confidence, note; got {sorted(e)}")
        return errs
    if not _printable(e["token"], MIN_TOKEN, MAX_TOKEN):
        errs.append(f"a token must be {MIN_TOKEN}..{MAX_TOKEN} printable characters")
    elif e["token"].strip().lower() in ORDINARY or e["token"].lower().strip(" /0123456789.") in ORDINARY:
        errs.append("a token that is an ordinary browser, platform or runtime name is refused")
    if e["match"] not in MATCHES:
        errs.append(f"match must be one of {MATCHES}")
    elif e["match"] == "word" and isinstance(e["token"], str) and not WORD_RE.fullmatch(e["token"]):
        errs.append("a `word` token may hold only letters, digits and underscores (WAF's contains-word match takes nothing else)")
    if e["case"] not in CASES:
        errs.append(f"case must be one of {CASES}")
    if e.get("action", "count") not in ACTIONS:
        errs.append(f"action must be one of {ACTIONS}")
    if e.get("confidence", "medium") not in CONF:
        errs.append("confidence must be low, medium or high")
    if not _printable(e["source"], 1, 300):
        errs.append("source must be 1..300 printable characters")
    if not (isinstance(e["observed"], str) and DATE_RE.match(e["observed"])):
        errs.append("observed must be a date YYYY-MM-DD")
    if "note" in e and not _printable(e["note"], 0, 300):
        errs.append("note must be at most 300 printable characters")
    if shipped_entry and e.get("action", "count") != "count":
        errs.append("every shipped token starts on count")
    return errs


def check_pack(doc):
    """The shape of a signal pack (the shipped one, or a customer's replacement)."""
    if not isinstance(doc, dict):
        return ["signals must be an object"]
    e = []
    extra = set(doc) - {"version", "note", "sections", "licence"}
    if extra:
        e.append(f"unknown keys {sorted(extra)}")
    if not (isinstance(doc.get("version"), int) and not isinstance(doc.get("version"), bool) and doc["version"] >= 1):
        e.append("version must be an integer of 1 or more")
    sec = doc.get("sections")
    if not isinstance(sec, dict):
        return e + ["sections must be an object"]
    for k in sec:
        if k not in SECTIONS:
            e.append(f"unknown signals section {str(k)[:40]!r}")
    for t in (sec.get("tool_tokens") or []):
        e += check_token(t, shipped_entry=True)
    for m in (sec.get("probe_markers") or []):
        ok = (isinstance(m, dict) and _printable(m.get("value"), 3, 80) and m.get("where") in ("uri", "header_name", "uri_or_authorization")
              and m.get("match") in MATCHES + ("present",) and m.get("case") in CASES and m.get("strength") in ("strong", "weak")
              and m.get("confidence") in CONF and _printable(m.get("source"), 1, 300) and DATE_RE.match(str(m.get("observed"))))
        if not ok:
            e.append("a probe marker needs value, where, match, case, strength, confidence, source and observed")
            break
    for f in (sec.get("ja4_families") or []):
        ok = isinstance(f, dict) and re.fullmatch(r"[a-z_]{2,20}", str(f.get("family"))) and isinstance(f.get("cipher_parts"), list) and f["cipher_parts"] \
            and all(isinstance(p, dict) and re.fullmatch(r"[0-9a-f]{12}", str(p.get("value"))) and p.get("confidence") in CONF and p.get("source") and DATE_RE.match(str(p.get("observed")))
                    for p in f["cipher_parts"])
        if not ok:
            e.append("a ja4 family needs a name and cipher parts of 12 hex digits, each with confidence, source and observed")
            break
    return e


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def ascii_lower(s):
    """What WAF's LOWERCASE transformation does: A to Z only. Python's own lower() also folds the Kelvin sign, the dotted capital I and more, which WAF does not, so the scorer
    and the rule would disagree on a user agent that uses them."""
    return s.translate(_ASCII_LOWER)


def ua_matches(ua, token, match, case):
    """The one test every token goes through (the scorer here, and the same constraint in the WAF rule). `ua` is hostile text: only compared, never interpreted. `exact` is the
    whole value, nothing trimmed (WAF's EXACTLY); case-insensitive means ASCII lower-casing on both sides (WAF's LOWERCASE)."""
    if not isinstance(ua, str) or not ua:
        return False
    a, b = (ua, token) if case == "sensitive" else (ascii_lower(ua), ascii_lower(token))
    if match == "word":                          # WAF's contains-word: the token at the start or end of the value, or next to a character that is not a letter, digit or underscore
        return re.search(r"(?<![A-Za-z0-9_])" + re.escape(b) + r"(?![A-Za-z0-9_])", a) is not None
    if match == "exact":
        return a == b
    if match == "starts_with":
        return a.startswith(b)
    return b in a


def token_key(e):
    return f"{e['match']}|{e['case']}|{e['token']}"


def effective_tokens(pack, policy_entries):
    """{token_key: entry-with-action}: the shipped tokens (each on `count`), overridden or added by the customer's own entries (`action` off, count or block).
    A customer entry that is invalid is skipped (the policy checker refuses it earlier; this keeps a bad one from reaching a rule)."""
    out = {}
    for t in (pack.get("sections", {}).get("tool_tokens") or []):
        if not check_token(t, shipped_entry=True):
            out[token_key(t)] = dict(t, action="count", own=False)
    for t in (policy_entries or []):
        if not check_token(t):
            out[token_key(t)] = dict(t, action=t.get("action", "count"), own=True)
    return out


def ja4_parts(ja4):
    """The readable first part and the cipher part (the middle section) of a JA4: (a, b) or None. `t13d1712h1_ab0a1bf427ad_8e6e362c5eac` -> ('t13d1712h1', 'ab0a1bf427ad')."""
    if not isinstance(ja4, str):
        return None
    p = ja4.split("_")
    if len(p) != 3 or not re.fullmatch(r"[tqd][0-9a-z]{9}", p[0]) or not re.fullmatch(r"[0-9a-f]{12}", p[1]) or not re.fullmatch(r"[0-9a-f]{12}", p[2]):
        return None
    return p[0], p[1]


def family_of(ja4, pack):
    """The client family a JA4's cipher part names ('python', 'go', 'nodejs', 'curl', 'browser_like'), or None. It names a TLS library, never a program."""
    p = ja4_parts(ja4)
    if p is None:
        return None
    for f in pack["sections"].get("ja4_families", []):
        if any(c["value"] == p[1] for c in f["cipher_parts"]):
            return f["family"]
    return None
