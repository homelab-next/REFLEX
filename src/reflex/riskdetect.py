"""The inbound rules of the burst scorer, over WAF log lines (risk-design 4.0, 4.1, 4.3, 16.1, 17.2, 17.3): the attack-tool token, the probe marker, the client
profile and its traits, the combination, `block_adapt`, `exploit_attempt` (in its simplest form: a managed rule group's own labels, no feed, no CVE data) and
the join of an inbound exploit signal to the instance it reached. Fixed code. Every log value is hostile and is only compared, cut or counted.

BOUNDED: at most MAX_CLIENTS addresses are tracked, at most MAX_JA4 fingerprints per address, and the shape history of a route is cut. What a cap drops is counted
in `stats`, never silent.

A fingerprint or a user agent alone never opens an episode and never proposes: the traits are normal-class observations with no technique. The one exception is
a listed attack-tool token (the design's one standing rule) and a framework's own probe marker, which are heavy and alone.

Where there is no baseline yet, a fixed, conservative reading is used and said so (the README's resolved list): "a path a browser asks for", "rare fingerprint"
(no established client in this run sends it), and the points of a managed-rule label."""
import hashlib
import ipaddress
import re

from . import riskadapter, riskwaf, risksignals
from .untrusted import clean_text, overlaps_any, parse_ip

MAX_CLIENTS = 5000
MAX_JA4 = 32                                    # fingerprints tracked per address; the rest share one slot
MAX_ROUTE_KEYS = 3000
MAX_ROUTE_EVENTS = 40
MAX_JOINS_PER_REQUEST = 10
SHARED_FINGERPRINTS = 8                         # distinct fingerprints from one address that make it "shared" (design 3.1)
MAX_BIG_LINES = 200                             # lines over the size limit that are parsed whole in one run; further ones are read by pattern
BRAKE_ORDINARY = 5                              # requests an address must send that match no token before it counts as honest traffic for the brake
BRAKE_MIN_ADDRS = 3                             # distinct honest-looking entities (an established client alone is enough) before a token's block is taken away
COMBO_WINDOW = 600
ADAPT_SECONDS, ADAPT_MIN = 60, 3
COMBO_POINTS = {2: 20, 3: 35, 4: 45}
TRAITS = ("ua_tls_mismatch", "script_ua", "platform_shift", "fp_fanout", "indicator")
ATTACK_RULES = ("tool_token", "probe_marker", "probe_marker_weak", "exploit_attempt", "block_adapt")
SCRIPT_FAMILIES = ("python", "go", "nodejs", "curl")
LABEL_RE = re.compile(r"^awswaf:managed:[A-Za-z0-9:_.-]{3,110}$")      # only a managed group's own label: REFLEX's own decoy and honeytoken labels, and the customer's, are never an exploit class
BENIGN_LABEL_PARTS = ("allow", "http-status", "ipreputation", "anonymousiplist:hostinghp")        # a label that is not an exploit class


def _iso(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _span(d, key, ts):
    cur = d.get(key)
    d[key] = (ts, ts) if cur is None else (min(cur[0], ts), max(cur[1], ts))


def exploit_class(label):
    """The managed-rule label's class name, or None if the label is not one of an AWS or vendor managed rule group's own (the customer's labels are theirs, not ours)."""
    if not (isinstance(label, str) and LABEL_RE.match(label)):
        return None
    low = label.lower()
    if any(b in low for b in BENIGN_LABEL_PARTS):
        return None
    return label.split(":", 2)[-1][:100]


class Client:
    """What one (address, fingerprint) pair did in this run."""
    __slots__ = ("n", "first", "last", "uas", "platforms", "tokens", "probes", "exploit", "mismatch", "script", "ai", "listed", "suspects", "reach", "plain")

    def __init__(self):
        self.n, self.first, self.last = 0, None, None
        self.uas, self.platforms = set(), {}
        self.tokens, self.probes, self.exploit, self.suspects = {}, {}, {}, {}
        self.mismatch = self.script = self.ai = None
        self.listed = False
        self.reach = []                         # [(ts, host, path)] of attack requests WAF let through
        self.plain = []                         # the same for any other request WAF let through (the last 20): joined only if the client's BEHAVIOUR is flagged (design 3.4)

    def merge(self, o):
        self.n += o.n
        self.first = o.first if self.first is None else min(self.first, o.first)
        self.last = o.last if self.last is None else max(self.last, o.last)
        self.uas |= o.uas
        for k, v in o.platforms.items():
            a = self.platforms.get(k)
            self.platforms[k] = v if a is None else (min(a[0], v[0]), max(a[1], v[1]))
        for name in ("tokens", "probes", "exploit", "suspects"):
            for k, v in getattr(o, name).items():
                a = getattr(self, name).get(k)
                getattr(self, name)[k] = v if a is None else (min(a[0], v[0]), max(a[1], v[1]))
        for name in ("mismatch", "script", "ai"):
            v = getattr(o, name)
            a = getattr(self, name)
            if v is not None:
                setattr(self, name, v if a is None else (min(a[0], v[0]), max(a[1], v[1]), v[2] if len(v) > 2 else None))
        self.listed = self.listed or o.listed
        self.reach = (self.reach + o.reach)[:20]
        self.plain = sorted(self.plain + o.plain)[-40:]


class WafCollector:
    def __init__(self, policy, pack=None, established=frozenset(), decoys=()):
        self.pack = pack or risksignals.shipped()
        rp = policy["risk"]
        self.tokens = {k: t for k, t in risksignals.effective_tokens(self.pack, policy["inline"].get("tool_tokens")).items() if t["action"] != "off"}
        self.markers = self.pack["sections"].get("probe_markers", [])
        self.script_names = {fam: [v["value"].lower() for v in vals] for fam, vals in self.pack["sections"].get("script_ua", {}).items()}
        self.ai_agents = self.pack["sections"].get("ai_agents", [])
        self.never = list(policy["never_block"]) + list(policy["known_good"])
        self.proxy = list(policy["proxy_list"])
        self.assets = [a for a in (rp.get("assets") or []) if isinstance(a, dict)]
        self.cust = [e for e in (rp.get("list") or []) if isinstance(e, dict)]
        self.benign = {(e["type"], e["value"].lower() if e["type"] == "ua_token" else e["value"]) for e in self.cust if e.get("class") == "benign"}
        self.suspect = [e for e in self.cust if e.get("class") == "suspect"]
        self.est = set(established)
        self.decoys = set(decoys)
        self._plain = {}                        # client keys that have shown nothing yet, oldest first: what a full table gives up first
        self.clients = {}                       # (ip, ja4 or "") -> Client
        self.routes = {}                        # (ip, ja4, route) -> [(ts, action, shape)]
        self.ja4_addrs = {}                     # ja4 -> {ip: (first, last)}; bounded
        self.ja4_est = {}                       # ja4 -> established addresses seen with it
        self.ja4_tools = {}                     # ja4 -> set of script/browser families claimed
        self.ip_ja4 = {}
        self.ipinfo = {}                        # ip -> what the cluster links read (design 3.2); bounded like the clients
        self.token_hits, self.token_est = {}, {}            # per token: requests that matched, established addresses that matched (the brake reads them)
        self.ip_n, self.ip_tok_n = {}, {}                   # per address: requests, and those that matched any token (the brake needs the ordinary rest)
        self.stats = {"waf_lines": 0, "waf_unreadable": 0, "oversized": 0, "oversized_salvaged": 0, "clients_dropped": 0, "clients_evicted": 0, "interesting_dropped": 0, "listed_skipped": 0, "routes_dropped": 0}
        self._listed_cache, self._proxy_cache = {}, {}
        self.max_clients = MAX_CLIENTS

    def _info(self, r, ip, ts, ja4):
        inf = self.ipinfo.get(ip)
        if inf is None:
            if len(self.ipinfo) >= self.max_clients:
                return
            inf = self.ipinfo[ip] = {"first": None, "last": None, "paths": set(), "uas": set(), "hdr": set(), "ja4": set()}
        req = clean_text(r["uri"] + ("?" + r["args"] if r["args"] else ""), 200)
        if inf["first"] is None or ts < inf["first"][0]:
            inf["first"] = (ts, req)
        if inf["last"] is None or ts >= inf["last"][0]:
            inf["last"] = (ts, req)
        if len(inf["paths"]) < 30:
            inf["paths"].add(clean_text(r["uri"].split("?", 1)[0], 120))
        if len(inf["uas"]) < 3:
            inf["uas"].add(clean_text(r["ua"], 120))
        if len(inf["hdr"]) < 40:
            inf["hdr"] |= {h for h in r["headers"] if h not in ("host", "content-length")}
        if ja4 and len(inf["ja4"]) < MAX_JA4:
            inf["ja4"].add(ja4)

    # ---- classification -----------------------------------------------------------------------------------------------
    def _listed(self, ip):
        v = self._listed_cache.get(ip)
        if v is None:
            v = self._listed_cache[ip] = overlaps_any(ipaddress.ip_network(ip), self.never)
        return v

    def _is_proxy(self, ip):
        v = self._proxy_cache.get(ip)
        if v is None:
            v = self._proxy_cache[ip] = overlaps_any(ipaddress.ip_network(ip), self.proxy)
        return v

    def _script_family(self, ua):
        low = (ua or "").lower()
        for fam, names in self.script_names.items():
            for n in names:
                if low.startswith(n) or ("/" in low and low.split("/", 1)[0].strip() == n):
                    return fam
        return None

    def _ai_agent(self, ua):
        return any(risksignals.ua_matches(ua, a["value"], a["match"], a["case"]) for a in self.ai_agents)

    def _marker_hits(self, r):
        """[(strength, value)] of the framework probe markers this request carries."""
        raw_uri = r["uri"] + ("?" + r["args"] if r["args"] else "")
        low_uri = raw_uri.lower()
        out = []
        for m in self.markers:
            if m["where"] == "header_name":
                hit = m["value"].lower() in r["headers"]
            else:
                hay = low_uri if m["case"] == "insensitive" else raw_uri
                if m["where"] == "uri_or_authorization":
                    hay = hay + " " + (r["auth"].lower() if m["case"] == "insensitive" else r["auth"])
                needle = m["value"].lower() if m["case"] == "insensitive" else m["value"]
                hit = hay.startswith(needle) if m["match"] == "starts_with" else needle in hay
            if hit:
                out.append((m["strength"], m["value"]))
        return out

    def _interesting(self, r):
        """Does this one line carry something that must never be lost to a full table: an attack-tool token, a probe marker, a managed-rule label, a decoy path, a value on the
        customer's suspect list, or a request that reaches one of the customer's instances? (Only asked when the table is full.)"""
        ua = r["ua"]
        if any(risksignals.ua_matches(ua, t["token"], t["match"], t["case"]) for t in self.tokens.values()):
            return True
        if self._marker_hits(r) or any(exploit_class(lb) for lb in r["labels"]):
            return True
        if r["uri"].split("?", 1)[0] in self.decoys:
            return True
        for e in self.suspect:
            v = e["value"]
            if (e["type"] == "ja4" and r["ja4"] == v) or (e["type"] == "ja3" and r["ja3"] == v) or (e["type"] == "address" and r["ip"] == v) \
                    or (e["type"] == "ua_token" and v.lower() in (ua or "").lower()):
                return True
        return bool(self.assets) and bool(self._instances(r["host"], clean_text(r["uri"].split("?", 1)[0], 100)))

    def _evict_plain(self):
        """Make room by dropping the oldest client that has shown nothing (no token, marker, label, suspect value or reach). False if every client has shown something."""
        if not self._plain:
            return False
        key = next(iter(self._plain))
        del self._plain[key]
        self.clients.pop(key, None)
        self.ipinfo.pop(key[0], None)                      # the address's own summary goes with its client (its next line rebuilds it)
        self.stats["clients_evicted"] += 1
        return True

    # ---- one line -------------------------------------------------------------------------------------------------------
    def feed(self, line):
        r = riskwaf.parse(line, allow_big=self.stats["oversized"] - self.stats["oversized_salvaged"] < MAX_BIG_LINES)
        if r is not None and r["oversized"]:
            self.stats["oversized"] += 1
            self.stats["oversized_salvaged"] += 1 if r["salvaged"] else 0
        if r is None:
            self.stats["waf_unreadable"] += 1
            return
        self.stats["waf_lines"] += 1
        ip, ts, ja4 = r["ip"], r["ts"], r["ja4"] or ""
        key = (ip, ja4 if ja4 else "")
        c = self.clients.get(key)
        if c is None:
            if len(self.clients) >= self.max_clients:
                # a full table: a line that shows a token, marker, label, decoy, suspect value or instance reach always gets a place (the quietest client gives it up)
                if not self._interesting(r):
                    self.stats["clients_dropped"] += 1
                    return
                if not self._evict_plain():
                    self.stats["clients_dropped"] += 1
                    self.stats["interesting_dropped"] += 1
                    return
            if ja4 and self.ip_ja4.get(ip, 0) >= MAX_JA4:        # a hostile client cannot make the table grow with fingerprints: the rest share one slot
                key, ja4 = (ip, ""), ""
                c = self.clients.get(key)
            if c is None:
                self.ip_ja4[ip] = self.ip_ja4.get(ip, 0) + (1 if ja4 else 0)
                c = self.clients[key] = Client()
                c.listed = self._listed(ip)
        c.n += 1
        c.first = ts if c.first is None else min(c.first, ts)
        c.last = ts if c.last is None else max(c.last, ts)
        self._info(r, ip, ts, ja4)
        ua = r["ua"]
        if len(c.uas) < 6:
            c.uas.add(clean_text(ua, 120))
        # a person's own AI agent: logged, no points
        if ua and self._ai_agent(ua):
            _span_t(c, "ai", ts)
        # the attack-tool tokens (one test for every token: match kind and case belong to the entry)
        tok_hit = False
        self.ip_n[ip] = self.ip_n.get(ip, 0) + 1
        for tk, t in self.tokens.items():
            if risksignals.ua_matches(ua, t["token"], t["match"], t["case"]):
                _span(c.tokens, tk, ts)
                if not tok_hit:
                    self.ip_tok_n[ip] = self.ip_tok_n.get(ip, 0) + 1
                tok_hit = True
                self.token_hits[tk] = self.token_hits.get(tk, 0) + 1
                if ip in self.est:
                    self.token_est.setdefault(tk, set()).add(ip)
        # framework probe markers
        strong_hit = False
        for strength, value in self._marker_hits(r):
            _span(c.probes, (strength, value), ts)
            strong_hit = strong_hit or strength == "strong"
        # managed-rule labels: the simplest exploit_attempt
        exp_hit = False
        for lb in r["labels"]:
            cls = exploit_class(lb)
            if cls:
                _span(c.exploit, cls, ts)
                exp_hit = True
        # the customer's own list of suspect values
        for e in self.suspect:
            v = e["value"]
            if (e["type"] == "ja4" and ja4 == v) or (e["type"] == "ja3" and r["ja3"] == v) or (e["type"] == "address" and ip == v) \
                    or (e["type"] == "ua_token" and v.lower() in (ua or "").lower()):
                _span(c.suspects, (e["type"], v), ts)
        # the client profile
        fam = risksignals.family_of(ja4, self.pack) if ja4 else None
        browser = riskwaf.browser_claim(ua)
        if ja4:
            if len(self.ja4_addrs) < 2000 or ja4 in self.ja4_addrs:
                d = self.ja4_addrs.setdefault(ja4, {})
                if len(d) < 200 or ip in d:
                    _span(d, ip, ts)
            if ip in self.est:
                self.ja4_est.setdefault(ja4, set()).add(ip)
            self.ja4_tools.setdefault(ja4, set()).add(self._script_family(ua) or ("browser" if browser else "other"))
        if browser and fam in SCRIPT_FAMILIES and not self._benign("ja4", ja4) and not self._benign("ua_token", ua):
            _span_t(c, "mismatch", ts, fam)
        elif not browser and self._script_family(ua) and riskwaf.page_like(r["uri"]) and not self._benign("ua_token", ua) and not self._benign("ja4", ja4):
            _span_t(c, "script", ts)
        plat = riskwaf.platform_of(ua) if browser else None
        if plat:
            _span(c.platforms, plat, ts)
        # block then change shape (block_adapt): the route history of this address
        route = riskwaf.path_of(r["uri"])
        rk = (ip, ja4, route)
        h = self.routes.get(rk)
        if h is None and len(self.routes) < MAX_ROUTE_KEYS:
            h = self.routes[rk] = []
        elif h is None:
            self.stats["routes_dropped"] += 1
        if h is not None and len(h) < MAX_ROUTE_EVENTS:
            h.append((ts, r["action"], (r["method"], r["ctype"], riskwaf.arg_names(r["args"]))))
        # an attack request that WAF let through (joined to the instance it reached): allowed or counted, never one WAF blocked
        if r["action"] in ("ALLOW", "COUNT") and (tok_hit or strong_hit or exp_hit) and len(c.reach) < 20:
            c.reach.append((ts, r["host"], clean_text(r["uri"].split("?", 1)[0], 100)))
        elif r["action"] in ("ALLOW", "COUNT"):
            c.plain.append((ts, r["host"], clean_text(r["uri"].split("?", 1)[0], 100)))
            if len(c.plain) > 40:
                del c.plain[:20]
        if c.tokens or c.probes or c.exploit or c.suspects or c.reach:
            self._plain.pop(key, None)
        else:
            self._plain.setdefault(key, None)

    def honest_matchers(self, tk):
        """{entity: why} of the clients that matched token `tk` and look like honest traffic: an established client, or an address with at least BRAKE_ORDINARY requests
        that matched no token, and nothing else that is attack-like (another token, a probe marker, an exploit label). A client that only sends the token never counts: the
        sender of a token can make any number of such requests, and none of them is evidence of harm. Grouped by entity (an IPv6 /64 is one)."""
        out = {}
        for ip in sorted({ip for (ip, _), c in self.clients.items() if tk in c.tokens}):
            ent = riskadapter._addr(ip) or ip
            if ip in self.est:
                out[ent] = "established"
                continue
            cs = [c for (i, _), c in self.clients.items() if i == ip]
            if any(set(c.tokens) - {tk} or c.probes or c.exploit or c.suspects for c in cs):
                continue
            if self.ip_n.get(ip, 0) - self.ip_tok_n.get(ip, 0) >= BRAKE_ORDINARY and ent not in out:
                out[ent] = "ordinary"
        return out

    def _benign(self, typ, value):
        """The customer's `benign` entries exempt a value from the mismatch, script and fan-out traits (never from a deception or heavy signal)."""
        if not value:
            return False
        if typ == "ua_token":
            low = value.lower()
            return any(t == "ua_token" and v in low for t, v in self.benign)
        return (typ, value) in self.benign

    # ---- the observations ---------------------------------------------------------------------------------------------
    def _entity(self, ip, ja4, shared):
        base = riskadapter._addr(ip)
        if base is None:
            return None
        if shared:
            p = risksignals.ja4_parts(ja4) if ja4 else None
            return f"{base}#{p[1] if p else 'nofp'}"
        return base

    def observations(self, now):
        """(observations, joins, hits, meta). `joins`: [(instance key, inbound entity, ts)]. `hits`: customer-list entries that hit ({(type,value)}).
        `meta`: {"shared": {addr: True}, "ja4_rare": ...} for the entity step."""
        out, joins, hits, plain = [], [], set(), {}
        by_ip = {}
        for (ip, ja4), c in self.clients.items():
            by_ip.setdefault(ip, {})[ja4] = c
        shared = {ip for ip, d in by_ip.items() if self._is_proxy(ip) or len({k for k in d if k}) >= SHARED_FINGERPRINTS}
        grouped, listed_ents = {}, set()
        for ip, d in sorted(by_ip.items()):
            for ja4, c in sorted(d.items()):
                if ip in shared:
                    e = self._entity(ip, ja4, True)
                else:
                    e = self._entity(ip, "", False)
                if not e:
                    continue
                if c.listed:                      # a listed ADDRESS is left out by itself: the other addresses of its /64 are not exempt (a list entry exempts what it covers)
                    listed_ents.add((e, bool(c.tokens or c.probes or c.exploit)))
                    continue
                cur = grouped.get(e)
                if cur is None:
                    grouped[e] = (ip, Client())
                    cur = grouped[e]
                cur[1].merge(c)                   # two addresses of one /64 (one entity) are merged, never overwritten
        for e, flagged in sorted(listed_ents):
            if flagged:
                self.stats["listed_skipped"] += 1          # a listed tester: recorded as a count, never scored
        for ent, (ip, c) in sorted(grouped.items()):
            out += self._client_obs(ent, c, now)
            for k in c.suspects:
                hits.add(k)
            # the join: what this client sent that WAF let through, to the instances of the assets it matches
            for ts, host, path in c.reach:
                for inst in self._instances(host, path)[:MAX_JOINS_PER_REQUEST]:
                    joins.append((inst, ent, ts))
            for ts, host, path in c.plain[-20:]:
                for inst in self._instances(host, path)[:MAX_JOINS_PER_REQUEST]:
                    plain.setdefault(ent, []).append((inst, ts))
        out += self._block_adapt(now, shared)
        return out, joins, hits, {"shared": shared, "plain": plain}

    def _instances(self, host, path):
        found = []
        for a in self.assets:
            hosts, prefixes = a.get("hosts") or [], a.get("path_prefixes") or []
            if not hosts and not prefixes:
                continue
            if (not hosts or host in hosts) and (not prefixes or any(path.startswith(p) for p in prefixes)):
                for i in a.get("instances") or []:
                    if i not in found:
                        found.append(i)
        return found

    def _client_obs(self, ent, c, now):
        out = []

        def add(rule, evidence, span, **kw):
            o = riskadapter.make_observation(ent, rule, evidence, _iso(span[0]), _iso(span[1]), now, **kw)
            if o:
                out.append(o)
            return o
        attack_seen = False
        words = [self.tokens[k] for k in c.tokens if self.tokens[k]["match"] == "word"]
        for tk, span in c.tokens.items():
            t = self.tokens[tk]
            if t["match"] != "word" and any(risksignals.ua_matches(t["token"], w["token"], "word", "insensitive") for w in words):
                continue                    # a narrower name that carries a matched whole-word token adds nothing: one row, not two, for one request (the seed names stay: a customer may list them)
            add("tool_token", t["token"] + ("" if t["match"] == "contains" else f" ({t['match']})"), span)
            attack_seen = True
        for (strength, value), span in c.probes.items():
            add("probe_marker" if strength == "strong" else "probe_marker_weak", value, span)
            attack_seen = attack_seen or strength == "strong"
        for cls, span in c.exploit.items():
            add("exploit_attempt", cls, span)
            attack_seen = True
        for (typ, val), span in c.suspects.items():
            add("indicator", f"{typ}:{val}", span)
        traits = {}
        if c.mismatch:
            traits["ua_tls_mismatch"] = c.mismatch
            add("ua_tls_mismatch", f"browser agent on a {c.mismatch[2]} client", c.mismatch[:2])
        if c.script and not c.ai:                 # a person's own AI agent exempts the script trait, whichever line came first
            traits["script_ua"] = c.script[:2]
            add("script_ua", "script agent on a page", c.script[:2])
        if len(c.platforms) >= 2:
            lo = min(v[0] for v in c.platforms.values())
            hi = max(v[1] for v in c.platforms.values())
            if hi - lo <= COMBO_WINDOW and not ent.count("#"):
                traits["platform_shift"] = (lo, hi)
                add("platform_shift", "+".join(sorted(c.platforms)), (lo, hi))
        for (typ, val), span in c.suspects.items():
            traits["indicator"] = span if "indicator" not in traits else (min(traits["indicator"][0], span[0]), max(traits["indicator"][1], span[1]))
        # the combination: two or more DIFFERENT traits inside 10 minutes
        best = None
        names = sorted(traits)
        for a in names:
            grp = [b for b in names if abs(traits[b][0] - traits[a][0]) <= COMBO_WINDOW]
            if len(grp) >= 2 and (best is None or len(grp) > len(best)):
                best = grp
        if best:
            lo, hi = min(traits[b][0] for b in best), max(traits[b][1] for b in best)
            add("profile_combo", "+".join(best), (lo, hi), points=COMBO_POINTS[min(len(best), 4)])
        if c.ai and attack_seen:
            add("ai_agent_attack", "an AI agent's user agent with attack traffic", (min(c.ai[0], c.first), max(c.ai[1], c.last)))
        return out

    def _block_adapt(self, now, shared):
        out, per = [], {}
        for (ip, ja4, route), ev in self.routes.items():
            ev = sorted(ev)
            blocks = [t for t, a, _ in ev if a == "BLOCK"]
            if not blocks:
                continue
            adapt = []
            for t, a, shape in ev:                      # a return within 60 seconds of a block, with a shape different from the blocked one
                if any(0 < t - bt <= ADAPT_SECONDS and shape != bs for bt, ba, bs in ev if ba == "BLOCK"):
                    adapt.append(t)
            if len(adapt) >= ADAPT_MIN:
                ent = self._entity(ip, ja4, ip in shared)
                if ent:
                    per.setdefault(ent, []).append((route, adapt))
        for ent, routes in sorted(per.items()):
            for route, adapt in sorted(routes):
                o = riskadapter.make_observation(ent, "block_adapt", f"route {route}", _iso(adapt[0]), _iso(adapt[-1]), now)
                if o:
                    out.append(o)
        return out


def _span_t(c, name, ts, extra=None):
    cur = getattr(c, name)
    setattr(c, name, (ts, ts, extra) if cur is None else (min(cur[0], ts), max(cur[1], ts), cur[2] if len(cur) > 2 else extra))


def fp_fanout(col, now, established):
    """The rare-fingerprint entity (design 3.1, 4.3): one JA4 from five or more addresses, or with three or more tool families, in 10 minutes, and rare. With no
    baseline "rare" is the fixed reading: not a browser-like cipher part, not on the customer's benign list, and fewer than five established clients sent it in
    this run. Returns observations on `fp:<ja4>`."""
    out = []
    for ja4, addrs in sorted(col.ja4_addrs.items()):
        fam = risksignals.family_of(ja4, col.pack)
        if fam == "browser_like" or col._benign("ja4", ja4) or len(col.ja4_est.get(ja4, ())) >= 5:
            continue
        lo = min(v[0] for v in addrs.values())
        hi = max(v[1] for v in addrs.values())
        fams = col.ja4_tools.get(ja4, set())
        spread = len([a for a, v in addrs.items() if not col._listed(a)]) >= 5 and hi - lo <= COMBO_WINDOW
        if spread or len(fams) >= 3:
            ent = "fp:" + ja4
            o = riskadapter.make_observation(ent, "fp_fanout", f"{len(addrs)} addresses, {len(fams)} tools", _iso(lo), _iso(hi), now)
            if o:
                out.append(o)
    return out
