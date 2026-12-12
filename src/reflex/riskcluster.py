"""Joining an agent that rotates addresses (risk-design 3.2, 3.3, 17.4's `rotating_probe` left aside): links between addresses seen in a run, and the clusters they
make. An address joins a cluster on ONE STRONG link, or TWO MEDIUM links; weak links never join. Every link is kept with its evidence.

  strong:  one rare JA4 from five or more addresses that asked for the same paths (the rotating-actor measure, here the mean Jaccard of path sets)
  medium:  sequence continuation (B's first request is a small edit of A's last, within 60 seconds); the same full client profile (user agent, header set) behind a
           rare fingerprint; the same attack-tool token
  weak:    the same /24 inside 10 minutes (shown, never joins)

No transitive merging: clusters never merge. An address joins the first cluster it is linked to; a later link to another cluster is a "bridge", recorded and shown,
never acted on. Addresses on the never-block, known-good or proxy lists, shared addresses and established clients never join. A cluster holds at most 64 addresses;
past that it is "wide" and alert-only. Scored on the union of its members' observations, each counted once (done in `risk.py`).

Reading of "two medium links" for a chain (README resolved list): an address with one medium link to an address that has already joined by its own links also joins,
so a chain of sequence continuations does not lose its two ends; a pair joined by a single medium link and nothing else forms no cluster."""
import hashlib
import time
from difflib import SequenceMatcher

from . import riskadapter
from .waf_summary import _path_overlap

MAX_MEMBERS = 64
MIN_FANOUT = 5
OVERLAP = 0.6
SEQ_SECONDS, SEQ_SIMILARITY = 60, 0.6
MAX_SEQ_CANDIDATES = 40
MAX_COMPARISONS = 20000          # SequenceMatcher runs in one build, over every address of a run: the cost is the product of the two lengths, so it is bounded by count, by length and by the clock
SEQ_CHARS = 80                   # the part of each request that is compared (a small edit shows near the start; the rest is cut)
BUILD_SECONDS = 8.0              # the whole build; the budget of the run, if given, is read too


def _h(*parts):
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def _star(addrs):
    hub = sorted(addrs)[0]
    return [(hub, x) for x in sorted(addrs)[1:]]


def _cut(r):
    """A long request is compared by its start and its end (an edit is usually at one of them), never whole."""
    return r if len(r) <= SEQ_CHARS else r[:SEQ_CHARS // 2] + r[-SEQ_CHARS // 2:]


def _similar(a, b):
    """True when two cut requests are alike enough (ratio of at least SEQ_SIMILARITY). Cheap upper bounds first: a pair that cannot reach it never runs the slow comparison."""
    sm = SequenceMatcher(None, a, b, autojunk=False)
    return sm.real_quick_ratio() >= SEQ_SIMILARITY and sm.quick_ratio() >= SEQ_SIMILARITY and sm.ratio() >= SEQ_SIMILARITY


def build(col, established=frozenset(), shared=frozenset(), budget=None):
    """{"clusters": {cl entity: {members, links, wide, strong}}, "bridges": [...], "stats": {...}} from the run's collector. Fixed code on bounded state."""
    t_end = time.monotonic() + BUILD_SECONDS
    state = {"n": 0, "hit": ""}

    def out_of_time():
        if not state["hit"] and (time.monotonic() >= t_end or (budget is not None and budget.time_up())):
            state["hit"] = "time"
        return bool(state["hit"])
    bad = {ip for ip in col.ipinfo if col._listed(ip) or col._is_proxy(ip) or ip in shared or ip in established}
    ok = {ip: v for ip, v in col.ipinfo.items() if ip not in bad}
    def own_signal(ip):
        """Has this address shown something of its own (an attack-tool name, a probe marker, a managed-rule label, a suspect value, a client-profile trait)? A bystander that only
        looks like an actor (the same user agent, headers and fingerprint, or a request a small edit away) has not, and is never pulled into its cluster by looks alone."""
        return any(c.tokens or c.probes or c.exploit or c.suspects or c.mismatch or c.script or len(c.platforms) >= 2 for (i, _), c in col.clients.items() if i == ip)
    sig = {ip for ip in ok if own_signal(ip)} if len(ok) <= 2000 else set(ok)         # (a very wide run is not worth a quadratic scan: the other bounds apply)
    strong, medium = [], []             # (a, b, key, evidence)
    out_of_time()
    # strong: a rare JA4, five or more addresses, shared path order
    by_ja4 = {}
    for ip, inf in ok.items():
        for j in inf["ja4"]:
            by_ja4.setdefault(j, []).append(ip)
    for ja4, addrs in sorted(by_ja4.items()):
        if out_of_time():
            break
        if len(addrs) < MIN_FANOUT or len(col.ja4_est.get(ja4, ())) >= 5:
            continue
        from . import risksignals
        if risksignals.family_of(ja4, col.pack) == "browser_like" or col._benign("ja4", ja4):
            continue
        if _path_overlap({a: ok[a]["paths"] for a in addrs}) >= OVERLAP:
            strong += [(a, b, f"ja4:{ja4}", f"one rare JA4 {ja4[:20]} and shared path order") for a, b in _star(addrs)]
    # medium: the same attack-tool token
    by_tok = {}
    for (ip, ja4), c in col.clients.items():
        if ip in ok:
            for tk in c.tokens:
                by_tok.setdefault(tk, set()).add(ip)
    for tk, addrs in sorted(by_tok.items()):
        if out_of_time():
            break
        medium += [(a, b, f"tok:{tk}", "the same attack-tool token") for a, b in _star(addrs)]
    # medium: the same full client profile behind a rare fingerprint (a rare fingerprint is one no established client sends)
    by_prof = {}
    for ip, inf in ok.items():
        if inf["ja4"] and not any(len(col.ja4_est.get(j, ())) >= 5 for j in inf["ja4"]):
            by_prof.setdefault((tuple(sorted(inf["uas"])), tuple(sorted(inf["hdr"])), tuple(sorted(inf["ja4"]))), []).append(ip)
    for k, addrs in sorted(by_prof.items()):
        if out_of_time():
            break
        signed = [x for x in addrs if x in sig]
        if len(signed) >= 2:
            medium += [(a, b, "prof:" + _h(*map(str, k)), "the same user agent, header set and fingerprint") for a, b in _star(signed)]
    # medium: sequence continuation, within 60 seconds, a small edit
    order = sorted((v["first"][0], ip) for ip, v in ok.items() if v["first"])
    lasts = sorted((v["last"][0], ip) for ip, v in ok.items() if v["last"])
    li = 0
    for ft, b in order:
        if out_of_time():
            break
        while li < len(lasts) and lasts[li][0] < ft - SEQ_SECONDS:
            li += 1
        tried = 0
        for lt, a in lasts[li:]:
            if lt > ft:
                break
            if a == b:
                continue
            tried += 1
            if tried > MAX_SEQ_CANDIDATES:
                break
            ra, rb = ok[a]["last"][1], ok[b]["first"][1]
            if ra == rb:
                continue
            ra, rb = _cut(ra), _cut(rb)
            if state["n"] >= MAX_COMPARISONS:
                state["hit"] = state["hit"] or "comparisons"
                break
            state["n"] += 1
            if state["n"] % 256 == 0 and out_of_time():
                break
            if a in sig and b in sig and _similar(ra, rb):
                medium.append((min(a, b), max(a, b), "seq", f"{b}'s first request is a small edit of {a}'s last, {int(ft - lt)} seconds later"))
    partners = {}
    for a, b, k, ev in medium:
        partners.setdefault(a, set()).add(b)
        partners.setdefault(b, set()).add(a)
    cluster_of, clusters, bridges = {}, {}, []
    wide = 0

    def join(cid, ip, link):
        c = clusters.setdefault(cid, {"members": [], "links": [], "wide": False, "strong": False})
        if ip not in c["members"]:
            if len(c["members"]) >= MAX_MEMBERS:
                c["wide"] = True
                return False
            c["members"].append(ip)
            cluster_of[ip] = cid
        if link and link not in c["links"] and len(c["links"]) < 40:
            c["links"].append(link)
        return True
    edges = [(a, b, k, ev, True) for a, b, k, ev in sorted(strong)] + [(a, b, k, ev, False) for a, b, k, ev in sorted(medium)]
    for a, b, k, ev, is_strong in edges:
        link = {"kind": k.split(":")[0], "key": k, "strength": "strong" if is_strong else "medium", "evidence": ev[:160], "between": [a, b]}
        ca, cb = cluster_of.get(a), cluster_of.get(b)
        if ca and cb:
            if ca != cb:
                bridges.append({"from": ca, "to": cb, "evidence": ev[:160]})
            elif link not in clusters[ca]["links"]:
                clusters[ca]["links"].append(link)
            continue
        if ca or cb:
            cid, new = (ca, b) if ca else (cb, a)
            if join(cid, new, link) is False:
                wide += 1
            clusters[cid]["strong"] = clusters[cid]["strong"] or is_strong
            continue
        qualifies = is_strong or len(partners.get(a, ())) >= 2 or len(partners.get(b, ())) >= 2
        if not qualifies:
            continue
        cid = "cl:" + _h(k if is_strong else "seq|" + "|".join(sorted([a, b])))
        join(cid, a, link)
        join(cid, b, None)
        clusters[cid]["strong"] = clusters[cid]["strong"] or is_strong
    return {"clusters": clusters, "bridges": bridges[:20], "stats": {"cluster_links": len(edges), "cluster_wide": wide, "cluster_comparisons": state["n"], "cluster_budget_hit": state["hit"]}}


def address_of(entity):
    """The address a `addr:` entity names (the /64 for IPv6 is its own key); pairs (`addr:...#fp`) are not cluster members."""
    return entity[5:] if entity.startswith("addr:") and "#" not in entity else None


def observations(result, now, first_last):
    """`rotation_continuity` on each cluster that gained a strong link: one observation, on the cluster entity. `first_last(cluster)` gives (first, last) ISO times."""
    out = []
    for cid, c in sorted(result["clusters"].items()):
        if not c["strong"] or len(c["members"]) < 2:
            continue
        lo, hi = first_last(c)
        o = riskadapter.make_observation(cid, "rotation_continuity", next(l["key"] for l in c["links"] if l["strength"] == "strong")[:100], lo, hi, now)
        if o:
            out.append(o)
    return out
