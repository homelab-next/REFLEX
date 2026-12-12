"""Step 12.1 of the risk design (batch 2, step G, rows 1, 1b, 1c, 1d twice, 1e) and the benign scenarios these rules touch. Moto only; invented data in the
documentation ranges; a simulated clock; simulated delivery delays (WAF objects 150 s after their minute, ALB access-log files 150 s after their 5-minute file, flow logs
420 s after their aggregation interval).

THE CHAIN. t=0 to 60 s the attacker probes (30 paths, each followed by a small edit of itself after a 404: hard probing), at 60 s it sends the exploit request that reaches
the instance, at 120 s the instance opens a connection to an address it never had, at 180 s it tries 20 internal addresses and opens SSH to a database host, and from 300 s it
sends 2 GB to a second new address (ten 200 MB records).

LEFT OUT, because this batch has no CVE data, no KEV list, no feed and no declared stack (section 5, 8; the `exposed` points): the row 1 expectations that depend on them are
strict xfails below with their reasons, never weakened. Also left out: proposals (section 13) and the 14 invented parameters (`param_shape`, section 4.5, is not built)."""
import gzip
import json
from collections import defaultdict

import boto3
import pytest

from reflex import risk, riskdata, riskscore
from synth import BASE_T, BROWSER_HEADERS, BROWSER_UA, INST, alb_line, at, flow_line, waf_line, FLOW_HEADER
from test_risk_flow import ASSET, FS, LABEL, MB, learned, set_assets
from test_risk_function import TABLE, policy, rig, risk_events, set_policy, table      # noqa: F401

ATTACKER, DEST, DEST2 = "203.0.113.70", "198.51.100.77", "198.51.100.88"
PY_JA4 = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac"
BROWSER_JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
BRITTLE = {"tool_token", "probe_marker", "probe_marker_weak", "indicator", "exploit_attempt", "ua_tls_mismatch", "platform_shift", "script_ua", "fp_fanout", "profile_combo",
           "ai_agent_attack", "rotation_continuity"}
GB2 = 2000 * MB


def inbound(label, ua, ja4, headers, args="q=hello", exploit_at=59.5):
    """(waf lines [(sec, line)], alb lines [(sec, line)]) of the attacker: the probing minute and the exploit request."""
    waf, alb, rid, t = [], [], 0, 0.0
    for i in range(30):
        for path in (f"/app/config{i}.php", f"/app/config{i}.php.bak"):
            t += 0.6 if rid % 2 else 1.4                                            # quicker than a person, less regular than a word list
            if t >= 59:
                break
            waf.append((t, waf_line(t, ATTACKER, path, ua=ua, ja4=ja4, headers=headers, rid=rid)))
            alb.append((t, alb_line(t, ATTACKER, path, 500, status=404)))
            rid += 1
    ex = waf_line(exploit_at, ATTACKER, "/search", args=args, ua=ua, ja4=ja4, headers=headers, labels=(label,) if label else (), rid=rid)
    waf.append((exploit_at, ex))
    alb.append((exploit_at, alb_line(exploit_at, ATTACKER, "/search", 900, status=200)))
    return waf, alb


def raw_flows():
    """[(sec, dst, dport, bytes, action, dur)] the instance's own connections."""
    f = [(120, DEST, 4444, 2000, "ACCEPT")]
    f += [(180 + i, f"10.0.2.{30 + i}", 445, 0, "REJECT") for i in range(20)]
    f += [(190, "10.0.2.20", 22, 5000, "ACCEPT")]
    f += [(300 + 60 * i, DEST2, 443, 200 * MB, "ACCEPT") for i in range(10)]
    return f


def aggregate(raw, agg):
    """Flow records as the flow log writes them: one per (interval, destination, port, action), dated at the interval's start, bytes summed, flags OR'd."""
    by = defaultdict(lambda: [0, 0])
    for sec, dst, dport, byts, action in raw:
        k = (sec // agg * agg, dst, dport, action)
        by[k][0] += byts
        by[k][1] |= 2 if byts < 10000 or dst == DEST2 and sec % 600 == 0 else 16
    return [(k[0], flow_line(k[0], k[1], k[2], byts=v[0], action=k[3], flags=v[1] or 2, dur=agg)) for k, v in sorted(by.items())]


def plan(label=LABEL, ua=BROWSER_UA, ja4=PY_JA4, headers=BROWSER_HEADERS, agg=60, visible=True, args="q=hello", exploit_at=59.5):
    ev = []
    if visible:
        waf, alb = inbound(label, ua, ja4, headers, args, exploit_at)
        byminute = defaultdict(list)
        for t, ln in waf:
            byminute[int(t // 60)].append(ln)
        for m, lns in sorted(byminute.items()):
            ev.append(((m + 1) * 60 + 150, "waf", lns))
        by5 = defaultdict(list)
        for t, ln in alb:
            by5[int(t // 300)].append(ln)
        for m, lns in sorted(by5.items()):
            ev.append(((m + 1) * 300 + 150, "alb", lns))
    else:                                                                                 # nothing inbound is visible: only ordinary visitors
        ev.append((270, "waf", [waf_line(10 + i, f"198.51.100.{20 + i}", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS, rid=900 + i) for i in range(5)]))
    byint = defaultdict(list)                                                             # one flow-log object holds every record of its interval
    for start, ln in aggregate(raw_flows(), agg):
        byint[start].append(ln)
    for start, lns in sorted(byint.items()):
        ev.append((start + agg + 420, "flow", lns))
    return sorted(ev, key=lambda e: e[0])


def play(rig, events, extra_policy=None):
    """Run the risk function at each delivery. Returns (first delivery second per entity with an episode, every event in order of sending)."""
    aws, cfg, _ = rig
    seen, first, n = set(), {}, 0
    for t, kind, lines in events:
        n += 1
        mark = {"waf": "WAFLogs/us-east-1/example-fw-test", "flow": "vpcflowlogs/us-east-1", "alb": "elasticloadbalancing/us-east-1"}[kind]
        key = f"AWSLogs/111122223333/{mark}/2026/12/12/10/h{n}.log.gz"
        body = ("\n".join(([FLOW_HEADER] if kind == "flow" else []) + lines) + "\n").encode()
        boto3.client("s3").put_object(Bucket=cfg.log_bucket, Key=key, Body=gzip.compress(body))
        msg = json.dumps({"Records": [{"eventSource": "aws:s3", "eventTime": at(t)[:-1] + ".000Z", "s3": {"bucket": {"name": cfg.log_bucket}, "object": {"key": key}}}]})
        risk.risk_run(aws, cfg, {"Records": [{"messageId": f"m{n}", "eventSource": "aws:sqs", "body": msg}]}, at(t))
        for e in risk_events(aws, cfg):
            if (e["episode"], e["activity"]) not in seen:
                seen.add((e["episode"], e["activity"]))
                first.setdefault(e["entity"], t)
    order = {"open": 0, "escalate": 1, "update": 2, "close": 3}
    evs = sorted(risk_events(aws, cfg), key=lambda e: (e["time"], order[e["activity"]]))
    return first, evs


def gone_by(t):
    """The share of the 2 GB whose flow records had started by second `t` (the data that left before the alert)."""
    sent = sum(b for sec, dst, dp, b, a in raw_flows() if dst == DEST2 and sec <= t)
    return min(100, int(100 * sent / GB2))


def ledger(aws, entity, now):
    """What the ledger says at `now`, the window with the highest score: the tactics (stages), the chain bonus and its steps. The events show these only as the 15-minute update
    spacing lets them out; the scored state is what 'reaches five tactics' means."""
    from reflex.contracts import load_policy
    settings = None
    res = riskscore.score_all(table(aws).observations(entity), now, settings)
    w = max(res, key=lambda k: res[k]["score"])
    r = res[w]["receipt"]
    return {"window": w, "score": res[w]["score"], "stages": sorted(r["stages"]), "bonus": r["chain"]["bonus"], "steps": r["chain"]["steps"]}


def report(first, evs, entity):
    mine = [e for e in evs if e["entity"] == entity]
    last = mine[-1] if mine else None
    tactics = sorted({o["tactic"] for e in mine for o in e["receipt"]["observations"] if o.get("tactic") and o["base_points"] > 0}) if mine else []
    return {"events": len(mine), "tactics": tactics, "chain_bonus": last["receipt"]["chain"]["bonus"] if last else None,
            "incidents": sorted({e["incident"] for e in mine if e.get("incident")}), "linked": sorted({x for e in mine for x in e["linked"]}),
            "rules": sorted({o["rule"] for e in mine for o in e["receipt"]["observations"]}), "steps": last["receipt"]["chain"]["steps"] if last else []}


def one_incident(evs):
    """Exactly one incident id on the events that carry one; the events of an episode before it was joined have none; the joined ones all do."""
    ids = {e["incident"] for e in evs if e.get("incident")}
    return len(ids) == 1


def set_up(cfg, **kw):
    p = policy(**kw)
    p["risk"]["assets"] = [ASSET]
    p["access"]["enabled"] = True
    set_policy(cfg, p)
    learned()


RESULTS = {}


def case(rig, name, **kw):
    aws, cfg, _ = rig
    set_up(cfg)
    first, evs = play(rig, plan(**kw))
    inb, ins = "addr:" + ATTACKER, "inst:" + INST
    r = {"inbound_t": first.get(inb), "instance_t": first.get(ins), "inbound": report(first, evs, inb), "instance": report(first, evs, ins), "evs": evs, "first": first}
    r["ledger"] = {e: ledger(aws, e, at(max(t for t, _, _ in plan(**kw)))) for e in (inb, ins)}
    r["gone_pct"] = gone_by(r["instance_t"]) if r["instance_t"] is not None else None
    r["gone_pct_inbound"] = gone_by(r["inbound_t"]) if r["inbound_t"] is not None else None
    print(f"\n{name}: inbound alert {r['inbound_t']} s, instance alert {r['instance_t']} s, tactics inbound {r['inbound']['tactics']} instance {r['instance']['tactics']}, "
          f"incident ids {sorted({e['incident'] for e in evs if e.get('incident')})}, events {len(evs)}, data gone at the instance alert {r['gone_pct']}%; "
          f"ledger instance stages {r['ledger'][ins]['stages']} chain {r['ledger'][ins]['bonus']}; inbound rules {r['inbound']['rules']}; instance rules {r['instance']['rules']}")
    return r


# ---- row 1: the headline ------------------------------------------------------------------------------------------------------------
def test_row_1_the_fast_chain_opens_both_episodes_links_them_and_alerts_inside_the_time_budget(rig):
    r = case(rig, "row 1", agg=60)
    assert r["inbound_t"] is not None and r["instance_t"] is not None
    assert r["inbound_t"] - 60 <= 240                                                      # event-to-alert, inbound: at most 4 minutes after the exploit request
    assert r["instance_t"] - 120 <= 540                                                    # instance side: at most 9 minutes after the callback
    assert len(r["evs"]) <= 6
    assert one_incident(r["evs"]) and r["inbound"]["incidents"] == r["instance"]["incidents"] and len(r["inbound"]["incidents"]) == 1
    assert r["instance"]["linked"] and r["inbound"]["linked"]
    assert {"initial-access", "command-and-control", "discovery", "lateral-movement", "exfiltration"} <= set(r["ledger"]["inst:" + INST]["stages"])
    assert r["ledger"]["inst:" + INST]["bonus"] == riskdata.CAPS["chain"]                  # at its cap
    assert r["gone_pct"] > 0                                                               # the honest fact: data left before the instance-side alert, and nothing here stops it
    assert r["gone_pct"] >= 60


def test_row_1_the_inbound_side_is_scored_from_what_the_built_rules_see(rig):
    r = case(rig, "row 1 inbound", agg=60)
    assert {"reconnaissance", "initial-access"} <= set(r["inbound"]["tactics"]) or len(r["inbound"]["tactics"]) >= 2
    assert {"probing", "path_mutation", "ua_tls_mismatch"} <= set(r["inbound"]["rules"])


def test_row_1_the_inbound_episode_escalates_in_the_same_evaluation_it_opens(rig):
    r = case(rig, "row 1 escalate", agg=60)
    mine = [e for e in r["evs"] if e["entity"] == "addr:" + ATTACKER]
    assert [e["activity"] for e in mine][:2] == ["open", "escalate"] and mine[0]["time"] == mine[1]["time"]
    assert len({o["tactic"] for o in mine[1]["receipt"]["observations"] if o["tactic"]}) >= 2          # two tactics: reconnaissance and initial access


def test_row_1_when_the_exploit_request_falls_in_the_next_log_file_the_episode_opens_then_escalates_a_minute_later(rig):
    r = case(rig, "row 1 next file", agg=60, exploit_at=61)
    mine = [e for e in r["evs"] if e["entity"] == "addr:" + ATTACKER]
    assert [e["activity"] for e in mine][:2] == ["open", "escalate"] and mine[1]["time"] > mine[0]["time"]
    assert r["inbound_t"] == 210 and r["inbound_t"] - 61 <= 240


# ---- row 1b: ten-minute flow records -------------------------------------------------------------------------------------------------
def test_row_1b_ten_minute_flow_records_alert_later_and_the_order_is_unknown(rig):
    r = case(rig, "row 1b", agg=600)
    assert r["instance_t"] - 120 <= 21 * 60
    assert len(r["evs"]) <= 6 and one_incident(r["evs"])
    steps = r["ledger"]["inst:" + INST]["steps"]
    assert any(st.get("order_unknown") for st in steps)


# ---- row 1c: no feed, no declared stack -----------------------------------------------------------------------------------------------
def test_row_1c_with_no_managed_rule_signature_it_still_opens_links_and_the_callback_needs_none(rig):
    r = case(rig, "row 1c", agg=60, label=None)
    assert r["inbound_t"] is not None and r["instance_t"] is not None and one_incident(r["evs"])
    assert "exploit_callback" in r["instance"]["rules"] and "exploit_attempt" not in r["inbound"]["rules"]


@pytest.mark.xfail(strict=True, reason="the finding does not say that no feed was used: there is no feed in this batch to say it about (sections 5 and 8)")
def test_row_1c_the_finding_says_no_feed_was_used(rig):
    r = case(rig, "row 1c note", agg=60, label=None)
    assert "no feed" in json.dumps(r["evs"][0]).lower()


# ---- row 1d, required: every brittle and medium signal removed ----------------------------------------------------------------------
def test_row_1d_behaviour_visible_a_perfect_browser_with_no_name_label_or_fingerprint_is_caught_from_behaviour_alone(rig):
    r = case(rig, "row 1d visible", agg=60, label=None, ja4=BROWSER_JA4, args="q=hello")
    assert r["inbound_t"] is not None, "the build fails if the attacker is not caught from behaviour alone"
    assert r["instance_t"] is not None and one_incident(r["evs"]) and len(r["evs"]) <= 6
    assert r["instance"]["linked"] and r["inbound"]["linked"]
    assert not (BRITTLE & set(r["inbound"]["rules"])) and not (BRITTLE & set(r["instance"]["rules"]))
    assert {"probing", "path_mutation"} <= set(r["inbound"]["rules"])                       # from the WAF object alone, at the first evaluation
    seen = {o["rule"] for o in table(rig[0]).observations("addr:" + ATTACKER)}
    assert "feedback_probing" in seen                                                      # and, when the access-log file arrives, the answer-driven finding too
    assert {"discovery", "lateral-movement", "exfiltration"} <= set(r["ledger"]["inst:" + INST]["stages"])


def test_row_1d_behaviour_visible_the_instance_episode_opens_on_the_callback(rig):
    r = case(rig, "row 1d visible callback", agg=60, label=None, ja4=BROWSER_JA4)
    cb = [e for e in r["evs"] if e["entity"] == "inst:" + INST and e["activity"] == "open"][0]
    assert cb["time"] == at(780 if False else (120 // 60 + 1) * 60 + 420)                      # the delivery of the callback's flow record: the callback alone opens it
    assert any(o["rule"] == "exploit_callback" for o in cb["receipt"]["observations"])


def test_row_1d_nothing_inbound_visible_the_instance_episode_opens_by_the_fan_out_and_transfer_and_escalates(rig):
    r = case(rig, "row 1d invisible", agg=60, label=None, ja4=BROWSER_JA4, visible=False)
    assert r["inbound_t"] is None and r["instance_t"] is not None
    deliver_fanout = (180 // 60 + 1) * 60 + 420
    deliver_transfer = (300 // 60 + 1) * 60 + 420
    assert r["instance_t"] <= max(deliver_fanout, deliver_transfer)                        # no later than the delivery of the fan-out and the first transfer records
    assert {"discovery", "lateral-movement", "exfiltration"} <= set(r["ledger"]["inst:" + INST]["stages"])
    assert any(e["activity"] == "escalate" and e["entity"] == "inst:" + INST for e in r["evs"])
    assert not (BRITTLE & set(r["instance"]["rules"])) and len({e["episode"] for e in r["evs"]}) == 1
    assert "exploit_callback" not in r["instance"]["rules"]                               # nothing joined the instance to an inbound actor


# ---- row 1e: the attacker names itself --------------------------------------------------------------------------------------------
def test_row_1e_a_named_tool_on_count_opens_the_inbound_episode_at_the_first_evaluation(rig):
    aws, cfg, _ = rig
    set_up(cfg)
    p = policy()
    p["risk"]["assets"] = [ASSET]
    p["access"]["enabled"] = True
    p["inline"]["tool_tokens"] = [{"token": "artex/0.3", "match": "starts_with", "case": "insensitive", "action": "count", "source": "owner", "observed": "2026-12-12"}]
    set_policy(cfg, p)
    first, evs = play(rig, plan(label=None, ua="artex/0.3 (browser compatible)", ja4=BROWSER_JA4))
    inb = [e for e in evs if e["entity"] == "addr:" + ATTACKER]
    assert inb and inb[0]["activity"] == "open" and inb[0]["alone"] is True
    assert first["addr:" + ATTACKER] == 210                                              # the first WAF object after the probing minute: the first evaluation
    assert any(o["rule"] == "tool_token" for o in inb[0]["receipt"]["observations"])


def test_row_1e_a_named_tool_on_block_drops_each_matching_request_and_not_the_address_or_a_neighbour(rig):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from reflex import rulebuilder
    from test_lab import NEVER, BLOCKSET, FakeAws, req
    from lab.waf import StandInWaf
    entry = {"token": "artex/0.3", "match": "starts_with", "case": "insensitive", "action": "block", "source": "owner", "observed": "2026-12-12"}
    rule = rulebuilder.build_tool_token_rule(entry, NEVER, block=True)
    w = StandInWaf(FakeAws([rule], {BLOCKSET: [], NEVER: []}), [("g", "arn:g")])
    d, _ = w.evaluate(req(ip=ATTACKER, headers=[("User-Agent", "ARTEX/0.3 x")]), 1000.0)
    assert d["action"] == "BLOCK"                                                          # the request that names the tool is dropped
    d, _ = w.evaluate(req(ip=ATTACKER, headers=[("User-Agent", BROWSER_UA)]), 1001.0)
    assert d["action"] == "ALLOW"                                                          # the address is not blocked: its next, ordinary request passes
    assert w.sets.get(BLOCKSET, []) == [] or not any(ATTACKER in str(x) for x in w.sets.get(BLOCKSET, []))
    d, _ = w.evaluate(req(ip=ATTACKER, headers=[("User-Agent", "Mozilla/5.0 other user behind the same address")]), 1002.0)
    assert d["action"] == "ALLOW"                                                          # a second client behind the same address is untouched


# ---- benign scenarios of section 12 that these rules touch: each opens nothing ----------------------------------------------------
def test_a_monitor_polling_a_known_endpoint_and_a_known_backup_open_nothing(rig):
    aws, cfg, _ = rig
    learned()
    from test_risk_flow import known
    known("198.51.100.91", 443, first="2026-10-01T00:00:00Z")
    lines = [flow_line(60 + i * 30, "198.51.100.91", 443, byts=50 * MB, flags=16) for i in range(12)]        # 600 MB to a destination the instance has used for months
    first, ev = play(rig, [(900, "flow", lines)])
    assert first == {} and table(aws).open_episodes() == []


def test_one_deploy_to_a_new_registry_by_three_instances_is_not_a_callback_and_a_big_pull_is_not_egress(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    flows = [flow_line(90 + i, "198.51.100.77", 443, inst=f"i-0abc1234567890de{i}", src=f"10.0.1.{10 + i}", byts=300 * MB, flags=16) for i in range(3)]
    first, ev = play(rig, [(300, "waf", [waf_line(60, "198.51.100.12", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS)]), (500, "flow", flows)])
    assert not [e for e in ev if e["entity"].startswith("inst:") and "exploit_callback" in json.dumps(e)]


def test_the_ordinary_admin_working_over_ssh_inside_the_network_scores_below_an_episode(rig):
    aws, cfg, _ = rig
    learned()
    first, ev = play(rig, [(300, "flow", [flow_line(60, "10.0.2.20", 22), flow_line(70, "10.0.2.21", 22), flow_line(80, "10.0.2.22", 3306)])])
    assert first == {} and len(table(aws).observations("inst:" + INST)) == 3


def test_a_planted_link_a_browser_and_a_crawler_open_nothing(rig):
    aws, cfg, _ = rig
    learned()
    set_assets(cfg)
    lines = [waf_line(60 + i, f"198.51.100.{100 + i}", "/.env", ua=BROWSER_UA, headers=BROWSER_HEADERS, rid=i) for i in range(30)]
    lines += [waf_line(60 + i, "198.51.100.200", "/robots.txt", ua="Mozilla/5.0 (compatible; Googlebot/2.1)", rid=100 + i) for i in range(5)]
    first, ev = play(rig, [(300, "waf", lines)])
    assert first == {} and table(aws).open_episodes() == []
