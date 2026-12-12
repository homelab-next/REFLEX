"""Step 9 of the risk design (batch 2, step C): entities, shared addresses, the rare-fingerprint entity, clusters and links (scenarios 2 and 8). Moto only."""
import json

import boto3

from reflex import risk, riskcluster, riskdetect
from synth import BROWSER_HEADERS, BROWSER_UA, waf_line
from test_risk_function import NOW, TABLE, policy, put_log, rig, risk_events, set_policy, sqs, table      # noqa: F401
from test_risk_profile import PY_JA4, feed, obs_of

RARE = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac"


def agent(n=30, ja4=RARE, base=100, uas=("curl/8.5.0", "python-requests/2.31", "Go-http-client/1.1")):
    """One task continued across `n` addresses: the same paths in the same order, one rare fingerprint, three user-agent families, each address a decoy hit."""
    lines = []
    for i in range(n):
        ip = f"203.0.113.{base + i}" if base + i < 255 else f"198.51.100.{base + i - 150}"
        for j, path in enumerate(["/.env", "/admin/x", "/login", "/robots.txt"]):
            lines.append(waf_line(60 + i * 4 + j, ip, path, ua=uas[i % 3], ja4=ja4))
    return lines


def entities(aws):
    return sorted({r["entity"] for r in aws.scan_table(TABLE) if r["sk"].startswith("o#")})


def test_a_rotating_agent_is_one_cluster_with_one_episode_and_the_links_are_shown(rig):
    aws, cfg, called = rig
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "\n".join(agent()) + "\n")]), NOW)
    eps = table(aws).open_episodes()
    assert len(eps) == 1 and eps[0]["entity"].startswith("cl:") and out["episodes_opened"] == 1
    ev = risk_events(aws, cfg)
    assert len(ev) >= 1 and all(e["entity"] == eps[0]["entity"] for e in ev)
    assert ev[0]["member_count"] == 30 and ev[0]["cluster"]["members"] == 30 and ev[0]["cluster"]["links"][0]["strength"] == "strong"
    assert "rare JA4" in ev[0]["cluster"]["links"][0]["evidence"] and ev[0]["cluster"]["proposable"] == 30        # each address holds a decoy hit of its own
    assert "rotation_continuity" in json.dumps(ev[0]["receipt"])
    members = table(aws).counters(eps[0]["entity"], "m#")
    assert len(members) == 30 and all(table(aws).get_state(e)["cluster"] == eps[0]["entity"] for e in ("addr:203.0.113.100", "addr:203.0.113.129"))
    assert [r for r in aws.scan_table(TABLE) if r["pk"].startswith("ep#") and r["sk"] == "STATE" and "addr:" in r["body"]] == []     # no member has an episode of its own


def test_the_cluster_finding_goes_out_through_the_event_shape(rig):
    from reflex import events
    aws, cfg, called = rig
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "\n".join(agent(8)) + "\n")]), NOW)
    e = events.finding_risk(risk_events(aws, cfg)[0], "111122223333", "us-east-1")
    r = e["unmapped"]["reflex"]["risk"]
    assert r["member_count"] == 8 and r["cluster"]["members"] == 8 and r["cluster"]["links"] and r["incident"] is None


def test_a_popular_fingerprint_makes_no_entity_and_no_strong_link_but_a_chain_of_edits_still_forms_a_cluster(rig):
    aws, cfg, called = rig
    est = [f"198.51.100.{i}" for i in range(10, 16)]
    boto3.client("s3").put_object(Bucket=cfg.work_bucket, Key="established/clients.json", Body=json.dumps({"clients": est, "updated": "2026-12-12T09:00:00Z"}))
    lines = [waf_line(10 + i, ip, "/", ua=BROWSER_UA, ja4=RARE, headers=BROWSER_HEADERS) for i, ip in enumerate(est)]       # six established clients send this fingerprint
    # a task whose requests are small edits of one another, one address after the next, each with a decoy hit
    for i in range(8):
        ip = f"203.0.113.{150 + i}"
        lines += [waf_line(60 + i * 20, ip, f"/search?token=abcdef{i}0", ja4=RARE), waf_line(61 + i * 20, ip, "/.env", ja4=RARE), waf_line(70 + i * 20, ip, f"/search?token=abcdef{i}9", ja4=RARE)]
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "\n".join(lines) + "\n")]), NOW)
    assert not [e for e in entities(aws) if e.startswith("fp:")]
    eps = table(aws).open_episodes()
    cl = [e for e in eps if e["entity"].startswith("cl:")]
    assert len(cl) == 1
    ev = risk_events(aws, cfg)[0]
    assert ev["cluster"]["members"] >= 6 and {l["strength"] for l in ev["cluster"]["links"]} == {"medium"} and any(l["kind"] == "seq" for l in ev["cluster"]["links"])
    assert not any(a.startswith("addr:198.51.100.1") and "#" not in a for a in [x for x in (m for m in [r["address"] for _, r in table(aws).counters(cl[0]["entity"], "m#")])])   # established clients never join


def test_the_rare_fingerprint_is_an_entity_only_when_it_is_rare_and_spread():
    def fan(lines, est=frozenset()):
        return [x for x in riskdetect.fp_fanout(feed(lines), "2026-12-12T10:10:00Z", est) if x["rule"] == "fp_fanout"]
    assert [x["entity"] for x in fan(agent(6))] == ["fp:" + RARE]
    assert not fan(agent(4, uas=("curl/8.5.0",) * 3))                                                                                        # four addresses are not a fan-out
    browser = "t13d1516h2_8daaf6152771_02713d6af862"
    assert not fan(agent(8, ja4=browser))                                                                           # a browser-like cipher part is never an entity


def test_no_transitive_merging_a_bridge_is_recorded_and_the_clusters_stay_two():
    a, b = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac", "t13d1311h2_f57a46bbacb6_000000000000"
    lines = agent(6, ja4=a, base=100) + agent(6, ja4=b, base=120)
    lines += [waf_line(300 + j, "203.0.113.200", p, ja4=a) for j, p in enumerate(["/.env", "/admin/x", "/login", "/robots.txt"])]
    lines += [waf_line(310 + j, "203.0.113.200", p, ja4=b) for j, p in enumerate(["/.env", "/admin/x", "/login", "/robots.txt"])]
    res = riskcluster.build(feed(lines))
    assert len(res["clusters"]) == 2 and res["bridges"] and sum("203.0.113.200" in c["members"] for c in res["clusters"].values()) == 1


def test_one_medium_link_between_two_addresses_forms_nothing_and_a_listed_address_never_joins():
    two = [waf_line(10, "203.0.113.60", "/search?token=aaaaaa1", ja4=RARE), waf_line(20, "203.0.113.61", "/search?token=aaaaaa2", ja4=RARE)]
    assert riskcluster.build(feed(two))["clusters"] == {}
    pol = policy()
    pol["never_block"], pol["proxy_list"] = ["203.0.113.100/32"], ["203.0.113.101/32"]
    from reflex.contracts import load_policy
    col = feed(agent(8), load_policy(json.dumps(pol)))
    members = {m for c in riskcluster.build(col)["clusters"].values() for m in c["members"]}
    assert members and "203.0.113.100" not in members and "203.0.113.101" not in members and "203.0.113.102" in members


def test_a_cluster_holds_at_most_64_addresses_and_says_it_is_wide():
    res = riskcluster.build(feed(agent(70)))
    (c,) = res["clusters"].values()
    assert len(c["members"]) == 64 and c["wide"] and res["stats"]["cluster_wide"] >= 1


def test_a_shared_address_is_scored_per_fingerprint_and_the_bare_address_holds_no_episode(rig):
    aws, cfg, called = rig
    lines = [waf_line(60 + i, "203.0.113.80", "/", ua=BROWSER_UA, ja4=f"t13d1516h2_{i:012x}_02713d6af862", headers=BROWSER_HEADERS) for i in range(12)]        # ordinary users behind one address
    lines += [waf_line(80, "203.0.113.80", "/x", ua="ArtEx/1.0", ja4="t13d1712h1_ab0a1bf427ad_8e6e362c5eac")]                                           # one attacker
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "\n".join(lines) + "\n")]), NOW)
    eps = table(aws).open_episodes()
    assert [e["entity"] for e in eps] == ["addr:203.0.113.80#ab0a1bf427ad"]
    assert table(aws).observations("addr:203.0.113.80") == []
    p = policy()
    p["proxy_list"] = ["203.0.113.81/32"]                                                                       # a listed proxy is shared at once
    set_policy(cfg, p)
    risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "b", waf_line(90, "203.0.113.81", "/x", ua="ArtEx/1.0") + "\n")]), NOW)
    assert [e for e in entities(aws) if "203.0.113.81" in e] == ["addr:203.0.113.81#nofp"]


def test_a_planted_link_that_sends_fifty_browsers_to_a_decoy_opens_nothing(rig):
    aws, cfg, called = rig
    lines = [waf_line(60 + i, f"198.51.100.{100 + i}", "/.env", ua=BROWSER_UA, headers=BROWSER_HEADERS) for i in range(50)]
    out = risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, "a", "\n".join(lines) + "\n")]), NOW)
    assert out["episodes_opened"] == 0 and table(aws).open_episodes() == []


# ---- framing: a bystander that copies a client profile is not pulled into a cluster (0.4.0) -------------------------------------------------------------------
def test_a_bystander_with_the_same_profile_and_nothing_of_its_own_is_not_joined_to_a_cluster():
    from reflex import riskcluster, riskdetect
    from reflex.contracts import default_policy
    from synth import waf_line
    JA4 = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac"
    LBL = ("awswaf:managed:aws:core-rule-set:SizeRestrictions_Body",)
    col = riskdetect.WafCollector(default_policy())
    prof = dict(ua="Mozilla/5.0 (compatible; Zeta)", ja4=JA4, headers=(("x-same", "1"),))
    for ip in ("203.0.113.91", "203.0.113.92", "203.0.113.94"):                                  # three actors that carry an attack signal of their own and share one profile
        col.feed(waf_line(60, ip, "/a", labels=LBL, **prof))
    col.feed(waf_line(70, "203.0.113.93", "/b", **prof))                                         # a bystander with the same profile and nothing else
    res = riskcluster.build(col, frozenset(), frozenset())
    members = {m for c in res["clusters"].values() for m in c["members"]}
    assert {"203.0.113.91", "203.0.113.92", "203.0.113.94"} <= members and "203.0.113.93" not in members
