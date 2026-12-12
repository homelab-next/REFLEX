"""Step 7 of the risk design, as changed by 17.2 and 17.3 (0.4.0 batch 2, step A): the signal data pack, the tool-token and probe-marker rules, the client profile
(JA4 cipher part against the user agent), the traits and their combination, the customer's list, and the one standing rule with its brake. Moto only."""
import io
import json
import re
import zipfile

import boto3
import pytest

import pipe
from reflex import risk, riskbrake, riskdata, riskdetect, rulebuilder as rb, risksignals, riskwaf, standing
from reflex.contracts import check_policy, default_policy, load_policy
from synth import BROWSER_HEADERS, BROWSER_UA, at, waf_line
from test_risk_function import NOW, TABLE, policy, put_log, rig, risk_events, set_policy, sqs, table      # noqa: F401 - rig is a fixture

PY_JA4 = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac"       # the cipher part of Python's TLS library (from the shipped data)
GO_JA4 = "t13d1311h2_f57a46bbacb6_000000000000"
BROWSER_JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
PACK = risksignals.shipped()
TOKENS = PACK["sections"]["tool_tokens"]


def feed(lines, pol=None):
    col = riskdetect.WafCollector(pol or default_policy())
    for ln in lines:
        col.feed(ln)
    return col


def obs_of(lines, pol=None, now="2026-12-12T10:10:00Z"):
    col = feed(lines, pol)
    o, joins, hits, meta = col.observations(now)
    return o


def rules(o):
    return sorted((x["rule"], x["entity"]) for x in o)


def run(rig, lines, name="a", pol=None, now=NOW):
    aws, cfg, called = rig
    if pol is not None:
        set_policy(cfg, pol)
    return risk.risk_run(aws, cfg, sqs(cfg, [put_log(cfg, name, "\n".join(lines) + "\n")]), now)


# ---- the data pack ----------------------------------------------------------------------------------------------------------
def test_the_shipped_pack_is_valid_and_every_value_has_source_date_and_confidence():
    assert risksignals.check_pack(PACK) == [] and riskdata.check_signals(PACK) == []
    for t in TOKENS:
        assert t["source"] and re.fullmatch(r"\d{4}-\d\d-\d\d", t["observed"]) and t["confidence"] in ("low", "medium", "high")
        assert t.get("action", "count") == "count"                 # every shipped token starts on count
    for m in PACK["sections"]["probe_markers"]:
        assert m["source"] and m["observed"] and m["confidence"]
    for f in PACK["sections"]["ja4_families"]:
        assert f["cipher_parts"] and all(p["source"] and p["observed"] and p["confidence"] for p in f["cipher_parts"])
    assert any(t["token"] == "norma/0.4" and t["match"] == "exact" for t in TOKENS)


def test_no_address_list_ships_and_the_licence_travels_with_the_data():
    text = json.dumps({k: v for k, v in PACK.items() if k != "licence"})
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text) and "indicators" not in PACK["sections"]
    assert PACK["licence"]["copyright"] == "Copyright (c) 2026 ThreatDefence Pty Ltd and contributors" and "Permission is hereby granted" in PACK["licence"]["text"]
    notice = open("NOTICE").read()
    assert "Copyright (c) 2026 ThreatDefence Pty Ltd and contributors" in notice and "Permission is hereby granted" in notice and "a14be114" in notice


def test_the_release_archive_carries_the_pack_with_its_licence():
    import importlib.util
    spec = importlib.util.spec_from_file_location("release", "tools/release.py")
    rel = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rel)
    with zipfile.ZipFile(io.BytesIO(rel.lambda_zip())) as z:
        data = json.loads(z.read("reflex/signals.json"))
    assert "Copyright (c) 2026 ThreatDefence" in data["licence"]["text"] and data["sections"]["tool_tokens"]


def test_a_customer_token_that_is_an_ordinary_word_or_a_second_block_by_default_is_refused():
    p = default_policy()
    for bad in ("mozilla", "Chrome", "linux", "ab", "x" * 61):
        p["inline"]["tool_tokens"] = [{"token": bad, "match": "contains", "case": "insensitive", "action": "count", "source": "mine", "observed": "2026-12-12"}]
        assert check_policy(p) != [], bad
    p["inline"]["tool_tokens"] = [{"token": "artex", "match": "contains", "case": "insensitive", "action": "block", "source": "owner", "observed": "2026-12-12"}]
    assert check_policy(p) == []
    p["inline"]["tool_tokens"] = [dict(p["inline"]["tool_tokens"][0], token=f"tool{i}x") for i in range(21)]
    assert check_policy(p) != []
    assert risksignals.check_token(dict(TOKENS[0], action="block"), shipped_entry=True)           # a shipped token may not start on block


# ---- tokens: every shipped one, its own match kind, and a near miss ---------------------------------------------------------------
def hit(t, ua):
    return risksignals.ua_matches(ua, t["token"], t["match"], t["case"])


@pytest.mark.parametrize("t", TOKENS, ids=[t["token"] for t in TOKENS])
def test_every_shipped_token_matches_itself_and_misses_its_near_miss(t):
    tok = t["token"]
    assert hit(t, tok) or t["match"] == "exact"
    assert hit(t, tok)
    wrapped = {"exact": tok, "starts_with": tok + "x/1.0", "contains": f"Mozilla/5.0 (x) {tok} extra", "word": f"Mozilla/5.0 (x) {tok} extra"}[t["match"]]
    assert hit(t, wrapped)
    near = {"exact": tok + "5", "starts_with": "x" + tok, "contains": tok[:-1] + "~", "word": "x" + tok}[t["match"]]
    assert not hit(t, near), near
    if t["case"] == "sensitive":
        assert not hit(t, wrapped.swapcase()) and not hit(t, tok.swapcase())
    else:
        assert hit(t, wrapped.upper())


def test_the_hyphen_forms_and_the_near_misses_of_the_design():
    eff = risksignals.effective_tokens(PACK, [])

    def any_hit(ua):
        return any(hit(t, ua) for t in eff.values())
    for ua in ("artex-readonly/1.0", "artex-pentest/2", "artex-audit/1", "artex-verify/1", "artex-spawn/1", "artex-enrich/1", "artex-worker/1", "ArtEx/1.0",
               "ArtExVerify/1.0", "artex-agent", "artex-judge-r121", "artex-auth-pentest", "Mozilla/5.0 ArtEx"):
        assert any_hit(ua), ua
    for ua in ("Cartex/1.0", "smartex-agent/2.0", "vartex/1", "artexture/1", "smartex-auth-pentest", "norma/0.45", "xnorma/0.4", "norma/0.4 (plus)", "norma/0.3"):
        assert not any_hit(ua), ua
    assert any_hit("NORMA/0.4")                                   # insensitive, exact whole value


# ---- scoring the token ------------------------------------------------------------------------------------------------------
def test_an_attack_tool_name_alone_opens_a_high_episode_on_the_address_and_names_the_token(rig):
    aws, cfg, called = rig
    out = run(rig, [waf_line(60, "203.0.113.70", "/", ua="ArtEx/1.0"), waf_line(61, "198.51.100.12", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS)])
    assert out["episodes_opened"] == 1
    o = [r for r in table(aws).observations("addr:203.0.113.70") if r["rule"] == "tool_token"]
    assert len(o) == 1 and o[0]["points"] == 50 and o[0]["class"] == "heavy" and o[0]["tactic"] == "reconnaissance" and o[0]["technique"] == "T1595.002"
    ev = risk_events(aws, cfg)
    assert len(ev) == 1 and ev[0]["severity"] == "high" and ev[0]["alone"] is True and "tool_token" in json.dumps(ev[0]["receipt"])
    assert table(aws).observations("addr:198.51.100.12") == []                    # the ordinary browser left nothing


def test_a_near_miss_user_agent_and_a_listed_tester_score_nothing(rig):
    aws, cfg, called = rig
    p = policy()
    p["never_block"] = ["203.0.113.71/32"]
    out = run(rig, [waf_line(60, "203.0.113.70", "/x", ua="Cartex/1.0"), waf_line(61, "203.0.113.71", "/x", ua="ArtEx/1.0")], pol=p)
    assert out["episodes_opened"] == 0 and [r for r in aws.scan_table(TABLE) if r["sk"].startswith("o#tool_token")] == []


def test_a_shared_address_keeps_the_tool_on_the_pair_not_on_the_address(rig):
    aws, cfg, called = rig
    lines = [waf_line(60 + i, "203.0.113.80", "/", ua=BROWSER_UA, ja4=f"t13d1516h2_{i:012x}_02713d6af862", headers=BROWSER_HEADERS) for i in range(9)]
    lines.append(waf_line(70, "203.0.113.80", "/x", ua="ArtEx/1.0", ja4=PY_JA4))
    run(rig, lines)
    ents = {r["pk"] for r in aws.scan_table(TABLE) if r["sk"].startswith("o#tool_token")}
    assert ents == {"e#addr#203.0.113.80#ab0a1bf427ad"}


def test_the_customers_token_overrides_the_shipped_action_and_adds_its_own(rig):
    p = default_policy()
    p["inline"]["tool_tokens"] = [{"token": "mytool", "match": "starts_with", "case": "insensitive", "action": "count", "source": "owner's own sighting", "observed": "2026-12-12"},
                                  {"token": "norma/0.4", "match": "exact", "case": "insensitive", "action": "off", "source": "owner", "observed": "2026-12-12"}]
    assert check_policy(p) == []
    eff = risksignals.effective_tokens(PACK, p["inline"]["tool_tokens"])
    assert eff["starts_with|insensitive|mytool"]["own"] and eff["exact|insensitive|norma/0.4"]["action"] == "off"
    o = obs_of([waf_line(1, "203.0.113.5", "/", ua="MyTool/2"), waf_line(2, "203.0.113.6", "/", ua="norma/0.4")], load_policy(json.dumps(p)))
    assert [(x["rule"], x["entity"]) for x in o if x["rule"] == "tool_token"] == [("tool_token", "addr:203.0.113.5")]


# ---- probe markers ----------------------------------------------------------------------------------------------------------
def test_probe_markers_headers_and_assistant_files_and_unsigned_tokens():
    sec = obs_of([waf_line(1, "203.0.113.5", "/zzz-nonexistent"), waf_line(2, "203.0.113.6", "/", headers=(("X-Artex-Replay-Nonce", "abcdef"),)),
                  waf_line(3, "203.0.113.7", "/.claude/.credentials.json"), waf_line(4, "203.0.113.8", "/cb", args="t=eyJhbGciOiJub25lIn0.e30."),
                  waf_line(5, "203.0.113.9", "/deep/.claude/settings.json")])
    got = {x["entity"]: (x["rule"], x["points"], x["class"]) for x in sec if x["rule"].startswith("probe_marker")}
    assert got["addr:203.0.113.5"] == ("probe_marker", 45, "heavy") and got["addr:203.0.113.6"] == ("probe_marker", 45, "heavy")
    assert got["addr:203.0.113.7"] == ("probe_marker_weak", 20, "normal") and got["addr:203.0.113.8"] == ("probe_marker_weak", 20, "normal")
    assert "addr:203.0.113.9" not in got                          # anchored at the web root: deeper paths are ordinary in a code browser
    assert riskdata.RULES["probe_marker"]["alone"] and not riskdata.RULES["probe_marker_weak"]["alone"]


# ---- the client profile -----------------------------------------------------------------------------------------------------
def test_the_ja4_reader_compares_the_cipher_part_only():
    a = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac"
    b = "t13d1812h1_ab0a1bf427ad_000000000000"                   # another extension set, the same cipher part
    assert risksignals.family_of(a, PACK) == risksignals.family_of(b, PACK) == "python"
    assert risksignals.family_of(GO_JA4, PACK) == "go" and risksignals.family_of(BROWSER_JA4, PACK) == "browser_like"
    assert risksignals.family_of("garbage", PACK) is None and risksignals.family_of(None, PACK) is None and risksignals.family_of("t13d1712h1_zz_yy", PACK) is None


def line(sec, ip="203.0.113.20", uri="/", ua=BROWSER_UA, ja4=PY_JA4, **kw):
    return waf_line(sec, ip, uri, ua=ua, ja4=ja4, **kw)


def test_a_browser_agent_on_a_script_library_handshake_is_15_points_and_never_alone():
    o = obs_of([line(1)])
    assert [(x["rule"], x["points"]) for x in o] == [("ua_tls_mismatch", 15)] and o[0]["tactic"] is None
    assert obs_of([line(1, ja4=BROWSER_JA4)]) == [] and obs_of([line(1, ja4=GO_JA4)])[0]["rule"] == "ua_tls_mismatch"
    assert obs_of([line(1, ja4="t13d5212h1_b262b3658495_000000000000")])[0]["rule"] == "ua_tls_mismatch"            # Node.js
    assert not riskdata.RULES["ua_tls_mismatch"]["alone"] and riskdata.RULES["ua_tls_mismatch"]["max"] < riskdata.THRESHOLDS["open"]


def test_the_same_family_with_an_honest_user_agent_scores_nothing_extra():
    o = obs_of([line(1, ua="python-requests/2.31.0", uri="/api/items")])
    assert o == []                                                # honest, and on an API path
    o = obs_of([line(1, ua="python-requests/2.31.0", uri="/")])
    assert [(x["rule"], x["points"]) for x in o] == [("script_ua", 5)]       # a script on a page: five points, nothing else


def test_two_traits_make_a_combination_of_20_and_three_of_35_and_the_default_open_is_crossed_only_at_three():
    two = obs_of([line(1, ua=BROWSER_UA), line(30, ua=BROWSER_UA.replace("X11; Linux x86_64", "Windows NT 10.0; Win64; x64"))])
    assert {x["rule"] for x in two} == {"ua_tls_mismatch", "platform_shift", "profile_combo"} and [x["points"] for x in two if x["rule"] == "profile_combo"] == [20]
    three = obs_of([line(1), line(30, ua=BROWSER_UA.replace("X11; Linux x86_64", "Windows NT 10.0; Win64; x64")), line(40, ua="curl/8.5.0", ja4=PY_JA4)])
    combo = [x for x in three if x["rule"] == "profile_combo"]
    assert len(combo) == 1 and combo[0]["points"] == 35 and combo[0]["evidence"] == "platform_shift+script_ua+ua_tls_mismatch"

    def total(o):
        from reflex import riskscore
        return riskscore.score_window(o, "2026-12-12T10:10:00Z", "1h")["score"]
    assert total(two) < riskdata.THRESHOLDS["open"] <= total(three)


def test_traits_ten_minutes_apart_are_not_a_combination():
    o = obs_of([line(1), line(900, ua="curl/8.5.0")])
    assert "profile_combo" not in {x["rule"] for x in o}


def test_a_fingerprint_or_a_user_agent_alone_never_opens_an_episode_through_the_function(rig):
    aws, cfg, called = rig
    out = run(rig, [line(60), line(61, ua="curl/8.5.0"), line(62, ja4=GO_JA4)])
    assert out["episodes_opened"] == 0 and out["written"] >= 1


def test_a_clients_own_ai_agent_scores_nothing_alone_and_only_with_attack_traffic():
    alone = obs_of([waf_line(1, "203.0.113.30", "/page", ua="Claude-User (claude-code/2.0)"), waf_line(2, "203.0.113.31", "/", ua="QwenCode/1.2")])
    assert alone == []
    mixed = obs_of([waf_line(1, "203.0.113.30", "/page", ua="Claude-User (claude-code/2.0)"), waf_line(5, "203.0.113.30", "/zzz-nonexistent", ua="Claude-User (claude-code/2.0)")])
    assert {x["rule"] for x in mixed} == {"probe_marker", "ai_agent_attack"}


def test_the_customers_own_list_suspect_scores_a_trait_and_benign_exempts_the_profile_traits():
    p = default_policy()
    p["risk"]["list"] = [{"type": "ja4", "value": PY_JA4, "class": "benign", "source": "our monitor", "observed": "2026-12-12"},
                         {"type": "ua_token", "value": "partnerbot", "class": "suspect", "source": "ticket 12", "observed": "2026-12-12"}]
    pp = load_policy(json.dumps(p))
    assert obs_of([line(1)], pp) == []                                                  # benign JA4: no mismatch
    o = obs_of([waf_line(1, "203.0.113.40", "/x", ua="PartnerBot/9")], pp)
    assert [(x["rule"], x["points"], x["evidence"]) for x in o] == [("indicator", 15, "ua_token:partnerbot")]
    p["risk"]["list"][0]["class"] = "suspect"
    assert [x["rule"] for x in obs_of([line(1)], load_policy(json.dumps(p)))].count("indicator") == 1
    p["risk"]["list"] = [{"type": "address", "value": "203.0.113.0/24", "class": "suspect", "source": "x", "observed": "2026-12-12"}]
    assert check_policy(p) != []                                                        # one address, never a range


def test_last_hit_is_one_row_a_day_and_reads_back(rig):
    aws, cfg, called = rig
    p = policy()
    p["risk"]["list"] = [{"type": "ua_token", "value": "partnerbot", "class": "suspect", "source": "ticket 12", "observed": "2026-12-12"}]
    run(rig, [waf_line(60, "203.0.113.40", "/x", ua="PartnerBot/9")], pol=p)
    run(rig, [waf_line(61, "203.0.113.41", "/x", ua="PartnerBot/9")], name="b")
    st = table(aws)
    assert risk.list_last_hit(st, "ua_token", "partnerbot") == "2026-12-12" and risk.list_last_hit(st, "ua_token", "other") is None
    rows = [r for r in aws.scan_table(TABLE) if r["pk"].startswith("e#list#")]
    assert len(rows) == 1                                                               # one row, once a day


# ---- the standing rule: count, block only by the customer, the request never the address -------------------------------------
def tok(action="count", **kw):
    return dict({"token": "mytool", "match": "starts_with", "case": "insensitive", "action": action, "source": "owner", "observed": "2026-12-12"}, **kw)


def spol(action="count", mode="enforce", risk_mode="observe", **kw):
    p = {"version": 1, "mode": mode, "model": "off", "decoy_paths": {"suggested": [], "confirmed": []}, "fast_lane": {"mode": "off"},
         "never_block": ["203.0.113.50/32"], "inline": {"tool_tokens": [tok(action, **kw)]}, "risk": {"mode": risk_mode}}
    return p


def groups(aws, cfg):
    return ({r["Name"]: r for r in aws.get_rule_group(cfg.shadow_group_arn)[0].get("Rules", [])}, {r["Name"]: r for r in aws.get_rule_group(cfg.enforce_group_arn)[0].get("Rules", [])})


def test_a_new_token_is_written_to_count_and_block_only_where_the_customer_wrote_it(env, monkeypatch):
    import dataclasses
    p = spol("count")
    aws, cfg = pipe.setup(env, monkeypatch, p)
    cfg = dataclasses.replace(cfg, risk_enabled=True, risk_table=TABLE)
    standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), NOW)
    sh, en = groups(aws, cfg)
    name = rb.tool_rule_name(tok())
    assert sh[name]["Action"] == {"Count": {}} and en == {}
    pb = spol("block")
    set_policy(cfg, pb)
    standing.standing_stage(aws, cfg, load_policy(json.dumps(pb)), NOW)
    sh, en = groups(aws, cfg)
    assert sh[name]["Action"] == {"Count": {}} and en[name]["Action"] == {"Block": {}}
    assert rb.enforce_rule_problems(en[name], cfg.block_set_arn, cfg.never_block_arn) == []          # inside the never-block wrapper, no IP set but its own
    st = en[name]["Statement"]["AndStatement"]["Statements"]
    assert st[0]["ByteMatchStatement"]["PositionalConstraint"] == "STARTS_WITH" and st[0]["ByteMatchStatement"]["FieldToMatch"] == {"SingleHeader": {"Name": "user-agent"}}
    assert st[0]["ByteMatchStatement"]["TextTransformations"][0]["Type"] == "LOWERCASE"
    assert aws.get_ip_set(cfg.block_set_arn)[0]["Addresses"] == []                                    # it drops the request; the address is untouched


def test_block_is_written_as_count_while_the_risk_scorer_is_off_because_its_brake_lives_there(env, monkeypatch):
    p = spol("block", risk_mode="off")
    aws, cfg = pipe.setup(env, monkeypatch, p)
    standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), NOW)
    sh, en = groups(aws, cfg)
    assert rb.tool_rule_name(tok()) in sh and en == {}


def test_with_no_token_the_standing_stage_is_unchanged(env, monkeypatch):
    p = {"version": 1, "mode": "enforce", "model": "off", "decoy_paths": {"suggested": [], "confirmed": []}, "fast_lane": {"mode": "off"}}
    aws, cfg = pipe.setup(env, monkeypatch, p)
    assert standing.standing_stage(aws, cfg, load_policy(json.dumps(p)), NOW) == {"standing_added": 0, "standing_removed": 0, "standing_problem": 0}


def test_the_breaker_counts_a_dropped_request_by_the_rule_name():
    from reflex import breaker
    from reflex.config import Config
    from reflex.names import Names
    cfg = Config(names=Names())
    rec = {"action": "BLOCK", "rule_ids": [rb.tool_rule_name(tok()), "example-fw-enforce"]}
    assert breaker.blocked_by_product(rec, cfg) and rb.tool_rule_name(tok()).startswith("reflex-")


def test_the_brake_returns_a_block_token_to_count_when_an_established_client_matches_it(rig, env, monkeypatch):
    import dataclasses
    aws, cfg, called = rig
    p = spol("block")
    set_policy(cfg, p)
    boto3.client("s3").put_object(Bucket=cfg.work_bucket, Key="established/clients.json", Body=json.dumps({"clients": ["198.51.100.12"], "updated": at(0)}))
    out = run(rig, [waf_line(60, "198.51.100.12", "/", ua="MyTool/1")], pol=p)
    brake = json.loads(boto3.client("s3").get_object(Bucket=cfg.work_bucket, Key="risk/brake.json")["Body"].read())
    key = risksignals.token_key(tok())
    assert key in brake and "established" in brake[key]["why"] and out.get("episodes_opened") is not None
    pol = load_policy(json.dumps(p))
    assert riskbrake.braked_tokens(aws, cfg, pol) == {key}
    sh, en = standing.standing_wanted(dataclasses.replace(cfg, risk_enabled=True), pol, {key})
    assert [r["Action"] for r in en if r["Name"] == rb.tool_rule_name(tok())] == [] and any(r["Name"] == rb.tool_rule_name(tok()) for r in sh)
    p2 = spol("block", note="reviewed by the owner")                     # a person edits the entry: the brake is lifted
    assert riskbrake.braked_tokens(aws, cfg, load_policy(json.dumps(p2))) == set()
    alerts = [k for k, _ in aws.list_keys(cfg.work_bucket, "findings/")]
    assert alerts


def _brake_of(rig):
    aws, cfg, called = rig
    try:
        return json.loads(boto3.client("s3").get_object(Bucket=cfg.work_bucket, Key="risk/brake.json")["Body"].read())
    except boto3.client("s3").exceptions.NoSuchKey:
        return {}


def ordinary(ip, n=6, t0=60):
    return [waf_line(t0 + i, ip, "/", ua=BROWSER_UA, headers=BROWSER_HEADERS) for i in range(n)]


def test_the_brake_does_not_trip_on_the_volume_of_requests_from_clients_that_only_send_the_token(rig):
    """The attack on the brake: the sender of a token turns the customer's `block` off by sending it a lot, from one address or from very many (an IPv6 owner has any number)."""
    p = spol("block")
    lines = [waf_line(60 + i % 50, f"198.51.100.{20 + i % 100}", "/", ua=BROWSER_UA, headers=BROWSER_HEADERS) for i in range(150)]          # honest traffic, none of it matching
    lines += [waf_line(61 + i % 40, "203.0.113.70", "/x", ua="MyTool/1") for i in range(800)]                                              # one address, 800 token requests
    lines += [waf_line(70 + i % 30, f"2001:db8:{i:x}::1", "/x", ua="MyTool/1") for i in range(60)]                                         # 60 /64s that only send the token
    run(rig, lines, pol=p)
    assert _brake_of(rig) == {}


def test_the_brake_does_not_count_a_client_that_sends_the_token_and_something_attack_like(rig):
    p = spol("block")
    lines = []
    for i in range(5):
        lines += ordinary(f"203.0.113.{80 + i}", 6) + [waf_line(70, f"203.0.113.{80 + i}", "/x", ua="MyTool/1"), waf_line(71, f"203.0.113.{80 + i}", "/", ua="ArtEx/1.0")]
    run(rig, lines, pol=p)
    assert _brake_of(rig) == {}


def test_the_brake_trips_when_several_distinct_addresses_with_ordinary_traffic_matched_it(rig):
    p = spol("block")
    lines = []
    for i in range(3):
        lines += ordinary(f"198.51.100.{30 + i}", 6) + [waf_line(70, f"198.51.100.{30 + i}", "/", ua="MyToolkit/2", headers=BROWSER_HEADERS)]
    run(rig, lines, pol=p)
    brake = _brake_of(rig)
    key = risksignals.token_key(tok())
    assert key in brake and "3 distinct addresses" in brake[key]["why"]


def test_two_honest_looking_entities_are_not_yet_a_trip_and_one_slash_64_is_one_entity(rig):
    p = spol("block")
    lines = ordinary("198.51.100.30", 6) + [waf_line(70, "198.51.100.30", "/", ua="MyToolkit/2")]
    for i in range(10):                                           # ten addresses of ONE /64 are one entity
        lines += ordinary(f"2001:db8:aaaa:1::{i + 1:x}", 6) + [waf_line(70, f"2001:db8:aaaa:1::{i + 1:x}", "/", ua="MyToolkit/2")]
    run(rig, lines, pol=p)
    assert _brake_of(rig) == {}


def test_feature_off_the_function_reads_no_signal(rig):
    import dataclasses
    aws, cfg, called = rig
    cfg_off = dataclasses.replace(cfg, risk_enabled=False)
    out = risk.risk_run(aws, cfg_off, sqs(cfg_off, [put_log(cfg, "a", waf_line(60, "203.0.113.70", "/", ua="ArtEx/1.0") + "\n")]), NOW)
    assert out["skipped_off"] == 1 and aws.scan_table(TABLE) == []


# ---- the plain word `artex` (owner-observed: a bare name in the user agent was not matched) -------------------------------------------
WORD = {"token": "artex", "match": "word", "case": "insensitive", "source": "observed by the product's owner", "observed": "2026-12-12"}


@pytest.mark.parametrize("ua", ["artex", "ARTEX", "artex/1.0", "Mozilla/5.0 artex", "(artex; linux)", "artex-anything"])
def test_the_word_kind_matches_artex_as_a_word(ua):
    assert hit(WORD, ua)


@pytest.mark.parametrize("ua", ["Cartex/1.0", "smartex-agent/2.0", "artexture", "artex_x", "9artex", "partex"])
def test_the_word_kind_does_not_match_a_name_that_only_contains_it(ua):
    assert not hit(WORD, ua)


def test_the_plain_word_is_a_shipped_seed_on_count_with_the_owners_source():
    seed = [t for t in TOKENS if t["token"] == "artex" and t["match"] == "word"]
    assert len(seed) == 1 and seed[0]["case"] == "insensitive" and seed[0]["source"] == "observed by the product's owner" and seed[0].get("action", "count") == "count"
    eff = risksignals.effective_tokens(PACK, [])
    for ua in ("artex", "ARTEX", "artex/1.0", "Mozilla/5.0 artex", "(artex; linux)", "artex-anything"):
        assert any(hit(t, ua) for t in eff.values()), ua


def test_a_word_token_must_be_letters_digits_and_underscores_only():
    assert risksignals.check_token(dict(WORD)) == []
    assert risksignals.check_token(dict(WORD, token="art-ex")) != []
    assert risksignals.check_token(dict(WORD, token="art ex")) != []


def test_the_waf_rule_for_a_word_token_is_contains_word_on_the_lowered_user_agent():
    from reflex import rulebuilder as rb
    r = rb.build_tool_token_rule(dict(WORD, action="count"), "arn:never")
    bm = r["Statement"]["AndStatement"]["Statements"][0]["ByteMatchStatement"]
    assert bm["PositionalConstraint"] == "CONTAINS_WORD" and bm["SearchString"] == b"artex" and bm["TextTransformations"] == [{"Priority": 0, "Type": "LOWERCASE"}]
    assert bm["FieldToMatch"] == {"SingleHeader": {"Name": "user-agent"}}


# ---- the scorer and the WAF rule agree on `exact` and on lower-casing (0.4.0) --------------------------------------------------------------------
def test_exact_is_the_whole_header_value_with_nothing_trimmed_as_waf_matches_it():
    t = {"token": "norma/0.4", "match": "exact", "case": "insensitive"}
    assert hit(t, "norma/0.4") and hit(t, "NORMA/0.4")
    assert not hit(t, " norma/0.4") and not hit(t, "norma/0.4 ") and not hit(t, "norma/0.4\t")


def test_lower_casing_is_ascii_only_as_wafs_lowercase_transformation_is():
    t = {"token": "hexstrike", "match": "contains", "case": "insensitive"}
    assert hit(t, "HEXSTRIKE/1") and hit(t, "HexStrike")
    assert not hit(t, "HEXSTRIKE/1")                                  # the Kelvin sign lower-cases to k in Python and not in WAF
    assert not hit({"token": "istanbul", "match": "contains", "case": "insensitive"}, "İstanbul")


def test_an_ai_agent_exempts_the_script_trait_whatever_order_its_lines_arrive_in():
    ai = "QwenCode/1.0"
    a = [waf_line(60, "203.0.113.90", "/", ua=ai), waf_line(61, "203.0.113.90", "/", ua="python-requests/2.31")]
    from reflex import riskdetect
    from reflex.contracts import default_policy as dp
    pack = risksignals.shipped()
    assert any(risksignals.ua_matches(ai, x["value"], x["match"], x["case"]) for x in pack["sections"]["ai_agents"]), "the fixture user agent must be a listed AI agent"

    def rules_of(lines):
        col = riskdetect.WafCollector(dp())
        for ln in lines:
            col.feed(ln)
        return sorted(x["rule"] for x in col.observations("2026-12-12T10:10:00Z")[0])
    assert rules_of(a) == rules_of(a[::-1]) and "script_ua" not in rules_of(a)
