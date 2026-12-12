"""Step 1 of the risk design (section 13): the ATT&CK table is checked against a pinned list of ids, names and tactics, and the notice is shipped."""
import json
from pathlib import Path

from reflex import attack, riskdata

ROOT = Path(__file__).resolve().parent.parent
PIN = json.loads((Path(__file__).parent / "fixtures" / "attack_pin.json").read_text())


def test_every_id_name_and_tactic_of_the_table_is_in_the_pinned_version():
    assert attack.check_table(PIN) == []


def test_the_checker_catches_a_wrong_id_a_wrong_name_and_a_wrong_tactic(monkeypatch):
    monkeypatch.setitem(attack.TECHNIQUES, "T9999", "Nothing")
    monkeypatch.setitem(attack.TECHNIQUES, "T1190", "Exploit Things")
    monkeypatch.setitem(attack.ROWS, ("x", None), attack._r("exfiltration", "high", "T1190", "low"))
    errs = " | ".join(attack.check_table(PIN))
    assert "T9999 is not in the pinned version" in errs
    assert "T1190 is named" in errs
    assert "does not belong to tactic exfiltration" in errs


def test_a_row_with_a_tactic_but_no_confidence_is_refused(monkeypatch):
    monkeypatch.setitem(attack.ROWS, ("y", None), attack._r("discovery", None))
    assert any("go together" in e for e in attack.check_table(PIN))


def test_every_built_rule_has_a_row():
    for name, rule in riskdata.RULES.items():
        assert attack.lookup(rule["attack"], rule.get("variant")) is not None, name


def test_only_a_medium_tactic_counts():
    assert not attack.counts_for_chain("low") and attack.counts_for_chain("medium") and attack.counts_for_chain("high") and not attack.counts_for_chain(None)


def test_the_design_table_rows_are_all_present():
    """Every row of design section 9 has a key here; a missing one means the table was cut."""
    keys = {k for k, _ in attack.ROWS}
    for k in ("decoy_hit", "hint_follow", "honeytoken", "loud_address", "probing", "answer_driven", "exploit_attempt", "reached_by_exploit", "profile",
              "rotating", "login_pressure", "failed_logins", "credential_stuffing", "exploit_callback", "first_outbound_ssh", "new_port", "new_country",
              "rare_destination", "east_west_new", "hassh_new", "internal_fanout", "bulk_egress", "new_destination_volume", "large_response", "dns_tunnel",
              "guardduty", "sensor", "tool_token", "indicator", "model_fetch"):
        assert k in keys, k


def test_ocsf_attack_objects_are_distinct_sorted_and_split_sub_techniques():
    maps = [attack.mapping("decoy_hit"), attack.mapping("decoy_hit"), attack.mapping("login_pressure"), attack.mapping("profile")]
    objs = attack.attack_objects(maps)
    assert len(objs) == 2
    recon = next(o for o in objs if o["tactic"]["uid"] == "TA0043")
    assert recon["technique"] == {"uid": "T1595", "name": "Active Scanning"}
    assert recon["sub_technique"] == {"uid": "T1595.003", "name": "Wordlist Scanning"} and recon["version"] == "20.1"
    assert attack.attack_objects([{"tactic": "made-up", "technique": None}]) == []


def test_the_notice_carries_mitres_copyright_and_licence():
    n = " ".join((ROOT / "NOTICE").read_text().split())
    assert "Copyright 2015-2026, The MITRE Corporation" in n and "non-exclusive, royalty-free license" in n
    assert "reproduce MITRE's copyright designation and this license" in n and "20.1" in n
    assert str(attack.ATTACK_VERSION) in n


def test_the_registry_is_sound():
    assert riskdata.check_registry() == []


def test_a_normal_rule_cannot_be_alone_and_a_big_one_cannot_open_by_itself():
    bad = {"x": riskdata._rule(60, "normal", "probing"), "y": riskdata._rule(30, "heavy", "probing", max_points=60)}
    bad["x"]["alone"] = True
    errs = " ".join(riskdata.check_registry(bad))
    assert "may not be alone" in errs and "stay under the open threshold" in errs


def test_a_customer_may_lower_points_and_raise_them_only_to_the_maximum():
    assert riskdata.points_of("probing", {"points": {"probing": 5}}) == 5
    assert riskdata.points_of("probing", {"points": {"probing": 999}}) == riskdata.RULES["probing"]["max"]
    assert riskdata.points_of("no_such_rule") == 0


def test_the_pinned_list_is_the_version_the_table_names():
    assert PIN["attack_version"] == attack.ATTACK_VERSION
    assert "HUNT" not in (ROOT / "src" / "reflex" / "attack.py").read_text()
