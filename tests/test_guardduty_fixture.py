import json

from helpers import FIX


def test_guardduty_fixture_is_invented_and_well_formed():
    d = json.loads((FIX / "guardduty_finding.json").read_text())
    assert d["source"] == "aws.guardduty" and d["account"] == "111122223333"
    assert d["detail"]["service"]["action"]["networkConnectionAction"]["remoteIpDetails"]["ipAddressV4"].startswith("198.51.100.")
