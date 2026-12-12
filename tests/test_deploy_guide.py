"""docs/deploy-first-test.md follows the template and the release (0.4.1): every parameter the guide passes exists in template.yaml, the file names carry the current version,
and the guide says what it must (capacity first, the two-stage exposure, HTTPS, the container port, the calibration list)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs/deploy-first-test.md").read_text()
TEMPLATE = (ROOT / "template.yaml").read_text()


def test_every_parameter_the_guide_passes_is_in_the_template():
    declared = set(re.findall(r"^  ([A-Za-z0-9]+):\n    Type:", TEMPLATE, re.M))
    used = set(re.findall(r"\b([A-Z][A-Za-z0-9]+)=(?:\"|\w)", " ".join(re.findall(r"--parameter-overrides(.*?)```", GUIDE, re.S))))
    assert used and used <= declared, used - declared


def test_the_file_names_carry_this_release():
    import reflex
    names = set(re.findall(r"reflex-(\d+\.\d+\.\d+)-", GUIDE))
    assert names == {reflex.VERSION}, names
    assert f"version {reflex.VERSION}" in GUIDE


def test_the_guide_covers_what_a_first_deploy_needs():
    for must in ("cannot be changed later", "Risk=true", "FastLane=true", "risk.mode", "\"mode\": \"observe\"", "tool_tokens", "assets", "Stage two", "5.8 An HTTPS listener",
                 "JA4", "8787", "uncalibrated", "MaxAggregationInterval", "bytes per request", "check"):
        assert must in GUIDE, must
    assert "reachable **only from the ALB**" in GUIDE
