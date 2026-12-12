"""docs/deploy-first-test.md follows the template and the release (0.4.2): every parameter the guide passes exists in template.yaml, the file names carry the current version,
and the guide says what it must (capacity first, the two-stage exposure, HTTPS, the container port, the calibration list)."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import cfn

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


# ---- review fixes of 0.4.2: the guide's own scripts run, and its claims match the template --------------------------------------------------------
def blocks():
    return re.findall(r"```\n(.*?)```", GUIDE, re.S)


def python_heredoc(marker):
    for b in blocks():
        m = re.search(r"python3 - <<'PY'\n(.*?)\nPY\n", b, re.S) or re.search(r"PYTHONPATH=src python3 - <<'PY'\n(.*?)\nPY\n", b, re.S)
        if m and marker in m.group(1):
            return m.group(1)
    raise AssertionError(marker)


def test_every_shell_block_parses_in_bash():
    bad = []
    for b in blocks():
        r = subprocess.run(["bash", "-n"], input=b, capture_output=True, text=True)
        if r.returncode:
            bad.append((b[:60], r.stderr))
    assert not bad, bad


def test_the_prompts_work_in_zsh_as_well():
    assert "read -r -p" not in GUIDE                       # zsh reads `-p` as a coprocess, not a prompt
    assert "written for bash" in GUIDE


def test_no_filter_describe_flow_logs_does_not_accept():
    assert "Name=log-destination," not in GUIDE and "Name=log-destination " not in GUIDE
    assert "describe-flow-logs --filter Name=resource-id" in GUIDE


def test_the_redaction_script_does_what_its_prose_says(tmp_path):
    script = python_heredoc("DROP")
    line = json.loads((ROOT / "tests/fixtures/waf_decoy_probe.jsonl").read_text().splitlines()[0])
    line["httpRequest"]["args"] = "token=SECRETSECRETSECRET&a=b"
    line["httpRequest"]["headers"] = [h for h in line["httpRequest"]["headers"] if h["name"].lower() != "user-agent"] + [
        {"name": "Cookie", "value": "session=hunter2"}, {"name": "Authorization", "value": "Bearer hunter3"},
        {"name": "User-Agent", "value": "Mozilla/5.0 (X11; Linux x86_64) very identifying tail"}]
    (tmp_path / "raw-WAFLogs.txt").write_text(json.dumps(line) + "\n")
    (tmp_path / "raw-vpcflowlogs.txt").write_text((ROOT / "tests/fixtures/flow_run1.log").read_text())
    env = {**os.environ, "ACCOUNT": "999988887777"}
    r = subprocess.run([sys.executable, "-I", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    out = (tmp_path / "redacted-WAFLogs.txt").read_text()
    d = json.loads(out)
    names = [h["name"].lower() for h in d["httpRequest"]["headers"]]
    assert "cookie" not in names and "authorization" not in names and "host" in names
    assert "hunter" not in out and "SECRETSECRETSECRET" not in out and "identifying" not in out
    ua = next(h["value"] for h in d["httpRequest"]["headers"] if h["name"].lower() == "user-agent")
    assert ua == "Mozilla/5.0 " and d["httpRequest"]["args"] == "token=SECRET"


def test_the_comparison_script_reads_the_sample_folder_not_a_relative_path(tmp_path):
    assert 'open("sample/' not in GUIDE and "SAMPLE_DIR" in GUIDE
    for kind, src in (("WAFLogs", "waf_decoy_probe.jsonl"), ("vpcflowlogs", "flow_run1.log")):
        (tmp_path / f"redacted-{kind}.txt").write_text((ROOT / "tests/fixtures" / src).read_text())
    script = python_heredoc("parse_waf_line")
    env = {**os.environ, "SAMPLE_DIR": str(tmp_path), "PYTHONPATH": str(ROOT / "src")}
    r = subprocess.run([sys.executable, "-c", script], cwd=ROOT, env=env, capture_output=True, text=True)      # from the source folder, as the guide says
    assert r.returncode == 0, r.stderr
    assert "WAF lines" in r.stdout and "flow lines" in r.stdout


def test_the_guide_no_longer_says_waf_skips_cookie_and_authorization():
    assert "are **not** logged by WAF" not in GUIDE and "not logged by WAF unless" not in GUIDE
    assert "logs every request header" in GUIDE and "RedactAuthorizationHeader" in GUIDE


def test_the_test_web_acl_redacts_cookie_and_by_default_authorization():
    t = cfn.load()
    redacted = cfn.resolve(t["Resources"]["TestWebAclLogging"]["Properties"]["RedactedFields"], t)
    assert {"SingleHeader": {"Name": "cookie"}} in redacted and {"SingleHeader": {"Name": "authorization"}} in redacted
    off = cfn.resolve(t["Resources"]["TestWebAclLogging"]["Properties"]["RedactedFields"], t, {**cfn.defaults(t), "RedactAuthorizationHeader": "false"})
    assert off == [{"SingleHeader": {"Name": "cookie"}}]


def test_redaction_leaves_what_the_detections_read():
    """A redacted header is still logged by NAME; REFLEX reads names, the user agent, the path and the query. Only the Authorization VALUE is read (four weak markers)."""
    sig = json.loads((ROOT / "src/reflex/signals.json").read_text())

    def walk(n):
        if isinstance(n, dict):
            yield n
            for v in n.values():
                yield from walk(v)
        elif isinstance(n, list):
            for v in n:
                yield from walk(v)
    reads_value = [m for m in walk(sig) if m.get("where") == "uri_or_authorization"]
    assert reads_value and all(m["strength"] == "weak" and m["value"].startswith("eyJ") for m in reads_value)
    assert "cookie" not in json.dumps(sig).lower()          # nothing in the shipped signals reads a cookie value


def test_the_teardown_stops_the_deliveries_before_it_empties_and_empties_just_before_the_delete():
    i9 = GUIDE.index("## 9. Remove everything")
    t = GUIDE[i9:GUIDE.index("Finally, prove nothing else changed")]
    order = [t.index(x) for x in ("disassociate-web-acl", "delete-flow-logs", "delete-logging-configuration", "delete-subscription-filter", "empty_bucket()",
                                   'for B in "aws-waf-logs', "sam delete")]
    assert order == sorted(order), order
    assert "while :" not in t and "seq 1 200" in t and "--quiet" not in t and "> /dev/null\n" not in t.replace("--output text > /dev/null \\", "")
    assert "|| {" in t and ">&2" in t                      # errors are shown, not swallowed


def test_the_teardown_covers_halt_the_sam_bucket_the_prompt_and_a_failed_delete():
    t = GUIDE[GUIDE.index("## 9. Remove everything"):]
    for must in ("/$PREFIX/halt", "aws-sam-cli-managed-default", "`sam delete` asks", "DELETE_FAILED", "delete-stack", "stack-delete-complete", "both, if you made the HTTPS listener"):
        assert must in t, must


def test_the_guide_does_not_say_a_later_deploy_resets_the_policy():
    assert "resets the policy" not in GUIDE and "only properties that changed" in GUIDE


def test_the_approver_role_can_be_assumed_by_the_command_the_guide_gives():
    assert "aws sts assume-role --role-arn \"arn:aws:iam::$ACCOUNT:role/$PREFIX-approver\"" in GUIDE and "account root" in GUIDE
    t = cfn.load()
    trust = t["Resources"]["ApproverRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Action"] == "sts:AssumeRole" and ":root" in json.dumps(trust["Principal"])


def test_the_guide_says_what_each_release_file_is_for():
    assert "What each file is for" in GUIDE and "`sam build` makes its own package" in GUIDE and "SRC_DIR" in GUIDE


def test_the_readme_says_what_a_capacity_change_does_to_an_old_stack():
    readme = (ROOT / "README.md").read_text()
    assert "stays at 100" not in readme and "fails and rolls back" in readme and "ShadowCapacity=100 EnforceCapacity=100" in readme
