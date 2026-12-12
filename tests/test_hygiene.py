"""The repository holds invented data only: AWS's documentation account id, the reserved
example address ranges (plus private ranges inside a VPC), no emails, no home paths."""
import io
import ipaddress
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".venv", ".git", "__pycache__", ".pytest_cache"}
OK_NETS = [ipaddress.ip_network(n) for n in ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24", "10.0.0.0/8", "127.0.0.0/8", "0.0.0.0/32",
                                                                "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]


def files():
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS) and p.suffix != ".pyc":
            yield p


def texts(name, data):
    """(name, text) pairs. A release archive is opened and its members are read: its raw bytes are compressed, so they hide
    real text and now and then spell an address by chance."""
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            members = [(n, z.read(n)) for n in z.namelist() if not n.endswith("/")]
    elif name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            members = [(m.name, t.extractfile(m).read()) for m in t.getmembers() if m.isfile()]
    else:
        yield name, data.decode("utf-8", errors="replace")
        return
    for n, d in members:
        for inner, text in texts(n, d):
            yield f"{name}!{inner}", text


def test_an_archive_is_read_by_its_members_not_its_raw_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a/b.txt", "someone" + "@" + "corp.test " * 50)
    got = list(texts("x.zip", buf.getvalue()))
    assert [n for n, _ in got] == ["x.zip!a/b.txt"] and "corp.test" in got[0][1]


def test_no_real_looking_account_ids_addresses_emails_or_paths():
    bad = []
    for name, text in (t for p in files() for t in texts(p.name, p.read_bytes())):
        if name.endswith("test_hygiene.py"):
            continue
        for m in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)", text):
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            if not any(ip in n for n in OK_NETS):
                bad.append((name, m.group(0)))
        for m in re.finditer(r"(?<![\w.-])\d{12}(?![\w.-])", text):
            if m.group(0) != "111122223333":
                bad.append((name, m.group(0)))
        for m in re.finditer(r"[\w.+-]+@[\w-]+\.[\w.-]+", text):
            if not m.group(0).split("@")[1].endswith("example.com"):
                bad.append((name, m.group(0)))
        if re.search(r"/home/\w+|/Users/\w+|C:\\Users", text):
            bad.append((name, "a home path"))
    assert bad == [], bad


def test_no_commit_trailers():
    log = subprocess.run(["git", "log", "--format=%B"], cwd=ROOT, capture_output=True, text=True).stdout
    assert "Co-Authored-By" not in log and "Claude-Session" not in log


# ---- 0.2.1: the Lambda layer's whole dependency set is pinned, with hashes ---------------------------------------------------------------
def _layer_requirements():
    import re as _re
    text = (ROOT / "layers" / "strands" / "requirements.txt").read_text()
    blocks = _re.split(r"\n(?=[A-Za-z0-9])", "\n" + text.strip())
    return [b for b in blocks if b.strip() and not b.strip().startswith("#")]


def test_the_layer_pins_every_package_it_installs_with_hashes():
    blocks = _layer_requirements()
    assert len(blocks) >= 20, "the lock names the whole closure of strands-agents, not only the top package"
    for b in blocks:
        first = b.strip().splitlines()[0]
        assert re.match(r"^[A-Za-z0-9_.-]+==[0-9][^\s;]*", first), "pinned exactly: " + first
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", b), "hashed: " + first
    names = {b.strip().split("==")[0].lower() for b in blocks}
    assert {"strands-agents", "pydantic", "boto3", "botocore", "mcp", "opentelemetry-api"} <= names


def test_the_layer_lock_and_the_dev_pin_agree_on_strands():
    dev = re.search(r"^strands-agents==([0-9.]+)$", (ROOT / "requirements-dev.txt").read_text(), re.M).group(1)
    assert f"strands-agents=={dev} " in (ROOT / "layers" / "strands" / "requirements.txt").read_text()
    assert f"strands-agents=={dev}" in (ROOT / "layers" / "strands" / "requirements.in").read_text()


def test_known_limits_say_a_foothold_can_shape_first_outbound_findings_into_deny_proposals():
    text = (ROOT / "README.md").read_text()
    limits = text[text.index("## Known limits"):text.index("## What is unproven")]
    assert "foothold" in limits and "first-time-outbound" in limits and "deny proposal" in limits and "person" in limits
