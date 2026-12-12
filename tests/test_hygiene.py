"""The repository holds invented data only: AWS's documentation account id, the reserved
example address ranges (plus private ranges inside a VPC), no emails, no home paths."""
import ipaddress
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".venv", ".git", "__pycache__", ".pytest_cache"}
OK_NETS = [ipaddress.ip_network(n) for n in ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24", "10.0.0.0/8", "127.0.0.0/8", "0.0.0.0/32",
                                                                "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]


def files():
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS) and p.suffix not in (".gz", ".pyc"):
            yield p


def test_no_real_looking_account_ids_addresses_emails_or_paths():
    bad = []
    for p in files():
        if p.name == "test_hygiene.py":
            continue
        text = p.read_text(errors="replace")
        for m in re.finditer(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)", text):
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            if not any(ip in n for n in OK_NETS):
                bad.append((p.name, m.group(0)))
        for m in re.finditer(r"(?<![\w.-])\d{12}(?![\w.-])", text):
            if m.group(0) != "111122223333":
                bad.append((p.name, m.group(0)))
        for m in re.finditer(r"[\w.+-]+@[\w-]+\.[\w.-]+", text):
            if not m.group(0).split("@")[1].endswith("example.com"):
                bad.append((p.name, m.group(0)))
        if re.search(r"/home/\w+|/Users/\w+|C:\\Users", text):
            bad.append((p.name, "a home path"))
    assert bad == [], bad


def test_no_commit_trailers():
    log = subprocess.run(["git", "log", "--format=%B"], cwd=ROOT, capture_output=True, text=True).stdout
    assert "Co-Authored-By" not in log and "Claude-Session" not in log
