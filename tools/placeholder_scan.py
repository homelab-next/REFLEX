#!/usr/bin/env python3
"""The placeholder scan: no invented placeholder may be left in a file REFLEX ships. Standard library only.

    python3 tools/placeholder_scan.py            # scan this repository, exit 1 if anything is found

What it looks for: the words people leave behind (to-do, fix-me, change-me, lorem ipsum, "your-..." and
"<your ...>" slots, doubled braces, runs of x), and, in the two documents a stranger follows (README.md and
docs/deploy-first-test.md), any angle-bracket slot such as <prefix>: those documents must use real values or
shell variables they define. docs/design.md is the design as approved and is not scanned; the test files are
not shipped and are not scanned."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ("README.md", "LICENSE", "template.yaml", "docs/contracts.md", "docs/deploy-first-test.md", "docs/sensor-example.md", "docs/forwarder.md", "src", "tools", "layers")
STRANGER_DOCS = ("README.md", "docs/deploy-first-test.md")
SKIP = {"__pycache__"}
WORDS = re.compile(
    r"\b(?:TODO|FIXME|TBD|CHANGE[-_ ]?ME|REPLACE[-_ ]?ME|INSERT[-_ ]?HERE|PLACEHOLDER|lorem ipsum|dolor sit amet)\b"
    r"|\bX{4,}\b|\byour[-_](?:account|bucket|name|email|url|secret|region|prefix|key|value)[-_a-z0-9]*"
    r"|<\s*(?:your|my|insert|replace|todo|fill|enter|put)\b[^>]*>|\{\{[^}\n]*\}\}", re.I)
SLOT = re.compile(r"<[A-Za-z][A-Za-z0-9_ -]{1,30}>")


def files(root):
    for entry in SHIPPED:
        p = root / entry
        if p.is_file():
            yield p
        elif p.is_dir():
            for q in sorted(p.rglob("*")):
                if q.is_file() and not (set(q.relative_to(root).parts) & SKIP) and q.suffix not in (".pyc", ".gz", ".zip"):
                    yield q


def scan(root=ROOT):
    """Returns a list of (relative path, line number, text)."""
    hits = []
    for p in files(root):
        rel = p.relative_to(root).as_posix()
        if rel == "tools/placeholder_scan.py":
            continue                        # this file names the words it looks for
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            if WORDS.search(line) or (rel in STRANGER_DOCS and SLOT.search(line)):
                hits.append((rel, n, line.strip()[:120]))
    return hits


if __name__ == "__main__":
    found = scan()
    for rel, n, text in found:
        print(f"{rel}:{n}: {text}")
    print(f"{len(found)} placeholder(s) found")
    sys.exit(1 if found else 0)
