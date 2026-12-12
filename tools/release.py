#!/usr/bin/env python3
"""Packages a release locally and writes SHA256SUMS. Standard library and git only; no network, nothing is
published. Run it after tagging:

    git tag v0.1.0 && python3 tools/release.py          # writes dist/

Artefacts (the names carry the version, which comes from src/reflex/__init__.py):
    reflex-<version>-source.tar.gz   `git archive` of the tag, the tree a person installs from (sam build, sam deploy)
    reflex-<version>-lambda.zip      the function code alone (src/reflex), for anyone who wants to read or hash it
    reflex-<version>-template.yaml   the one template, readable before installing
    SHA256SUMS                       "<hash>  <file>" lines; check with:  sha256sum -c SHA256SUMS
Every artefact is deterministic (fixed times, sorted names, no user names), so building twice gives the same hashes."""
import gzip
import hashlib
import io
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EPOCH = (1980, 1, 1, 0, 0, 0)


def version(root=ROOT):
    m = re.search(r'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"', (root / "src/reflex/__init__.py").read_text(), re.M)
    if not m:
        raise SystemExit("no VERSION in src/reflex/__init__.py")
    return m.group(1)


def lambda_zip(root=ROOT):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(list((root / "src/reflex").rglob("*.py")) + list((root / "src/reflex").glob("*.json"))):      # the signal data pack travels with the code, licence text inside
            info = zipfile.ZipInfo("reflex/" + p.relative_to(root / "src/reflex").as_posix(), EPOCH)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes())
    return buf.getvalue()


def source_archive(root, tag, v):
    tar = subprocess.run(["git", "archive", "--format=tar", f"--prefix=reflex-{v}/", tag], cwd=root, capture_output=True)
    if tar.returncode:
        raise SystemExit(f"git has no tag {tag}: create it first (git tag {tag})")
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, filename="") as g:
        g.write(tar.stdout)
    return out.getvalue()


def build(root=ROOT, out=None):
    root = Path(root)
    v = version(root)
    out = Path(out) if out else root / "dist"
    out.mkdir(parents=True, exist_ok=True)
    arts = {f"reflex-{v}-source.tar.gz": source_archive(root, f"v{v}", v),
            f"reflex-{v}-lambda.zip": lambda_zip(root),
            f"reflex-{v}-template.yaml": (root / "template.yaml").read_bytes()}
    lines = []
    for name in sorted(arts):
        (out / name).write_bytes(arts[name])
        lines.append(f"{hashlib.sha256(arts[name]).hexdigest()}  {name}")
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    return out


if __name__ == "__main__":
    d = build()
    print((d / "SHA256SUMS").read_text(), end="")
    sys.exit(0)
