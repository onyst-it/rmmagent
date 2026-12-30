"""Replicate already signed public runtimes only. No installers or enrollment data."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

repo = "onyst-it/rmmagent"
if os.environ.get("GITHUB_REPOSITORY") != repo or os.environ.get("GITHUB_REF") != "refs/heads/master":
    raise SystemExit("Release publication requires the ONYST master workflow")


def gh(*args):
    return subprocess.check_output(["gh", *args, "--repo", repo], text=True)


def publish(version, record):
    commit = record["commit"]
    tag = "v" + version
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version) or not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("Invalid release metadata")
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"], check=True)
    source = subprocess.check_output(["git", "show", commit + ":main.go"], text=True)
    if not re.search(r'^\s*version\s*=\s*"' + re.escape(version) + '"', source, re.M):
        raise ValueError("Source version mismatch")
    if (has_tag := subprocess.run(["git", "show-ref", "-q", "--verify", "refs/tags/" + tag]).returncode == 0):
        if subprocess.check_output(["git", "rev-list", "-n", "1", tag], text=True).strip() != commit:
            raise ValueError("Existing tag points to different source")
        # A historical build can have a verified tag but no release. A missing
        # release is distinct from an API error or an interrupted draft.
        existing = {r["tagName"]: r for r in json.loads(
            gh("release", "list", "--limit", "1000", "--json", "tagName,isDraft,isPrerelease")
        )}
        if tag in existing:
            if existing[tag]["isDraft"] or existing[tag]["isPrerelease"]:
                raise ValueError("Review incomplete release before publication")
            return
    with tempfile.TemporaryDirectory() as tmp:
        files = []
        hashes = []
        for suffix, digest in record["artifacts"].items():
            if not re.fullmatch(r"(windows-(amd64|386)\.exe|linux-(amd64|386|arm|arm64)|darwin-(amd64|arm64))", suffix):
                raise ValueError("Runtime files only")
            name = f"tacticalagent-v{version}-{suffix}"
            path = Path(tmp) / name
            subprocess.run(["curl", "-q", "--proto", "=https", "-fsS", "--max-time", "180",
                            "--retry", "2", "-o", str(path),
                            f"https://rmm.onyst.it/downloads/agent-releases/{version}/{name}"],
                           check=True, env={"PATH": os.environ["PATH"]})
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError("Signed artifact digest mismatch")
            files.append(str(path))
            hashes.append(f"{digest}  {name}\n")
        if not files:
            raise ValueError("Empty release")
        sums = Path(tmp) / "SHA256SUMS"
        sums.write_text("".join(hashes))
        gh("release", "create", tag, *(["--verify-tag"] if has_tag else ["--target", commit]), "--title", "ONYST Agent " + version,
           "--notes", "Signed ONYST agent runtimes for managed updates. No enrollment credentials or bootstrap installers.",
           *files, str(sums))


for version, record in json.loads(Path("releases/approved.json").read_text()).items():
    publish(version, record)
