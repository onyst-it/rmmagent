"""Publish signed public runtimes and their receipt. Never replace released bytes."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from automatic import api, parse, require, verify

REPO = "onyst-it/rmmagent"
PROOF = "release-proof.p7m"
# These exact historical releases predate the joint CI/signing receipt.
LEGACY_PROOFLESS = frozenset({"2.12.0.12", "2.12.0.13", "2.12.0.15"})
VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){3}")
RUNTIME = re.compile(
    r"windows-(?:amd64|386)\.exe|linux-(?:amd64|386|arm|arm64)|darwin-(?:amd64|arm64)"
)


def gh(*args):
    return subprocess.check_output(["gh", *args, "--repo", REPO], text=True)


def fetch(version, name, destination, maximum):
    subprocess.run(
        [
            "curl",
            "-q",
            "--proto",
            "=https",
            "-fsS",
            "--connect-timeout",
            "15",
            "--max-time",
            "180",
            "--max-filesize",
            str(maximum),
            "--retry",
            "2",
            "-o",
            str(destination),
            f"https://rmm.onyst.it/downloads/agent-releases/{version}/{name}",
        ],
        check=True,
        env={"PATH": os.environ["PATH"]},
    )
    require(0 < destination.stat().st_size <= maximum, "Invalid download size")


def receipt(version, record, folder):
    path = folder / PROOF
    fetch(version, PROOF, path, 16384)
    data = path.read_bytes()
    require(0 < len(data) <= 16384, "Invalid signed receipt size")
    payload = verify(data)
    lines = payload.decode("ascii").splitlines()
    require(len(lines) == 3, "Invalid signed receipt layout")
    fields = lines[0].split(" ")
    require(
        len(fields) == 4
        and re.fullmatch(r"[1-9][0-9]{0,19}", fields[2])
        and re.fullmatch(r"[a-f0-9]{64}", fields[3]),
        "Invalid signed receipt binding",
    )
    checked = parse(payload, record["commit"], version, int(fields[2]), fields[3])
    require(
        checked == {"commit": record["commit"], "artifacts": record["artifacts"]},
        "Signed receipt does not match the approved release",
    )
    return path


def release_assets(version, record):
    release = api(f"releases/tags/v{version}")
    require(
        release["tag_name"] == "v" + version
        and not release["draft"]
        and not release["prerelease"]
        and release["published_at"]
        and isinstance(release["assets"], list),
        "Review incomplete release before publication",
    )
    assets = release["assets"]
    for suffix, digest in record["artifacts"].items():
        name = f"tacticalagent-v{version}-{suffix}"
        matches = [a for a in assets if a["name"] == name]
        require(
            len(matches) == 1
            and matches[0]["state"] == "uploaded"
            and matches[0].get("digest") == "sha256:" + digest
            and type(matches[0]["size"]) is int
            and 0 < matches[0]["size"] <= 134217728
            and matches[0]["browser_download_url"]
            == f"https://github.com/{REPO}/releases/download/v{version}/{name}",
            "Published runtime differs from its approval",
        )
    proofs = [a for a in assets if a["name"] == PROOF]
    require(len(proofs) <= 1, "Duplicate release receipts")
    if not proofs:
        return None
    proof = proofs[0]
    require(
        proof["state"] == "uploaded"
        and type(proof["size"]) is int
        and 0 < proof["size"] <= 16384
        and isinstance(proof.get("digest"), str)
        and re.fullmatch(r"sha256:[a-f0-9]{64}", proof["digest"])
        and proof["browser_download_url"]
        == f"https://github.com/{REPO}/releases/download/v{version}/{PROOF}",
        "Invalid existing release receipt",
    )
    return proof


def verify_uploaded_receipt(version, record, path):
    asset = release_assets(version, record)
    require(
        asset is not None
        and asset["size"] == path.stat().st_size
        and asset["digest"]
        == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
        "Published receipt digest mismatch",
    )


def publish(version, record):
    require(
        isinstance(version, str)
        and VERSION.fullmatch(version)
        and max(map(int, version.split("."))) <= 65535
        and isinstance(record, dict)
        and isinstance(record.get("commit"), str)
        and re.fullmatch(r"[a-f0-9]{40}", record["commit"])
        and isinstance(record.get("artifacts"), dict)
        and 0 < len(record["artifacts"]) <= 8,
        "Invalid release metadata",
    )
    commit = record["commit"]
    tag = "v" + version
    for suffix, digest in record["artifacts"].items():
        require(
            isinstance(suffix, str)
            and RUNTIME.fullmatch(suffix)
            and isinstance(digest, str)
            and re.fullmatch(r"[a-f0-9]{64}", digest),
            "Only digest-pinned runtimes may be published",
        )
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"], check=True)
    source = subprocess.check_output(["git", "show", commit + ":main.go"], text=True)
    require(
        re.search(r'^\s*version\s*=\s*"' + re.escape(version) + '"', source, re.M),
        "Source version mismatch",
    )
    has_tag = (
        subprocess.run(
            ["git", "show-ref", "-q", "--verify", "refs/tags/" + tag]
        ).returncode
        == 0
    )
    if has_tag:
        require(
            subprocess.check_output(
                ["git", "rev-list", "-n", "1", tag], text=True
            ).strip()
            == commit,
            "Existing tag points to different source",
        )
        existing = {
            r["tagName"]: r
            for r in json.loads(
                gh(
                    "release",
                    "list",
                    "--limit",
                    "1000",
                    "--json",
                    "tagName,isDraft,isPrerelease",
                )
            )
        }
        if tag in existing:
            require(
                not existing[tag]["isDraft"] and not existing[tag]["isPrerelease"],
                "Review incomplete release before publication",
            )
            if (
                version in LEGACY_PROOFLESS
                or release_assets(version, record) is not None
            ):
                return
            # Repair is append-only. Never replace a runtime, sums, tag or an
            # existing receipt, including when another publisher wins a race.
            with tempfile.TemporaryDirectory() as tmp:
                proof = receipt(version, record, Path(tmp))
                gh("release", "upload", tag, str(proof))
                verify_uploaded_receipt(version, record, proof)
            return
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        proof = (
            receipt(version, record, folder)
            if version not in LEGACY_PROOFLESS
            else None
        )
        files, hashes = [], []
        for suffix, digest in record["artifacts"].items():
            name = f"tacticalagent-v{version}-{suffix}"
            path = folder / name
            fetch(version, name, path, 134217728)
            require(
                hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                "Signed artifact digest mismatch",
            )
            files.append(str(path))
            hashes.append(f"{digest}  {name}\n")
        sums = folder / "SHA256SUMS"
        sums.write_text("".join(hashes))
        gh(
            "release",
            "create",
            tag,
            *(["--verify-tag"] if has_tag else ["--target", commit]),
            "--title",
            "ONYST Agent " + version,
            "--notes",
            "Signed ONYST agent runtimes for managed updates. No enrollment credentials or bootstrap installers.",
            *files,
            str(sums),
            *([str(proof)] if proof else []),
        )
        if proof:
            verify_uploaded_receipt(version, record, proof)


def main():
    require(
        os.environ.get("GITHUB_REPOSITORY") == REPO
        and os.environ.get("GITHUB_REF") == "refs/heads/master",
        "Release publication requires the ONYST master workflow",
    )
    for version, record in json.loads(
        Path("releases/approved.json").read_text()
    ).items():
        publish(version, record)


if __name__ == "__main__":
    main()
