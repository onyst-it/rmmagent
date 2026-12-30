"""Verify a site-signed build receipt before publishing a new master version."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile
import time

PIN = "10899f766180e684b9a932990a1bb957e572b5f0a890d72a907a35f5a8ad9e3e"
REPO = "onyst-it/rmmagent"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def parse(data, sha, version, run, digest):
    binding, windows, linux = data.decode("ascii").splitlines()
    require(
        binding == f"{sha} {version} {run} {digest}",
        "signer responded for another build",
    )
    result = {}
    for suffix, line in zip(("windows-amd64.exe", "linux-amd64"), (windows, linux)):
        value, name = line.split("  ")
        require(
            re.fullmatch("[a-f0-9]{64}", value)
            and name == f"tacticalagent-v{version}-{suffix}",
            "bad release manifest",
        )
        result[suffix] = value
    return dict(commit=sha, artifacts=result)


def verify(proof):
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "signer.pem"
        # Bind the verified CMS signer itself to the approved certificate.
        content = sp.check_output(
            [
                "openssl",
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-noverify",
                "-signer",
                str(file),
            ],
            input=proof,
        )
        require(
            file.read_bytes().count(b"BEGIN CERTIFICATE") == 1, "unexpected signers"
        )
        signer = sp.check_output(
            ["openssl", "x509", "-in", str(file), "-outform", "DER"]
        )
        require(
            hashlib.sha256(signer).hexdigest() == PIN, "untrusted signing certificate"
        )
        sp.run(
            ["openssl", "x509", "-in", str(file), "-checkend", "0", "-noout"],
            check=True,
        )
        verified = sp.check_output(
            [
                "openssl",
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-purpose",
                "any",
                "-nointern",
                "-certfile",
                str(file),
                "-CAfile",
                str(file),
                "-no-CApath",
                "-no-CAstore",
            ],
            input=proof,
        )
        require(verified == content, "receipt changed")
        return verified


def api(path):
    return json.loads(sp.check_output(["gh", "api", f"repos/{REPO}/" + path]))


def main():
    sha = os.environ["GITHUB_SHA"]
    run = int(os.environ["BUILD_RUN"])
    require(
        os.environ["GITHUB_REPOSITORY"] == REPO
        and os.environ["GITHUB_REF"] == "refs/heads/master",
        "wrong branch",
    )
    version = re.search(
        r'^\s*version\s*=\s*"([0-9]+(?:\.[0-9]+){3})"',
        Path("main.go").read_text(),
        re.M,
    )[1]
    path = Path("releases/approved.json")
    approved = json.loads(path.read_text())
    if version in approved:
        from advance import reconcile

        reconcile(version, approved, sha, REPO)
        return
    require(
        tuple(map(int, version.split(".")))
        > max(tuple(map(int, v.split("."))) for v in approved),
        "release must advance",
    )
    items = api(f"actions/runs/{run}/artifacts?name=unsigned-agent-x64")["artifacts"]
    (artifact,) = items
    require(
        artifact["workflow_run"]["head_sha"] == sha and not artifact["expired"],
        "wrong artifact",
    )
    digest = artifact["digest"].removeprefix("sha256:")
    require(re.fullmatch("[0-9a-f]{64}", digest), "missing artifact digest")
    url = f"https://rmm.onyst.it/downloads/agent-releases/{version}/release-proof.p7m"
    for _ in range(42):
        if api("git/ref/heads/master")["object"]["sha"] != sha:
            print("Superseded by a newer master")
            return
        response = sp.run(
            [
                "curl",
                "-q",
                "-fsS",
                "--proto",
                "=https",
                "--max-time",
                "15",
                "--max-filesize",
                "16384",
                url,
            ],
            capture_output=True,
            env={"PATH": os.environ["PATH"]},
        )
        if response.returncode == 0:
            approved[version] = parse(
                verify(response.stdout), sha, version, run, digest
            )
            break
        time.sleep(20)
    else:
        raise TimeoutError("No signed receipt. Check the site signer before retrying.")
    path.write_text(json.dumps(approved, indent=2) + "\n")
    # Publish against the exact tested head before writing the Git ledger.
    sp.run(["python3", "releases/publish.py"], check=True)
    assets = api(f"releases/tags/v{version}")["assets"]
    for suffix, value in approved[version]["artifacts"].items():
        require(
            any(
                a["name"] == f"tacticalagent-v{version}-{suffix}"
                and a["state"] == "uploaded"
                and a.get("digest") == "sha256:" + value
                for a in assets
            ),
            "published digest mismatch",
        )

    def git(*args):
        return sp.check_output(["git", *args], text=True).strip()

    source_tag = "onyst-v" + version
    if source_tag in git("tag", "--list", source_tag).splitlines():
        require(git("rev-list", "-n", "1", source_tag) == sha, "source tag mismatch")
    else:
        git("tag", source_tag, sha)
    git("add", "releases/approved.json")
    git("commit", "-m", "Record verified runtimes for " + version)
    card = Path("map/objects/updates/catalog.md")
    card.write_text(
        re.sub(
            r"^revision: [0-9a-f]{40}$",
            "revision: " + git("rev-parse", "HEAD"),
            card.read_text(),
            flags=re.M,
        )
    )
    git("add", str(card))
    git("commit", "-m", "Track the release ledger in the runtime catalog map")
    git(
        "push",
        "--atomic",
        "origin",
        "HEAD:refs/heads/master",
        "refs/tags/onyst-v" + version,
    )
    print("Published and recorded", version, sha)
    # Never strand an already published release without its tracked hashes.
    if sp.run(["python3", "-IB", "map/_tools/check.py"]).returncode:
        print("::warning::Review the source map citations reported above")


if __name__ == "__main__":
    main()
