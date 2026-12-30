"""Advance an unchanged release number only when production inputs differ."""

import json
from pathlib import Path
import re
import subprocess as sp


def git(*args):
    return sp.check_output(["git", *args], text=True).strip()


def runtime(path):
    return not path.endswith(("_test.go", ".md")) and (
        path.endswith((".go", ".syso"))
        or path in ("go.mod", "go.sum", "versioninfo.json", "build/rmm.exe.manifest")
        or path.startswith(
            ("agent/powershell/", "agent/scripts/", "agent/winpty_bins/")
        )
    )


def advance(version, root):
    xyz, last = version.rsplit(".", 1)
    if int(last) >= 65535:
        raise ValueError("Revision overflow")
    next_version = xyz + "." + str(int(last) + 1)
    edits = {}
    for name, prefix in (
        ("main.go", 'version = "'),
        ("build/rmm.exe.manifest", 'version="'),
        ("build/setup.iss", '#define MyAppVersion "'),
    ):
        path = root / name
        data = path.read_bytes()
        original = (prefix + version + '"').encode()
        if data.count(original) != 1:
            raise ValueError("Unexpected version resource")
        edits[path] = data.replace(original, (prefix + next_version + '"').encode())
    path = root / "versioninfo.json"
    data = json.loads(path.read_bytes())
    for key in ("FileVersion", "ProductVersion"):
        if data["StringFileInfo"][key] != version:
            raise ValueError("Inconsistent version resource")
        data["FixedFileInfo"][key]["Build"] = int(last) + 1
        data["StringFileInfo"][key] = next_version
    edits[path] = (json.dumps(data, indent=4) + "\n").encode()
    for path, body in edits.items():
        path.write_bytes(body)
    return next_version


def reconcile(version, approved, sha, repo):
    prior = approved[version]["commit"]
    if not re.fullmatch("[a-f0-9]{40}", prior) or git("rev-parse", "HEAD") != sha:
        raise ValueError("Unexpected release source")
    paths = git("diff", "--no-renames", "--name-only", prior, sha, "--").splitlines()
    if not any(runtime(p) for p in paths):
        print("No runtime change", version)
        return
    if version != max(approved, key=lambda v: tuple(map(int, v.split(".")))):
        raise ValueError("Version regression")
    new = advance(version, Path("."))
    if git("tag", "--list", "v" + new, "onyst-v" + new):
        raise ValueError("Version already tagged")
    git(
        "add",
        "main.go",
        "build/rmm.exe.manifest",
        "build/setup.iss",
        "versioninfo.json",
    )
    git("commit", "-m", "Advance agent runtime revision to " + new)
    source = git("rev-parse", "HEAD")
    # Refresh a pointer only when the version edit is its sole cited change.
    for card in Path("map").glob("**/*.md"):
        text = card.read_text()
        ref = re.search(r"^revision: ([0-9a-f]{40})$", text, re.M)
        if not ref or "[main.go:" not in text:
            continue
        cited = set(re.findall(r"\[([^]\n]+):\d+\]\(", text))
        if git("diff", "--name-only", ref[1], sha, "--", *sorted(cited)):
            continue
        card.write_text(text.replace("revision: " + ref[1], "revision: " + source))
        git("add", str(card))
    if git("diff", "--cached", "--name-only"):
        git("commit", "-m", "Refresh unchanged map citations for the version update")
    git("push", "origin", "HEAD:refs/heads/master")
    # A GITHUB_TOKEN push alone does not start another run. Re-test this SHA.
    sp.run(
        [
            "gh",
            "api",
            "--method",
            "POST",
            "repos/" + repo + "/dispatches",
            "--input",
            "-",
        ],
        input=json.dumps(
            {
                "event_type": "onyst-revision-build",
                "client_payload": {"sha": git("rev-parse", "HEAD")},
            }
        ).encode("utf-8"),
        check=True,
    )
    print("Requested fresh CI for", new)
