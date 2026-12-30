"""Installed separately on the signing host. Never run code from an artifact."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import struct
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlsplit
import zipfile

REPO = "onyst-it/rmmagent"
API = "https://api.github.com/repos/" + REPO
ROOT = Path("/opt/tacticalrmm/downloads/agent-releases")
SITE = Path(__file__).resolve().parent
AUTH = Path("/etc/onyst/trmm-github/actions.header")
STATE = Path("/root/onyst-maintenance/trmm-agent-signing")
CERT = Path("/opt/tacticalrmm/credentials/code-signing/tacticalrmm-csc.pem")
PIN = "10899f766180e684b9a932990a1bb957e572b5f0a890d72a907a35f5a8ad9e3e"
MAX = 64 * 1024**2
PLATFORMS = ("windows-amd64.exe", "linux-amd64")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class AssetRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        p = urlsplit(url)
        check(
            p.scheme == "https"
            and (
                p.netloc == "release-assets.githubusercontent.com"
                or p.netloc.endswith(".blob.core.windows.net")
                or p.netloc.endswith(".actions.githubusercontent.com")
            ),
            "unexpected artifact redirect",
        )
        return urllib.request.Request(url, headers={"User-Agent": "release-fetch"})


def fetch(path, size=2 * 1024**2, raw=False):
    st = AUTH.lstat()
    check(
        st.st_uid == 0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077,
        "header permissions",
    )
    header, value = AUTH.read_text().strip().split(":", 1)
    check(header.lower() == "authorization", "missing authorization")
    req = urllib.request.Request(API + path, headers={"User-Agent": "release-fetch"})
    req.add_unredirected_header("Authorization", value.strip())
    if raw:
        req.add_header("Accept", "application/vnd.github.raw+json")
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), AssetRedirect())
    with op.open(req, timeout=40) as res:
        data = res.read(size + 1)
    check(len(data) <= size, "size limit")
    return data if raw else json.loads(data)


def validate(run, head):
    check(
        re.fullmatch("[0-9a-f]{40}", head)
        and run["head_sha"] == head
        and run["head_branch"] == "master"
        and (
            run["event"] == "push"
            or (
                run["event"] == "repository_dispatch"
                and run["actor"]["login"] == "github-actions[bot]"
            )
        )
        and run["path"] == ".github/workflows/ci.yml"
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == REPO,
        "CI identity mismatch",
    )


def contents(data, sha, version):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        check(
            sorted(z.namelist()) == ["agent.exe", "agent.linux", "source.txt"],
            "artifact layout",
        )
        for item in z.infolist():
            check(
                stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                and 0 < item.file_size <= MAX,
                "invalid entry",
            )
        check(z.read("source.txt") == f"{sha} {version}\n".encode(), "source mismatch")
        win, linux = z.read("agent.exe"), z.read("agent.linux")
    check(
        win[:2] == b"MZ"
        and version.encode("utf-16-le") in win
        and win[struct.unpack_from("<I", win, 60)[0] :][:6] == b"PE\0\0\x64\x86",
        "Windows resource",
    )
    check(
        linux.startswith(b"\x7fELF\x02\x01")
        and linux[18:20] == b"\x3e\0"
        and version.encode() in linux,
        "Linux runtime",
    )
    return win, linux


def sign(folder, version, sha, run, digest_in, files):
    check(
        digest(
            subprocess.check_output(
                ["openssl", "x509", "-in", str(CERT), "-outform", "DER"]
            )
        )
        == PIN,
        "wrong signer",
    )
    subprocess.run(
        ["openssl", "x509", "-in", str(CERT), "-noout", "-checkend", "86400"],
        check=True,
    )
    signed = folder / "sign-work"
    signed.mkdir(mode=0o700)
    win, linux = [f"tacticalagent-v{version}-{s}" for s in PLATFORMS]
    (signed / "unsigned.exe").write_bytes(files[0])
    (signed / linux).write_bytes(files[1])
    (signed / "source.txt").write_text(f"{sha} {version} {run} {digest_in}\n")
    script = (SITE / "sign-functions").read_text() + f"""
sign_windows unsigned.exe {win}
sign_cms {linux}
sha256sum {win} {linux} > release-sha256.txt
sign_cms release-sha256.txt
cat source.txt release-sha256.txt > proof.txt
openssl cms -sign -binary -nodetach -md sha256 -nosmimecap -outform DER -signer "$cert" -inkey "$key" -passin "file:$pass" -in proof.txt -out release-proof.p7m
sha256sum -c release-sha256.txt
"""
    (signed / "sign-inner.sh").write_text(script)
    with (folder / "sign.log").open("xb") as log:
        subprocess.run(
            ["/bin/bash", str(SITE / "sign-container"), str(folder)],
            check=True,
            stdout=log,
            stderr=subprocess.STDOUT,
            timeout=150,
        )
    check(
        b"Signature verification: ok" in (folder / "sign.log").read_bytes(),
        "Authenticode verification",
    )
    verify = [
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
        str(CERT),
        "-CAfile",
        str(CERT),
        "-no-CApath",
        "-no-CAstore",
    ]
    for name in (linux, "release-sha256.txt"):
        subprocess.run(
            verify + ["-in", name + ".p7s", "-content", name, "-out", "/dev/null"],
            cwd=signed,
            check=True,
        )
    proof = subprocess.check_output(verify + ["-in", "release-proof.p7m"], cwd=signed)
    expected = (signed / "source.txt").read_bytes() + b"".join(
        f"{digest((signed/name).read_bytes())}  {name}\n".encode()
        for name in (win, linux)
    )
    check(
        proof == expected and (signed / linux).read_bytes() == files[1],
        "signed receipt mismatch",
    )
    return signed, [
        win,
        linux,
        linux + ".p7s",
        "release-sha256.txt",
        "release-sha256.txt.p7s",
        "release-proof.p7m",
    ]


def head():
    return fetch("/git/ref/heads/master")["object"]["sha"]


def main():
    os.umask(0o077)
    if Path("/etc/onyst/hold-trmm-agents").exists():
        print("Agent signing paused")
        return
    runs = fetch("/actions/workflows/ci.yml/runs?branch=master&per_page=15")[
        "workflow_runs"
    ]
    run = next(
        r
        for r in runs
        if r["event"] == "push"
        or (
            r["event"] == "repository_dispatch"
            and r["actor"]["login"] == "github-actions[bot]"
        )
    )
    if run["status"] != "completed":
        print("Waiting for master CI")
        return
    sha = head()
    if sha != run["head_sha"]:
        print("Waiting for the current master push or a release ledger commit")
        return
    validate(run, sha)
    version = re.search(
        rb'^\s*version\s*=\s*"([0-9]+(?:\.[0-9]+){3})"',
        fetch("/contents/main.go?ref=" + sha, raw=True),
        re.M,
    )[1].decode()
    nums = tuple(map(int, version.split(".")))
    check(".".join(map(str, nums)) == version and max(nums) <= 65535, "version")
    dest = ROOT / version
    inspect_only = sys.argv[1:] == ["--check-input"]
    check(inspect_only or not sys.argv[1:], "unknown options")
    if dest.exists() and not inspect_only:
        print("Existing version retained", version)
        return
    check(
        inspect_only
        or nums
        > max(
            tuple(map(int, p.name.split(".")))
            for p in ROOT.iterdir()
            if re.fullmatch(r"\d+(?:\.\d+){3}", p.name)
        ),
        "requires newer version",
    )
    rid = int(run["id"])
    items = fetch(f"/actions/runs/{rid}/artifacts?name=unsigned-agent-x64")
    (artifact,) = [
        item for item in items["artifacts"] if item["name"] == "unsigned-agent-x64"
    ]
    check(
        not artifact["expired"]
        and 0 < artifact["size_in_bytes"] <= MAX
        and artifact["workflow_run"]["id"] == rid
        and artifact["workflow_run"]["head_sha"] == sha,
        "artifact identity",
    )
    data = fetch(f"/actions/artifacts/{int(artifact['id'])}/zip", MAX, True)
    check(artifact["digest"] == "sha256:" + digest(data), "artifact digest")
    files = contents(data, sha, version)
    check(head() == sha, "master changed")
    if inspect_only:
        print("Verified signing inputs only", sha, version, rid, digest(data))
        return
    STATE.mkdir(mode=0o700, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=version + "-", dir=STATE))
    signed, names = sign(folder, version, sha, rid, digest(data), files)
    check(
        head() == sha
        and not dest.exists()
        and not Path("/etc/onyst/hold-trmm-agents").exists(),
        "master or hold changed",
    )
    stage = Path(tempfile.mkdtemp(prefix=".pending-", dir=ROOT))
    for name in names:
        shutil.copyfile(signed / name, stage / name)
        (stage / name).chmod(0o644)
    stage.chmod(0o755)
    stage.rename(dest)
    print("Signed", version, sha, rid)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(
            "Signing halted",
            type(e).__name__,
            str(e) if type(e) is ValueError and len(str(e)) < 60 else "",
        )
        raise SystemExit(1) from None
