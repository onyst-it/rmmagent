"""Offline verification with disposable binaries and a throwaway signing identity."""

import io
import shutil
import subprocess as sp
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "ops/signing"), str(root / "releases")]
import automatic
import advance
import prepare


class TestRelease(unittest.TestCase):
    sha = "1" * 40
    version = "1.2.3.4"
    run_id = 7
    digest = "9" * 64

    def test_ci_binding(self):
        repo = {"full_name": "onyst-it/rmmagent"}
        run = dict(
            repository=repo,
            head_repository=repo,
            event="push",
            head_sha=self.sha,
            head_branch="master",
            path=".github/workflows/ci.yml",
            status="completed",
            conclusion="success",
        )
        prepare.validate(run, self.sha)
        followup = {
            **run,
            "event": "repository_dispatch",
            "actor": {"login": "github-actions[bot]"},
        }
        prepare.validate(followup, self.sha)
        with self.assertRaises(ValueError):
            prepare.validate({**followup, "actor": {"login": "untrusted"}}, self.sha)
        for key, val in (
            ("event", "pull_request"),
            ("head_branch", "other"),
            ("head_sha", "2" * 40),
            ("conclusion", "failure"),
            ("head_repository", {"full_name": "another/repo"}),
        ):
            with self.assertRaises(ValueError):
                prepare.validate({**run, key: val}, self.sha)

    def test_revision_selection(self):
        for name in (
            "map/check.md",
            "agent/x_test.go",
            "releases/approved.json",
            "ops/signing/prepare.py",
        ):
            self.assertFalse(advance.runtime(name))
        for name in (
            "agent/x.go",
            "go.mod",
            "agent/powershell/test.psm1",
            "agent/winpty_bins/x/agent.exe",
        ):
            self.assertTrue(advance.runtime(name))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            (path / "build").mkdir()
            for name in (
                "main.go",
                "build/rmm.exe.manifest",
                "build/setup.iss",
                "versioninfo.json",
            ):
                shutil.copyfile(root / name, path / name)
            import json

            version = json.loads((path / "versioninfo.json").read_text())[
                "StringFileInfo"
            ]["FileVersion"]
            new = advance.advance(version, path)
            self.assertEqual(int(new.split(".")[-1]), int(version.split(".")[-1]) + 1)
            for name in (
                "main.go",
                "build/rmm.exe.manifest",
                "build/setup.iss",
                "versioninfo.json",
            ):
                self.assertIn(new.encode(), (path / name).read_bytes())
            with self.assertRaises(ValueError):
                advance.advance(version, path)

    def test_layout(self):
        win = bytearray(
            b"MZ"
            + bytes(58)
            + (64).to_bytes(4, "little")
            + b"PE\0\0\x64\x86"
            + self.version.encode("utf-16-le")
        )
        linux = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\0" + self.version.encode()
        for bad in ("", "extra", "wrong", "mixed"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(
                    "source.txt",
                    f"{self.sha} {self.version}\n" if bad != "wrong" else "mismatch",
                )
                z.writestr("agent.exe", win if bad != "mixed" else linux)
                z.writestr("agent.linux", linux)
                if bad == "extra":
                    z.writestr("outside", "no")
            if bad:
                with self.assertRaises(ValueError):
                    prepare.contents(buf.getvalue(), self.sha, self.version)
            else:
                self.assertEqual(
                    prepare.contents(buf.getvalue(), self.sha, self.version),
                    (win, linux),
                )

    def test_receipt(self):
        values = (self.sha, self.version, self.run_id, self.digest)
        msg = (
            " ".join(map(str, values))
            + "\n"
            + "".join(
                f"{self.digest}  tacticalagent-v{self.version}-{suffix}\n"
                for suffix in prepare.PLATFORMS
            )
        ).encode()
        self.assertEqual(automatic.parse(msg, *values)["commit"], self.sha)
        for old, new in (
            (self.sha, "2" * 40),
            (" 7 ", " 8 "),
            ("linux-amd64", "windows-amd64.exe"),
        ):
            with self.assertRaises(ValueError):
                automatic.parse(msg.replace(old.encode(), new.encode()), *values)

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
    def test_signed_and_wrong_certificate(self):
        with tempfile.TemporaryDirectory() as d:

            def cmd(*args, data=None):
                return sp.check_output(
                    ["openssl", *args], cwd=d, input=data, stderr=sp.DEVNULL
                )

            cmd(
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-x509",
                "-days",
                "1",
                "-subj",
                "/CN=fixture",
                "-keyout",
                "test.key",
                "-out",
                "test.crt",
            )
            der = cmd("x509", "-in", "test.crt", "-outform", "DER")
            proof = cmd(
                "cms",
                "-sign",
                "-binary",
                "-nodetach",
                "-nosmimecap",
                "-outform",
                "DER",
                "-signer",
                "test.crt",
                "-inkey",
                "test.key",
                data=b"test record",
            )
            with self.assertRaises(ValueError):
                automatic.verify(proof)
            with patch.object(automatic, "PIN", prepare.digest(der)):
                self.assertEqual(automatic.verify(proof), b"test record")
                with self.assertRaises(sp.CalledProcessError):
                    automatic.verify(proof.replace(b"test record", b"fake record"))


if __name__ == "__main__":
    unittest.main()
