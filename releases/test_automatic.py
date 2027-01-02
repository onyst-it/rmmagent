"""Offline verification with disposable binaries and a throwaway signing identity."""

import io
import hashlib
import json
import os
import shutil
import subprocess as sp
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import zipfile

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "ops/signing"), str(root / "releases")]
import automatic  # noqa: E402 - isolated command-module search path above
import advance  # noqa: E402
import prepare  # noqa: E402
import publish as publisher  # noqa: E402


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


class TestPublication(unittest.TestCase):
    def setUp(self):
        self.version = "2.12.0.17"
        self.sha = "1" * 40
        self.run_id = 7
        self.inputs = "9" * 64
        self.runtimes = {
            "windows-amd64.exe": b"synthetic signed Windows runtime",
            "linux-amd64": b"synthetic Linux runtime",
        }
        self.record = dict(
            commit=self.sha,
            artifacts={
                k: hashlib.sha256(v).hexdigest() for k, v in self.runtimes.items()
            },
        )
        self.proof = b"synthetic CMS fixture verified by the isolated verifier mock"
        self.payload = self.receipt_payload()
        self.has_tag = True
        self.exists = True
        self.proof_exists = False
        self.bad_runtime = False
        self.bad_proof = None
        self.draft = False
        self.mutations = []
        self.downloads = []
        self.patches = [
            patch.object(publisher, "gh", side_effect=self.gh),
            patch.object(publisher, "api", side_effect=self.api),
            patch.object(publisher, "fetch", side_effect=self.fetch),
            patch.object(publisher, "verify", side_effect=lambda _: self.payload),
            patch.object(publisher.subprocess, "run", side_effect=self.git_run),
            patch.object(publisher.subprocess, "check_output", side_effect=self.output),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def receipt_payload(self):
        return (
            f"{self.sha} {self.version} {self.run_id} {self.inputs}\n"
            + "".join(
                f"{digest}  tacticalagent-v{self.version}-{suffix}\n"
                for suffix, digest in self.record["artifacts"].items()
            )
        ).encode()

    def git_run(self, args, **kwargs):
        self.assertEqual(args[0], "git")
        return SimpleNamespace(
            returncode=0 if args[1] != "show-ref" or self.has_tag else 1
        )

    def output(self, args, **kwargs):
        self.assertEqual(args[0], "git")
        return f'version = "{self.version}"\n' if args[1] == "show" else self.sha

    def gh(self, *args):
        self.assertNotIn("--clobber", args)
        if args[:2] == ("release", "list"):
            return json.dumps(
                [
                    {
                        "tagName": "v" + self.version,
                        "isDraft": self.draft,
                        "isPrerelease": False,
                    }
                ]
                if self.exists
                else []
            )
        self.assertIn(args[:2], (("release", "upload"), ("release", "create")))
        self.mutations.append(args)
        proof_files = [p for p in args if str(p).endswith(publisher.PROOF)]
        if proof_files:
            self.assertEqual(Path(proof_files[0]).read_bytes(), self.proof)
            self.proof_exists = True
        self.exists = True
        return ""

    def api(self, path):
        self.assertEqual(path, "releases/tags/v" + self.version)
        assets = []
        for suffix, data in self.runtimes.items():
            assets.append(
                self.asset(
                    f"tacticalagent-v{self.version}-{suffix}",
                    data,
                    digest="sha256:"
                    + (
                        "0" * 64
                        if self.bad_runtime
                        else hashlib.sha256(data).hexdigest()
                    ),
                )
            )
        assets.append(self.asset("SHA256SUMS", b"historical sums left untouched"))
        if self.proof_exists:
            proof = self.asset(publisher.PROOF, self.proof)
            if self.bad_proof:
                proof.update(self.bad_proof)
            assets.append(proof)
        return dict(
            tag_name="v" + self.version,
            draft=False,
            prerelease=False,
            published_at="2027-01-02T11:27:00Z",
            assets=assets,
        )

    def asset(self, name, data, **extra):
        result = dict(
            name=name,
            state="uploaded",
            size=len(data),
            browser_download_url=f"https://github.com/onyst-it/rmmagent/releases/download/v{self.version}/{name}",
            digest="sha256:" + hashlib.sha256(data).hexdigest(),
        )
        result.update(extra)
        return result

    def fetch(self, version, name, destination, maximum):
        self.assertEqual(version, self.version)
        self.downloads.append(name)
        if name == publisher.PROOF:
            data = self.proof
        else:
            prefix = f"tacticalagent-v{version}-"
            self.assertTrue(name.startswith(prefix))
            data = self.runtimes[name.removeprefix(prefix)]
        destination.write_bytes(data)

    def test_repair_adds_only_verified_receipt_without_replacing_existing_assets(self):
        publisher.publish(self.version, self.record)
        self.assertEqual(self.downloads, [publisher.PROOF])
        self.assertEqual(len(self.mutations), 1)
        self.assertEqual(
            self.mutations[0][:3], ("release", "upload", "v" + self.version)
        )
        self.assertEqual(len(self.mutations[0]), 4)
        self.assertTrue(str(self.mutations[0][3]).endswith(publisher.PROOF))

    def test_existing_receipt_is_immutable_and_repeated_publication_is_a_noop(self):
        self.proof_exists = True
        publisher.publish(self.version, self.record)
        self.assertFalse(self.downloads)
        self.assertFalse(self.mutations)

    def test_new_cms_release_includes_receipt_before_returning(self):
        self.exists = self.has_tag = False
        publisher.publish(self.version, self.record)
        self.assertEqual(len(self.mutations), 1)
        self.assertEqual(
            self.mutations[0][:3], ("release", "create", "v" + self.version)
        )
        self.assertTrue(self.proof_exists)
        names = {Path(arg).name for arg in self.mutations[0]}
        self.assertTrue({publisher.PROOF, "SHA256SUMS"} <= names)
        self.assertEqual(len(self.downloads), 3)

    def test_new_release_still_rejects_changed_runtime_bytes(self):
        self.exists = self.has_tag = False
        self.runtimes["windows-amd64.exe"] = b"changed after signing"
        with self.assertRaisesRegex(ValueError, "artifact digest"):
            publisher.publish(self.version, self.record)
        self.assertFalse(self.mutations)

    def test_existing_tag_cannot_be_rebound_during_receipt_repair(self):
        def output(args, **kwargs):
            return "2" * 40 if args[1] == "rev-list" else self.output(args, **kwargs)

        with patch.object(publisher.subprocess, "check_output", side_effect=output):
            with self.assertRaisesRegex(ValueError, "different source"):
                publisher.publish(self.version, self.record)
        self.assertFalse(self.downloads)
        self.assertFalse(self.mutations)

    def test_historical_proofless_releases_stay_untouched(self):
        for version in publisher.LEGACY_PROOFLESS:
            with self.subTest(version=version):
                self.version = version
                publisher.publish(version, self.record)
        self.assertFalse(self.downloads)
        self.assertFalse(self.mutations)

    def test_signed_receipt_binding_mismatch_cannot_repair(self):
        good = self.payload
        for old, new in (
            (self.sha, "2" * 40),
            (self.version, "2.12.0.18"),
            (next(iter(self.record["artifacts"].values())), "f" * 64),
        ):
            self.payload = good.replace(old.encode(), new.encode())
            with self.subTest(field=old), self.assertRaises(ValueError):
                publisher.publish(self.version, self.record)
        self.assertFalse(self.mutations)

    def test_invalid_or_oversized_receipt_cannot_repair(self):
        for payload in (b"", b"not a signed binding", b"\xff", b"x\n" * 4):
            self.payload = payload
            with self.subTest(payload=payload), self.assertRaises(
                (ValueError, UnicodeError)
            ):
                publisher.publish(self.version, self.record)
        self.proof = b"x" * 16385
        with self.assertRaises(ValueError):
            publisher.publish(self.version, self.record)
        self.assertFalse(self.mutations)

    def test_signature_verification_failure_cannot_repair(self):
        with patch.object(publisher, "verify", side_effect=ValueError("wrong signer")):
            with self.assertRaises(ValueError):
                publisher.publish(self.version, self.record)
        self.assertFalse(self.mutations)

    def test_existing_runtime_digest_or_receipt_metadata_failure_stops_repair(self):
        self.bad_runtime = True
        with self.assertRaises(ValueError):
            publisher.publish(self.version, self.record)
        self.bad_runtime = False
        self.proof_exists = True
        for bad in (
            {"size": 0},
            {"digest": "bad"},
            {"state": "new"},
            {"browser_download_url": "https://invalid.test/proof"},
        ):
            self.bad_proof = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                publisher.publish(self.version, self.record)
        self.assertFalse(self.downloads)
        self.assertFalse(self.mutations)

    def test_draft_is_never_repaired_or_silently_promoted(self):
        self.draft = True
        with self.assertRaises(ValueError):
            publisher.publish(self.version, self.record)
        self.assertFalse(self.downloads)
        self.assertFalse(self.mutations)

    def test_upload_failure_is_not_retried_with_clobber(self):
        original = self.gh

        def fail(*args):
            if args[:2] == ("release", "upload"):
                raise sp.CalledProcessError(1, args)
            return original(*args)

        with patch.object(publisher, "gh", side_effect=fail), self.assertRaises(
            sp.CalledProcessError
        ):
            publisher.publish(self.version, self.record)
        self.assertFalse(self.mutations)

    def test_wrong_workflow_cannot_start_publishing(self):
        with patch.dict(
            os.environ,
            {"GITHUB_REPOSITORY": "other/repo", "GITHUB_REF": "refs/heads/master"},
        ):
            with self.assertRaises(ValueError):
                publisher.main()
        self.assertFalse(self.mutations)


if __name__ == "__main__":
    unittest.main()
