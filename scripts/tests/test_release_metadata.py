# Copyright (C) 2026 tyk-swe
# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "release_metadata.py"


def run(packages: list[dict[str, str]], tag: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as temporary:
        metadata = Path(temporary) / "cargo-metadata.json"
        metadata.write_text(json.dumps({"packages": packages}), encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--metadata", str(metadata), "--tag", tag],
            capture_output=True, text=True, check=False, timeout=30,
        )


def cli(version: str) -> dict[str, str]:
    return {"name": "packetcraftr-cli", "version": version}


class ReleaseMetadataTests(unittest.TestCase):
    def test_provenance_preflight_requires_the_dispatch_commit_to_match_the_tag(self):
        import yaml

        workflow = yaml.safe_load((SCRIPT.parents[1] / ".github/workflows/release.yml").read_text())
        preflight = workflow["jobs"]["preflight"]["steps"]
        step = next(step["run"] for step in preflight if step.get("id") == "provenance")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.test",
                     "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args],
                    cwd=root, capture_output=True, text=True, check=True, timeout=10,
                ).stdout.strip()

            git("init", "--initial-branch=default")
            git("commit", "--allow-empty", "-m", "Tagged release")
            git("tag", "-a", "v1.2.3", "-m", "Release")
            release = git("rev-parse", "refs/tags/v1.2.3^{commit}")
            git("commit", "--allow-empty", "-m", "New default branch tip")
            tip = git("rev-parse", "HEAD")
            git("remote", "add", "origin", ".")
            git("checkout", "--detach", "refs/tags/v1.2.3")
            output = root / "workflow-output"

            def preflight_result(dispatch: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["bash", "-c", "gh() { echo default; }\n" + step],
                    cwd=root, capture_output=True, text=True, check=False, timeout=10,
                    env=os.environ | {"GITHUB_SHA": dispatch, "GITHUB_OUTPUT": str(output),
                                      "GITHUB_REPOSITORY": "owner/repo", "RELEASE_TAG": "v1.2.3"},
                )

            mismatch = preflight_result(tip)
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn(tip, mismatch.stderr)
            self.assertIn(release, mismatch.stderr)
            self.assertFalse(output.exists())

            match = preflight_result(release)
            self.assertEqual(match.returncode, 0, match.stderr)
            self.assertEqual(output.read_text(), f"release_sha={release}\n")

    def test_prerelease_classification_ignores_build_metadata(self):
        cases = (
            ("1.2.3", "false"),
            ("1.2.3+build.42", "false"),
            ("1.2.3+build-linux.42", "false"),
            ("1.2.3-beta.1", "true"),
            ("1.2.3-beta.1+build-linux.42", "true"),
        )
        for version, prerelease in cases:
            with self.subTest(version=version):
                result = run([{"name": "packetcraftr-core", "version": "9.9.9-rc.1"}, cli(version)],
                             f"v{version}")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"prerelease={prerelease}\nversion={version}\n")

    def test_mismatched_tag_fails_without_outputs(self):
        for tag in ("v1.2.4", "1.2.3", "v1.2.3-beta.1"):
            with self.subTest(tag=tag):
                result = run([cli("1.2.3")], tag)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn(tag, result.stderr)

    def test_ambiguous_released_package_fails_without_outputs(self):
        for packages in ([], [cli("1.2.3"), cli("1.2.3")]):
            with self.subTest(packages=packages):
                result = run(packages, "v1.2.3")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
