"""Bounded nightly-toolchain install in scripts/ci-setup.sh.

The `nightly` entry must bound each rustup download attempt with the
`timeout` wrapper, so a stalled transfer fails the attempt instead of
hanging until the job timeout. The test runs the real entry with a stub
`rustup` that stalls and a stub `timeout` that enforces a short bound
through the real coreutils `timeout`, then checks the attempt failed
fast after three bounded tries.

Run from the repository root: python3 -m unittest discover -s scripts/tests -v
"""

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "ci-setup.sh"
STALL_SECONDS = 10
BOUND_SECONDS = 20


class NightlyInstallBoundTests(unittest.TestCase):
    def setUp(self):
        real_timeout = shutil.which("timeout")
        if real_timeout is None:
            self.skipTest("coreutils timeout is not installed")
        self.temp = tempfile.TemporaryDirectory(prefix=".ci-setup-nightly-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.rustup_log = self.root / "rustup.log"
        self.timeout_log = self.root / "timeout.log"
        rustup_stub = (
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" >> \"{self.rustup_log}\"\n"
            f"exec sleep {STALL_SECONDS}\n"
        )
        timeout_stub = (
            "#!/bin/sh\n"
            f"printf 'bounded\\n' >> \"{self.timeout_log}\"\n"
            "limit=\"$1\"; shift\n"
            f"exec \"{real_timeout}\" 2 \"$@\"\n"
        )
        for name, body in (("rustup", rustup_stub), ("timeout", timeout_stub)):
            path = self.bin / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)

    def run_nightly(self):
        environment = os.environ.copy()
        environment["PATH"] = f"{self.bin}{os.pathsep}{environment['PATH']}"
        environment["CI_RETRY_DELAY"] = "0"
        environment["GITHUB_ENV"] = ""
        started = time.monotonic()
        result = subprocess.run(
            ["bash", str(SCRIPT), "nightly"],
            cwd=REPO_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return result, time.monotonic() - started

    def rustup_attempts(self):
        if not self.rustup_log.exists():
            return []
        return self.rustup_log.read_text(encoding="utf-8").splitlines()

    def timeout_bounds(self):
        if not self.timeout_log.exists():
            return []
        return self.timeout_log.read_text(encoding="utf-8").splitlines()

    def test_stalled_toolchain_download_fails_fast_after_bounded_attempts(self):
        result, elapsed = self.run_nightly()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.rustup_attempts()), 3)
        self.assertEqual(len(self.timeout_bounds()), 3)
        self.assertLess(elapsed, BOUND_SECONDS)


if __name__ == "__main__":
    unittest.main()
