#!/usr/bin/env python3
"""Timeout regression tests for tools/exposure-census/measure-regtest.py.

Run: python3 -m unittest discover -s tools/exposure-census/tests -p 'test_*.py'
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

MEASURE = Path(__file__).resolve().parents[1] / "measure-regtest.py"


def _sh_quote(path: Path) -> str:
    return "'" + str(path).replace("'", "'\\''") + "'"


def _pid_dead(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return True
    return state in ("Z", "X")


def _wait_pid_dead(pid: int, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _pid_dead(pid):
            return True
        time.sleep(0.05)
    return _pid_dead(pid)


def _silent_kill(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _silent_killpg(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


class MeasureRegtestTests(unittest.TestCase):
    def test_census_child_timeout_kills_the_child_and_reports_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub = root / "hanging-census"
            pid_file = root / "census.pid"
            stub.write_text(
                f"#!/bin/sh\necho $$ > {_sh_quote(pid_file)}\nexec sleep 86400\n",
                encoding="utf-8",
            )
            stub.chmod(0o700)
            work_dir = root / "work"
            work_dir.mkdir()
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(MEASURE),
                    "--binary",
                    str(stub),
                    "--work-dir",
                    str(work_dir),
                    "--timeout-seconds",
                    "0.5",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                out, err = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                _silent_killpg(proc.pid)
                proc.communicate()
                self.fail("measure-regtest.py ignored --timeout-seconds")
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"timeout", err)
            self.assertNotIn(b"wall_seconds", err)
            self.assertEqual(out, b"")
            self.assertTrue(pid_file.exists(), "stub did not start before the timeout")
            stub_pid = int(pid_file.read_text(encoding="utf-8").strip())
            self.addCleanup(_silent_kill, stub_pid)
            self.assertTrue(_wait_pid_dead(stub_pid))


if __name__ == "__main__":
    unittest.main()
