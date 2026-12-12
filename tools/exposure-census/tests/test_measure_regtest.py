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

    def test_census_timeout_does_not_drain_a_detached_stdout_holder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub = root / "detached-census"
            pid_file = root / "census.pid"
            holder_file = root / "holder.pid"
            stub.write_text(
                f"#!/usr/bin/env sh\necho $$ > {_sh_quote(pid_file)}\nsetsid sleep 600 &\necho $! > {_sh_quote(holder_file)}\nexec sleep 86400\n",
                encoding="utf-8",
            )
            stub.chmod(0o700)
            work_dir = root / "work"
            work_dir.mkdir()
            holder_pid = -1
            timed_out = False
            out_path = root / "measure.stdout"
            err_path = root / "measure.stderr"
            out_file = out_path.open("wb")
            err_file = err_path.open("wb")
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
                stdout=out_file,
                stderr=err_file,
                start_new_session=True,
            )
            try:
                proc.wait(timeout=90)
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                out_file.close()
                err_file.close()
                try:
                    holder_pid = int(holder_file.read_text(encoding="utf-8").strip())
                except OSError:
                    holder_pid = -1
                if holder_pid > 0:
                    _silent_kill(holder_pid)
            self.assertTrue(holder_file.exists(), "stub did not start before the timeout")
            self.assertTrue(_wait_pid_dead(holder_pid))
            if timed_out:
                _silent_killpg(proc.pid)
                proc.kill()
                proc.wait(timeout=30)
                self.fail(
                    "measure-regtest.py drained a detached stdout holder after the kill deadline"
                )
            out = out_path.read_bytes()
            err = err_path.read_bytes()
            self.assertEqual(proc.returncode, 1)
            self.assertIn(b"timeout", err)
            self.assertNotIn(b"wall_seconds", err)


if __name__ == "__main__":
    unittest.main()
