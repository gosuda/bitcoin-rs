#!/usr/bin/env python3
"""Timeout regression tests for tools/core-functional/bin/runner.py.

Run: python3 -m unittest discover -s tools/core-functional/tests -p 'test_runner*.py'
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import signal
import time
import unittest
from pathlib import Path
import tempfile
import threading

RUNNER = Path(__file__).resolve().parents[1] / "bin" / "runner.py"


def load_runner():
    spec = importlib.util.spec_from_file_location("core_runner", RUNNER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


runner = load_runner()


def pid_dead(pid: int) -> bool:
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


def wait_pid_dead(pid: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pid_dead(pid):
            return True
        time.sleep(0.05)
    return pid_dead(pid)


def make_args(dest: Path, results: Path, timeout: int) -> argparse.Namespace:
    return argparse.Namespace(
        tests=[],
        dest=str(dest),
        config=str(results / "config.ini"),
        results_dir=str(results),
        jobs=1,
        timeout=timeout,
        template="",
    )


class PrimeCacheTimeoutTests(unittest.TestCase):
    def test_prime_cache_timeout_returns_nonzero_promptly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            functional = root / "dest" / "test" / "functional"
            functional.mkdir(parents=True)
            results = root / "results"
            results.mkdir()
            pid_file = root / "prime.pid"
            (functional / "create_cache.py").write_text(
                "import os, time\n"
                "from pathlib import Path\n"
                f"Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
                "time.sleep(45)\n",
                encoding="utf-8",
            )
            args = make_args(root / "dest", results, 2)
            started = time.monotonic()
            code = runner.prime_cache(args, dict(os.environ))
            elapsed = time.monotonic() - started
            self.assertNotEqual(code, 0)
            self.assertLess(elapsed, 30.0)
            stub_pid = int(pid_file.read_text(encoding="utf-8").strip())
            self.assertTrue(wait_pid_dead(stub_pid))


class RunOnePipeTests(unittest.TestCase):
    def test_run_one_detached_pipe_holder_still_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            functional = root / "dest" / "test" / "functional"
            functional.mkdir(parents=True)
            (functional / "pipeholder.py").write_text(
                "import os, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "grandchild = subprocess.Popen(\n"
                "    [sys.executable, '-c', 'import time; time.sleep(45)'],\n"
                "    start_new_session=True,\n"
                ")\n"
                "Path(os.environ['RUNNER_TEST_GRANDCHILD_PID']).write_text(\n"
                "    str(grandchild.pid), encoding='utf-8')\n"
                "time.sleep(45)\n",
                encoding="utf-8",
            )
            results = root / "results"
            results.mkdir()
            pid_file = root / "grandchild.pid"
            env = dict(os.environ)
            env["RUNNER_TEST_GRANDCHILD_PID"] = str(pid_file)
            args = make_args(root / "dest", results, 2)
            started = time.monotonic()
            try:
                record = runner.run_one("pipeholder", args, env)
            finally:
                try:
                    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
                except OSError:
                    grandchild_pid = -1
                if grandchild_pid > 0:
                    try:
                        os.kill(grandchild_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    wait_pid_dead(grandchild_pid)
            elapsed = time.monotonic() - started
            self.assertTrue(record["timeout"])
            self.assertEqual(record["status"], "FAIL")
            self.assertLess(elapsed, 60.0)
            self.assertTrue((results / "tmp" / "pipeholder.stdout.log").exists())


class PrimeCacheDetachedPipeHolderTests(unittest.TestCase):
    def test_prime_cache_timeout_does_not_drain_a_detached_pipe_holder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            functional = root / "dest" / "test" / "functional"
            functional.mkdir(parents=True)
            results = root / "results"
            results.mkdir()
            pid_file = root / "holder.pid"
            (functional / "create_cache.py").write_text(
                "import os, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "holder = subprocess.Popen(\n"
                "    [sys.executable, '-c', 'import time; time.sleep(120)'],\n"
                "    start_new_session=True,\n"
                ")\n"
                "Path(os.environ['RUNNER_TEST_HOLDER_PID']).write_text(\n"
                "    str(holder.pid), encoding='utf-8')\n"
                "time.sleep(120)\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            env["RUNNER_TEST_HOLDER_PID"] = str(pid_file)
            args = make_args(root / "dest", results, 1)
            outcome: dict[str, object] = {}
            original_wait = runner.POST_KILL_WAIT_SECS
            runner.POST_KILL_WAIT_SECS = 2
            try:
                worker = threading.Thread(
                    target=lambda: outcome.setdefault("code", runner.prime_cache(args, env)),
                    daemon=True,
                )
                started = time.monotonic()
                worker.start()
                worker.join(10)
            finally:
                runner.POST_KILL_WAIT_SECS = original_wait
                try:
                    holder_pid = int(pid_file.read_text(encoding="utf-8").strip())
                except OSError:
                    holder_pid = -1
                if holder_pid > 0:
                    try:
                        os.kill(holder_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    wait_pid_dead(holder_pid)
            elapsed = time.monotonic() - started
            self.assertLess(
                elapsed, 10.0, "prime_cache drained a detached pipe holder after the kill deadline"
            )
            self.assertNotEqual(outcome.get("code", 0), 0)


if __name__ == "__main__":
    unittest.main()
