#!/usr/bin/env python3
"""Timeout regression tests for tools/core-functional/bin/runner.py.

Run: python3 -m unittest discover -s tools/core-functional/tests -p 'test_runner*.py'
"""

from __future__ import annotations

import argparse
import concurrent.futures
import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[1] / "bin" / "runner.py"


def load_runner():
    spec = importlib.util.spec_from_file_location("core_runner", RUNNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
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
        cache_dir=results / "cache",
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


class AttemptIsolationTests(unittest.TestCase):
    def _write_dest(self, root: Path, create_cache_body: str) -> tuple[Path, Path]:
        dest = root / "dest"
        functional = dest / "test" / "functional"
        functional.mkdir(parents=True)
        (functional / "alpha.py").write_text(
            "raise SystemExit(0)\n", encoding="utf-8"
        )
        (functional / "beta.py").write_text(
            "raise SystemExit(0)\n", encoding="utf-8"
        )
        (functional / "create_cache.py").write_text(
            create_cache_body, encoding="utf-8"
        )
        (dest / "PROVENANCE").write_text(
            "core_tag=v31.1\ncore_commit=abc\nsource_repo=https://example.invalid/core\n",
            encoding="utf-8",
        )
        template = root / "config.ini.tmpl"
        template.write_text("x=@CORE_TESTS_DIR@\n", encoding="utf-8")
        return dest, template

    def _invoke(
        self, dest: Path, base: Path, template: Path
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(RUNNER),
                "--tests",
                "alpha",
                "beta",
                "--dest",
                str(dest),
                "--template",
                str(template),
                "--results-dir",
                str(base),
                "--jobs",
                "2",
                "--timeout",
                "10",
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=60,
        )

    def _reports(self, base: Path) -> list[Path]:
        return sorted(base.rglob("report.json"))

    def _load(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    # CORE-07
    def test_failed_cache_publishes_terminal_report_and_preserves_prior_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, "raise SystemExit(0)\n")
            base = root / "results"
            seed_path = base / "cache" / "node0" / "seed.txt"
            seed_path.parent.mkdir(parents=True)
            seed_path.write_bytes(b"seed\n")

            proc = self._invoke(dest, base, template)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            reports = self._reports(base)
            self.assertEqual(len(reports), 1)
            prior_path = reports[0]
            prior_json_bytes = prior_path.read_bytes()
            prior_md_paths = sorted(prior_path.parent.glob("*.md"))
            self.assertTrue(prior_md_paths)
            prior_md_bytes = {path: path.read_bytes() for path in prior_md_paths}
            prior = self._load(prior_path)

            (dest / "test" / "functional" / "create_cache.py").write_text(
                'import sys\nprint("cache boom", file=sys.stderr)\nsys.exit(3)\n',
                encoding="utf-8",
            )
            proc = self._invoke(dest, base, template)
            self.assertEqual(proc.returncode, 3)
            self.assertEqual(prior_path.read_bytes(), prior_json_bytes)
            for md_path, md_bytes in prior_md_bytes.items():
                self.assertEqual(md_path.read_bytes(), md_bytes)
            self.assertEqual(seed_path.read_bytes(), b"seed\n")

            reports = self._reports(base)
            self.assertEqual(len(reports), 2)
            self.assertEqual(len({path.parent for path in reports}), 2)
            failed_paths = [path for path in reports if path != prior_path]
            self.assertEqual(len(failed_paths), 1)
            failed_path = failed_paths[0]
            failed_dir = failed_path.parent
            failed = self._load(failed_path)
            self.assertEqual(prior["status"], "PASS")
            self.assertEqual(self._load(prior_path)["attempt_id"], prior["attempt_id"])
            self.assertNotEqual(failed["attempt_id"], prior["attempt_id"])
            self.assertEqual(failed["status"], "FAIL")
            self.assertEqual(failed["totals"]["fail"], 1)
            self.assertEqual(len(failed["tests"]), 1)
            record = failed["tests"][0]
            self.assertEqual(record["name"], "create_cache")
            self.assertEqual(record["status"], "FAIL")
            self.assertEqual(record["exit_code"], 3)
            self.assertEqual(
                Path(failed["results_dir"]).resolve(), failed_path.parent.resolve()
            )
            all_reports = [self._load(path) for path in reports]
            pass_attempt_ids = [
                report["attempt_id"]
                for report in all_reports
                if report["status"] == "PASS"
            ]
            self.assertEqual(pass_attempt_ids, [prior["attempt_id"]])
            log_path = failed_dir / "cache-create-logs" / "create_cache.stderr.log"
            self.assertTrue(log_path.exists())
            self.assertIn("cache boom", log_path.read_text(encoding="utf-8"))
            self.assertEqual(
                failed["shared_cache_dir"], str(base.resolve() / "cache")
            )

    # CORE-07
    def test_concurrent_attempts_same_parent_get_distinct_intact_reports(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, "raise SystemExit(0)\n")
            base = root / "results"
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                futures = [
                    executor.submit(self._invoke, dest, base, template)
                    for _ in range(2)
                ]
                procs = [future.result() for future in futures]
            for proc in procs:
                self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            reports = self._reports(base)
            self.assertEqual(len(reports), 2)
            self.assertEqual(len({path.parent for path in reports}), 2)
            loaded = [self._load(path) for path in reports]
            attempt_ids = {report["attempt_id"] for report in loaded}
            self.assertEqual(len(attempt_ids), 2)
            for path, report in zip(reports, loaded):
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(report["totals"]["pass"], 2)
                self.assertEqual(
                    Path(report["results_dir"]).resolve(), path.parent.resolve()
                )
                self.assertEqual(
                    report["shared_cache_dir"], str(base.resolve() / "cache")
                )


if __name__ == "__main__":
    unittest.main()
