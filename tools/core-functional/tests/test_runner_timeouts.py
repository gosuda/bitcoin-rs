#!/usr/bin/env python3
"""Timeout regression tests for tools/core-functional/bin/runner.py.

Run: python3 -m unittest discover -s tools/core-functional/tests -p 'test_runner*.py'
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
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
from collections.abc import Callable
from pathlib import Path
from typing import TextIO

RUNNER = Path(__file__).resolve().parents[1] / "bin" / "runner.py"
NODE = b"#!/bin/sh\necho 9\n"


def cache_dir(base: Path, binary: bytes = NODE) -> Path:
    return base.resolve() / "cache" / hashlib.sha256(binary).hexdigest()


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
        base_results_dir=str(results),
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
            outcome = runner.prime_cache(args, dict(os.environ))
            elapsed = time.monotonic() - started
            self.assertIs(outcome.status, runner.PrimeStatus.TIMEOUT)
            self.assertNotIn(outcome.exit_code, (None, 0))
            self.assertLess(elapsed, 30.0)
            stub_pid = int(pid_file.read_text(encoding="utf-8").strip())
            self.assertTrue(wait_pid_dead(stub_pid))
            self.assertFalse((results / "cache" / "node0").exists())
            self.assertEqual(list(results.rglob(".cache-build-*")), [])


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
            outcome: dict[str, runner.PrimeOutcome] = {}
            original_wait = runner.POST_KILL_WAIT_SECS
            runner.POST_KILL_WAIT_SECS = 2
            try:
                worker = threading.Thread(
                    target=lambda: outcome.setdefault("outcome", runner.prime_cache(args, env)),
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
            self.assertIsNotNone(outcome.get("outcome"))
            self.assertIs(outcome["outcome"].status, runner.PrimeStatus.TIMEOUT)
            self.assertFalse((results / "cache" / "node0").exists())


class AttemptIsolationTests(unittest.TestCase):
    @staticmethod
    def _success_cache_body() -> str:
        return (
            "import sys\n"
            "from pathlib import Path\n"
            "cachedir = next(\n"
            "    arg.split('=', 1)[1]\n"
            "    for arg in sys.argv\n"
            "    if arg.startswith('--cachedir=')\n"
            ")\n"
            "node0 = Path(cachedir) / 'node0'\n"
            "node0.mkdir(parents=True, exist_ok=True)\n"
            "marker = node0 / 'complete.txt'\n"
            "if marker.exists():\n"
            "    sys.exit(0 if marker.read_bytes() == b'complete\\n' else 9)\n"
            "with marker.open('xb') as stream:\n"
            "    stream.write(b'complete\\n')\n"
        )

    @staticmethod
    def _cached_checker_body() -> str:
        return (
            "import sys\n"
            "from pathlib import Path\n"
            "cachedir = next(\n"
            "    arg.split('=', 1)[1]\n"
            "    for arg in sys.argv\n"
            "    if arg.startswith('--cachedir=')\n"
            ")\n"
            "try:\n"
            "    content = (\n"
            "        Path(cachedir) / 'node0' / 'complete.txt'\n"
            "    ).read_text(encoding='utf-8')\n"
            "except OSError:\n"
            "    sys.exit(9)\n"
            "if content == 'complete\\n':\n"
            "    sys.exit(0)\n"
            "sys.exit(9)\n"
        )

    def _write_dest(self, root: Path, create_cache_body: str) -> tuple[Path, Path]:
        dest = root / "dest"
        functional = dest / "test" / "functional"
        functional.mkdir(parents=True)
        binary = dest / "bitcoin-rs"
        binary.write_bytes(NODE)
        binary.chmod(0o755)
        (functional / "alpha.py").write_text(
            self._cached_checker_body(), encoding="utf-8"
        )
        (functional / "beta.py").write_text(
            self._cached_checker_body(), encoding="utf-8"
        )
        (functional / "create_cache.py").write_text(
            create_cache_body, encoding="utf-8"
        )
        (dest / "PROVENANCE").write_text(
            "core_tag=v31.1\ncore_commit=9be056a8a72b624dae9623b2f7bded92c2a21c91\nsource_repo=https://example.invalid/core\n",
            encoding="utf-8",
        )
        template = root / "config.ini.tmpl"
        template.write_text("x=@CORE_TESTS_DIR@\n", encoding="utf-8")
        return dest, template

    def _invoke(
        self,
        dest: Path,
        base: Path,
        template: Path,
        tests: tuple[str, ...] = ("alpha", "beta"),
        jobs: int = 2,
        timeout: int = 10,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = self._runner_command(
            dest, base, template, tests=tests, jobs=jobs, timeout=timeout
        )
        return subprocess.run(
            command,
            env={
                **os.environ,
                "BITCOIN_RS_BIN": str(dest / "bitcoin-rs"),
                **(env_extra or {}),
            },
            capture_output=True,
            check=False,
            text=True,
            timeout=60,
        )

    def _reports(self, base: Path) -> list[Path]:
        return sorted(base.rglob("report.json"))

    def _load(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _runner_command(
        dest: Path,
        base: Path,
        template: Path,
        tests: tuple[str, ...] = ("alpha", "beta"),
        jobs: int = 2,
        timeout: int = 10,
    ) -> list[str]:
        return [
            sys.executable,
            str(RUNNER),
            "--tests",
            *tests,
            "--dest",
            str(dest),
            "--template",
            str(template),
            "--results-dir",
            str(base),
            "--jobs",
            str(jobs),
            "--timeout",
            str(timeout),
        ]

    @classmethod
    def _start_runner(
        cls,
        dest: Path,
        base: Path,
        template: Path,
        stdout_path: Path,
        stderr_path: Path,
        tests: tuple[str, ...] = ("alpha", "beta"),
        jobs: int = 2,
        timeout: int = 10,
        env_extra: dict[str, str] | None = None,
    ) -> tuple[subprocess.Popen[str], TextIO, TextIO]:
        command = cls._runner_command(
            dest,
            base,
            template,
            tests=tests,
            jobs=jobs,
            timeout=timeout,
        )
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        out_handle = stdout_path.open("w", encoding="utf-8")
        err_handle = stderr_path.open("w", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                command,
                stdout=out_handle,
                stderr=err_handle,
                env={
                    **os.environ,
                    "BITCOIN_RS_BIN": str(dest / "bitcoin-rs"),
                    **(env_extra or {}),
                },
                text=True,
            )
        except OSError:
            try:
                out_handle.close()
            except OSError:
                pass
            try:
                err_handle.close()
            except OSError:
                pass
            raise
        return proc, out_handle, err_handle

    def _wait_until(
        self,
        predicate: Callable[[], bool],
        description: str = "condition",
        timeout: float = 15.0,
    ) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            if predicate():
                return True
            if time.monotonic() >= deadline:
                self.fail(
                    f"Timed out waiting for {description} after {timeout} seconds"
                )
                return False
            time.sleep(0.02)

    def _finish(
        self, proc: subprocess.Popen[str], label: str = "runner"
    ) -> int | None:
        try:
            return proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self._stop_owned(proc)
            self.fail(f"{label} did not finish within 30 seconds")
            return proc.poll()

    @staticmethod
    def _stop_owned(proc: subprocess.Popen[str] | None) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is not None:
                return
        except OSError:
            return
        try:
            proc.terminate()
        except OSError:
            return
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            pass
        except OSError:
            return
        try:
            proc.kill()
        except OSError:
            return
        try:
            proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass

    @staticmethod
    def _staging_leftovers(base: Path) -> list[Path]:
        return sorted(base.rglob(".cache-build-*"))

    def test_replacing_binary_at_same_path_uses_its_own_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "results"
            probe = (
                "import os, subprocess, sys\n"
                "from pathlib import Path\n"
                "cache = Path(next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--cachedir=')))\n"
                "epoch = cache / 'node0' / 'epoch'\n"
                "current = subprocess.check_output([os.environ['BITCOIN_RS_BIN']], timeout=5)\n"
            )
            dest, template = self._write_dest(
                root,
                probe + "if not epoch.parent.exists():\n"
                "    epoch.parent.mkdir()\n"
                "    epoch.write_bytes(current)\n",
            )
            (dest / "test" / "functional" / "alpha.py").write_text(
                probe + "sys.exit(0 if epoch.read_bytes() == current else 9)\n",
                encoding="utf-8",
            )
            binary = dest / "bitcoin-rs"
            first = self._invoke(dest, base, template, tests=("alpha",))
            self.assertEqual(first.returncode, 0, first.stderr or first.stdout)
            (prior,) = self._reports(base)
            prior_bytes = prior.read_bytes()

            stamp = binary.stat().st_mtime_ns
            replacement = b"#!/bin/sh\necho 8\n"
            binary.write_bytes(replacement)
            os.utime(binary, ns=(stamp, stamp))
            second = self._invoke(dest, base, template, tests=("alpha",))
            self.assertEqual(second.returncode, 0, second.stderr or second.stdout)
            self.assertEqual(prior.read_bytes(), prior_bytes)
            (latest,) = [path for path in self._reports(base) if path != prior]
            for path, content, epoch in ((prior, NODE, b"9\n"), (latest, replacement, b"8\n")):
                report = self._load(path)
                self.assertEqual(report["status"], "PASS")
                cache = cache_dir(base, content)
                self.assertEqual(report["shared_cache_dir"], str(cache))
                self.assertEqual((cache / "node0" / "epoch").read_bytes(), epoch)

    def test_all_skipped_is_incomplete_without_changing_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "results"
            dest, template = self._write_dest(root, self._success_cache_body())
            (dest / "test" / "functional" / "alpha.py").write_text(
                "raise SystemExit(77)\n", encoding="utf-8"
            )
            proc = self._invoke(dest, base, template, tests=("alpha",))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            (path,) = self._reports(base)
            report = self._load(path)
            self.assertEqual(report["status"], "INCOMPLETE")
            self.assertEqual(report["totals"], {"pass": 0, "skip": 1, "fail": 0, "total": 1})
            self.assertEqual(report["tests"][0]["status"], "SKIP")
            self.assertIn("INCOMPLETE", path.with_name("report.md").read_text(encoding="utf-8"))

    # CORE-07
    def test_failed_cache_publishes_terminal_report_and_preserves_prior_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, self._success_cache_body())
            base = root / "results"
            seed_path = cache_dir(base) / "node0" / "seed.txt"
            seed_path.parent.mkdir(parents=True)
            seed_path.write_bytes(b"seed\n")

            proc = self._invoke(dest, base, template)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            reports = self._reports(base)
            self.assertEqual(len(reports), 1)
            self.assertEqual(seed_path.read_bytes(), b"seed\n")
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
                failed["shared_cache_dir"], str(cache_dir(base))
            )

    # CORE-07
    def test_concurrent_attempts_same_parent_get_distinct_intact_reports(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self._check_concurrent_attempts(Path(tmp) / "results")

    def test_concurrent_attempts_reuse_warm_cache_without_rewriting_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "results"
            marker = cache_dir(base) / "node0" / "complete.txt"
            marker.parent.mkdir(parents=True)
            marker.write_bytes(b"complete\n")
            os.utime(marker, (1, 1))
            original_mtime = marker.stat().st_mtime_ns
            self._check_concurrent_attempts(base)
            self.assertEqual(marker.stat().st_mtime_ns, original_mtime)

    def _check_concurrent_attempts(self, base: Path) -> None:
        dest, template = self._write_dest(base.parent, self._success_cache_body())
        marker = cache_dir(base) / "node0" / "complete.txt"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(self._invoke, dest, base, template)
                for _ in range(2)
            ]
            procs = [future.result() for future in futures]
        reports = self._reports(base)
        loaded = [self._load(path) for path in reports]
        outcomes = [
            [
                (case["name"], case["status"], case["exit_code"], case["timeout"])
                for case in report["tests"]
            ]
            for report in loaded
        ]
        complete = marker.is_file() and marker.read_bytes() == b"complete\n"
        details = f"cache complete={complete}; (name, status, exit, timeout)={outcomes}"
        for proc in procs:
            self.assertEqual(proc.returncode, 0, details)
        self.assertTrue(marker.exists(), details)
        self.assertTrue(complete, details)
        self.assertEqual(self._staging_leftovers(base), [])
        self.assertEqual(len(reports), 2, details)
        self.assertEqual(len({path.parent for path in reports}), 2)
        attempt_ids = {report["attempt_id"] for report in loaded}
        self.assertEqual(len(attempt_ids), 2)
        for path, report in zip(reports, loaded):
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["totals"]["pass"], 2)
            self.assertEqual(
                Path(report["results_dir"]).resolve(), path.parent.resolve()
            )
            self.assertEqual(
                report["shared_cache_dir"], str(cache_dir(base))
            )

    def test_failed_fresh_build_leaves_no_shared_node0_then_clean_attempt_succeeds(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, self._success_cache_body())
            base = root / "results"
            seed_path = cache_dir(base) / "seed.txt"
            seed_path.parent.mkdir(parents=True)
            seed_path.write_bytes(b"keep\n")
            (dest / "test" / "functional" / "create_cache.py").write_text(
                "import sys\n"
                "from pathlib import Path\n"
                "cachedir = next(\n"
                "    arg.split('=', 1)[1]\n"
                "    for arg in sys.argv\n"
                "    if arg.startswith('--cachedir=')\n"
                ")\n"
                "node0 = Path(cachedir) / 'node0'\n"
                "node0.mkdir(parents=True, exist_ok=True)\n"
                "(node0 / 'partial.txt').write_text('partial', encoding='utf-8')\n"
                "print('cache boom', file=sys.stderr)\n"
                "sys.exit(3)\n",
                encoding="utf-8",
            )
            proc = self._invoke(
                dest, base, template, tests=("alpha",), jobs=1, timeout=10
            )
            self.assertEqual(proc.returncode, 3, proc.stderr or proc.stdout)
            self.assertFalse((cache_dir(base) / "node0").exists())
            self.assertEqual(seed_path.read_bytes(), b"keep\n")
            self.assertEqual(self._staging_leftovers(base), [])
            reports = self._reports(base)
            self.assertEqual(len(reports), 1)
            prior_path = reports[0]
            prior_bytes = prior_path.read_bytes()
            failed = self._load(prior_path)
            self.assertEqual(len(failed["tests"]), 1)
            record = failed["tests"][0]
            self.assertEqual(record["name"], "create_cache")
            self.assertEqual(record["status"], "FAIL")
            self.assertEqual(record["exit_code"], 3)
            self.assertEqual(record["stderr_tail"], "cache boom")
            self.assertFalse(record["timeout"])
            self.assertFalse((prior_path.parent / "private-cache").exists())
            self.assertIn(
                "| create_cache | FAIL |",
                (prior_path.parent / "report.md").read_text(encoding="utf-8"),
            )

            (dest / "test" / "functional" / "create_cache.py").write_text(
                self._success_cache_body(), encoding="utf-8"
            )
            proc = self._invoke(
                dest, base, template, tests=("alpha",), jobs=1, timeout=10
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(
                (cache_dir(base) / "node0" / "complete.txt").read_text(
                    encoding="utf-8"
                ),
                "complete\n",
            )
            self.assertEqual(seed_path.read_bytes(), b"keep\n")
            self.assertEqual(self._staging_leftovers(base), [])
            reports = self._reports(base)
            self.assertEqual(len(reports), 2)
            self.assertEqual(prior_path.read_bytes(), prior_bytes)
            newest_paths = [path for path in reports if path != prior_path]
            self.assertEqual(len(newest_paths), 1)
            newest = self._load(newest_paths[0])
            self.assertEqual(newest["status"], "PASS")
            self.assertEqual(newest["totals"]["pass"], 1)

    def test_cache_timeout_is_labelled_in_json_and_markdown_and_preserves_existing_cache(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(
                root,
                "import sys, time\n"
                "from pathlib import Path\n"
                "cachedir = next(\n"
                "    arg.split('=', 1)[1]\n"
                "    for arg in sys.argv\n"
                "    if arg.startswith('--cachedir=')\n"
                ")\n"
                "node0 = Path(cachedir) / 'node0'\n"
                "node0.mkdir(parents=True, exist_ok=True)\n"
                "(node0 / 'partial.txt').write_text('partial', encoding='utf-8')\n"
                "time.sleep(30)\n",
            )
            base = root / "results"
            node0 = cache_dir(base) / "node0"
            seed_path = node0 / "seed.txt"
            seed_path.parent.mkdir(parents=True)
            seed_path.write_bytes(b"keep\n")
            proc = self._invoke(
                dest, base, template, tests=("alpha",), jobs=1, timeout=2
            )
            self.assertEqual(proc.returncode, 2)
            reports = self._reports(base)
            self.assertEqual(len(reports), 1)
            report = self._load(reports[0])
            self.assertEqual(len(report["tests"]), 1)
            record = report["tests"][0]
            self.assertEqual(record["name"], "create_cache")
            self.assertEqual(record["status"], "FAIL")
            self.assertTrue(record["timeout"])
            self.assertEqual(record["exit_code"], -signal.SIGKILL)
            report_md = (reports[0].parent / "report.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("| create_cache | FAIL (timeout) |", report_md)
            self.assertTrue(node0.is_dir())
            self.assertEqual(seed_path.read_bytes(), b"keep\n")
            self.assertEqual(self._staging_leftovers(base), [])

    @staticmethod
    def _write_clean_case(dest: Path, extra_params: str = "") -> None:
        (dest / "test" / "functional" / "clean.py").write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "class BitcoinTestFramework:\n"
            "    setup_clean_chain = False\n"
            "class CleanCase(BitcoinTestFramework):\n"
            "    def set_test_params(self):\n"
            "        self.num_nodes = 1\n"
            "        self.setup_clean_chain = True\n"
            f"{extra_params}"
            "case = CleanCase()\n"
            "case.set_test_params()\n"
            "assert case.setup_clean_chain\n"
            "Path(__file__).with_suffix('.ran').touch()\n"
            "cachedir = next(\n"
            "    arg.split('=', 1)[1]\n"
            "    for arg in sys.argv\n"
            "    if arg.startswith('--cachedir=')\n"
            ")\n"
            "if (Path(cachedir) / 'node0').exists():\n"
            "    sys.exit(9)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )

    def test_standalone_clean_chain_runs_when_cache_creation_fails(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, self._success_cache_body())
            base = root / "results"
            self._write_clean_case(dest)
            (dest / "test" / "functional" / "create_cache.py").write_text(
                "import sys\n"
                "from pathlib import Path\n"
                "cachedir = next(\n"
                "    arg.split('=', 1)[1]\n"
                "    for arg in sys.argv\n"
                "    if arg.startswith('--cachedir=')\n"
                ")\n"
                "node0 = Path(cachedir) / 'node0'\n"
                "node0.mkdir(parents=True, exist_ok=True)\n"
                "(node0 / 'partial.txt').write_text('partial', encoding='utf-8')\n"
                "sys.exit(3)\n",
                encoding="utf-8",
            )
            seed_path = cache_dir(base) / "seed.txt"
            seed_path.parent.mkdir(parents=True)
            seed_path.write_bytes(b"keep\n")
            proc = self._invoke(
                dest, base, template, tests=("clean",), jobs=1, timeout=10
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            reports = self._reports(base)
            self.assertEqual(len(reports), 1)
            report = self._load(reports[0])
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(len(report["tests"]), 1)
            record = report["tests"][0]
            self.assertEqual(record["name"], "clean")
            self.assertTrue((dest / "test" / "functional" / "clean.ran").is_file())
            self.assertEqual(record["status"], "PASS")
            self.assertEqual(record["exit_code"], 0)
            self.assertFalse((cache_dir(base) / "node0").exists())
            self.assertEqual(seed_path.read_bytes(), b"keep\n")
            self.assertEqual(self._staging_leftovers(base), [])
            private_cache = reports[0].parent / "private-cache"
            self.assertTrue(private_cache.is_dir())
            self.assertFalse((private_cache / "node0").exists())

    def test_failed_cold_builder_allows_nested_literal_clean_params(self) -> None:
        for args in ("[[]]", "[['-txindex=1']]", "({'flags': ['-txindex=1']},)"):
            with self.subTest(args=args), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dest, template = self._write_dest(root, "raise SystemExit(3)\n")
                self._write_clean_case(
                    dest,
                    f"        self.extra_args = {args}\n"
                    "        self.uses_wallet = None\n",
                )
                base = root / "results"
                proc = self._invoke(dest, base, template, tests=("clean",), jobs=1)
                self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                self.assertTrue((dest / "test" / "functional" / "clean.ran").is_file())
                (path,) = self._reports(base)
                (record,) = self._load(path)["tests"]
                self.assertEqual(record["name"], "clean")
                self.assertEqual(record["status"], "PASS")
                self.assertTrue((path.parent / "private-cache").is_dir())
                self.assertFalse((cache_dir(base) / "node0").exists())

    def test_failed_cold_builder_blocks_nonliteral_clean_params(self) -> None:
        for args in ("[[str(1)]]", "[[]] if True else []", "({**{}},)", "{[]: 1}"):
            with self.subTest(args=args), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dest, template = self._write_dest(root, "raise SystemExit(3)\n")
                self._write_clean_case(
                    dest,
                    f"        self.extra_args = {args}\n"
                    "        self.uses_wallet = None\n",
                )
                base = root / "results"
                proc = self._invoke(dest, base, template, tests=("clean",), jobs=1)
                self.assertEqual(proc.returncode, 3, proc.stderr or proc.stdout)
                self.assertFalse((dest / "test" / "functional" / "clean.ran").exists())
                (path,) = self._reports(base)
                (record,) = self._load(path)["tests"]
                self.assertEqual(record["name"], "create_cache")
                self.assertEqual(record["status"], "FAIL")
                self.assertEqual(record["exit_code"], 3)
                self.assertFalse((path.parent / "private-cache").exists())
                self.assertFalse((cache_dir(base) / "node0").exists())

    def test_bad_cache_setup_blocks_even_a_clean_case_and_writes_both_reports(self) -> None:
        for failure in ("cache file", "node0 loop", "missing builder", "no node0", "warm failure", "timeout"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dest, template = self._write_dest(root, "raise SystemExit(3)\n")
                self._write_clean_case(dest)
                functional = dest / "test" / "functional"
                builder = functional / "create_cache.py"
                base = root / "results"
                cache = cache_dir(base)
                cache.parent.mkdir(parents=True)
                if failure == "cache file":
                    cache.write_bytes(b"not a directory")
                elif failure == "node0 loop":
                    cache.mkdir()
                    (cache / "node0").symlink_to("node0")
                elif failure == "missing builder":
                    builder.unlink()
                elif failure == "no node0":
                    builder.write_text("raise SystemExit(0)\n", encoding="utf-8")
                elif failure == "warm failure":
                    (cache / "node0").mkdir(parents=True)
                elif failure == "timeout":
                    builder.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")

                proc = self._invoke(dest, base, template, tests=("clean",), jobs=1, timeout=2)
                self.assertNotEqual(proc.returncode, 0, proc.stdout)
                self.assertFalse((functional / "clean.ran").exists())
                (path,) = base.glob("attempt-*/report.json")
                report = self._load(path)
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(report["error"])
                (record,) = report["tests"]
                self.assertEqual(record["name"], "create_cache")
                self.assertEqual(record["status"], "FAIL")
                self.assertEqual(record["timeout"], failure == "timeout")
                markdown = path.with_name("report.md").read_text(encoding="utf-8")
                self.assertIn(report["error"], markdown)
                self.assertIn("| create_cache | FAIL", markdown)
                self.assertFalse((path.parent / "private-cache").exists())
                if failure in ("cache file", "node0 loop"):
                    self.assertIn(str(cache), report["error"])
                    self.assertIsNone(record["exit_code"])
                if failure == "warm failure":
                    self.assertEqual(proc.returncode, 3)
                if failure == "timeout":
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("FAIL (timeout)", markdown)

    def test_failed_cold_builder_never_lets_cached_or_uncertain_cases_rebuild(self) -> None:
        declarations = {
            "cached": "self.setup_clean_chain = False",
            "unknown": "self.num_nodes = 1",
            "conditional": "if False:\n            self.setup_clean_chain = True",
            "overridden": "self.setup_clean_chain = True\n        self.setup_clean_chain = False",
            "dynamic": "self.setup_clean_chain = bool(0)",
            "early return": "return\n        self.setup_clean_chain = True",
            "indirect override": "self.setup_clean_chain = True\n        setattr(self, 'setup_clean_chain', False)",
        }
        for label, params in declarations.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dest, template = self._write_dest(root, "raise SystemExit(3)\n")
                functional = dest / "test" / "functional"
                (functional / "cached.py").write_text(
                    "from pathlib import Path\n"
                    "Path(__file__).with_suffix('.ran').touch()\n"
                    "class BitcoinTestFramework:\n"
                    "    setup_clean_chain = False\n"
                    "class CachedCase(BitcoinTestFramework):\n"
                    "    def set_test_params(self):\n"
                    f"        {params}\n"
                    "CachedCase().set_test_params()\n"
                    + self._success_cache_body(),
                    encoding="utf-8",
                )
                base = root / "results"
                proc = self._invoke(dest, base, template, tests=("cached",), jobs=1)
                self.assertEqual(proc.returncode, 3, proc.stderr or proc.stdout)
                self.assertFalse((functional / "cached.ran").exists())
                (path,) = base.glob("attempt-*/report.json")
                report = self._load(path)
                self.assertEqual(report["status"], "FAIL")
                (record,) = report["tests"]
                self.assertEqual(record["name"], "create_cache")
                self.assertEqual(record["status"], "FAIL")
                self.assertEqual(record["exit_code"], 3)
                self.assertFalse(record["timeout"])
                self.assertIn(
                    "| create_cache | FAIL |",
                    path.with_name("report.md").read_text(encoding="utf-8"),
                )
                self.assertFalse((path.parent / "private-cache").exists())
                self.assertFalse((cache_dir(base) / "node0").exists())

    def test_cold_build_stages_inside_precreated_cache_and_publishes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, self._success_cache_body())
            base = root / "results"
            seed_path = cache_dir(base) / "seed.txt"
            seed_path.parent.mkdir(parents=True)
            seed_path.write_bytes(b"keep\n")
            ready = root / "builder.ready"
            release = root / "builder.release"
            (dest / "test" / "functional" / "create_cache.py").write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "cachedir = next(\n"
                "    arg.split('=', 1)[1]\n"
                "    for arg in sys.argv\n"
                "    if arg.startswith('--cachedir=')\n"
                ")\n"
                "node0 = Path(cachedir) / 'node0'\n"
                "node0.mkdir(parents=True, exist_ok=True)\n"
                "if (node0 / 'complete.txt').exists():\n"
                "    sys.exit(0)\n"
                "(node0 / 'partial.txt').write_text('partial', encoding='utf-8')\n"
                "Path(os.environ['RUNNER_TEST_BUILDER_READY']).write_text(\n"
                "    'ready\\n', encoding='utf-8')\n"
                "release = Path(os.environ['RUNNER_TEST_BUILDER_RELEASE'])\n"
                "deadline = time.monotonic() + 25\n"
                "while time.monotonic() < deadline:\n"
                "    if release.exists():\n"
                "        break\n"
                "    time.sleep(0.02)\n"
                "else:\n"
                "    sys.exit(9)\n"
                "(node0 / 'partial.txt').unlink(missing_ok=True)\n"
                "(node0 / 'complete.txt').write_text('complete\\n', encoding='utf-8')\n",
                encoding="utf-8",
            )
            procs: list[subprocess.Popen[str]] = []
            handles: list[TextIO] = []

            def _track(
                proc: subprocess.Popen[str],
                out_handle: TextIO,
                err_handle: TextIO,
            ) -> subprocess.Popen[str]:
                procs.append(proc)
                handles.append(out_handle)
                handles.append(err_handle)
                return proc

            def _read_out(path: Path) -> str:
                try:
                    return path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return ""

            try:
                builder = _track(
                    *self._start_runner(
                        dest,
                        base,
                        template,
                        root / "builder.stdout.log",
                        root / "builder.stderr.log",
                        tests=("alpha", "beta"),
                        jobs=2,
                        timeout=30,
                        env_extra={
                            "RUNNER_TEST_BUILDER_READY": str(ready),
                            "RUNNER_TEST_BUILDER_RELEASE": str(release),
                        },
                    )
                )
                self._wait_until(
                    lambda: ready.exists() and builder.poll() is None,
                    "builder ready handshake",
                    timeout=15,
                )
                self.assertTrue(
                    any(
                        cache_dir(base).glob(
                            ".cache-build-*/cache/node0/partial.txt"
                        )
                    )
                )
                self.assertEqual(list(base.glob(".cache-build-*")), [])
                self.assertEqual(list(base.parent.glob(".cache-build-*")), [])
                self.assertFalse((cache_dir(base) / "node0").exists())
                release.write_text("go\n", encoding="utf-8")
                builder_returncode = self._finish(builder, "builder")
                self.assertEqual(
                    builder_returncode,
                    0,
                    _read_out(root / "builder.stdout.log")
                    + _read_out(root / "builder.stderr.log"),
                )
                self.assertEqual(
                    (cache_dir(base) / "node0" / "complete.txt").read_text(
                        encoding="utf-8"
                    ),
                    "complete\n",
                )
                self.assertEqual(seed_path.read_bytes(), b"keep\n")
                self.assertEqual(self._staging_leftovers(base), [])
            finally:
                try:
                    release.write_text("go\n", encoding="utf-8")
                except OSError:
                    pass
                for proc in procs:
                    self._stop_owned(proc)
                for handle in handles:
                    try:
                        handle.close()
                    except OSError:
                        pass

    def test_cancellation_during_cache_build_kills_owned_builder_without_orphan(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, self._success_cache_body())
            base = root / "results"
            ready = root / "builder.ready"
            pid_file = root / "builder.pid"
            (dest / "test" / "functional" / "create_cache.py").write_text(
                "import os, time\n"
                "from pathlib import Path\n"
                "Path(os.environ['RUNNER_TEST_BUILDER_PID']).write_text(\n"
                "    str(os.getpid()), encoding='utf-8')\n"
                "Path(os.environ['RUNNER_TEST_BUILDER_READY']).write_text(\n"
                "    'ready', encoding='utf-8')\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            procs: list[subprocess.Popen[str]] = []
            handles: list[TextIO] = []
            builder_pid = -1
            try:
                proc, out_handle, err_handle = self._start_runner(
                    dest,
                    base,
                    template,
                    root / "runner.stdout.log",
                    root / "runner.stderr.log",
                    tests=("alpha",),
                    jobs=1,
                    timeout=30,
                    env_extra={
                        "RUNNER_TEST_BUILDER_READY": str(ready),
                        "RUNNER_TEST_BUILDER_PID": str(pid_file),
                    },
                )
                procs.append(proc)
                handles.extend([out_handle, err_handle])
                self._wait_until(
                    lambda: ready.exists() and proc.poll() is None,
                    "builder ready handshake",
                    timeout=15,
                )
                builder_pid = int(pid_file.read_text(encoding="utf-8").strip())
                os.kill(proc.pid, signal.SIGINT)
                try:
                    returncode = proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.fail("runner did not exit within 15 seconds after SIGINT")
                self.assertNotIn(returncode, (None, 0))
                self.assertTrue(
                    wait_pid_dead(builder_pid),
                    "owned cache builder survived runner cancellation",
                )
                self.assertFalse((cache_dir(base) / "node0").exists())
                self.assertEqual(self._staging_leftovers(base), [])
                self.assertEqual(self._reports(base), [])
            finally:
                if not builder_pid > 0:
                    try:
                        builder_pid = int(
                            pid_file.read_text(encoding="utf-8").strip()
                        )
                    except (OSError, ValueError):
                        builder_pid = -1
                if builder_pid > 0 and not pid_dead(builder_pid):
                    try:
                        os.kill(builder_pid, signal.SIGKILL)
                    except OSError:
                        pass
                    wait_pid_dead(builder_pid)
                for owned_proc in procs:
                    self._stop_owned(owned_proc)
                for handle in handles:
                    try:
                        handle.close()
                    except OSError:
                        pass

    def test_blocked_builder_serves_only_completed_cache_to_serial_and_parallel_readers(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest, template = self._write_dest(root, self._success_cache_body())
            base = root / "results"
            ready = root / "builder.ready"
            release = root / "builder.release"
            (dest / "test" / "functional" / "create_cache.py").write_text(
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "cachedir = next(\n"
                "    arg.split('=', 1)[1]\n"
                "    for arg in sys.argv\n"
                "    if arg.startswith('--cachedir=')\n"
                ")\n"
                "node0 = Path(cachedir) / 'node0'\n"
                "node0.mkdir(parents=True, exist_ok=True)\n"
                "if (node0 / 'complete.txt').exists():\n"
                "    sys.exit(0)\n"
                "(node0 / 'partial.txt').write_text('partial', encoding='utf-8')\n"
                "Path(os.environ['RUNNER_TEST_BUILDER_READY']).write_text(\n"
                "    'ready\\n', encoding='utf-8')\n"
                "release = Path(os.environ['RUNNER_TEST_BUILDER_RELEASE'])\n"
                "deadline = time.monotonic() + 25\n"
                "while time.monotonic() < deadline:\n"
                "    if release.exists():\n"
                "        break\n"
                "    time.sleep(0.02)\n"
                "else:\n"
                "    sys.exit(9)\n"
                "(node0 / 'partial.txt').unlink(missing_ok=True)\n"
                "(node0 / 'complete.txt').write_text('complete\\n', encoding='utf-8')\n",
                encoding="utf-8",
            )
            checker_body = (
                "import sys\n"
                "from pathlib import Path\n"
                "cachedir = next(\n"
                "    arg.split('=', 1)[1]\n"
                "    for arg in sys.argv\n"
                "    if arg.startswith('--cachedir=')\n"
                ")\n"
                "try:\n"
                "    content = (\n"
                "        Path(cachedir) / 'node0' / 'complete.txt'\n"
                "    ).read_text(encoding='utf-8')\n"
                "except OSError:\n"
                "    sys.exit(9)\n"
                "if content == 'complete\\n':\n"
                "    sys.exit(0)\n"
                "sys.exit(9)\n"
            )
            for test_name in ("alpha", "beta"):
                (dest / "test" / "functional" / f"{test_name}.py").write_text(
                    checker_body, encoding="utf-8"
                )
            procs: list[subprocess.Popen[str]] = []
            handles: list[TextIO] = []

            def _track(
                proc: subprocess.Popen[str],
                out_handle: TextIO,
                err_handle: TextIO,
            ) -> subprocess.Popen[str]:
                procs.append(proc)
                handles.append(out_handle)
                handles.append(err_handle)
                return proc

            def _read_out(path: Path) -> str:
                try:
                    return path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return ""

            try:
                builder = _track(
                    *self._start_runner(
                        dest,
                        base,
                        template,
                        root / "builder.stdout.log",
                        root / "builder.stderr.log",
                        tests=("alpha", "beta"),
                        jobs=2,
                        timeout=30,
                        env_extra={
                            "RUNNER_TEST_BUILDER_READY": str(ready),
                            "RUNNER_TEST_BUILDER_RELEASE": str(release),
                        },
                    )
                )
                self._wait_until(
                    lambda: ready.exists() and builder.poll() is None,
                    "builder ready handshake",
                    timeout=15,
                )
                self.assertFalse((cache_dir(base) / "node0").exists())
                self.assertTrue(
                    any(
                        cache_dir(base).glob(
                            ".cache-build-*/cache/node0/partial.txt"
                        )
                    )
                )
                self.assertEqual(list(base.glob(".cache-build-*")), [])
                short_proc = self._invoke(
                    dest, base, template, tests=("alpha",), jobs=1, timeout=2
                )
                self.assertEqual(short_proc.returncode, 2)
                self.assertFalse((cache_dir(base) / "node0").exists())
                short_reports = self._reports(base)
                self.assertEqual(len(short_reports), 1)
                short_report_path = short_reports[0]
                short_report_bytes = short_report_path.read_bytes()
                short_report = self._load(short_report_path)
                self.assertEqual(len(short_report["tests"]), 1)
                short_record = short_report["tests"][0]
                self.assertEqual(short_record["name"], "create_cache")
                self.assertTrue(short_record["timeout"])
                self.assertIsNone(short_record["exit_code"])
                self.assertIn(
                    "| create_cache | FAIL (timeout) |",
                    (short_report_path.parent / "report.md").read_text(
                        encoding="utf-8"
                    ),
                )
                serial = _track(
                    *self._start_runner(
                        dest,
                        base,
                        template,
                        root / "serial.stdout.log",
                        root / "serial.stderr.log",
                        tests=("alpha",),
                        jobs=1,
                        timeout=30,
                    )
                )
                multi = _track(
                    *self._start_runner(
                        dest,
                        base,
                        template,
                        root / "multi.stdout.log",
                        root / "multi.stderr.log",
                        tests=("alpha", "beta"),
                        jobs=2,
                        timeout=30,
                    )
                )
                self._wait_until(
                    lambda proc=serial, path=root / "serial.stdout.log": (
                        proc.poll() is None and "tests=" in _read_out(path)
                    ),
                    "serial reader started",
                    timeout=15,
                )
                self._wait_until(
                    lambda proc=multi, path=root / "multi.stdout.log": (
                        proc.poll() is None and "tests=" in _read_out(path)
                    ),
                    "multi reader started",
                    timeout=15,
                )
                self.assertFalse((cache_dir(base) / "node0").exists())
                release.write_text("go\n", encoding="utf-8")
                builder_returncode = self._finish(builder, "builder")
                serial_returncode = self._finish(serial, "serial reader")
                multi_returncode = self._finish(multi, "multi reader")
                self.assertEqual(
                    builder_returncode,
                    0,
                    _read_out(root / "builder.stdout.log")
                    + _read_out(root / "builder.stderr.log"),
                )
                self.assertEqual(
                    serial_returncode,
                    0,
                    _read_out(root / "serial.stdout.log")
                    + _read_out(root / "serial.stderr.log"),
                )
                self.assertEqual(
                    multi_returncode,
                    0,
                    _read_out(root / "multi.stdout.log")
                    + _read_out(root / "multi.stderr.log"),
                )
                self.assertEqual(
                    (cache_dir(base) / "node0" / "complete.txt").read_text(
                        encoding="utf-8"
                    ),
                    "complete\n",
                )
                self.assertEqual(self._staging_leftovers(base), [])
                reports = self._reports(base)
                self.assertEqual(len(reports), 4)
                loaded = [self._load(path) for path in reports]
                timeout_paths = [
                    path
                    for path, report in zip(reports, loaded)
                    if any(record.get("timeout") for record in report["tests"])
                ]
                self.assertEqual(timeout_paths, [short_report_path])
                for path, report in zip(reports, loaded):
                    if path != short_report_path:
                        self.assertEqual(report["status"], "PASS")
                self.assertEqual(short_report_path.read_bytes(), short_report_bytes)
            finally:
                try:
                    release.write_text("go\n", encoding="utf-8")
                except OSError:
                    pass
                for proc in procs:
                    self._stop_owned(proc)
                for handle in handles:
                    try:
                        handle.close()
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
