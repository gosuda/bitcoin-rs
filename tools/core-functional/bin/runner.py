#!/usr/bin/env python3
"""Parallel execution engine behind tools/core-functional/run.sh.

Runs extracted Bitcoin Core functional tests one-per-process against the
bitcoin-rs node through the bin/bitcoind-wrapper adapter, classifies exit
codes (0 PASS, 77 SKIP, anything else FAIL - timeout gets its own marker),
and writes report.json (machine) + report.md (human) into the results dir.
The reports are the evidence owner for any compatibility claim made from this
lane; see tools/core-functional/README.md.

Cache handling copies Bitcoin Core's own test_runner.py: before the parallel
pool starts, create_cache.py (a num_nodes=0 framework run whose
_initialize_chain mines the 199-block regtest chain into --cachedir) is run
once, serially, so parallel jobs never race to build the shared cache on the
same node0 datadir and ports. The framework itself skips mining when the
cache node dir already exists, so a pre-seeded cache is reused as-is.

Each test runs as its own process-group leader and a timeout kills the whole
group: a timed-out framework process leaves its node processes running
(SIGTERM to the python parent never runs its cleanup), and those orphans hold
RPC/p2p ports for the rest of the parallel run.

Each invocation gets a new child under the results parent and only the cache is shared.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import fcntl
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import TypedDict

LOG_TAIL_LINES = 30
POST_KILL_WAIT_SECS = 30


class CaseResult(TypedDict):
    name: str
    status: str
    exit_code: int | None
    timeout: bool
    duration_secs: float
    log_tail: str | None
    stdout_tail: str | None
    stderr_tail: str | None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="run.sh", add_help=False)
    parser.add_argument("--tests", nargs="+", required=True)
    parser.add_argument("--dest", required=True, help="extraction dir (core-v31.1)")
    parser.add_argument("--results-dir", required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--template", required=True, help="config.ini template to render")
    return parser.parse_args()


def render_config(template: pathlib.Path | str, dest: pathlib.Path | str, output_path: pathlib.Path | str) -> None:
    text = pathlib.Path(template).read_text(encoding="utf-8")
    pathlib.Path(output_path).write_text(text.replace("@CORE_TESTS_DIR@", str(dest)), encoding="utf-8")


def classify(exit_code: int | None, timed_out: bool) -> str:
    if timed_out:
        return "FAIL"
    if exit_code == 0:
        return "PASS"
    if exit_code == 77:
        return "SKIP"
    return "FAIL"


def log_tail(path: pathlib.Path | str) -> str | None:
    try:
        lines = pathlib.Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    return "\n".join(lines[-LOG_TAIL_LINES:]) if lines else None


def run_one(test: str, args: argparse.Namespace, env: dict[str, str]) -> CaseResult:
    """Run a single test file; return its result record."""
    test_dir = pathlib.Path(args.dest).resolve() / "test" / "functional"
    script = test_dir / f"{test}.py"
    results_dir = pathlib.Path(args.results_dir).resolve()
    tmpdir = results_dir / "tmp" / test
    if tmpdir.exists():
        shutil.rmtree(tmpdir)  # framework requires a nonexistent --tmpdir
    command = [
        sys.executable, str(script),
        f"--configfile={pathlib.Path(args.config).resolve()}",
        f"--tmpdir={tmpdir}",
        f"--cachedir={args.cache_dir}",
    ]
    tmp = results_dir / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    stdout_path = tmp / f"{test}.stdout.log"
    stderr_path = tmp / f"{test}.stderr.log"
    started = time.monotonic()
    timed_out = False
    with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
        proc = subprocess.Popen(
            command, cwd=test_dir, env=env, start_new_session=True,
            stdout=stdout_file, stderr=stderr_file)
        try:
            proc.communicate(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.communicate(timeout=POST_KILL_WAIT_SECS)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
    duration = time.monotonic() - started
    return {
        "name": test,
        "status": classify(proc.returncode, timed_out),
        "exit_code": proc.returncode,
        "timeout": timed_out,
        "duration_secs": round(duration, 1),
        "log_tail": log_tail(tmpdir / "test_framework.log") if proc.returncode != 0 else None,
        "stdout_tail": log_tail(stdout_path),
        "stderr_tail": log_tail(stderr_path),
    }


def prime_cache(args: argparse.Namespace, env: dict[str, str]) -> int:
    lock_path = args.cache_dir.parent / "cache-create.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + args.timeout
    with lock_path.open("a+") as lock_file:
        while True:
            try:
                fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out waiting for the shared cache lock")
                time.sleep(min(0.05, remaining))
        return _prime_cache(args, env)


def _prime_cache(args: argparse.Namespace, env: dict[str, str]) -> int:
    """Build the shared chain cache once, serially, before the pool starts.

    Core's test_runner.py runs create_cache.py the same way before its
    parallel job handlers: without it, several non-clean-chain tests can
    simultaneously observe the missing <results>/cache/node0 and race to
    build it on the same cache datadir and ports, or copy a half-built
    cache. Runs only when tests actually run in parallel (Core's own
    condition); the framework skips mining when the cache node dir already
    exists, so pre-seeded caches are reused, not rebuilt. Returns 0 on
    success or the failing exit code (the run then aborts, as Core's
    runner re-raises)."""
    test_dir = pathlib.Path(args.dest).resolve() / "test" / "functional"
    results_dir = pathlib.Path(args.results_dir).resolve()
    scratch = results_dir / "cache-create"
    if scratch.exists():
        shutil.rmtree(scratch)  # framework requires a nonexistent --tmpdir
    command = [
        sys.executable, str(test_dir / "create_cache.py"),
        f"--configfile={pathlib.Path(args.config).resolve()}",
        f"--tmpdir={scratch}",
        f"--cachedir={args.cache_dir}",
    ]
    print("priming shared chain cache (create_cache.py, serial)", flush=True)
    logs = results_dir / "cache-create-logs"
    logs.mkdir(parents=True, exist_ok=True)
    stdout_path = logs / "create_cache.stdout.log"
    stderr_path = logs / "create_cache.stderr.log"
    started = time.monotonic()
    with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
        proc = subprocess.Popen(
            command, cwd=test_dir, env=env, start_new_session=True,
            stdout=stdout_file, stderr=stderr_file)
        try:
            proc.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            for _ in range(2):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=POST_KILL_WAIT_SECS)
                    break
                except subprocess.TimeoutExpired:
                    continue
            sys.stderr.write(f"runner: create_cache.py timed out after {args.timeout}s; aborting before the parallel run\n")
            for path in (stdout_path, stderr_path):
                tail = log_tail(path)
                if tail:
                    sys.stderr.write(tail + "\n")
            return proc.returncode or 1
    if proc.returncode != 0:
        sys.stderr.write(f"runner: create_cache.py failed (exit {proc.returncode});"
                         " aborting before the parallel run\n")
        for path in (stdout_path, stderr_path):
            tail = log_tail(path)
            if tail:
                sys.stderr.write(tail + "\n")
        return proc.returncode or 1
    print(f"cache ready in {time.monotonic() - started:.1f}s", flush=True)
    return 0


def failure_record(name: str, exit_code: int | None, duration_secs: float, message: str, stdout_tail: str | None = None, stderr_tail: str | None = None) -> CaseResult:
    return {"name": name, "status": "FAIL", "exit_code": exit_code, "timeout": False, "duration_secs": round(duration_secs, 1), "log_tail": None, "stdout_tail": stdout_tail, "stderr_tail": stderr_tail if stderr_tail is not None else message}


def publish_report(args: argparse.Namespace, env: dict[str, str], records: list[CaseResult], started: float, error: str | None = None) -> int:
    attempt_dir = pathlib.Path(args.results_dir).resolve()
    base_dir = pathlib.Path(args.base_results_dir).resolve()
    config_path = pathlib.Path(args.config)
    counts = {status: sum(1 for r in records if r["status"] == status)
              for status in ("PASS", "SKIP", "FAIL")}
    provenance: dict[str, str] = {}
    try:
        for line in (pathlib.Path(args.dest) / "PROVENANCE").read_text().splitlines():
            key, sep, value = line.partition("=")
            if sep:
                provenance[key] = value
    except FileNotFoundError:
        provenance = {}
    except (OSError, UnicodeError) as exc:
        provenance = {}
        sys.stderr.write(f"runner: warning: could not read PROVENANCE file: {exc}\n")
    wall_secs = round(time.monotonic() - started, 1)
    report: dict[str, object] = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "attempt_id": attempt_dir.name,
        "status": "FAIL" if counts["FAIL"] or error else "PASS",
        "error": error,
        "core_tag": provenance.get("core_tag"),
        "core_commit": provenance.get("core_commit"),
        "core_source_repo": provenance.get("source_repo"),
        "dest": str(args.dest),
        "bitcoin_rs_bin": env.get("BITCOIN_RS_BIN"),
        "config": str(config_path),
        "results_dir": str(attempt_dir),
        "base_results_dir": str(base_dir),
        "shared_cache_dir": str(args.cache_dir),
        "jobs": args.jobs,
        "timeout_secs": args.timeout,
        "wall_secs": wall_secs,
        "totals": {"pass": counts["PASS"], "skip": counts["SKIP"],
                   "fail": counts["FAIL"], "total": len(records)},
        "tests": records,
    }
    attempt_dir.mkdir(parents=True, exist_ok=True)
    (attempt_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    totals_line = (f"- totals: **{counts['PASS']} pass** / {counts['SKIP']} skip / {counts['FAIL']} fail "
                   f"of {len(records)} in {wall_secs}s")
    if error:
        totals_line += f"; error: {error}"
    lines = [
        "# Core functional lane results",
        "",
        f"- generated: {report['generated_utc']}",
        f"- Core: {report['core_tag']} ({report['core_commit']}) from {report['core_source_repo']}",
        f"- node binary: `{report['bitcoin_rs_bin']}` via bin/bitcoind-wrapper",
        totals_line,
        "",
        "| test | status | duration (s) |",
        "|------|--------|--------------|",
    ]
    for record in records:
        suffix = " (timeout)" if record.get("timeout") else ""
        lines.append(f"| {record['name']} | {record['status']}{suffix} | {record['duration_secs']} |")
    (attempt_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"\nreport: {attempt_dir / 'report.md'}")
    print(f"        {attempt_dir / 'report.json'}")
    return counts["FAIL"]


def main() -> int:
    args = parse_args()
    started = time.monotonic()
    base_dir = pathlib.Path(args.results_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    attempt_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"attempt-{stamp}-{os.getpid()}-", dir=base_dir))
    args.base_results_dir = str(base_dir)
    args.results_dir = str(attempt_dir)
    args.cache_dir = base_dir / "cache"
    results_dir = attempt_dir
    config_path = results_dir / "config.ini"
    args.config = str(config_path)

    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(pathlib.Path(__file__).resolve().parent.parent / "shim")]
        + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))

    print(f"results dir : {results_dir}")
    print(f"attempt id  : {attempt_dir.name}")
    print(f"shared cache: {args.cache_dir}")
    print(f"core tests  : {args.dest}")
    print(f"node binary : {env.get('BITCOIN_RS_BIN', '<unset>')}")
    print(f"wrapper     : {env.get('BITCOIND', '<unset>')}")
    print(f"tests={len(args.tests)} jobs={args.jobs} timeout={args.timeout}s", flush=True)

    try:
        render_config(args.template, pathlib.Path(args.dest).resolve(), config_path)
    except (OSError, UnicodeError) as exc:
        publish_report(args, env, [failure_record("setup", None, time.monotonic() - started, str(exc))], started, error=f"setup failed: {exc}")
        print(f"runner: setup failed: {exc}", file=sys.stderr)
        return 2

    if len(args.tests) > 1 and args.jobs > 1:
        cache_started = time.monotonic()
        try:
            code = prime_cache(args, env)
        except OSError as exc:
            publish_report(args, env, [failure_record("setup", None, time.monotonic() - cache_started, str(exc))], started, error=f"setup failed: {exc}")
            print(f"runner: setup failed: {exc}", file=sys.stderr)
            return 2
        if code:
            message = f"create_cache.py failed (exit {code}); aborting before the parallel run"
            logs = results_dir / "cache-create-logs"
            record = failure_record("create_cache", code, time.monotonic() - cache_started, message, stdout_tail=log_tail(logs / "create_cache.stdout.log"), stderr_tail=log_tail(logs / "create_cache.stderr.log"))
            publish_report(args, env, [record], started, error=message)
            return code

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(run_one, test, args, env): test for test in args.tests}
        records = []
        for future in concurrent.futures.as_completed(futures):
            record = future.result()
            records.append(record)
            marker = {"PASS": "+", "SKIP": "-", "FAIL": "x"}[record["status"]]
            note = " (timeout)" if record["timeout"] else ""
            print(f"[{marker}] {record['name']:<55} {record['status']}{note} "
                  f"({record['duration_secs']}s)", flush=True)
    records.sort(key=lambda record: record["name"])

    return int(publish_report(args, env, records, started) != 0)


if __name__ == "__main__":
    sys.exit(main())
