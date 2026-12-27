#!/usr/bin/env python3
"""Parallel execution engine behind tools/core-functional/run.sh.

Runs extracted Bitcoin Core functional tests one-per-process against the
bitcoin-rs node through the bin/bitcoind-wrapper adapter, classifies exit
codes (0 PASS, 77 SKIP, anything else FAIL - timeout gets its own marker),
and writes report.json (machine) + report.md (human) into the results dir.
The reports are the evidence owner for any compatibility claim made from this
lane; see tools/core-functional/README.md.

Every invocation, serial or parallel, single-test or many, primes the
shared cache under the same bounded cache lock before any test runs, and
releases the lock before case execution. A missing cache is built by
create_cache.py in a private staging cache inside the shared cache root
(hence on the same filesystem); only when that build succeeds and
produces node0 is node0 atomically renamed into place in the shared
cache. An existing node0 is reused as-is: create_cache.py still runs
under the lock against the shared cache and the framework skips mining
when node0 exists, while the runner itself never deletes or replaces
shared-cache contents, so pre-existing seeds survive success, failure,
and timeout. A failed or timed-out build removes only its private
staging tree, so a bare partial node0 never enters the shared cache and
existing cache data survives. A failed (not timed-out) prime in a
single-test run with no shared node0 falls back to an empty private
cache under the attempt directory, which clean-chain tests ignore and
which cached-chain tests fail against themselves because the cached
chain they expect is absent; timeouts and multi-test runs instead keep
the create_cache gate, so no test runs after a timed-out prime or a
failed prime with more than one test.

Each test runs as its own process-group leader and a timeout kills the whole
group: a timed-out framework process leaves its node processes running
(SIGTERM to the python parent never runs its cleanup), and those orphans hold
RPC/p2p ports for the rest of the parallel run. Cancellation likewise
stops and reaps only the owned child group, before any staging cleanup
runs, and then re-raises KeyboardInterrupt.

Each invocation gets a new child under the results parent and only the cache is shared.
"""

import argparse
import concurrent.futures
import contextlib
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
from enum import Enum
from typing import NamedTuple, TextIO, TypedDict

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


class PrimeStatus(Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"


class PrimeOutcome(NamedTuple):
    status: PrimeStatus
    exit_code: int | None
    message: str
    stdout_tail: str | None = None
    stderr_tail: str | None = None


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


def _terminate_process_group(proc: subprocess.Popen) -> None:
    for _ in range(2):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            break
        try:
            proc.wait(timeout=POST_KILL_WAIT_SECS)
        except subprocess.TimeoutExpired:
            continue
        break
    if proc.returncode is None:
        try:
            proc.wait(timeout=POST_KILL_WAIT_SECS)
        except subprocess.TimeoutExpired:
            return


def _run_timed_process(command: list[str], cwd: pathlib.Path, env: dict[str, str], timeout_secs: float, stdout_path: pathlib.Path, stderr_path: pathlib.Path) -> tuple[int | None, bool]:
    with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
        proc = subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True, stdout=stdout_file, stderr=stderr_file)
        try:
            proc.wait(timeout=timeout_secs)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            return proc.returncode, True
        except KeyboardInterrupt:
            _terminate_process_group(proc)
            raise
        return proc.returncode, False


def run_one(test: str, args: argparse.Namespace, env: dict[str, str], cache_dir: pathlib.Path | str | None = None) -> CaseResult:
    """Run a single test file; return its result record."""
    if cache_dir is None:
        cache_dir = args.cache_dir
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
        f"--cachedir={cache_dir}",
    ]
    tmp = results_dir / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    stdout_path = tmp / f"{test}.stdout.log"
    stderr_path = tmp / f"{test}.stderr.log"
    started = time.monotonic()
    exit_code, timed_out = _run_timed_process(command, test_dir, env, args.timeout, stdout_path, stderr_path)
    duration = time.monotonic() - started
    return {
        "name": test,
        "status": classify(exit_code, timed_out),
        "exit_code": exit_code,
        "timeout": timed_out,
        "duration_secs": round(duration, 1),
        "log_tail": log_tail(tmpdir / "test_framework.log") if exit_code != 0 else None,
        "stdout_tail": log_tail(stdout_path),
        "stderr_tail": log_tail(stderr_path),
    }


def _acquire_lock(lock_file: TextIO, timeout_secs: float) -> bool:
    deadline = time.monotonic() + timeout_secs
    while True:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.05, remaining))


def prime_cache(args: argparse.Namespace, env: dict[str, str]) -> PrimeOutcome:
    """Acquire the shared cache lock with a bounded wait, then prime under it.

    The bounded lock wait uses args.timeout as its deadline; the lock covers
    priming/publication only, not case execution, and is released before
    any test runs.
    """
    lock_path = pathlib.Path(args.cache_dir).parent / "cache-create.lock"
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+") as lock_file:
            if _acquire_lock(lock_file, args.timeout):
                outcome = _prime_cache(args, env)
            else:
                outcome = PrimeOutcome(PrimeStatus.TIMEOUT, None, f"timed out waiting for the shared cache lock after {args.timeout}s")
    except OSError as exc:
        outcome = PrimeOutcome(PrimeStatus.FAILED, None, f"setup failed: {exc}")
    if outcome.status is not PrimeStatus.SUCCESS:
        sys.stderr.write(f"runner: {outcome.message}\n")
        if outcome.stderr_tail:
            sys.stderr.write(outcome.stderr_tail + "\n")
    return outcome


def _prime_cache(args: argparse.Namespace, env: dict[str, str]) -> PrimeOutcome:
    """Publish a privately built node0 only on success, with the cache lock held."""
    cache_dir = pathlib.Path(args.cache_dir)
    shared_node0 = cache_dir / "node0"
    preexisting = shared_node0.exists()
    cache_dir.mkdir(parents=True, exist_ok=True)
    test_dir = pathlib.Path(args.dest).resolve() / "test" / "functional"
    results_dir = pathlib.Path(args.results_dir).resolve()
    scratch = results_dir / "cache-create"
    if scratch.exists():
        shutil.rmtree(scratch)  # framework requires a nonexistent --tmpdir
    print("priming shared chain cache (create_cache.py, serial)", flush=True)
    logs = results_dir / "cache-create-logs"
    logs.mkdir(parents=True, exist_ok=True)
    stdout_path = logs / "create_cache.stdout.log"
    stderr_path = logs / "create_cache.stderr.log"
    started = time.monotonic()
    staging = contextlib.nullcontext(None) if preexisting else tempfile.TemporaryDirectory(dir=cache_dir, prefix=".cache-build-")
    with staging as staging_root:
        build_cache = cache_dir if staging_root is None else pathlib.Path(staging_root) / "cache"
        build_cache.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable, str(test_dir / "create_cache.py"),
            f"--configfile={pathlib.Path(args.config).resolve()}",
            f"--tmpdir={scratch}",
            f"--cachedir={build_cache}",
        ]
        exit_code, timed_out = _run_timed_process(command, test_dir, env, args.timeout, stdout_path, stderr_path)
        stdout_tail = log_tail(stdout_path)
        stderr_tail = log_tail(stderr_path)
        if timed_out:
            return PrimeOutcome(PrimeStatus.TIMEOUT, exit_code, f"create_cache.py timed out after {args.timeout}s; aborting before any test run", stdout_tail=stdout_tail, stderr_tail=stderr_tail)
        if exit_code != 0:
            return PrimeOutcome(PrimeStatus.FAILED, exit_code, f"create_cache.py failed (exit {exit_code})", stdout_tail=stdout_tail, stderr_tail=stderr_tail)
        if not (build_cache / "node0").is_dir():
            return PrimeOutcome(PrimeStatus.FAILED, None, "create_cache.py succeeded but did not produce node0; refusing to publish an incomplete shared cache", stdout_tail=stdout_tail, stderr_tail=stderr_tail)
        if staging_root is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            os.rename(build_cache / "node0", shared_node0)
        print(f"cache ready in {time.monotonic() - started:.1f}s", flush=True)
        return PrimeOutcome(PrimeStatus.SUCCESS, 0, "")


def failure_record(name: str, duration_secs: float, outcome: PrimeOutcome) -> CaseResult:
    return {"name": name, "status": "FAIL", "exit_code": outcome.exit_code, "timeout": outcome.status is PrimeStatus.TIMEOUT, "duration_secs": round(duration_secs, 1), "log_tail": None, "stdout_tail": outcome.stdout_tail, "stderr_tail": outcome.stderr_tail if outcome.stderr_tail is not None else outcome.message}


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
        publish_report(args, env, [failure_record("setup", time.monotonic() - started, PrimeOutcome(PrimeStatus.FAILED, None, str(exc)))], started, error=f"setup failed: {exc}")
        print(f"runner: setup failed: {exc}", file=sys.stderr)
        return 2

    cache_started = time.monotonic()
    outcome = prime_cache(args, env)
    effective_cache_dir = args.cache_dir
    if outcome.status is not PrimeStatus.SUCCESS:
        if (
            outcome.status is PrimeStatus.FAILED
            and len(args.tests) == 1
            and not (pathlib.Path(args.cache_dir) / "node0").exists()
        ):
            effective_cache_dir = results_dir / "private-cache"
            effective_cache_dir.mkdir(parents=True, exist_ok=True)
            print(
                f"cache priming failed; using private cache for single test: {effective_cache_dir}",
                flush=True,
            )
        else:
            record = failure_record("create_cache", time.monotonic() - cache_started, outcome)
            publish_report(args, env, [record], started, error=outcome.message)
            return 2 if outcome.status is PrimeStatus.TIMEOUT else (outcome.exit_code if outcome.exit_code else 1)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(run_one, test, args, env, effective_cache_dir): test for test in args.tests}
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
