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
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import TypedDict

LOG_TAIL_LINES = 30
POST_KILL_WAIT_SECS = 30
EXPECTED_CORE_TAG = "v31.1"
EXPECTED_CORE_COMMIT = "9be056a8a72b624dae9623b2f7bded92c2a21c91"
CLIENT_PATCHES = (
    ("wallet_generate", "BITCOIN_RS_NO_WALLET_GENERATE_SHIM"),
    ("rpc_plumbing", "BITCOIN_RS_NO_RPC_PLUMBING_SHIM"),
    ("stop_wait", "BITCOIN_RS_NO_STOP_WAIT_SHIM"),
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="run.sh", add_help=False)
    parser.add_argument("--tests", nargs="+", required=True)
    parser.add_argument("--dest", required=True, help="extraction dir (core-v31.1)")
    parser.add_argument("--config", required=True, help="rendered config.ini path")
    parser.add_argument("--results-dir", required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--template", required=True, help="config.ini template to render")
    parser.add_argument("--expected-core-tag", default=EXPECTED_CORE_TAG)
    parser.add_argument("--expected-core-commit", default=EXPECTED_CORE_COMMIT)
    parser.add_argument("--required-file", default=None)
    parser.add_argument("--wrapper", action="store_true")
    return parser.parse_args()


class QualificationError(ValueError):
    """Raised when qualification inputs are missing or do not match expectations."""


def normalize_test_name(name: str) -> str:
    stem = name.removesuffix(".py")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", stem):
        raise QualificationError(f"invalid test name: {name!r}")
    return stem


def duplicate_test_names(names: list[str]) -> list[str]:
    seen: set[str] = set()
    duplicates: dict[str, None] = {}
    for name in names:
        if name in seen:
            duplicates[name] = None
        seen.add(name)
    return list(duplicates)


def load_required_tests(path: pathlib.Path | str | None, selection: list[str]) -> list[str]:
    if path is None:
        return list(selection)
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise QualificationError(f"cannot read required tests file {path}: {exc}") from exc
    required = [
        normalize_test_name(line) for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not required:
        raise QualificationError(f"no required tests in {path}")
    duplicates = duplicate_test_names(required)
    if duplicates:
        raise QualificationError(f"duplicate required tests: {', '.join(duplicates)}")
    return required


def validate_selection(functional: pathlib.Path, tests: list[str]) -> None:
    duplicates = duplicate_test_names(tests)
    if duplicates:
        raise QualificationError(f"duplicate test names after normalization: {', '.join(duplicates)}")
    scripts: dict[tuple[int, int], str] = {}
    for name in tests:
        script = functional / f"{name}.py"
        if script.is_symlink() or not script.is_file():
            raise QualificationError(f"expected a regular test file in {functional}: {name}")
        info = script.stat()
        key = (info.st_dev, info.st_ino)
        if key in scripts:
            raise QualificationError(f"duplicate test file: {scripts[key]}, {name}")
        scripts[key] = name


def prepare_wrapper(dest: pathlib.Path, env: dict[str, str]) -> None:
    binary = env.get("BITCOIN_RS_BIN")
    if not binary:
        raise QualificationError("BITCOIN_RS_BIN is not set; export the path to the bitcoin-rs binary")
    if not pathlib.Path(binary).is_file() or not os.access(binary, os.X_OK):
        raise QualificationError(f"BITCOIN_RS_BIN={binary} is not executable")
    if not (dest / "test" / "functional" / "test_framework").is_dir():
        raise QualificationError(f"{dest} has no extracted Core tests; run fetch-core-tests.sh --dest {dest}")
    link = dest / "bin" / "bitcoind"
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.exists() and not link.is_symlink():
        raise QualificationError(f"refusing to replace non-symlink {link}")
    with tempfile.TemporaryDirectory(dir=link.parent) as scratch:
        staged = pathlib.Path(scratch) / "bitcoind"
        staged.symlink_to(pathlib.Path(__file__).resolve().with_name("bitcoind-wrapper"))
        staged.replace(link)
    env["BITCOIND"] = str(link)


def load_provenance(dest: pathlib.Path | str) -> dict[str, str]:
    stamp_path = pathlib.Path(dest) / "PROVENANCE"
    try:
        text = stamp_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise QualificationError(
            f"cannot read provenance stamp {stamp_path}: non-text stamp (not valid utf-8): {exc}"
        ) from exc
    except OSError as exc:
        raise QualificationError(f"cannot read provenance stamp {stamp_path}: {exc}") from exc
    provenance: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            key = key.strip()
            if key in ("core_tag", "core_commit") and key in provenance:
                raise QualificationError(f"duplicate {key} in provenance stamp {stamp_path}")
            provenance[key] = value.strip()
    return provenance


def validate_provenance(provenance: dict[str, str], expected_tag: str, expected_commit: str) -> None:
    errors: list[str] = []
    for field, expected in (("core_tag", expected_tag), ("core_commit", expected_commit)):
        actual = provenance.get(field, "")
        if not actual:
            errors.append(f"provenance missing or empty {field}")
        elif actual != expected:
            errors.append(f"provenance {field} mismatch: {actual!r} != expected {expected!r}")
    if errors:
        raise QualificationError("; ".join(errors))


def sha256_file(path: pathlib.Path | str) -> str:
    digest = hashlib.sha256()
    with pathlib.Path(path).open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def client_patch_status(env: dict[str, str]) -> dict[str, list[str]]:
    active: list[str] = []
    disabled: list[str] = []
    for patch_name, disable_var in CLIENT_PATCHES:
        if env.get(disable_var):
            disabled.append(patch_name)
        else:
            active.append(patch_name)
    return {"active": active, "disabled": disabled}


def assess_qualification(required, records, identity_ok=True, identity_reasons=()):
    required_names = list(required)
    record_list = list(records)

    by_name = {record["name"]: record for record in record_list}

    passed = []
    skipped = []
    failed = []
    missing = []
    for name in required_names:
        record = by_name.get(name)
        if record is None:
            missing.append(name)
        elif record.get("status") == "PASS" and record.get("exit_code") == 0:
            passed.append(name)
        elif record.get("status") == "SKIP":
            skipped.append(name)
        else:
            failed.append(name)

    required_set = set(required_names)
    for name, record in by_name.items():
        if name not in required_set and record.get("status") == "FAIL":
            failed.append(name)

    complete = (
        bool(required_names)
        and not missing
        and not skipped
        and not failed
        and len(passed) == len(required_names)
    )

    reasons = list(identity_reasons) if identity_reasons else []
    if missing:
        reasons.append(f"missing required tests: {', '.join(str(name) for name in missing)}")
    if skipped:
        reasons.append(f"skipped required tests: {', '.join(str(name) for name in skipped)}")
    if failed:
        reasons.append(f"failed tests: {', '.join(str(name) for name in failed)}")

    return {
        "qualified": bool(complete and identity_ok),
        "coverage": "complete" if complete else "incomplete",
        "required": required_names,
        "passed": passed,
        "skipped": skipped,
        "failed": failed,
        "missing": missing,
        "reasons": reasons,
    }


def write_report(results_dir, report_fields, tests, totals):
    """Write report.json and report.md into results_dir; return report_fields."""
    results_path = pathlib.Path(results_dir)
    results_path.mkdir(parents=True, exist_ok=True)

    if tests is None:
        test_list = []
    elif isinstance(tests, dict):
        test_list = [
            {"name": name, **record} if isinstance(record, dict) else record
            for name, record in tests.items()
        ]
    else:
        test_list = list(tests)

    totals_dict = totals if isinstance(totals, dict) else {}
    if not totals_dict and isinstance(report_fields.get("totals"), dict):
        totals_dict = report_fields["totals"]

    def _count(upper_key, lower_key):
        if upper_key in totals_dict:
            return totals_dict[upper_key]
        if lower_key in totals_dict:
            return totals_dict[lower_key]
        return sum(
            1 for record in test_list
            if isinstance(record, dict) and record.get("status") == upper_key
        )

    pass_count = _count("PASS", "pass")
    skip_count = _count("SKIP", "skip")
    fail_count = _count("FAIL", "fail")
    total_count = totals_dict.get("total", len(test_list))

    qualification = report_fields.get("qualification") or {}
    if not isinstance(qualification, dict):
        qualification = {}

    def _format(value):
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        if isinstance(value, (list, tuple, set, frozenset)):
            return ", ".join(str(item) for item in value)
        return str(value)

    report_fields["totals"] = {
        "pass": pass_count,
        "skip": skip_count,
        "fail": fail_count,
        "total": total_count,
    }
    report_fields["tests"] = test_list
    (results_path / "report.json").write_text(
        json.dumps(report_fields, indent=2, default=str) + "\n", encoding="utf-8")

    lines = [
        "# Core functional lane results",
        "",
        f"- generated: {report_fields.get('generated_utc')}",
        f"- Core: {report_fields.get('core_tag')} ({report_fields.get('core_commit')}) from {report_fields.get('core_source_repo')}",
        f"- node binary: `{report_fields.get('bitcoin_rs_bin')}` via bin/bitcoind-wrapper",
        f"- node binary sha256: `{report_fields.get('bitcoin_rs_bin_sha256')}`",
        f"- client patches: {_format(report_fields.get('client_patches'))}",
        f"- disabled client patches: {_format(report_fields.get('disabled_client_patches'))}",
        f"- totals: **{pass_count} pass** / {skip_count} skip / {fail_count} fail of {len(test_list)} in {report_fields.get('wall_secs')}s",
        f"- qualified: {_format(qualification.get('qualified'))}",
        f"- coverage: {_format(qualification.get('coverage'))}",
        f"- skipped: {_format(qualification.get('skipped'))}",
        f"- missing: {_format(qualification.get('missing'))}",
        f"- failed: {_format(qualification.get('failed'))}",
        f"- errors: {_format(report_fields.get('errors'))}",
        "",
        "| test | status | duration (s) |",
        "|------|--------|--------------|",
    ]
    for record in test_list:
        if isinstance(record, dict):
            suffix = " (timeout)" if record.get("timeout") else ""
            lines.append(
                f"| {record.get('name')} | {record.get('status')}{suffix} | {record.get('duration_secs')} |")
        else:
            lines.append(f"| {record} |  |  |")
    (results_path / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report_fields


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


class CaseResult(TypedDict):
    name: str
    status: str
    exit_code: int | None
    timeout: bool
    duration_secs: float
    log_tail: str | None
    stdout_tail: str | None
    stderr_tail: str | None


def run_one(test: str, args: argparse.Namespace, env: dict[str, str]) -> CaseResult:
    """Run a single test file; return its result record."""
    test_dir = pathlib.Path(args.dest).resolve() / "test" / "functional"
    script = test_dir / f"{test}.py"
    results_dir = pathlib.Path(args.results_dir).resolve()
    tmpdir = results_dir / "tmp" / test
    command = [
        sys.executable, str(script),
        f"--configfile={pathlib.Path(args.config).resolve()}",
        f"--tmpdir={tmpdir}",
        f"--cachedir={results_dir / 'cache'}",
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
    command = [
        sys.executable, str(test_dir / "create_cache.py"),
        f"--configfile={pathlib.Path(args.config).resolve()}",
        f"--tmpdir={scratch}",
        f"--cachedir={results_dir / 'cache'}",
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


def generated_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def main() -> int:
    args = parse_args()
    results_dir = pathlib.Path(args.results_dir).resolve()
    results_dir.mkdir(parents=True, exist_ok=True)
    directory = os.open(results_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"runner: results directory in use: {results_dir}", file=sys.stderr)
            return 2

        reports = ("report.json", "report.md")
        outputs = ("config.ini", "tmp", "cache-create", "cache-create-logs")
        artifacts = [
            results_dir / name for name in (*reports, *outputs)
            if (results_dir / name).is_symlink() or (results_dir / name).exists()
        ]
        if artifacts:
            if artifacts[0].name not in reports:
                print(f"runner: unreported artifacts in {results_dir}; choose a fresh directory", file=sys.stderr)
                return 2
            previous = pathlib.Path(tempfile.mkdtemp(prefix="previous-", dir=results_dir))
            for artifact in artifacts:
                artifact.rename(previous / artifact.name)
        return run_campaign(args, results_dir)
    finally:
        os.close(directory)


def run_cases(args: argparse.Namespace, env: dict[str, str]) -> list[CaseResult]:
    records: list[CaseResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run_one, test, args, env) for test in args.tests]
        for future in concurrent.futures.as_completed(futures):
            record = future.result()
            records.append(record)
            marker = {"PASS": "+", "SKIP": "-", "FAIL": "x"}[record["status"]]
            note = " (timeout)" if record["timeout"] else ""
            print(f"[{marker}] {record['name']:<55} {record['status']}{note} "
                  f"({record['duration_secs']}s)", flush=True)
    records.sort(key=lambda record: record["name"])
    return records


def binary_identity(binary: str | None) -> tuple[str | None, list[str]]:
    if not binary or not pathlib.Path(binary).is_file():
        return None, [f"binary digest unavailable: BITCOIN_RS_BIN={binary or '<unset>'}"]
    try:
        return sha256_file(binary), []
    except OSError as exc:
        return None, [f"bitcoin-rs binary digest unavailable: {exc}"]


def execute_selection(
    args: argparse.Namespace, env: dict[str, str], results_dir: pathlib.Path
) -> tuple[int, list[CaseResult], list[str]]:
    print(f"results dir : {results_dir}")
    print(f"core tests  : {args.dest}")
    print(f"node binary : {env.get('BITCOIN_RS_BIN', '<unset>')}")
    print(f"wrapper     : {env.get('BITCOIND', '<unset>')}")
    print(f"tests={len(args.tests)} jobs={args.jobs} timeout={args.timeout}s", flush=True)
    if len(args.tests) > 1 and args.jobs > 1:
        try:
            code = prime_cache(args, env)
        except OSError as exc:
            return 2, [], [f"cannot launch create_cache.py: {exc}"]
        if code:
            return code, [], [f"create_cache.py failed (exit {code})"]
    records = run_cases(args, env)
    code = 1 if any(record["status"] == "FAIL" for record in records) else 0
    return code, records, []


def run_campaign(args: argparse.Namespace, results_dir: pathlib.Path) -> int:
    started = time.monotonic()
    config_path = results_dir / "config.ini"
    dest = pathlib.Path(args.dest).resolve()
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(pathlib.Path(__file__).resolve().parent.parent / "shim")]
        + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    patches = client_patch_status(env)
    errors: list[str] = []
    if args.jobs < 1 or args.timeout < 1:
        errors.append("jobs and timeout must be positive")
    try:
        args.tests = [normalize_test_name(test) for test in args.tests]
        validate_selection(dest / "test" / "functional", args.tests)
    except (QualificationError, OSError) as exc:
        errors.append(str(exc))
    try:
        required = load_required_tests(args.required_file, args.tests)
    except QualificationError as exc:
        errors.append(str(exc))
        required = []
    provenance: dict[str, str] = {}
    try:
        provenance = load_provenance(dest)
        validate_provenance(provenance, args.expected_core_tag, args.expected_core_commit)
    except QualificationError as exc:
        errors.append(str(exc))
    if not errors:
        try:
            if args.wrapper:
                prepare_wrapper(dest, env)
            render_config(args.template, dest, config_path)
        except (QualificationError, OSError, UnicodeDecodeError) as exc:
            errors.append(str(exc))

    bin_path = env.get("BITCOIN_RS_BIN")
    bin_sha256, identity_reasons = binary_identity(bin_path)
    if errors:
        code = 2
        records: list[CaseResult] = []
    else:
        code, records, errors = execute_selection(args, env, results_dir)
    if errors:
        print(f"runner: unqualified run: {'; '.join(errors)}", file=sys.stderr)

    qualification = assess_qualification(
        required, records, identity_ok=not errors and not identity_reasons,
        identity_reasons=[*errors, *identity_reasons],
    )
    report_fields = {
        "generated_utc": generated_utc(),
        "core_tag": provenance.get("core_tag"),
        "core_commit": provenance.get("core_commit"),
        "core_source_repo": provenance.get("source_repo"),
        "dest": str(args.dest),
        "bitcoin_rs_bin": bin_path,
        "bitcoin_rs_bin_sha256": bin_sha256,
        "client_patches": patches["active"],
        "disabled_client_patches": patches["disabled"],
        "config": str(config_path),
        "jobs": args.jobs,
        "timeout_secs": args.timeout,
        "wall_secs": round(time.monotonic() - started, 1),
        "qualified": qualification["qualified"],
        "qualification": qualification,
        "errors": errors,
    }
    write_report(results_dir, report_fields, records, {})
    print(f"\nreport: {results_dir / 'report.md'}")
    print(f"        {results_dir / 'report.json'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
