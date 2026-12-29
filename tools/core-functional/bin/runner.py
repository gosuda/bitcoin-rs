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
existing cache data survives. Only a nonzero exit from a cold cache
builder can allow one explicitly clean-chain test to run against an
empty attempt-local cache. Timeouts, setup errors, and unknown or
cached-chain cases keep the create_cache failure and run no tests.

Each test runs as its own process-group leader and a timeout kills the whole
group: a timed-out framework process leaves its node processes running
(SIGTERM to the python parent never runs its cleanup), and those orphans hold
RPC/p2p ports for the rest of the parallel run. Interrupting cache creation
stops the builder's process group and reaps the builder before staging
cleanup. This does not cancel tests running in worker threads.

Each invocation gets a new child under the results parent. Only invocations
with identical node executable bytes share a chain cache.
"""

import argparse
import ast
import concurrent.futures
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from enum import Enum
from typing import NamedTuple, TextIO, TypedDict

LOG_TAIL_LINES = 30
POST_KILL_WAIT_SECS = 30
EXPECTED_CORE_TAG = "v31.1"
EXPECTED_CORE_COMMIT = "9be056a8a72b624dae9623b2f7bded92c2a21c91"
CLIENT_PATCHES = (
    ("wallet_generate", "BITCOIN_RS_NO_WALLET_GENERATE_SHIM"),
    ("rpc_plumbing", "BITCOIN_RS_NO_RPC_PLUMBING_SHIM"),
    ("stop_wait", "BITCOIN_RS_NO_STOP_WAIT_SHIM"),
)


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
    cold_build_failed: bool = False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="run.sh", add_help=False)
    parser.add_argument("--tests", nargs="+", required=True)
    parser.add_argument("--dest", required=True, help="extraction dir (core-v31.1)")
    parser.add_argument("--config", default=None, help="accepted for runner CLI compatibility")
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


def _node_sha256(binary: pathlib.Path) -> str:
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise OSError(f"BITCOIN_RS_BIN must name an executable file: {binary}")
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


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
    lock_path = pathlib.Path(args.base_results_dir) / "cache-create.lock"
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


def _existing_cache(node0: pathlib.Path) -> bool:
    try:
        entry = node0.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(entry.st_mode):
        entry = node0.stat()
    if not stat.S_ISDIR(entry.st_mode):
        raise NotADirectoryError(f"not a cache directory: {node0}")
    return True


def _prime_cache(args: argparse.Namespace, env: dict[str, str]) -> PrimeOutcome:
    """Publish a privately built node0 only on success, with the cache lock held."""
    cache_dir = pathlib.Path(args.cache_dir)
    shared_node0 = cache_dir / "node0"
    cache_dir.mkdir(parents=True, exist_ok=True)
    preexisting = _existing_cache(shared_node0)
    test_dir = pathlib.Path(args.dest).resolve() / "test" / "functional"
    builder = test_dir / "create_cache.py"
    if not stat.S_ISREG(builder.stat().st_mode) or not os.access(builder, os.R_OK):
        raise OSError(f"not a readable cache builder: {builder}")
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
            sys.executable, str(builder),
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
            return PrimeOutcome(
                PrimeStatus.FAILED, exit_code, f"create_cache.py failed (exit {exit_code})",
                stdout_tail=stdout_tail, stderr_tail=stderr_tail,
                cold_build_failed=not preexisting,
            )
        if not (build_cache / "node0").is_dir():
            return PrimeOutcome(PrimeStatus.FAILED, None, "create_cache.py succeeded but did not produce node0; refusing to publish an incomplete shared cache", stdout_tail=stdout_tail, stderr_tail=stderr_tail)
        if staging_root is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            os.rename(build_cache / "node0", shared_node0)
        print(f"cache ready in {time.monotonic() - started:.1f}s", flush=True)
        return PrimeOutcome(PrimeStatus.SUCCESS, 0, "")


def _is_parameter_literal(value: ast.expr, *, dict_key: bool = False) -> bool:
    match value:
        case ast.Constant():
            return True
        case ast.Tuple(elts=items):
            return all(_is_parameter_literal(item, dict_key=dict_key) for item in items)
        case ast.List(elts=items) if not dict_key:
            return all(_is_parameter_literal(item) for item in items)
        case ast.Dict(keys=keys, values=values) if not dict_key:
            return all(
                key is not None and _is_parameter_literal(key, dict_key=True)
                for key in keys
            ) and all(_is_parameter_literal(item) for item in values)
        case _:
            return False


def _clean_chain_parameter(test: ast.ClassDef) -> ast.Attribute | None:
    methods = [
        node for node in test.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "set_test_params"
    ]
    match methods:
        case [ast.FunctionDef(decorator_list=[], args=ast.arguments(args=[ast.arg(arg="self")])) as params]:
            statements = params.body
        case _:
            return None

    declaration = None
    for statement in statements:
        match statement:
            case ast.Assign(
                targets=[ast.Attribute(value=ast.Name(id="self"), attr="setup_clean_chain") as target],
                value=ast.Constant(value=True),
            ):
                declaration = target
            case ast.Assign(
                targets=[ast.Attribute(value=ast.Name(id="self"), attr=attr)],
                value=value,
            ) if not attr.startswith("__") and attr != "setup_clean_chain" and _is_parameter_literal(value):
                continue
            case _:
                return None
    return declaration


def _declares_clean_chain(script: pathlib.Path) -> bool:
    try:
        module = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
    except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError):
        return False

    classes = [node for node in ast.walk(module) if isinstance(node, ast.ClassDef) and node.bases]
    match classes:
        case [ast.ClassDef(bases=[ast.Name(id="BitcoinTestFramework")], keywords=[], decorator_list=[]) as test] if test in module.body:
            declaration = _clean_chain_parameter(test)
        case _:
            return False
    if declaration is None:
        return False
    for node in ast.walk(module):
        match node:
            case ast.Attribute(attr="setup_clean_chain", ctx=ast.Store() | ast.Del()) if node is not declaration:
                return False
            case ast.Constant(value="setup_clean_chain") | ast.Name(id="set_test_params", ctx=ast.Store()):
                return False
            case ast.FunctionDef(name="setup_chain") | ast.Attribute(attr="set_test_params", ctx=ast.Store()):
                return False
            case ast.Call(func=ast.Attribute(attr="main", value=ast.Call(func=ast.Name(id=name)))) if name != test.name:
                return False
    return True


def failure_record(name: str, duration_secs: float, outcome: PrimeOutcome) -> CaseResult:
    return {"name": name, "status": "FAIL", "exit_code": outcome.exit_code, "timeout": outcome.status is PrimeStatus.TIMEOUT, "duration_secs": round(duration_secs, 1), "log_tail": None, "stdout_tail": outcome.stdout_tail, "stderr_tail": outcome.stderr_tail if outcome.stderr_tail is not None else outcome.message}


def publish_report(
    args: argparse.Namespace,
    env: dict[str, str],
    records: list[CaseResult],
    started: float,
    error: str | None = None,
    *,
    qualification: dict[str, object] | None = None,
    errors: list[str] | None = None,
    bin_sha256: str | None = None,
    patches: dict[str, list[str]] | None = None,
    provenance: dict[str, str] | None = None,
) -> int:
    attempt_dir = pathlib.Path(args.results_dir).resolve()
    base_dir = pathlib.Path(args.base_results_dir).resolve()
    config_path = pathlib.Path(args.config)
    counts = {status: sum(1 for r in records if r["status"] == status)
              for status in ("PASS", "SKIP", "FAIL")}
    if provenance is None:
        provenance = {}
    if errors is None:
        errors = []
    if patches is None:
        patches = {"active": [], "disabled": []}
    if qualification is None:
        qualification = {}
    wall_secs = round(time.monotonic() - started, 1)
    if counts["FAIL"] or error is not None or errors:
        status = "FAIL"
    elif counts["PASS"]:
        status = "PASS"
    else:
        status = "INCOMPLETE"
    report: dict[str, object] = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "attempt_id": attempt_dir.name,
        "status": status,
        "error": error,
        "errors": errors,
        "core_tag": provenance.get("core_tag"),
        "core_commit": provenance.get("core_commit"),
        "core_source_repo": provenance.get("source_repo"),
        "dest": str(args.dest),
        "bitcoin_rs_bin": env.get("BITCOIN_RS_BIN"),
        "bitcoin_rs_bin_sha256": bin_sha256,
        "client_patches": patches["active"],
        "disabled_client_patches": patches["disabled"],
        "config": str(config_path),
        "results_dir": str(attempt_dir),
        "base_results_dir": str(base_dir),
        "shared_cache_dir": str(args.cache_dir) if args.cache_dir is not None else None,
        "jobs": args.jobs,
        "timeout_secs": args.timeout,
        "wall_secs": wall_secs,
        "qualified": qualification.get("qualified", False),
        "qualification": qualification,
        "totals": {"pass": counts["PASS"], "skip": counts["SKIP"],
                   "fail": counts["FAIL"], "total": len(records)},
        "tests": records,
    }
    attempt_dir.mkdir(parents=True, exist_ok=True)
    (attempt_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    def _format(value: object) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        if isinstance(value, (list, tuple, set, frozenset)):
            return ", ".join(str(item) for item in value)
        return str(value)

    totals_line = (f"- totals: **{counts['PASS']} pass** / {counts['SKIP']} skip / {counts['FAIL']} fail "
                   f"of {len(records)} in {wall_secs}s")
    if error:
        totals_line += f"; error: {error}"
    lines = [
        "# Core functional lane results",
        "",
        f"- status: {status}",
        f"- generated: {report['generated_utc']}",
        f"- attempt: {report['attempt_id']}",
        f"- Core: {report['core_tag']} ({report['core_commit']}) from {report['core_source_repo']}",
        f"- node binary: `{report['bitcoin_rs_bin']}` via bin/bitcoind-wrapper",
        f"- node binary sha256: `{report['bitcoin_rs_bin_sha256']}`",
        f"- client patches: {_format(report['client_patches'])}",
        f"- disabled client patches: {_format(report['disabled_client_patches'])}",
        totals_line,
        f"- qualified: {_format(qualification.get('qualified'))}",
        f"- coverage: {_format(qualification.get('coverage'))}",
        f"- skipped: {_format(qualification.get('skipped'))}",
        f"- missing: {_format(qualification.get('missing'))}",
        f"- failed: {_format(qualification.get('failed'))}",
        f"- errors: {_format(errors)}",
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

def _case_cache(args: argparse.Namespace, outcome: PrimeOutcome) -> pathlib.Path | None:
    if outcome.status is PrimeStatus.SUCCESS:
        return args.cache_dir
    if not outcome.cold_build_failed or len(args.tests) != 1:
        return None
    script = pathlib.Path(args.dest) / "test" / "functional" / f"{args.tests[0]}.py"
    if not _declares_clean_chain(script):
        return None
    private_cache = pathlib.Path(args.results_dir) / "private-cache"
    private_cache.mkdir()
    print(f"cache priming failed; using private cache for clean-chain test: {private_cache}", flush=True)
    return private_cache


def run_cases(args: argparse.Namespace, env: dict[str, str], cache_dir: pathlib.Path) -> list[CaseResult]:
    records: list[CaseResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(run_one, test, args, env, cache_dir): test for test in args.tests}
        for future in concurrent.futures.as_completed(futures):
            record = future.result()
            records.append(record)
            marker = {"PASS": "+", "SKIP": "-", "FAIL": "x"}[record["status"]]
            note = " (timeout)" if record["timeout"] else ""
            print(f"[{marker}] {record['name']:<55} {record['status']}{note} "
                  f"({record['duration_secs']}s)", flush=True)
    records.sort(key=lambda record: record["name"])
    return records


def _finish_report(
    args: argparse.Namespace,
    env: dict[str, str],
    records: list[CaseResult],
    started: float,
    required: list[str],
    errors: list[str],
    identity_reasons: list[str],
    bin_sha256: str | None,
    patches: dict[str, list[str]],
    provenance: dict[str, str],
    error: str | None = None,
) -> None:
    all_reasons = [*errors, *identity_reasons]
    qualification = assess_qualification(
        required, records, identity_ok=not all_reasons, identity_reasons=all_reasons,
    )
    publish_report(
        args, env, records, started, error,
        qualification=qualification,
        errors=errors,
        bin_sha256=bin_sha256,
        patches=patches,
        provenance=provenance,
    )


def main() -> int:
    args = parse_args()
    started = time.monotonic()
    base_dir = pathlib.Path(args.results_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    attempt_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"attempt-{stamp}-{os.getpid()}-", dir=base_dir))
    args.base_results_dir = str(base_dir)
    args.results_dir = str(attempt_dir)
    args.cache_dir = None
    results_dir = attempt_dir
    config_path = results_dir / "config.ini"
    args.config = str(config_path)

    dest = pathlib.Path(args.dest).resolve()
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(pathlib.Path(__file__).resolve().parent.parent / "shim")]
        + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    patches = client_patch_status(env)
    errors: list[str] = []
    identity_reasons: list[str] = []
    required: list[str] = []
    provenance: dict[str, str] = {}
    bin_sha256: str | None = None

    print(f"results dir : {results_dir}")
    print(f"attempt id  : {attempt_dir.name}")
    print(f"core tests  : {args.dest}")
    print(f"node binary : {env.get('BITCOIN_RS_BIN', '<unset>')}")
    print(f"wrapper     : {env.get('BITCOIND', '<unset>')}")
    print(f"tests={len(args.tests)} jobs={args.jobs} timeout={args.timeout}s", flush=True)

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
    try:
        provenance = load_provenance(dest)
        validate_provenance(provenance, args.expected_core_tag, args.expected_core_commit)
    except QualificationError as exc:
        errors.append(str(exc))

    if not errors:
        try:
            if args.wrapper:
                prepare_wrapper(dest, env)
            binary = env.get("BITCOIN_RS_BIN")
            if binary and pathlib.Path(binary).is_file() and os.access(binary, os.X_OK):
                node_path = pathlib.Path(binary).absolute()
                env["BITCOIN_RS_BIN"] = str(node_path)
                bin_sha256 = _node_sha256(node_path)
                args.cache_dir = base_dir / "cache" / bin_sha256
                print(f"shared cache: {args.cache_dir}", flush=True)
            else:
                identity_reasons.append(f"binary digest unavailable: BITCOIN_RS_BIN={binary or '<unset>'}")
                args.cache_dir = attempt_dir / "unidentified-cache"
                print(f"attempt cache: {args.cache_dir}", flush=True)
            render_config(args.template, dest, config_path)
        except (QualificationError, OSError, UnicodeError) as exc:
            errors.append(str(exc))

    if errors:
        print(f"runner: unqualified run: {'; '.join(errors)}", file=sys.stderr)
        _finish_report(
            args, env, [], started, required, errors, identity_reasons,
            bin_sha256, patches, provenance, error="; ".join(errors),
        )
        return 2

    cache_started = time.monotonic()
    outcome = prime_cache(args, env)
    try:
        effective_cache_dir = _case_cache(args, outcome)
    except OSError as exc:
        outcome = outcome._replace(message=f"{outcome.message}; private cache setup failed: {exc}")
        effective_cache_dir = None
    if effective_cache_dir is None:
        record = failure_record("create_cache", time.monotonic() - cache_started, outcome)
        errors.append(outcome.message)
        print(f"runner: unqualified run: {'; '.join(errors)}", file=sys.stderr)
        _finish_report(
            args, env, [record], started, required, errors, identity_reasons,
            bin_sha256, patches, provenance, error=outcome.message,
        )
        return 2 if outcome.status is PrimeStatus.TIMEOUT else (outcome.exit_code or 1)

    records = run_cases(args, env, effective_cache_dir)
    if errors:
        print(f"runner: unqualified run: {'; '.join(errors)}", file=sys.stderr)
    _finish_report(
        args, env, records, started, required, errors, identity_reasons,
        bin_sha256, patches, provenance,
    )
    return 1 if any(record["status"] == "FAIL" for record in records) else 0

if __name__ == "__main__":
    sys.exit(main())
