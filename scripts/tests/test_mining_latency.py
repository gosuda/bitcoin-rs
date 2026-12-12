"""Run the live failure checks explicitly; offline script discovery has no nodes.

Set MINING_LATENCY_CORE, MINING_LATENCY_CANDIDATE and
MINING_LATENCY_BUILD_RECEIPT to the pinned Core binary, the built candidate
and its trusted build receipt. Run python3 scripts/tests/test_mining_latency.py -v.

If /dev/shm is executable, set MINING_LATENCY_NOEXEC_SCRATCH to a writable
noexec mount for the split-workspace check.

The syscall checks use /usr/bin/strace and require permission to trace
the disposable harness. Raw wire payloads stay in an anonymous pipe.
"""

import base64
import ctypes
import errno
import hashlib
import http.client
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = ROOT / "e2e/mining_latency.py"
STRACE = Path("/usr/bin/strace")
PHASE_TIMEOUT = 45
EXIT_TIMEOUT = 15
RECEIPT_CANCEL_TIMEOUT = 3
POLL_INTERVAL = 0.01
PR_SET_CHILD_SUBREAPER = 36
IN_CREATE = 0x100


def set_child_subreaper(libc: ctypes.CDLL, enabled: int) -> None:
    if libc.prctl(PR_SET_CHILD_SUBREAPER, enabled, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"cannot configure owned-process reaping: {os.strerror(error)}")


def children(parent: int) -> set[int]:
    pids = set()
    for task in Path(f"/proc/{parent}/task").glob("*/children"):
        try:
            pids.update(map(int, task.read_text().split()))
        except FileNotFoundError:
            continue
    return pids


@contextmanager
def watch_creation(libc: ctypes.CDLL, directory: Path) -> Iterator[int]:
    descriptor = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if descriptor < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    try:
        if libc.inotify_add_watch(descriptor, os.fsencode(directory), IN_CREATE) < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), directory)
        yield descriptor
    finally:
        os.close(descriptor)


def process_options(pid: int) -> dict[bytes, bytes]:
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        return {}
    return dict(arg.split(b"=", 1) for arg in command if b"=" in arg)


def connect_core_target(pid: int) -> tuple[int, str] | None:
    options = process_options(pid)
    if options.get(b"-txindex") != b"1":
        return None
    credential = options[b"-rpcuser"] + b":" + options[b"-rpcpassword"]
    return int(options[b"-rpcport"]), "Basic " + base64.b64encode(credential).decode("ascii")


def core_has_measured_block(port: int, authorization: str) -> bool:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=0.25)
    headers = {"Authorization": authorization, "Content-Type": "application/json"}
    try:
        client.request(
            "POST", "/", json.dumps(
                {"jsonrpc": "1.0", "method": "getbestblockhash", "params": [], "id": "test"},
            ), headers,
        )
        response = client.getresponse()
        payload = response.read()
        if response.status != 200:
            return False
        tip = json.loads(payload)
        client.request(
            "POST", "/", json.dumps(
                {"jsonrpc": "1.0", "method": "getblock", "params": [tip["result"], 1], "id": "test"},
            ), headers,
        )
        response = client.getresponse()
        payload = response.read()
        if response.status != 200:
            return False
        block = json.loads(payload)
        return len(block["result"]["tx"]) > 1
    except (BrokenPipeError, ConnectionRefusedError, ConnectionResetError, TimeoutError, http.client.RemoteDisconnected):
        return False
    finally:
        client.close()


TRACE_CALL = re.compile(rb"(?:\[pid +)?(\d+)\]? +(.+)")
TRACE_SOCKET = re.compile(
    rb'(sendto|recvfrom)\((\d+)<TCP:\[127\.0\.0\.1:(\d+)->127\.0\.0\.1:(\d+)\]>\s*,\s*'
    rb'"((?:\\x[0-9a-fA-F]{2})*)"'
)
TRACE_SUCCESS = re.compile(rb"\)\s+= (\d+)\s*$")
CONTENT_LENGTH = re.compile(rb"(?im)^content-length: *(\d+)\r?$")
TRACE_MASK = re.compile(rb"^rt_sigprocmask\(SIG_(BLOCK|UNBLOCK|SETMASK), (~?)\[([^\]]*)\], (?:NULL|\[[^\]]*\]), 8\) = 0$")
TRACE_DELIVERY = re.compile(rb"^--- SIG(INT|TERM) ")
Connection = tuple[int, int, int]


@dataclass(frozen=True)
class RpcEvent:
    position: int
    thread: int
    connection: Connection
    kind: str

    @property
    def port(self) -> int:
        return self.connection[2]


def trace_lines(stream: BinaryIO, sink: list[bytes]) -> Iterator[bytes]:
    descriptor = stream.fileno()
    poller = select.poll()
    poller.register(descriptor, select.POLLIN)
    deadline = time.monotonic() + PHASE_TIMEOUT + EXIT_TIMEOUT
    tail = b""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not poller.poll(max(1, int(remaining * 1000))):
            raise TimeoutError("observer syscall trace did not finish")
        chunk = os.read(descriptor, 65536)
        if not chunk:
            return
        *lines, tail = (tail + chunk).split(b"\n")
        sink.extend(lines)
        yield from lines


def traced_payloads(stream: BinaryIO, sink: list[bytes]) -> Iterator[tuple[int, int, int, bytes, Connection, bytes]]:
    """Yield traced socket payloads.

    Sends are ordered by syscall entry, whereas receive data becomes
    visible only when the syscall returns.
    """
    unfinished: dict[bytes, tuple[int, bytes]] = {}
    for position, line in enumerate(trace_lines(stream, sink)):
        call_match = TRACE_CALL.match(line)
        if call_match is None:
            continue
        thread, call = call_match.groups()
        entered = position
        if call.endswith(b"<unfinished ...>"):
            unfinished[thread] = (entered, call.removesuffix(b"<unfinished ...>").rstrip())
            continue
        if call.startswith(b"<... "):
            previous = unfinished.pop(thread, None)
            if previous is None:
                continue
            entered, prefix = previous
            call = prefix + call.partition(b" resumed>")[2].lstrip()
        socket_call = TRACE_SOCKET.match(call)
        success = TRACE_SUCCESS.search(call)
        if socket_call is None or success is None:
            continue
        direction, fd, local, remote, encoded = socket_call.groups()
        length = int(success[1])
        if length == 0:
            continue
        payload = bytes.fromhex(encoded.replace(b"\\x", b"").decode("ascii"))
        if length > len(payload):
            raise RuntimeError("truncated syscall payload in observer trace")
        yield (int(thread), entered, position, direction, (int(fd), int(local), int(remote)), payload[:length])


TRACE_METHODS = {"getblocktemplate": "template", "waitfornewblock": "wait", "submitblock": "submit"}


def mask_members(mask: re.Match[bytes]) -> set[bytes]:
    names = {name.removeprefix(b"SIG") for name in mask[3].split()}
    return {b"INT", b"TERM"} - names if mask[2] else names & {b"INT", b"TERM"}


def mask_apply(mask: re.Match[bytes], blocked: set[bytes]) -> set[bytes]:
    members = mask_members(mask)
    if mask[1] == b"BLOCK":
        return blocked | members
    if mask[1] == b"UNBLOCK":
        return blocked - members
    return members


def rpc_trace(stream: BinaryIO, sink: list[bytes]) -> Iterator[RpcEvent]:
    buffers: dict[tuple[bytes, Connection], tuple[int, bytearray]] = {}
    requests: dict[Connection, str] = {}
    for thread, entered, returned, direction, connection, payload in traced_payloads(stream, sink):
        key = (direction, connection)
        fragment = buffers.pop(key, None)
        if fragment is None:
            started, pending = entered, bytearray(payload)
        else:
            started, pending = fragment
            pending.extend(payload)
        while pending:
            header_end = pending.find(b"\r\n\r\n")
            if header_end < 0:
                break
            head = pending[:header_end]
            if b"\r\ntransfer-encoding:" in head.lower():
                raise RuntimeError("unsupported HTTP transfer framing in observer trace")
            length = CONTENT_LENGTH.search(head)
            body_start = header_end + 4
            body_end = body_start + (int(length[1]) if length is not None else 0)
            if len(pending) < body_end:
                break
            body = pending[body_start:body_end]
            del pending[:body_end]
            kind: str | None = None
            if direction == b"sendto":
                method = json.loads(body)["method"] if head.startswith(b"POST / ") and body else ""
                requests[connection] = method
                kind = TRACE_METHODS.get(method)
                position = started
            else:
                method = requests.pop(connection, "")
                position = returned
                if method == "waitfornewblock":
                    kind = "wait-done"
                elif method == "getrpcinfo" and head.split(b" ", 2)[1] == b"200":
                    reply = json.loads(body)
                    if reply["error"] is None and sum(
                        1 for cmd in reply["result"]["active_commands"] if cmd["method"] == "waitfornewblock"
                    ) == 1:
                        kind = "admitted"
            started = entered
            if kind is not None:
                yield RpcEvent(position, thread, connection, kind)
        if pending:
            buffers[key] = (started, pending)


if __name__ == "__main__":
    class MiningLatencyTest(unittest.TestCase):
        @classmethod
        def setUpClass(cls) -> None:
            if (sys.platform != "linux" or os.uname().machine != "x86_64"
                    or not Path(f"/proc/self/task/{os.getpid()}/children").is_file() or not hasattr(os, "pidfd_open")):
                raise RuntimeError("live mining checks require Linux x86_64, procfs, and pidfds")
            keys = ("MINING_LATENCY_CORE", "MINING_LATENCY_CANDIDATE", "MINING_LATENCY_BUILD_RECEIPT")
            missing = [key for key in keys if not os.environ.get(key)]
            if missing:
                raise RuntimeError(f"live mining test prerequisites not set: {', '.join(missing)}")
            cls.core, cls.candidate, cls.receipt = (Path(os.environ[key]).resolve(strict=True) for key in keys)
            for binary in (cls.core, cls.candidate):
                if not binary.is_file() or not os.access(binary, os.X_OK):
                    raise RuntimeError(f"live mining test prerequisite is not executable: {binary}")
            release = tomllib.loads((ROOT / "crates/wire/core-compat.toml").read_text())["reference"]["release"]
            pin = next(artifact["bitcoind_sha256"] for artifact in (release, *release.get("platforms", []))
                       if artifact["target"] == "x86_64-linux-gnu")
            with cls.core.open("rb") as binary:
                if hashlib.file_digest(binary, "sha256").hexdigest() != pin:
                    raise RuntimeError(f"Core binary does not match the Linux x86_64 release pin: {cls.core}")
            with cls.candidate.open("rb") as binary:
                cls.digest = hashlib.file_digest(binary, "sha256").hexdigest()
            build = json.loads(cls.receipt.read_text(encoding="utf-8"))
            if build["executable_sha256"] != cls.digest or not all(
                isinstance(build[key], str) and build[key].strip()
                for key in ("source_identity", "build_command")
            ):
                raise RuntimeError(f"trusted build receipt does not identify the candidate: {cls.receipt}")
            cls.wrong_digest = ("1" if cls.digest.startswith("0") else "0") + cls.digest[1:]
            cls.corrupted_receipt = json.dumps({**build, "executable_sha256": cls.wrong_digest}).encode()
            cls.libc = ctypes.CDLL(None, use_errno=True)
            if children(os.getpid()):
                raise RuntimeError("live mining checks need exclusive ownership of the test process's children")
            set_child_subreaper(cls.libc, 1)
            cls.addClassCleanup(set_child_subreaper, cls.libc, 0)

        @contextmanager
        def benchmark(
            self, evidence: Path, receipt: Path, scratch: Path, *, candidate: Path | None = None,
            executable_directory: Path | None = None, trace_options: tuple[str, ...] = (),
        ) -> Iterator[tuple[subprocess.Popen[bytes], BinaryIO]]:
            with tempfile.TemporaryFile(mode="w+b") as log:
                command = [
                    sys.executable, str(BENCHMARK), "--bitcoind-command", str(self.core),
                    "--bitcoin-rs-command", str(self.candidate if candidate is None else candidate),
                    "--candidate-build-receipt", str(receipt), "--evidence", str(evidence),
                ]
                if executable_directory is not None:
                    command.extend(("--executable-directory", str(executable_directory)))
                if trace_options:
                    command = [str(STRACE), "-D", "-qq", *trace_options, "-o", "/dev/stdout", "--", *command]
                run = subprocess.Popen(
                    command,
                    env={**os.environ, "TMPDIR": str(scratch)},
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE if trace_options else log,
                    stderr=log,
                )
                try:
                    yield run, log
                finally:
                    if run.stdout is not None:
                        run.stdout.close()
                    if run.poll() is None:
                        run.terminate()
                        try:
                            run.wait(timeout=EXIT_TIMEOUT)
                        except subprocess.TimeoutExpired:
                            run.kill()
                            run.wait(timeout=EXIT_TIMEOUT)
                    for pid in children(os.getpid()):
                        pidfd = os.pidfd_open(pid)
                        try:
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            poller = select.poll()
                            poller.register(pidfd, select.POLLIN)
                            if not poller.poll(EXIT_TIMEOUT * 1000):
                                raise RuntimeError(f"owned process {pid} did not exit after test cleanup")
                            os.waitpid(pid, 0)
                        finally:
                            os.close(pidfd)

        def output(self, log: BinaryIO) -> str:
            descriptor = log.fileno()
            return os.pread(descriptor, os.fstat(descriptor).st_size, 0).decode(errors="replace")

        def failed_evidence(
            self, evidence: Path, run: subprocess.Popen[bytes], log: BinaryIO,
        ) -> dict[str, object]:
            self.assertGreater(run.wait(timeout=EXIT_TIMEOUT), 0, self.output(log))
            self.assertTrue(evidence.is_file(), self.output(log))
            result = json.loads(evidence.read_bytes())
            self.assertEqual(result["outcome"], "failed", result)
            self.assertNotIn("summary", result)
            return result

        def rejected_before_workspace(self, evidence: Path, receipt: Path, scratch: Path) -> dict[str, object]:
            with (
                watch_creation(self.libc, scratch) as activity,
                self.benchmark(evidence, receipt, scratch) as (run, log),
            ):
                pidfd = os.pidfd_open(run.pid)
                try:
                    poller = select.poll()
                    poller.register(activity, select.POLLIN)
                    poller.register(pidfd, select.POLLIN)
                    ready = {fd for fd, _ in poller.poll(EXIT_TIMEOUT * 1000)}
                finally:
                    os.close(pidfd)
                self.assertNotIn(activity, ready, "rejected receipt opened a measurement workspace")
                self.assertIn(pidfd, ready, self.output(log))
                with self.assertRaises(BlockingIOError, msg="rejected receipt opened a measurement workspace"):
                    os.read(activity, 4096)
                result = self.failed_evidence(evidence, run, log)
                self.assertEqual(result["samples"], [])
            return result

        def test_build_sha_mismatch_cannot_start_measurement(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                scratch = root / "scratch"
                scratch.mkdir()
                receipt = root / "receipt.json"
                receipt.write_bytes(self.corrupted_receipt)
                evidence = root / "evidence.json"
                result = self.rejected_before_workspace(evidence, receipt, scratch)
                self.assertEqual(result["candidate_sha256"], self.digest)
                error = result["error"]
                if not isinstance(error, str):
                    self.fail("failure evidence did not identify the receipt mismatch")
                self.assertIn(self.wrong_digest, error)
                self.assertIn(self.digest, error)

        def test_oversized_valid_receipt_cannot_start_measurement(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                scratch = root / "scratch"
                scratch.mkdir()
                receipt = root / "receipt.json"
                receipt.write_bytes(self.receipt.read_bytes() + b" " * (64 * 1024))
                result = self.rejected_before_workspace(root / "evidence.json", receipt, scratch)
                self.assertIn("exceeds", str(result["error"]))
                self.assertIn("bytes", str(result["error"]))

        def open_receipt_writer(self, path: Path, run: subprocess.Popen[bytes], log: BinaryIO) -> int:
            deadline = time.monotonic() + EXIT_TIMEOUT
            while True:
                try:
                    return os.open(path, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as error:
                    if error.errno != errno.ENXIO:
                        raise
                if run.poll() is not None or time.monotonic() >= deadline:
                    self.fail(f"CLI never opened its receipt input: {self.output(log)}")
                time.sleep(POLL_INTERVAL)

        def assert_receipt_cancelled(
            self, run: subprocess.Popen[bytes], log: BinaryIO, evidence: Path, signum: signal.Signals,
        ) -> None:
            try:
                run.wait(timeout=RECEIPT_CANCEL_TIMEOUT)
            except subprocess.TimeoutExpired:
                run.kill()
                self.fail(f"receipt intake blocked after {signum.name}: {self.output(log)}")
            result = self.failed_evidence(evidence, run, log)
            self.assertIn(f"interrupted by signal {int(signum)}", str(result["error"]))
            self.assertEqual(result["samples"], [])

        def test_sigterm_cancels_receipt_fifo_without_a_writer(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                receipt = root / "receipt.json"
                os.mkfifo(receipt, 0o600)
                evidence = root / "evidence.json"
                options = (
                    "-P", str(receipt), "-e", "trace=openat",
                    "-e", "inject=openat:signal=SIGTERM:when=1", "-e", "signal=SIGTERM",
                )
                with self.benchmark(evidence, receipt, root, trace_options=options) as (run, log):
                    if run.stdout is None:
                        self.fail("benchmark run is missing trace pipe")
                    delivered = any(line.startswith(b"--- SIGTERM ") for line in trace_lines(run.stdout, []))
                    self.assertTrue(delivered, "strace did not deliver SIGTERM at receipt open")
                    self.assert_receipt_cancelled(run, log, evidence, signal.SIGTERM)
                self.assertFalse(children(os.getpid()), "receipt cancellation left owned processes")

        def test_sigint_cancels_receipt_fifo_before_writer_closes(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                receipt = root / "receipt.json"
                os.mkfifo(receipt, 0o600)
                evidence = root / "evidence.json"
                options = ("-yy", "-P", str(receipt), "-e", "trace=read")
                with self.benchmark(evidence, receipt, root, trace_options=options) as (run, log):
                    if run.stdout is None:
                        self.fail("benchmark run is missing trace pipe")
                    writer = self.open_receipt_writer(receipt, run, log)
                    try:
                        self.assertEqual(os.write(writer, b"{"), 1)
                        received = next(
                            (line for line in trace_lines(run.stdout, []) if re.search(rb"\)\s+= 1$", line)), None,
                        )
                        self.assertIsNotNone(received, "CLI did not consume the open writer's receipt fragment")
                        run.send_signal(signal.SIGINT)
                        self.assert_receipt_cancelled(run, log, evidence, signal.SIGINT)
                    finally:
                        os.close(writer)
                self.assertFalse(children(os.getpid()), "receipt cancellation left owned processes")

        def test_receipt_fifo_without_writer_has_a_deadline(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                receipt = root / "receipt.json"
                os.mkfifo(receipt, 0o600)
                evidence = root / "evidence.json"
                with self.benchmark(evidence, receipt, root) as (run, log):
                    try:
                        result = self.failed_evidence(evidence, run, log)
                    except subprocess.TimeoutExpired:
                        run.kill()
                        self.fail("receipt intake had no deadline without a FIFO writer")
                    self.assertIn("timed out", str(result["error"]))
                    self.assertEqual(result["samples"], [])

        def replacement_candidate(self, root: Path) -> tuple[Path, Path]:
            candidate = root / "candidate"
            replacement = root / "replacement"
            shutil.copy(self.candidate, candidate)
            shutil.copy(self.candidate, replacement)
            with replacement.open("ab") as binary:
                binary.write(b"unattested trailing bytes")
            return candidate, replacement

        def test_source_replaced_before_copy_cannot_launch_daemons(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                receipt = root / "receipt.json"
                os.mkfifo(receipt, 0o600)
                evidence = root / "evidence.json"
                candidate, replacement = self.replacement_candidate(root)
                options = ("-f", "-e", "trace=setsid", "-e", "signal=none")
                with self.benchmark(
                    evidence, receipt, root, candidate=candidate, trace_options=options,
                ) as (run, log):
                    if run.stdout is None:
                        self.fail("benchmark run is missing trace pipe")
                    with os.fdopen(self.open_receipt_writer(receipt, run, log), "wb") as writer:
                        replacement.replace(candidate)
                        writer.write(self.receipt.read_bytes())
                    launched = any(b"setsid()" in line for line in trace_lines(run.stdout, []))
                    self.assertFalse(launched, "replacement bytes passed executable staging and launched a daemon")
                    result = self.failed_evidence(evidence, run, log)
                    self.assertEqual(result["samples"], [])
                    self.assertEqual(result["candidate_sha256"], self.digest)

        def test_source_replaced_after_verification_cannot_change_measured_image(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                evidence = root / "evidence.json"
                candidate, replacement = self.replacement_candidate(root)
                original = root / "original"
                options = (
                    "-f", "-e", "trace=setsid,execve", "-e", "raw=execve",
                    "-e", "inject=setsid:signal=SIGSTOP:when=1", "-e", "signal=SIGSTOP",
                )
                with self.benchmark(
                    evidence, self.receipt, root, candidate=candidate, trace_options=options,
                ) as (run, log):
                    if run.stdout is None:
                        self.fail("benchmark run is missing trace pipe")
                    swapped = False
                    image_digest = None
                    for line in trace_lines(run.stdout, []):
                        call = TRACE_CALL.match(line)
                        if call is None:
                            continue
                        pid, event = int(call[1]), call[2]
                        if event == b"--- stopped by SIGSTOP ---":
                            if not swapped:
                                candidate.replace(original)
                                replacement.replace(candidate)
                                swapped = True
                            os.kill(pid, signal.SIGCONT)
                        elif (event.startswith(b"execve(") and event.endswith(b" = 0")
                            and b"--rpc-bind" in process_options(pid)):
                            with Path(f"/proc/{pid}/exe").open("rb") as image:
                                image_digest = hashlib.file_digest(image, "sha256").hexdigest()
                            original.replace(candidate)
                    self.assertTrue(swapped, "did not witness a daemon stop before exec")
                    self.assertIsNotNone(image_digest, "did not witness the running candidate image")
                    self.assertEqual(run.wait(timeout=EXIT_TIMEOUT), 0, self.output(log))
                    result = json.loads(evidence.read_bytes())
                    self.assertEqual(result["outcome"], "measured", result)
                    self.assertEqual(result["candidate"], str(candidate))
                    self.assertEqual(result["candidate_sha256"], self.digest)
                    self.assertEqual(image_digest, self.digest, "measured process did not execute the attested bytes")

        def test_noexec_datadir_scratch_can_measure_and_cleans_both_workspaces(self) -> None:
            configured = os.environ.get("MINING_LATENCY_NOEXEC_SCRATCH")
            mount = Path(configured or "/dev/shm")
            if not (mount.is_dir() and os.access(mount, os.W_OK | os.X_OK)
                    and os.statvfs(mount).f_flag & os.ST_NOEXEC):
                reason = f"{mount} is not a writable noexec scratch mount"
                if configured is not None:
                    self.fail(reason)
                self.skipTest(reason)
            self.assert_split_workspaces(mount)

        def test_explicit_executable_directory_is_used_and_cleaned(self) -> None:
            self.assert_split_workspaces(Path(tempfile.gettempdir()))

        def assert_split_workspaces(self, scratch_parent: Path) -> None:
            gates = ROOT / ".outline" / "gates"
            gates.mkdir(parents=True, exist_ok=True)
            with (
                tempfile.TemporaryDirectory(dir=gates) as artifacts,
                tempfile.TemporaryDirectory(dir=scratch_parent) as data,
            ):
                evidence = Path(artifacts) / "evidence.json"
                executable_directory = Path(artifacts) / "executables"
                executable_directory.mkdir()
                scratch = Path(data)
                with (
                    watch_creation(self.libc, scratch) as data_activity,
                    watch_creation(self.libc, executable_directory) as exec_activity,
                    self.benchmark(evidence, self.receipt, scratch,
                                   executable_directory=executable_directory) as (run, log),
                ):
                    self.assertEqual(run.wait(timeout=PHASE_TIMEOUT), 0, self.output(log))
                    result = json.loads(evidence.read_bytes())
                    self.assertEqual(result["outcome"], "measured", result)
                    self.assertIn("summary", result)
                    ready, _, _ = select.select((data_activity, exec_activity), (), (), 0)
                    self.assertIn(data_activity, ready, "the data workspace did not use TMPDIR")
                    self.assertIn(exec_activity, ready, "staging did not use the explicit executable directory")
                    self.assertEqual(list(scratch.iterdir()), [])
                    self.assertEqual(list(executable_directory.iterdir()), [])
                    self.assertFalse(children(os.getpid()), "measurement left owned daemons")

        def test_late_output_collision_preserves_existing_bytes(self) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                receipt = root / "receipt.json"
                os.mkfifo(receipt, 0o600)
                evidence = root / "evidence.json"
                with self.benchmark(evidence, receipt, root) as (run, log):
                    writer = self.open_receipt_writer(receipt, run, log)
                    with os.fdopen(writer, "wb") as pending_receipt:
                        os.set_blocking(writer, True)
                        existing = b"prior evidence\x00\xff\r\n"
                        with evidence.open("xb") as output:
                            output.write(existing)
                        pending_receipt.write(self.corrupted_receipt)
                    self.assertGreater(run.wait(timeout=EXIT_TIMEOUT), 0, self.output(log))
                    self.assertIn(self.wrong_digest, self.output(log))
                    self.assertEqual(evidence.read_bytes(), existing)

        def test_sigterm_leaves_no_owned_daemons_or_measured_evidence(self) -> None:
            for phase in ("startup", "measurement"):
                with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    evidence = root / "evidence.json"
                    with self.benchmark(evidence, self.receipt, root) as (run, log):
                        deadline = time.monotonic() + PHASE_TIMEOUT
                        while run.poll() is None and time.monotonic() < deadline:
                            observed = {pid: process_options(pid) for pid in children(run.pid)}
                            has_candidate = any(b"--rpc-bind" in options for options in observed.values())
                            if phase == "startup":
                                if not has_candidate and any(b"-mocktime" in options for options in observed.values()):
                                    break
                            else:
                                ports = (connect_core_target(pid) for pid, options in observed.items()
                                         if options.get(b"-txindex") == b"1")
                                if has_candidate and any(
                                    endpoint is not None and core_has_measured_block(*endpoint) for endpoint in ports
                                ):
                                    break
                            time.sleep(POLL_INTERVAL)
                        else:
                            self.fail(f"could not witness real {phase} before signaling: {self.output(log)}")
                        self.assertFalse(evidence.exists(), "benchmark reached its terminal evidence boundary before SIGTERM")
                        run.send_signal(signal.SIGTERM)
                        result = self.failed_evidence(evidence, run, log)
                        self.assertFalse(children(os.getpid()), "CLI left owned processes behind after SIGTERM")
                        self.assertEqual(bool(result["samples"]), phase == "measurement")

        def test_publication_cancellation_has_a_durable_cutoff(self) -> None:
            if not os.access(STRACE, os.X_OK):
                self.fail("publication cancellation requires executable /usr/bin/strace")
            for syscall, signum, outcome in (
                ("fsync", signal.SIGTERM, "failed"),
                ("rt_sigpending", signal.SIGINT, "failed"),
                ("link,linkat", signal.SIGTERM, "measured"),
            ):
                with self.subTest(syscall=syscall, signum=signum.name), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    evidence = root / "evidence.json"
                    options = (
                        "-yy", "-e", "trace=fsync,rt_sigpending,link,linkat",
                        "-e", f"inject={syscall}:signal={signum.name}:when=1",
                        "-e", f"signal={signum.name}",
                    )
                    with self.benchmark(evidence, self.receipt, root, trace_options=options) as (run, log):
                        if run.stdout is None:
                            self.fail("benchmark run is missing trace pipe")
                        trace = b"\n".join(trace_lines(run.stdout, []))
                        self.assertRegex(trace, rb"fsync\(\d+<[^>\n]*/\.mining-latency-[^/>]+/evidence\.json>\)")
                        self.assertIn(f"--- {signum.name} {{".encode(), trace)
                        if outcome == "failed":
                            result = self.failed_evidence(evidence, run, log)
                            self.assertIn(f"interrupted by signal {int(signum)}", str(result["error"]))
                        else:
                            self.assertEqual(run.wait(timeout=EXIT_TIMEOUT), 0, self.output(log))
                            result = json.loads(evidence.read_bytes())
                            self.assertEqual(result["outcome"], "measured", result)
                            self.assertIn("summary", result)
                        samples = result["samples"]
                        self.assertIsInstance(samples, list)
                        self.assertTrue(samples and all(sample["complete"] is True for sample in samples), result)
                        self.assertFalse(list(root.glob(".mining-latency-*")), "publication left temporary output behind")

        def comparison_ports(self, parent: int) -> dict[int, str]:
            ports = {}
            for pid in children(parent):
                options = process_options(pid)
                if b"--rpc-bind" in options:
                    ports[int(options[b"--rpc-bind"].rsplit(b":", 1)[1])] = "bitcoin-rs"
                elif options.get(b"-txindex") == b"1":
                    ports[int(options[b"-rpcport"])] = "Core"
            return ports

        def test_observer_blocks_cancellation_signals_through_teardown(self) -> None:
            if not os.access(STRACE, os.X_OK):
                self.fail("observer signal mask requires executable /usr/bin/strace")
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                evidence = root / "evidence.json"
                options = (
                    "-f", "-b", "execve", "-yy", "-xx", "-s", "65536",
                    "-e", "trace=sendto,recvfrom,rt_sigprocmask", "-e", "signal=SIGINT,SIGTERM",
                )
                with self.benchmark(evidence, self.receipt, root, trace_options=options) as (run, log):
                    if run.stdout is None:
                        self.fail("benchmark run is missing trace pipe")
                    lines: list[bytes] = []
                    observer = 0
                    signalled = False
                    for event in rpc_trace(run.stdout, lines):
                        if event.kind == "wait":
                            observer = event.thread
                        elif event.kind == "admitted" and not signalled:
                            signalled = True
                            run.send_signal(signal.SIGTERM)
                    run.wait(timeout=EXIT_TIMEOUT)
                    if not signalled:
                        self.fail(f"no live tip observer was reported under strace: {self.output(log)}")
                    result = self.failed_evidence(evidence, run, log)
                    self.assertIn("interrupted by signal", str(result["error"]))
                    self.assert_observer_masked(lines, observer)
        def assert_observer_masked(self, lines: list[bytes], observer: int) -> None:
            calls: dict[int, list[tuple[int, bytes]]] = {}
            unfinished: dict[int, tuple[int, bytes]] = {}
            for position, line in enumerate(lines):
                match = TRACE_CALL.match(line)
                if match is None:
                    continue
                thread, call = int(match[1]), match[2]
                if call.endswith(b"<unfinished ...>"):
                    unfinished[thread] = (position, call.removesuffix(b"<unfinished ...>").rstrip())
                elif call.startswith(b"<... "):
                    entered = unfinished.pop(thread, None)
                    if entered is not None:
                        calls.setdefault(thread, []).append((entered[0], entered[1] + call.partition(b" resumed>")[2]))
                else:
                    calls.setdefault(thread, []).append((position, call))
            trace = calls[observer]
            first_send = next((position for position, call in trace if call.startswith(b"sendto(")), len(lines))
            blocked: set[bytes] = set()
            established = first_send
            for position, call in trace:
                if position >= first_send:
                    break
                mask = TRACE_MASK.match(call)
                if mask is not None and mask[1] == b"BLOCK" and mask[2] == b"" and {b"INT", b"TERM"} <= mask_members(mask):
                    blocked = {b"INT", b"TERM"}
                    established = position
                    break
            self.assertEqual(blocked, {b"INT", b"TERM"}, "observer thread sent a request before blocking SIGINT and SIGTERM")
            for position, call in trace:
                if position < established:
                    continue
                mask = TRACE_MASK.match(call)
                if mask is None:
                    self.assertFalse(call.startswith(b"rt_sigprocmask("), f"unrecognized signal mask change on observer thread: {call!r}")
                    continue
                blocked = mask_apply(mask, blocked)
                self.assertEqual(blocked, {b"INT", b"TERM"}, f"observer thread released a cancellation signal before trace end: {call!r}")
            self.assertFalse(unfinished.get(observer, (0, b""))[1].startswith(b"rt_sigprocmask("), "observer thread signal mask change did not finish before trace end")
            deliveries = [int(match[1]) for line in lines
                          if (match := TRACE_CALL.match(line)) is not None and TRACE_DELIVERY.match(match[2])]
            self.assertTrue(deliveries, "strace did not report delivery of the cancellation signal")
            self.assertTrue(deliveries and all(thread != observer for thread in deliveries),
                            "process-directed cancellation was delivered to the observer thread")

        def test_observer_admission_precedes_timed_submission(self) -> None:
            if not os.access(STRACE, os.X_OK):
                self.fail("observer ordering requires executable /usr/bin/strace")
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                options = (
                    "-f", "-b", "execve", "-yy", "-xx", "-s", "65536",
                    "-e", "trace=sendto,recvfrom", "-e", "signal=none",
                )
                with self.benchmark(root / "evidence.json", self.receipt, root, trace_options=options) as (run, log):
                    if run.stdout is None:
                        self.fail("benchmark run is missing trace pipe")
                    events: list[RpcEvent] = []
                    ports: dict[int, str] = {}
                    templated: set[int] = set()
                    submitted: set[int] = set()
                    for event in rpc_trace(run.stdout, []):
                        if event.kind in {"wait", "wait-done", "admitted"}:
                            events.append(event)
                        if event.kind == "template" and not ports:
                            ports = self.comparison_ports(run.pid)
                            self.assertTrue(set(ports.values()) == {"Core", "bitcoin-rs"})
                        if event.port not in ports:
                            continue
                        if event.kind in {"template", "submit"}:
                            events.append(event)
                        if event.kind == "template":
                            templated.add(event.port)
                        elif event.kind == "submit" and event.port in templated and event.port not in submitted:
                            submitted.add(event.port)
                            if len(submitted) == 2:
                                run.send_signal(signal.SIGTERM)
                    run.wait(timeout=EXIT_TIMEOUT)
                    if not ports:
                        self.fail(f"no comparison template exchanges were observed under strace: {self.output(log)}")
                    for port, name in ports.items():
                        with self.subTest(node=name):
                            self.assertTrue(port in submitted, f"no timed submitblock was observed on {name}")
                            self.assert_observer_order(events, port, name)

        def assert_observer_order(self, events: list[RpcEvent], port: int, name: str) -> None:
            waiting: set[Connection] = set()
            admitted: set[Connection] = set()
            started = False
            for event in sorted(events, key=lambda event: event.position):
                if event.port != port:
                    continue
                if event.kind == "template":
                    started = True
                    continue
                if event.kind == "wait":
                    waiting.add(event.connection)
                elif event.kind == "wait-done":
                    waiting.discard(event.connection)
                    admitted.discard(event.connection)
                elif event.kind == "admitted":
                    admitted = waiting.copy() if len(waiting) == 1 else set()
                elif event.kind == "submit" and started:
                    self.assertTrue(
                        admitted & waiting,
                        f"{name}: timed submitblock entered the kernel before a live observer was reported active",
                    )
                    return
            self.fail(f"no timed submitblock was observed on {name}")

    unittest.main()
