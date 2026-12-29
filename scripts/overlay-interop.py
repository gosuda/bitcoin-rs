"""Own overlay backend processes and run the real process-harness tests."""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import NamedTuple

IVNP_REVISION = "d5274b4752bd5a37bb35e6bb47796916c21e514c"
ROOT = Path(__file__).resolve().parents[1]
MESH = ROOT / "scripts/overlay_i2pd_fixture.sh"
BLOCKS = ROOT / "tools/p2pk-scan/examples/regtest-p2pk.blocks.hex"
REDIAL_MS = 150_000
RECEIVER = 31201
SENDER = 31202
TESTS = {
    "tor": "tor_bitcoin_exchange_and_service_identity_restart",
    "ivnp": "ivnp_bitcoin_exchange_and_destination_identity_restart",
    "i2pd": "private_i2pd_same_destination_restart",
}


class Blocked(Exception):
    """An unavailable prerequisite, before an exchange was attempted."""


class DestinationBusy(ValueError):
    """The bridge has not yet released the previous local destination."""


def reserve_port(kind: int = socket.SOCK_STREAM) -> socket.socket:
    listener = socket.socket(type=kind)
    try:
        listener.bind(("127.0.0.1", 0))
        return listener
    except BaseException:
        listener.close()
        raise


def wait_port(address: tuple[str, int], process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise Blocked("overlay backend exited; inspect the backend log")
        try:
            with socket.create_connection(address, timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise Blocked("overlay backend did not open its local control endpoint")


def node_outcome(directory: Path, backend: str) -> dict[str, object]:
    path = directory / backend
    lines = path.read_text().splitlines() if path.exists() else []
    steps = ("started", "same_receiver", "connected", "forward_header", "forward_block",
             "reverse_header", "reverse_block", "complete")
    result: dict[str, object] = {step: step in lines for step in steps}
    passed = all(result.values())
    if backend == "i2pd":
        phases = ("initial_nodes_ready", "initial_service",
                  "sender_gateway_configured", "initial_dial_requested",
                  "initial_outbound", "initial_connected", "initial_forward",
                  "initial_reverse", "receiver_stopping", "receiver_stopped",
                  "sender_disconnected", "receiver_restarted", "redial_wait",
                  "redial_requested", "post_restart_outbound")
        result["progress"] = [step for step in lines if step in phases]
        offsets = [line.removeprefix("elapsed_ms=") for line in lines if line.startswith("elapsed_ms=")]
        elapsed = int(offsets[0]) if len(offsets) == 1 and offsets[0].isdecimal() else None
        result["elapsed_ms"] = elapsed
        passed = passed and elapsed is not None and REDIAL_MS <= elapsed <= REDIAL_MS + 1000
    result["status"] = "PASS" if passed else "FAIL"
    return result


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("SAM deadline expired")
    return seconds


def send(stream: socket.socket, payload: bytes, deadline: float) -> None:
    stream.settimeout(remaining(deadline))
    stream.sendall(payload)


def receive(stream: socket.socket, size: int, deadline: float) -> bytes:
    payload = bytearray()
    while len(payload) < size:
        stream.settimeout(remaining(deadline))
        part = stream.recv(size - len(payload))
        if not part:
            raise EOFError("short SAM stream")
        payload.extend(part)
    return bytes(payload)


def transfer(sender: socket.socket, receiver: socket.socket, block: bytes,
             deadline: float, result: dict[str, object]) -> None:
    result.update(header=False, block=False)
    if len(block) <= 80:
        raise ValueError("incomplete regtest fixture")
    for name, payload in (("header", block[:80]), ("block", block)):
        for source, target in ((sender, receiver), (receiver, sender)):
            send(source, payload, deadline)
            if receive(target, len(payload), deadline) != payload:
                raise ValueError("SAM payload mismatch")
        result[name] = True


def line(stream: socket.socket, deadline: float) -> bytes:
    reply = bytearray()
    while len(reply) < 8192:
        char = receive(stream, 1, deadline)
        if char == b"\n":
            return bytes(reply).rstrip(b"\r")
        reply.extend(char)
    raise ValueError("oversized SAM reply")


def command(stream: socket.socket, request: bytes, expect: bytes, deadline: float) -> dict[bytes, bytes]:
    send(stream, request + b"\n", deadline)
    return read_reply(stream, expect, deadline)


def read_reply(stream: socket.socket, expect: bytes, deadline: float) -> dict[bytes, bytes]:
    words = line(stream, deadline).split()
    if words[:2] != expect.split():
        raise ValueError("unexpected SAM reply")
    fields = {}
    for word in words[2:]:
        key, sep, value = word.partition(b"=")
        if not sep or not key or not value or key in fields:
            raise ValueError("invalid SAM fields")
        fields[key] = value
    if expect == b"SESSION STATUS" and fields.get(b"RESULT") == b"DUPLICATED_DEST":
        raise DestinationBusy("previous SAM destination still registered")
    if expect != b"DEST REPLY" and fields.get(b"RESULT") != b"OK":
        raise ValueError("SAM command refused")
    return fields


def bridge(stack: ExitStack, port: int, deadline: float) -> socket.socket:
    stream = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=remaining(deadline)))
    hello = command(stream, b"HELLO VERSION MIN=3.3 MAX=3.3", b"HELLO REPLY", deadline)
    if hello.get(b"VERSION") != b"3.3":
        raise ValueError("SAM 3.3 required")
    return stream


class Session(NamedTuple):
    root: socket.socket
    identifier: bytes
    public: bytes
    private: bytes


def session(stack: ExitStack, port: int, previous: Session | None = None) -> Session:
    deadline = time.monotonic() + 130
    root = bridge(stack, port, deadline)
    if previous is None:
        keys = command(root, b"DEST GENERATE SIGNATURE_TYPE=7", b"DEST REPLY", deadline)
        public, private = keys[b"PUB"], keys[b"PRIV"]
    else:
        public, private = previous.public, previous.private
    if not all(re.fullmatch(rb"[A-Za-z0-9~-]+={0,2}", key) for key in (public, private)):
        raise ValueError("malformed SAM destination")
    delay = 0.1
    for attempt in range(16):
        identifier = secrets.token_hex(12).encode()
        try:
            command(root, b"SESSION CREATE STYLE=STREAM ID=" + identifier + b" DESTINATION=" + private
                    + b" TO_PORT=18444", b"SESSION STATUS", deadline)
            break
        except DestinationBusy:
            if previous is None or attempt == 15:
                raise
            root.close()
            time.sleep(min(delay + secrets.randbelow(51) / 1000, remaining(deadline)))
            delay = min(delay * 2, 2.0)
            root = bridge(stack, port, deadline)
    me = command(root, b"NAMING LOOKUP NAME=ME", b"NAMING REPLY", deadline)
    if me.get(b"VALUE") != public:
        raise ValueError("SAM identity mismatch")
    return Session(root, identifier, public, private)


class Pair(NamedTuple):
    receiver: Session
    sender: Session
    stopped: float


def direct_exchange(pair: Pair, block: bytes, result: dict[str, object]) -> None:
    receiver, sender, stopped = pair
    if stopped:
        time.sleep(max(0, REDIAL_MS / 1000 - 1 - (time.monotonic() - stopped)))
    deadline = time.monotonic() + 10
    with ExitStack() as streams:
        inbound = bridge(streams, RECEIVER, deadline)
        send(inbound, b"STREAM ACCEPT ID=" + receiver.identifier + b" SILENT=false\n", deadline)
        outbound = bridge(streams, SENDER, deadline)
        if stopped:
            time.sleep(max(0, REDIAL_MS / 1000 - (time.monotonic() - stopped)))
            elapsed = int((time.monotonic() - stopped) * 1000)
            result["elapsed_ms"] = elapsed
            if not REDIAL_MS <= elapsed <= REDIAL_MS + 1000:
                raise TimeoutError("missed paired redial")
        deadline = time.monotonic() + 180
        command(outbound, b"STREAM CONNECT ID=" + sender.identifier + b" DESTINATION="
                + receiver.public + b" TO_PORT=18444 SILENT=false", b"STREAM STATUS", deadline)
        result["connected"] = True
        nonce = secrets.token_bytes(16)
        send(outbound, nonce, deadline)
        read_reply(inbound, b"STREAM STATUS", deadline)
        if line(inbound, deadline).partition(b" ")[0] != sender.public:
            raise ValueError("wrong SAM sender")
        if receive(inbound, len(nonce), deadline) != nonce:
            raise ValueError("wrong SAM stream")
        transfer(outbound, inbound, block, deadline, result)


def restart_pair(roots: ExitStack, pair: Pair | None, policy: str) -> Pair:
    if pair is None:
        return Pair(session(roots, RECEIVER), session(roots, SENDER), 0)
    sender = pair.sender
    if policy != "retained":
        sender.root.close()
        reuse_key = policy == "recreated_same"
        sender = session(roots, SENDER, sender if reuse_key else None)
        if (sender.public == pair.sender.public) != reuse_key:
            raise ValueError("unexpected sender identity")
    pair.receiver.root.close()
    stopped = time.monotonic()
    receiver = session(roots, RECEIVER, pair.receiver)
    return Pair(receiver, sender, stopped)


def direct_controls(block: bytes) -> list[dict[str, object]]:
    rows = []
    with ExitStack() as roots:
        pair = None
        for policy in ("initial", "retained", "recreated_same", "recreated_new"):
            row: dict[str, object] = {"sender": policy, "connected": False, "header": False,
                                      "block": False, "status": "FAIL"}
            rows.append(row)
            try:
                pair = restart_pair(roots, pair, policy)
                row["same_receiver"] = True if pair.stopped else None
            except (OSError, EOFError, ValueError, KeyError) as error:
                row["setup_error"] = type(error).__name__
                break
            try:
                direct_exchange(pair, block, row)
                row["status"] = "PASS"
            except (OSError, EOFError, ValueError) as error:
                row["exchange_error"] = type(error).__name__
                if policy == "initial":
                    break
    return rows


def stop(child: subprocess.Popen[bytes]) -> None:
    child.terminate()
    try:
        child.wait(timeout=20)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)


def reap_group(campaign: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(campaign.pid, signal.SIGKILL)
    except ProcessLookupError:
        campaign.wait(timeout=5)
        return
    campaign.wait(timeout=5)


def run_group(command: list[str], environment: dict[str, str], log: Path, timeout: int) -> int:
    with log.open("wb") as output:
        campaign = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=output,
                                    stderr=subprocess.STDOUT, start_new_session=True)
        try:
            return campaign.wait(timeout=timeout)
        finally:
            reap_group(campaign)


def launch(stack: ExitStack, command: list[str], log: Path,
           environment: dict[str, str]) -> subprocess.Popen[bytes]:
    output = stack.enter_context(log.open("wb"))
    child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT, env=environment)
    stack.callback(stop, child)
    return child


@contextmanager
def external_backends(binaries: dict[str, Path], state: Path, evidence: Path) -> Generator[dict[str, str], None, None]:
    with ExitStack() as stack:
        held = [stack.enter_context(reserve_port(kind)) for kind in
                (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        socks, control, sam, sam_udp = [listener.getsockname()[1] for listener in held]
        cookie = state / "tor.cookie"
        config = state / "ivnp.conf"
        config.write_text(f"[sam]\nlisten_host = 127.0.0.1\nlisten_port = {sam}\nudp_host = 127.0.0.1\nudp_port = {sam_udp}\n")
        commands = [
            ("tor", [str(binaries["tor"]), "--DataDirectory", str(state / "tor"),
                     "--SocksPort", f"127.0.0.1:{socks}", "--ControlPort", f"127.0.0.1:{control}",
                     "--CookieAuthentication", "1", "--CookieAuthFile", str(cookie)]),
            ("ivnpd", [str(binaries["ivnpd"]), "-config", str(config), "-data-dir", str(state / "ivnp"),
                       "-webui=false", "-http-proxy=false", "-log-level", "warn"]),
        ]
        children = []
        for (name, command), ports in zip(commands, (held[:2], held[2:]), strict=True):
            for listener in ports:
                listener.close()
            children.append(launch(stack, command, evidence / f"{name}.log", dict(os.environ)))
        wait_port(("127.0.0.1", control), children[0])
        wait_port(("127.0.0.1", sam), children[1])
        yield {"OVERLAY_TOR_PROXY": f"127.0.0.1:{socks}", "OVERLAY_TOR_CONTROL": f"127.0.0.1:{control}",
               "OVERLAY_TOR_COOKIE": str(cookie), "OVERLAY_IVNP_SAM": f"127.0.0.1:{sam}"}


def wait_owned_sam(child: subprocess.Popen[bytes], port: int) -> None:
    deadline = time.monotonic() + 180
    while child.poll() is None and time.monotonic() < deadline:
        listeners = {f"socket:[{parts[9]}]" for row in Path("/proc/net/tcp").read_text().splitlines()[1:]
                     if (parts := row.split())[1] == f"0100007F:{port:04X}" and parts[3] == "0A"}
        for fd in Path(f"/proc/{child.pid}/fd").iterdir():
            try:
                if os.readlink(fd) in listeners:
                    return
            except FileNotFoundError:
                continue
        time.sleep(0.2)
    raise Blocked(f"private i2pd router did not own SAM port {port}")


@contextmanager
def private_mesh(binaries: dict[str, Path], state: Path, evidence: Path) -> Generator[dict[str, str], None, None]:
    binary = str(binaries["i2pd"])
    clean = {"PATH": os.environ["PATH"], "HOME": str(state), "TMPDIR": str(state)}
    if "LD_LIBRARY_PATH" in os.environ:
        clean["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    for port in range(RECEIVER, RECEIVER + 7):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    for index in range(7):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((f"127.0.77.{index + 1}", 31101 + index))
            udp.bind(("127.0.0.1", 31203 + index))
    setup = ["bash", "-c", 'source "$1"; overlay_i2pd_fixture_launch "$2" "$3" "$4"',
             "private-i2pd", str(MESH), str(state / "mesh"), str(state / "reseed.zip"), binary]
    if run_group(setup, clean, evidence / "fixture.log", 300):
        raise Blocked("private i2pd fixture provisioning failed; inspect fixture.log")
    try:
        with ExitStack() as stack:
            routers = []
            for index in range(7):
                home = state / "mesh" / f"r{index}"
                command = [binary, f"--datadir={home}/data", f"--conf={home}/i2pd.conf"]
                routers.append(launch(stack, command, evidence / f"r{index}.log", dict(clean, HOME=str(home))))
            for index, router in enumerate(routers):
                wait_owned_sam(router, RECEIVER + index)
            yield {"OVERLAY_I2PD_RECEIVER": f"127.0.0.1:{RECEIVER}",
                   "OVERLAY_I2PD_SENDER": f"127.0.0.1:{SENDER}", "OVERLAY_REDIAL_MS": str(REDIAL_MS)}
            if any(router.poll() is not None for router in routers):
                raise RuntimeError("private i2pd router exited during measurement")
    finally:
        for index in range(7):
            router_log = state / "mesh" / f"r{index}" / "log" / "i2pd.log"
            if router_log.is_file():
                shutil.copy2(router_log, evidence / f"r{index}-i2pd.log")


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def inputs(args: argparse.Namespace, binaries: dict[str, Path]) -> dict[str, object]:
    for name, path in binaries.items():
        if not path.is_file() or not os.access(path, os.X_OK):
            raise Blocked(f"{name} binary missing or not executable: {path}")
    if not shutil.which(args.cargo):
        raise Blocked("cargo executable missing")
    target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    candidates = [target / profile / "bitcoin-rs" for profile in ("debug", "release")]
    if "BITCOIN_RS_NODE" in os.environ:
        candidates = [Path(os.environ["BITCOIN_RS_NODE"]).resolve()]
    installed = [path for path in candidates if path.is_file() and os.access(path, os.X_OK)]
    if not installed:
        raise Blocked("bitcoin-rs missing; build the node or set BITCOIN_RS_NODE")
    binaries["bitcoin-rs"] = max(installed, key=lambda path: path.stat().st_mtime_ns)
    revision = args.revision or os.environ.get("GITHUB_SHA")
    if not revision:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=10).strip()
    report: dict[str, object] = {"revision": revision,
        "binaries": {name: {"path": str(path), "sha256": digest(path)} for name, path in binaries.items()}}
    if args.private_i2pd:
        for tool in ("bash", "timeout", "python3", "find", "stat"):
            if not shutil.which(tool):
                raise Blocked(f"private i2pd fixture requires {tool}")
        if not MESH.is_file() or not BLOCKS.is_file() or not Path("/proc/net/tcp").is_file():
            raise Blocked("private i2pd needs the mesh helper, regtest block fixture and Linux /proc/net/tcp")
        version = subprocess.check_output([str(binaries["i2pd"]), "--version"], text=True, timeout=10)
        if not re.search(r"^i2pd version 3\.0\.0(?: \([0-9]+(?:\.[0-9]+)*\))?[ \t]*$", version, re.MULTILINE):
            raise Blocked("i2pd 3.0.0 required")
        if not re.search(r"^Boost version 1\.90\.0[ \t]*$", version, re.MULTILINE):
            raise Blocked("i2pd requires Boost 1.90.0")
        report.update(i2pd_version=version.strip(), netid=77, redial_ms=REDIAL_MS, fixture_sha256=digest(BLOCKS))
    else:
        version = subprocess.check_output([str(binaries["tor"]), "--version"], text=True, timeout=10)
        report.update(ivnp_revision=IVNP_REVISION, tor_version=version.strip())
    return report


def fixture_block() -> bytes:
    try:
        with BLOCKS.open(encoding="ascii") as fixture:
            block = bytes.fromhex(fixture.readline())
    except ValueError as error:
        raise Blocked("invalid regtest block fixture") from error
    if len(block) <= 80:
        raise Blocked("truncated regtest block fixture")
    return block


def measure(cargo: str, environment: dict[str, str], evidence: Path,
            outcomes: dict[str, dict[str, object]]) -> int:
    directory = Path(environment["OVERLAY_RESULTS"])
    backends = tuple(outcomes)
    block = fixture_block() if "i2pd" in backends else None
    command = [cargo, "test", "--locked", "-p", "bitcoin-rs-e2e", "--test", "suite",
               "--", "--ignored", "--exact", "--nocapture", "--test-threads=1",
               *(f"overlay_connectivity::{TESTS[name]}" for name in backends)]
    if block is not None:
        command.insert(2, "--offline")
    try:
        code = run_group(command, environment, evidence / "results.log", 1500)
    except subprocess.TimeoutExpired:
        code = 124
    print((evidence / "results.log").read_text(errors="replace"))
    for name in backends:
        row = node_outcome(directory, name)
        row["campaign_exit"] = code
        outcomes[name] = row
    if code and not any(row["started"] for row in outcomes.values()):
        raise Blocked("the Rust harness exited before any node trial; inspect results.log for build or tool errors")
    if block is not None:
        node = outcomes["i2pd"]
        controls = direct_controls(block)
        passed = node["status"] == "PASS" and all(row["status"] == "PASS" for row in controls)
        outcomes["i2pd"] = {"node": node, "direct": controls,
                             "status": "PASS" if passed and code == 0 else "FAIL"}
    return int(code != 0 or any(row["status"] != "PASS" for row in outcomes.values()))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivnp-revision", action="store_true")
    parser.add_argument("--ivnpd", type=Path)
    parser.add_argument("--tor", type=Path)
    parser.add_argument("--private-i2pd", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--evidence", type=Path, default=Path("target/overlay-interop"))
    args = parser.parse_args()
    if args.ivnp_revision:
        print(IVNP_REVISION)
        return 0
    if args.private_i2pd:
        if args.ivnpd or args.tor:
            parser.error("--private-i2pd cannot be combined with --ivnpd or --tor")
        binaries = {"i2pd": args.private_i2pd.resolve()}
        backends = ("i2pd",)
        fixture = private_mesh
    else:
        if not args.ivnpd or not args.tor:
            parser.error("--ivnpd and --tor are required together")
        binaries = {"tor": args.tor.resolve(), "ivnpd": args.ivnpd.resolve()}
        backends = ("tor", "ivnp")
        fixture = external_backends
    if os.name != "posix":
        parser.error("overlay campaigns require POSIX process-group cleanup")
    evidence = args.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    outcomes: dict[str, dict[str, object]] = {name: {} for name in backends}
    status = 2
    try:
        metadata = inputs(args, binaries)
        (evidence / "backends.json").write_text(json.dumps(metadata, indent=2) + "\n")
        with tempfile.TemporaryDirectory(prefix="bitcoin-rs-overlay-") as directory:
            state = Path(directory)
            with fixture(binaries, state, evidence) as settings:
                status = 1
                environment = {key: value for key, value in os.environ.items() if not key.startswith("OVERLAY_")}
                environment.update(settings, OVERLAY_RESULTS=directory,
                                   BITCOIN_RS_NODE=str(binaries["bitcoin-rs"]))
                status = measure(args.cargo, environment, evidence, outcomes)
    except (Blocked, OSError, subprocess.SubprocessError, RuntimeError) as error:
        reason = str(error) if isinstance(error, (Blocked, RuntimeError)) else f"{type(error).__name__}: {error}"
        blocked = isinstance(error, Blocked) or status == 2
        for name in backends:
            outcomes[name]["reason"] = reason
            outcomes[name]["status"] = "BLOCKED" if blocked else "FAIL"
        status = 2 if blocked else 1
    report = json.dumps(outcomes, indent=2) + "\n"
    (evidence / "outcomes.json").write_text(report)
    print(report, end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
