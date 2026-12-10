from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import platform
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_COUNT = 12
TRANSACTIONS_PER_BLOCK = 3
FUNDING_HEIGHT = 100 + SAMPLE_COUNT * TRANSACTIONS_PER_BLOCK
RPC_TIMEOUT = 10
OBSERVER_READY_TIMEOUT = 2
READY_TIMEOUT = 20
METRICS = ("template", "new_tip", "submission")
TEMPLATE_REQUEST = {"rules": ["segwit"]}
MAX_REPLY_BYTES = 4 * 1024 * 1024
MAX_RECEIPT_BYTES = 64 * 1024
RECEIPT_TIMEOUT = 5
RECEIPT_POLL_INTERVAL = 0.05
PROFILE = "isolated regtest, full validation, txindex on both, script live/history on bitcoin-rs only"
CANCELLATION_SIGNALS = {signal.SIGINT, signal.SIGTERM}
cancelled_signal: int | None = None


class BenchmarkError(RuntimeError):
    pass


class BenchmarkCancelled(BenchmarkError):
    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")


class RpcError(BenchmarkError):
    def __init__(self, method: str, error: dict[str, object]) -> None:
        super().__init__(f"{method}: {error}")
        self.code = error["code"]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BenchmarkError(message)


def check_cancelled() -> None:
    if cancelled_signal is not None:
        raise BenchmarkCancelled(cancelled_signal)


def row(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise BenchmarkError(f"expected an object, got {value!r}")
    return value


def rows(value: object) -> list[object]:
    if not isinstance(value, list):
        raise BenchmarkError(f"expected an array, got {value!r}")
    return value


def text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise BenchmarkError(f"expected a nonempty string, got {value!r}")
    return value


@dataclass(frozen=True)
class Reply:
    value: object
    started_ns: int
    received_ns: int


@dataclass(frozen=True)
class Node:
    name: str
    port: int
    authorization: str
    client: http.client.HTTPConnection

    def connect(self, timeout: float = RPC_TIMEOUT) -> http.client.HTTPConnection:
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)

    def request(
        self,
        method: str,
        *params: object,
        connection: http.client.HTTPConnection | None = None,
    ) -> Reply:
        check_cancelled()
        if connection is None:
            connection = self.client
        headers = {"Authorization": self.authorization, "Content-Type": "application/json"}
        body = json.dumps({"jsonrpc": "1.0", "id": "latency", "method": method, "params": params})
        started = time.perf_counter_ns()
        connection.request("POST", "/", body, headers)
        response = connection.getresponse()
        payload = response.read(MAX_REPLY_BYTES + 1)
        received = time.perf_counter_ns()
        require(len(payload) <= MAX_REPLY_BYTES, f"{method}: oversized response")
        envelope = row(json.loads(payload))
        require(envelope["id"] == "latency", f"{method}: unexpected response ID")
        if envelope["error"] is not None:
            raise RpcError(method, row(envelope["error"]))
        require(response.status == 200, f"{method}: HTTP {response.status}")
        return Reply(envelope["result"], started, received)

    def rpc(self, method: str, *params: object) -> object:
        return self.request(method, *params).value

    def esplora(self, path: str) -> tuple[int, bytes]:
        check_cancelled()
        self.client.request("GET", path, headers={"Authorization": self.authorization})
        response = self.client.getresponse()
        payload = response.read(MAX_REPLY_BYTES + 1)
        require(len(payload) <= MAX_REPLY_BYTES, f"{path}: oversized response")
        return response.status, payload

    def check_state(self, height: int, tip: str, txids: set[str]) -> None:
        chain = row(self.rpc("getblockchaininfo"))
        require((chain["chain"], chain["blocks"], chain["headers"], chain["bestblockhash"])
                == ("regtest", height, height, tip), f"{self.name}: chain state does not match {height}:{tip}")
        network = row(self.rpc("getnetworkinfo"))
        require(network["networkactive"] is False and self.rpc("getconnectioncount") == 0,
                f"{self.name}: P2P isolation lost")
        mempool = rows(self.rpc("getrawmempool"))
        require(len(mempool) == len(txids) and {text(txid) for txid in mempool} == txids,
                f"{self.name}: mempool does not match {sorted(txids)}")

    def require_unknown(self, block_hash: str) -> None:
        try:
            self.rpc("getblockheader", block_hash)
        except RpcError as error:
            if error.code == -5:
                return
            raise
        raise BenchmarkError(f"{self.name}: target {block_hash} was already known")


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def verify_reference(binary: Path) -> str:
    reference = tomllib.loads((ROOT / "crates/wire/core-compat.toml").read_text())["reference"]["release"]
    targets = {("Linux", "x86_64"): "x86_64-linux-gnu", ("Darwin", "arm64"): "arm64-apple-darwin"}
    target = targets.get((platform.system(), platform.machine()))
    for artifact in (reference, *reference.get("platforms", [])):
        if artifact["target"] == target:
            digest = sha256(binary)
            expected = artifact["bitcoind_sha256"]
            require(digest == expected, f"unpinned bitcoind {binary}: expected {expected}, got {digest}")
            return digest
    raise BenchmarkError(f"no pinned bitcoind for {platform.system()} {platform.machine()}")


def candidate_build_receipt(path: Path, digest: str) -> dict[str, str]:
    deadline = time.monotonic() + RECEIPT_TIMEOUT
    payload = bytearray()
    check_cancelled()
    with open(path, "rb", buffering=0, opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)) as stream:
        mode = os.fstat(stream.fileno()).st_mode
        awaiting_writer = stat.S_ISFIFO(mode)
        require(awaiting_writer or stat.S_ISREG(mode), f"candidate build receipt {path} is not a file or FIFO")
        while True:
            check_cancelled()
            remaining = deadline - time.monotonic()
            require(remaining > 0, f"timed out reading candidate build receipt {path}")
            wait = min(RECEIPT_POLL_INTERVAL, remaining)
            chunk = stream.read(min(8192, MAX_RECEIPT_BYTES + 1 - len(payload)))
            if chunk is None:
                awaiting_writer = False
                select.select((stream,), (), (), wait)
                continue
            if not chunk:
                if not awaiting_writer:
                    break
                time.sleep(wait)
                continue
            awaiting_writer = False
            require(len(payload) + len(chunk) <= MAX_RECEIPT_BYTES,
                    f"candidate build receipt {path} exceeds {MAX_RECEIPT_BYTES} bytes")
            payload.extend(chunk)
    check_cancelled()
    require(time.monotonic() < deadline, f"timed out reading candidate build receipt {path}")
    receipt = row(json.loads(payload.decode("utf-8")))
    source = text(receipt["source_identity"]).strip()
    command = text(receipt["build_command"]).strip()
    expected = text(receipt["executable_sha256"])
    require(bool(source and command), f"candidate build receipt {path} lacks source identity or command")
    require(digest == expected, f"candidate build receipt {path} expects SHA-256 {expected}, got {digest}")
    return {"source_identity": source, "build_command": command, "executable_sha256": expected}


def copy_verified_executable(source: Path, target: Path, digest: str) -> Path:
    check_cancelled()
    shutil.copyfile(source, target)
    check_cancelled()
    require(sha256(target) == digest, f"executable copy of {source} does not match its verified SHA-256")
    target.chmod(0o500)
    return target


def stop_child(child: subprocess.Popen[bytes], name: str) -> None:
    require(child.poll() is None, f"{name} exited before shutdown with status {child.returncode}")
    child.terminate()
    try:
        status = child.wait(timeout=5)
    except subprocess.TimeoutExpired as error:
        child.kill()
        child.wait(timeout=5)
        raise BenchmarkError(f"{name} did not stop after SIGTERM") from error
    require(status == 0, f"{name} exited with status {status}")


def start_node(
    owner: ExitStack, directory: Path, name: str, binary: Path, options: list[str]
) -> Node:
    check_cancelled()
    directory.mkdir()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    password = token_hex(16)
    encoded = base64.b64encode(f"latency:{password}".encode()).decode()
    client = owner.enter_context(closing(http.client.HTTPConnection("127.0.0.1", port, timeout=RPC_TIMEOUT)))
    node = Node(name, port, f"Basic {encoded}", client)
    if name == "bitcoin_rs":
        config = directory / "node.toml"
        config.write_text("p2p_listen = []\ndns_seeds_enabled = false\n")
        launch = [f"--data-dir={directory / 'data'}", f"--config={config}", "--network=regtest",
                  f"--rpc-bind=127.0.0.1:{port}", "--rpc-user=latency", f"--rpc-password={password}",
                  "--dbcache-mb=64", "--validation-mode=full", "--assume-valid-height=0",
                  "--txindex=true", "--scriptindex", "--esplora-enabled=true"]
    else:
        launch = [f"-datadir={directory}", "-regtest", "-server", "-listen=0", "-connect=0",
                  "-dnsseed=0", "-networkactive=0", "-assumevalid=0", "-disablewallet",
                  "-dbcache=64", "-rpcbind=127.0.0.1", f"-rpcport={port}",
                  "-rpcuser=latency", f"-rpcpassword={password}"]
    env = {key: value for key, value in os.environ.items() if not key.startswith("BITCOIN_RS_")}
    with (directory / "process.log").open("wb") as log:
        child = subprocess.Popen([binary, *launch, *options], stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        owner.callback(stop_child, child, name)
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        require(child.poll() is None, f"{name} exited before RPC was ready: status {child.returncode}")
        try:
            info = row(node.rpc("getblockchaininfo"))
            require(info["chain"] == "regtest", f"{name} did not start on regtest")
            require(node.rpc("setnetworkactive", False) is False, f"{name} P2P still active")
            return node
        except (ConnectionRefusedError, http.client.RemoteDisconnected):
            client.close()
        except RpcError as error:
            if error.code != -28:
                raise
        require(time.monotonic() < deadline, f"{name} RPC startup timed out")
        time.sleep(0.02)


def accept(node: Node, block: str) -> None:
    result = node.rpc("submitblock", block)
    require(result is None, f"{node.name}: submitblock returned {result!r}")


def script_ready(node: Node, address: str, coinbase: str, height: int, tip: str) -> bool:
    path = f"/api/address/{address}"
    for suffix in ("txs/chain", "utxo"):
        status, payload = node.esplora(f"{path}/{suffix}")
        if status == 503:
            return False
        require(status == 200, f"{node.name}: script index {suffix} HTTP {status}")
        entries = rows(json.loads(payload))
        for entry in map(row, entries):
            if entry["txid"] != coinbase:
                continue
            confirmation = row(entry["status"])
            if (confirmation["confirmed"] is True and confirmation["block_height"] == height
                    and confirmation["block_hash"] == tip):
                break
        else:
            return False
    return True


def wait_indexes(node: Node, height: int, tip: str, address: str, coinbase: str) -> None:
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        index = row(node.rpc("getindexinfo", "txindex"))
        require("txindex" in index, f"{node.name}: txindex is missing")
        txindex = row(index["txindex"])
        if (txindex["synced"] is True and txindex["best_block_height"] == height
                and (node.name == "core" or script_ready(node, address, coinbase, height, tip))):
            return
        require(time.monotonic() < deadline,
                f"{node.name}: required indexes did not reach {height}:{tip}; txindex={txindex}")
        time.sleep(0.02)


def sha256d(value: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(value).digest()).digest()


def fixture_wif() -> str:
    payload = bytes([239]) + (1).to_bytes(32, "big") + bytes([1])
    number = int.from_bytes(payload + sha256d(payload)[:4], "big")
    digits = []
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    while number:
        number, digit = divmod(number, 58)
        digits.append(alphabet[digit])
    return "".join(reversed(digits))


def submit_and_observe(
    worker: ThreadPoolExecutor,
    node: Node,
    block: str,
    height: int,
    parent: str,
    target: str,
    sample: dict[str, int],
) -> None:
    def observe() -> Reply:
        with closing(node.connect()) as listener:
            return node.request("waitfornewblock", (RPC_TIMEOUT - 1) * 1000, parent, connection=listener)

    pending = worker.submit(observe)
    deadline = time.monotonic() + OBSERVER_READY_TIMEOUT
    with closing(node.connect(OBSERVER_READY_TIMEOUT)) as probe:
        while True:
            if pending.done():
                pending.result()
                raise BenchmarkError(f"{node.name}: tip observer completed before submission")
            remaining = deadline - time.monotonic()
            require(remaining > 0, f"{node.name}: tip observer did not become active")
            probe.timeout = remaining
            if probe.sock is not None:
                probe.sock.settimeout(remaining)
            info = row(node.request("getrpcinfo", connection=probe).value)
            active = sum(row(command)["method"] == "waitfornewblock" for command in rows(info["active_commands"]))
            require(time.monotonic() < deadline, f"{node.name}: tip observer did not become active")
            require(active <= 1, f"{node.name}: unexpected concurrent tip observers")
            if active == 1:
                break
            time.sleep(0.005)
    require(not pending.done(), f"{node.name}: tip observer completed before submission")
    submitted = node.request("submitblock", block)
    sample["submission"] = submitted.received_ns - submitted.started_ns
    require(submitted.value is None, f"{node.name}: timed submitblock returned {submitted.value!r}")
    observed = pending.result(timeout=RPC_TIMEOUT)
    sample["new_tip"] = observed.received_ns - submitted.started_ns
    require(observed.value == {"hash": target, "height": height} and sample["new_tip"] > 0,
            f"{node.name}: invalid tip notification: {observed.value!r}")


def run_benchmark(
    directory: Path, core_binary: Path, rs_binary: Path, producer_clock: int,
    samples: list[dict[str, object]],
) -> None:
    with ExitStack() as owner:
        producer = start_node(owner, directory / "producer", "producer", core_binary, [f"-mocktime={producer_clock}"])
        core = start_node(owner, directory / "core", "core", core_binary, ["-txindex=1"])
        candidate = start_node(owner, directory / "bitcoin-rs", "bitcoin_rs", rs_binary, [])
        pair = (core, candidate)
        observer = owner.enter_context(ThreadPoolExecutor(
            max_workers=1,
            initializer=signal.pthread_sigmask,
            initargs=(signal.SIG_BLOCK, CANCELLATION_SIGNALS),
        ))
        fixed_pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        descriptor = row(producer.rpc("getdescriptorinfo", f"pkh({fixed_pubkey})"))["descriptor"]
        address = text(rows(producer.rpc("deriveaddresses", descriptor))[0])
        hashes = rows(producer.rpc("generatetoaddress", FUNDING_HEIGHT, address))
        require(len(hashes) == FUNDING_HEIGHT, "producer returned the wrong funding block count")
        for block_hash in hashes:
            block = text(producer.rpc("getblock", block_hash, 0))
            for node in pair:
                accept(node, block)
        height = FUNDING_HEIGHT
        parent = text(hashes[-1])
        info = row(producer.rpc("getblock", parent, 1))
        coinbase = text(rows(info["tx"])[0])
        for node in pair:
            node.check_state(height, parent, set())
            wait_indexes(node, height, parent, address, coinbase)
        wif = fixture_wif()
        for index in range(SAMPLE_COUNT):
            timings: dict[str, dict[str, int]] = {node.name: {} for node in pair}
            sample: dict[str, object] = {"height": height + 1, "parent": parent,
                                         "timings_ns": timings, "complete": False}
            samples.append(sample)
            start = index * TRANSACTIONS_PER_BLOCK
            txs = {}
            for funding_hash in hashes[start : start + TRANSACTIONS_PER_BLOCK]:
                funding = row(producer.rpc("getblock", funding_hash, 1))
                prevout = {"txid": rows(funding["tx"])[0], "vout": 0}
                unsigned = producer.rpc("createrawtransaction", [prevout], {address: 49.9999})
                signed = row(producer.rpc("signrawtransactionwithkey", unsigned, [wif]))
                require(signed["complete"] is True, "producer could not sign the funding spend")
                raw = text(signed["hex"])
                txid = text(producer.rpc("sendrawtransaction", raw))
                require(txid not in txs, f"repeated fixture transaction {txid}")
                txs[txid] = raw
                for node in pair:
                    require(node.rpc("sendrawtransaction", raw) == txid, f"{node.name}: transaction mismatch")
            prepared = row(producer.rpc("generateblock", address, list(txs), False))
            block = text(prepared["hex"])
            raw_block = bytes.fromhex(block)
            require(len(raw_block) > 80 and raw_block[4:36][::-1].hex() == parent,
                    "producer candidate does not extend the shared tip")
            target = sha256d(raw_block[:80])[::-1].hex()
            require(target == prepared["hash"], "producer reported a different hash than its block bytes")
            sample.update(block=target, block_sha256=hashlib.sha256(raw_block).hexdigest(), txids=list(txs))
            accept(producer, block)
            mined = row(producer.rpc("getblock", target, 1))
            coinbase, *mined_txids = rows(mined["tx"])
            confirmed_coinbase = text(coinbase)
            require(mined_txids == list(txs), "producer block transactions do not match the fixture")
            for node in pair:
                node.check_state(height, parent, set(txs))
            order = pair if index % 2 == 0 else pair[::-1]
            sample["order"] = [node.name for node in order]
            template_context = None
            for node in order:
                measured = node.request("getblocktemplate", TEMPLATE_REQUEST)
                timings[node.name]["template"] = measured.received_ns - measured.started_ns
                template = row(measured.value)
                require((template["height"], template["previousblockhash"]) == (height + 1, parent),
                        f"{node.name}: template parent or height mismatch")
                entries = [row(entry) for entry in rows(template["transactions"])]
                require(len(entries) == len(txs) and {text(entry["txid"]): entry["data"] for entry in entries} == txs,
                        f"{node.name}: template transaction set or bytes mismatch")
                template_work = (template["bits"], template["coinbasevalue"])
                require(template_context is None or template_context == template_work,
                        "template difficulty or coinbase value differs")
                template_context = template_work
            height += 1
            for node in order:
                node.require_unknown(target)
                submit_and_observe(observer, node, block, height, parent, target, timings[node.name])
                node.check_state(height, target, set())
                wait_indexes(node, height, target, address, confirmed_coinbase)
            sample["complete"] = True
            parent = target


def summary(samples: list[dict[str, object]]) -> dict[str, object]:
    require(len(samples) == SAMPLE_COUNT and all(sample["complete"] is True for sample in samples),
            "incomplete sample set")
    result = {}
    for metric in METRICS:
        by_node = {}
        for name in ("core", "bitcoin_rs"):
            raw = [row(row(sample["timings_ns"])[name])[metric] for sample in samples]
            values = sorted(value for value in raw if type(value) is int and value > 0)
            require(len(values) == SAMPLE_COUNT, f"{name}: {metric} has an invalid sample")
            by_node[name] = {
                "sample_count": len(values),
                "p50": values[(50 * len(values) - 1) // 100],
                "p95": values[(95 * len(values) - 1) // 100],
                "p99": values[(99 * len(values) - 1) // 100],
                "max": values[-1],
            }
        result[metric] = {
            **by_node,
            "no_worse_than_core": all(by_node["bitcoin_rs"][key] <= by_node["core"][key]
                                      for key in ("p50", "p95", "p99", "max")),
        }
    return result


def interrupted(signum: int, _frame: object) -> None:
    global cancelled_signal
    cancelled_signal = signum


def publish_evidence(path: Path, evidence: dict[str, object]) -> None:
    """Publish once, with the cancellation cutoff at the pending-signal snapshot.

    The observer has joined before publication. After file fsync, blocking the
    cancellation signals also dispatches any queued CPython handlers. Signals
    pending at the snapshot still cancel; later signals cannot stop the link.
    """
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".mining-latency-") as private:
        receipt = Path(private) / "evidence.json"
        with receipt.open("x", encoding="utf-8") as output:
            json.dump(evidence, output, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        if evidence["outcome"] != "measured":
            os.link(receipt, path)
            return
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
        try:
            check_cancelled()
            pending = signal.sigpending() & CANCELLATION_SIGNALS
            if pending:
                raise BenchmarkCancelled(int(min(pending)))
            os.link(receipt, path)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def record_failure(evidence: dict[str, object], error: Exception) -> None:
    evidence.pop("summary", None)
    evidence["outcome"] = "failed"
    evidence["error"] = f"{type(error).__name__}: {error}"
    print(evidence["error"], file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the matched regtest mining latency microbenchmark.")
    parser.add_argument("--bitcoind-command", required=True, type=Path)
    parser.add_argument("--bitcoin-rs-command", required=True, type=Path)
    parser.add_argument("--candidate-build-receipt", required=True, type=Path,
                        help=f"trusted build receipt JSON on a responsive local filesystem "
                        f"({MAX_RECEIPT_BYTES // 1024} KiB limit, {RECEIPT_TIMEOUT}s FIFO timeout): "
                        "source_identity, build_command, executable_sha256")
    parser.add_argument("--executable-directory", type=Path, default=ROOT / ".outline" / "gates",
                        help="writable execution-enabled directory for private binary copies (default: %(default)s)")
    parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args()
    for signum in CANCELLATION_SIGNALS:
        signal.signal(signum, interrupted)
    core = args.bitcoind_command.resolve()
    node = args.bitcoin_rs_command.resolve()
    samples: list[dict[str, object]] = []
    producer_clock = int(time.time()) - 3600
    evidence: dict[str, object] = {
        "schema": "bitcoin-rs-regtest-mining-latency-v1", "scope": "microbenchmark",
        "profile": PROFILE, "unit": "ns", "percentiles": "nearest-rank",
        "new_tip_boundary": "submitblock RPC dispatch to active waitfornewblock response, not index readiness",
        "fixture_mock_time": producer_clock, "funding_height": FUNDING_HEIGHT,
        "transactions_per_block": TRANSACTIONS_PER_BLOCK,
        "candidate": str(node), "reference": str(core), "samples": samples,
    }
    if os.path.lexists(args.evidence):
        print(f"evidence path already exists: {args.evidence}", file=sys.stderr)
        return 1
    try:
        check_cancelled()
        reference_digest = verify_reference(core)
        evidence["reference_sha256"] = reference_digest
        candidate_digest = sha256(node)
        evidence["candidate_sha256"] = candidate_digest
        evidence["candidate_build_receipt"] = candidate_build_receipt(args.candidate_build_receipt, candidate_digest)
        args.executable_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (
            tempfile.TemporaryDirectory(prefix="bitcoin-rs-mining-latency-") as data,
            tempfile.TemporaryDirectory(dir=args.executable_directory, prefix="mining-latency-exec-") as executables,
        ):
            staging = Path(executables)
            core_copy = copy_verified_executable(core, staging / "bitcoind", reference_digest)
            candidate_copy = copy_verified_executable(node, staging / "candidate", candidate_digest)
            run_benchmark(Path(data), core_copy, candidate_copy, producer_clock, samples)
        check_cancelled()
        require(sha256(node) == candidate_digest, "candidate executable changed during the run")
        require(sha256(core) == reference_digest, "reference executable changed during the run")
        evidence["summary"] = summary(samples)
        evidence["outcome"] = "measured"
    except (BenchmarkError, OSError, http.client.HTTPException, subprocess.TimeoutExpired,
            ValueError, KeyError, IndexError, TypeError) as error:
        record_failure(evidence, error)
    try:
        try:
            publish_evidence(args.evidence, evidence)
        except BenchmarkCancelled as error:
            record_failure(evidence, error)
            publish_evidence(args.evidence, evidence)
    except OSError as error:
        print(f"could not publish evidence to {args.evidence}: {error}", file=sys.stderr)
        return 1
    print(f"mining latency evidence: {args.evidence}")
    return int(evidence["outcome"] != "measured")


if __name__ == "__main__":
    sys.exit(main())
