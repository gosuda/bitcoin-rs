import argparse
import base64
import http.client
import json
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Generator, Iterable
from contextlib import closing, contextmanager, suppress
from pathlib import Path

MAX_REPLY = 8_001_024
MAX_HISTORY = 256 << 20
MAX_MEMPOOL = 32 << 20


def fields(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError("expected object")
    return value


def number(value: object, maximum: int = 2**64 - 1) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid count")
    return value


def hex_text(value: object, size: int | None = None) -> str:
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]+", value):
        raise ValueError("invalid hex")
    if len(value) % 2 or (size is not None and len(value) != size):
        raise ValueError("invalid length")
    return value


class Node:
    def __init__(self, port: int, auth: bytes, deadline: float):
        if not 1 <= port <= 65535 or b":" not in auth or len(auth) > 4096:
            raise ValueError("invalid connection parameters")
        self.port = port
        self.headers = {
            "Authorization": "Basic " + base64.b64encode(auth).decode("ascii"),
            "Content-Type": "application/json",
        }
        self.deadline = deadline
        self._lock = threading.Lock()
        self._socket: socket.socket | None = None
        self._watching = False

    def remaining(self) -> float:
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    @contextmanager
    def _watch_deadline(self) -> Generator[None, None, None]:
        if self._watching:
            yield
            return
        if self.remaining() > threading.TIMEOUT_MAX:
            raise OverflowError
        stopped = threading.Event()

        def interrupt() -> None:
            if stopped.wait(self.deadline - time.monotonic()):
                return
            with self._lock, suppress(OSError):
                if self._socket is not None:
                    socket.socket.shutdown(self._socket, socket.SHUT_RDWR)

        watchdog = threading.Thread(target=interrupt, daemon=True)
        watchdog.start()
        self._watching = True
        try:
            yield
        finally:
            stopped.set()
            watchdog.join(timeout=1)
            self._watching = False
            if watchdog.is_alive():
                raise TimeoutError

    def rpc(self, method: str, *params: object) -> object:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        )
        with (
            self._watch_deadline(),
            closing(
                http.client.HTTPConnection(
                    "127.0.0.1", self.port, timeout=self.remaining()
                )
            ) as conn,
        ):
            conn.connect()
            with self._lock:
                self.remaining()
                self._socket = conn.sock
            try:
                conn.request("POST", "/", body, self.headers)
                with conn.getresponse() as response:
                    if response.status != 200:
                        raise ValueError("RPC refused")
                    raw = response.read(MAX_REPLY + 1)
            finally:
                with self._lock:
                    self._socket = None
                self.remaining()
        if len(raw) > MAX_REPLY:
            raise ValueError("RPC response exceeds limit")
        reply = fields(json.loads(raw))
        if number(reply["id"]) != 1 or reply.get("error") is not None:
            raise ValueError("invalid RPC response")
        return reply["result"]

    def tip(self) -> tuple[int, str]:
        info = fields(self.rpc("getblockchaininfo"))
        if info["chain"] != "regtest":
            raise ValueError("requires regtest")
        height = number(info["blocks"], 100_000)
        best = hex_text(info["bestblockhash"], 64)
        deployments = fields(self.rpc("getdeploymentinfo", best))
        flags = deployments.get("script_flags")
        if not isinstance(flags, list) or any(
            not isinstance(flag, str) or flag in ("P2MR", "P2MR_PQSIG")
            for flag in flags
        ):
            raise ValueError("unsupported rule profile")
        return height, best

    def mempool(self) -> tuple[int, set[str]]:
        view = fields(self.rpc("getrawmempool", False, True))
        ids = view["txids"]
        if not isinstance(ids, list) or len(ids) > 10_000:
            raise ValueError("invalid mempool size")
        unique = {hex_text(txid, 64) for txid in ids}
        if len(unique) != len(ids):
            raise ValueError("duplicate transaction")
        return number(view["mempool_sequence"]), unique

    def verify(self, tip: tuple[int, str], pool: tuple[int, set[str]]) -> None:
        if self.mempool() != pool or self.tip() != tip:
            raise ValueError("observation changed")
        self.remaining()

    def block(self, height: int) -> str:
        block_hash = hex_text(self.rpc("getblockhash", height), 64)
        return hex_text(self.rpc("getblock", block_hash, 0))


def write_lines(path: Path, lines: Iterable[str], limit: int) -> None:
    with path.open("wb") as stream:
        for line in lines:
            if stream.tell() + len(line) + 1 > limit:
                raise ValueError("input exceeds limit")
            stream.write(line.encode("ascii") + b"\n")


def observe(node: Node, binary: Path, age: int, burst: int) -> str:
    with node._watch_deadline():
        tip = node.tip()
        height, anchor = tip
        pool = node.mempool()
        with tempfile.TemporaryDirectory() as directory:
            blocks = Path(directory) / "blocks.hex"
            mempool = Path(directory) / "mempool.hex"
            write_lines(blocks, (node.block(h) for h in range(height + 1)), MAX_HISTORY)
            transactions = (
                f"{txid} {hex_text(node.rpc('getrawtransaction', txid, False))}"
                for txid in pool[1]
            )
            write_lines(mempool, transactions, MAX_MEMPOOL)
            result = subprocess.run(
                [
                    binary.resolve(),
                    "--network=regtest",
                    "--rule-profile=bitcoin",
                    f"--height={height}",
                    f"--block-hash={anchor}",
                    f"--blocks={blocks}",
                    f"--mempool={mempool}",
                    f"--dormant-blocks={age}",
                    f"--scratch-dir={directory}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=node.remaining(),
            )
            node.verify(tip, pool)
    return metrics(fields(json.loads(result.stdout)), tip, age, burst)


def metrics(
    report: dict[str, object], tip: tuple[int, str], age: int, burst: int
) -> str:
    observed = number(report["height"]), hex_text(report["block_hash"], 64)
    if (
        report["network"] != "regtest"
        or report["history_complete"] is not True
        or observed != tip
    ):
        raise ValueError("incomplete or mismatched replay")
    dormant = fields(report["dormant_p2pk"])
    at_rest = fields(fields(report["by_level"])["EXPOSED_AT_REST"])
    if number(dormant["min_blocks"]) != age:
        raise ValueError("mismatched threshold")
    values = {"height": tip[0]}
    for unit in ("outputs", "sats"):
        values[f"at_rest_{unit}"] = number(at_rest[unit])
        for source in ("tip", "mempool"):
            values[f"dormant_p2pk_{source}_{unit}"] = number(
                fields(dormant[source])[unit]
            )
    for source in ("tip", "mempool"):
        name = f"dormant_p2pk_{source}"
        values[f"{name}_burst"] = int(values[f"{name}_outputs"] >= burst)
    return "".join(
        f"# TYPE bitcoin_exposure_{key} gauge\nbitcoin_exposure_{key} {count}\n"
        for key, count in values.items()
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read a regtest RPC user:password line on stdin"
    )
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--dormant-blocks", type=int, required=True)
    parser.add_argument("--burst-outputs", type=int, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    args = parser.parse_args()
    if (
        not 1 <= args.dormant_blocks <= 2**32 - 1
        or min(args.burst_outputs, args.timeout_seconds) < 1
    ):
        parser.error("supply a positive u32 age, output threshold and time limit")
    try:
        auth = sys.stdin.buffer.readline(4098).rstrip(b"\r\n")
        node = Node(args.rpc_port, auth, time.monotonic() + args.timeout_seconds)
        text = observe(node, args.binary, args.dormant_blocks, args.burst_outputs)
    except (
        OSError,
        ValueError,
        TypeError,
        LookupError,
        OverflowError,
        RecursionError,
        http.client.HTTPException,
        subprocess.SubprocessError,
    ):
        print(
            "Regtest observation failed or changed; no metrics emitted.",
            file=sys.stderr,
        )
        return 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
