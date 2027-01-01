import hashlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import redirect_stderr, redirect_stdout
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

TOOL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOL))
observer = import_module("observe_regtest")
sys.path.pop(0)

GENESIS = (
    (TOOL.parent / "p2pk-scan/examples/regtest-p2pk.blocks.hex")
    .read_text()
    .splitlines()[0]
)
HEADER = bytes.fromhex(GENESIS)[:80]
ANCHOR = hashlib.sha256(hashlib.sha256(HEADER).digest()).digest()[::-1].hex()
DEFAULT_SCRIPT_FLAGS = ("NULLDUMMY", "P2SH", "TAPROOT", "WITNESS")


def report() -> dict[str, object]:
    return {
        "network": "regtest",
        "history_complete": True,
        "height": 0,
        "block_hash": ANCHOR,
        "by_level": {"EXPOSED_AT_REST": {"sats": 5500, "outputs": 5}},
        "dormant_p2pk": {
            "min_blocks": 144,
            "tip": {"outputs": 2, "sats": 7500},
            "mempool": {"outputs": 3, "sats": 4000},
        },
    }


class Replay(observer.Node):
    def __init__(
        self,
        final_hash: str = ANCHOR,
        sequence: int = 1,
        ids: tuple[str, ...] = (),
        script_flags: tuple[str, ...] = DEFAULT_SCRIPT_FLAGS,
    ):
        super().__init__(1, b"fixture:only", time.monotonic() + 10)
        self.final_hash = final_hash
        self.final_pool = sequence, list(ids)
        self.script_flags = list(script_flags)
        self.export_rpcs: list[tuple[str, tuple[object, ...]]] = []
        self.replayed = False

    def replay(
        self, args: list[str | Path], **_: object
    ) -> subprocess.CompletedProcess[bytes]:
        self.replayed = True
        return subprocess.CompletedProcess(args, 0, json.dumps(report()).encode())

    def rpc(self, method: str, *params: object) -> object:
        anchor = self.final_hash if self.replayed else ANCHOR
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 0, "bestblockhash": anchor}
        if method == "getdeploymentinfo" and params == (anchor,):
            return {"script_flags": self.script_flags}
        if method == "getrawmempool" and params == (False, True):
            sequence, ids = self.final_pool if self.replayed else (1, [])
            return {"txids": ids, "mempool_sequence": sequence}
        if method == "getblockhash" and params == (0,):
            self.export_rpcs.append((method, params))
            return ANCHOR
        if method == "getblock" and params == (ANCHOR, 0):
            self.export_rpcs.append((method, params))
            return GENESIS
        raise AssertionError(method)


class ObservationTests(unittest.TestCase):
    def test_reject_changed_endpoints_before_publishing(self) -> None:
        for node in (
            Replay(final_hash="01" * 32),
            Replay(sequence=3),
            Replay(ids=("ab" * 32,)),
        ):
            with (
                self.subTest(node=node),
                patch.object(subprocess, "run", node.replay),
                redirect_stdout(io.StringIO()) as stdout,
            ):
                with self.assertRaises(ValueError):
                    observer.observe(node, Path("census"), 144, 3)
                self.assertTrue(node.replayed)
                self.assertEqual(stdout.getvalue(), "")

    def test_rejects_experimental_p2mr_rule_profile_before_replay(self) -> None:
        for flags in (
            ("NULLDUMMY", "P2MR", "P2SH", "TAPROOT", "WITNESS"),
            ("NULLDUMMY", "P2MR_PQSIG", "P2SH", "TAPROOT", "WITNESS"),
            ("NULLDUMMY", "P2MR", "P2MR_PQSIG", "P2SH", "TAPROOT", "WITNESS"),
        ):
            node = Replay(script_flags=flags)
            with (
                self.subTest(flags=flags),
                patch.object(
                    tempfile,
                    "TemporaryDirectory",
                    side_effect=AssertionError("scratch directory must not open"),
                ) as scratch,
                patch.object(subprocess, "run", node.replay),
                redirect_stdout(io.StringIO()) as stdout,
            ):
                with self.assertRaises(ValueError):
                    observer.observe(node, Path("census"), 144, 3)
                scratch.assert_not_called()
                self.assertEqual(node.export_rpcs, [])
                self.assertFalse(node.replayed)
                self.assertEqual(stdout.getvalue(), "")

    def test_cli_publishes_only_stable_replays(self) -> None:
        argv = [
            "observe_regtest.py",
            "--rpc-port=18443",
            "--binary=census",
            "--dormant-blocks=144",
            "--burst-outputs=3",
        ]
        for node, status in ((Replay(), 0), (Replay(sequence=3), 1)):
            with (
                self.subTest(status=status),
                io.TextIOWrapper(io.BytesIO(b"fixture:only\n")) as stdin,
                patch.object(sys, "stdin", stdin),
                patch.object(sys, "argv", argv),
                patch.object(observer, "Node", return_value=node),
                patch.object(subprocess, "run", node.replay),
                redirect_stdout(io.StringIO()) as stdout,
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(observer.main(), status)
                self.assertTrue(node.replayed)
                if status:
                    self.assertEqual(stdout.getvalue(), "")
                else:
                    samples = [
                        line
                        for line in stdout.getvalue().splitlines()
                        if not line.startswith("#")
                    ]
                    self.assertEqual(len(samples), 9)
                    self.assertIn("bitcoin_exposure_height 0", samples)

    def test_rpc_deadline_interrupts_trickling_headers_and_body(self) -> None:
        for prefix in (
            b"HTTP/1.0 200 OK\r\nX-Pad: ",
            b'HTTP/1.0 200 OK\r\nContent-Length: 128\r\n\r\n{"id":1,"result":1}',
        ):
            with (
                self.subTest(prefix=prefix),
                socket.create_server(("127.0.0.1", 0)) as listener,
                ThreadPoolExecutor(max_workers=1) as worker,
            ):
                listener.settimeout(2)
                port = listener.getsockname()[1]
                deadline = time.monotonic() + 0.4
                node = observer.Node(port, b"fixture:only", deadline)
                call = worker.submit(node.rpc, "getblockchaininfo")
                client, _ = listener.accept()
                with client:
                    client.settimeout(2)
                    self.assertTrue(client.recv(4096))
                    client.sendall(prefix)
                    for _ in range(30):
                        if wait([call], timeout=0.05).done:
                            break
                        try:
                            client.sendall(b" ")
                        except ConnectionError:
                            break
                    self.assertTrue(wait([call], timeout=0.2).done)
                    with self.assertRaises(TimeoutError):
                        call.result(timeout=0)
                    self.assertGreaterEqual(time.monotonic(), deadline)
                    self.assertLess(time.monotonic(), deadline + 1)

    def test_bursts_are_inclusive_and_separate_from_confirmed_balances(self) -> None:
        for limit in range(1, 6):
            sample = observer.metrics(report(), (0, ANCHOR), 144, limit)
            self.assertNotIn(ANCHOR, sample)
            values = dict(
                line.split() for line in sample.splitlines() if not line.startswith("#")
            )
            self.assertEqual(values["bitcoin_exposure_at_rest_outputs"], "5")
            for source, count in (("tip", 2), ("mempool", 3)):
                self.assertEqual(
                    values[f"bitcoin_exposure_dormant_p2pk_{source}_burst"],
                    str(int(limit <= count)),
                )

    def test_incomplete_or_malformed_counts_cannot_form_a_sample(self) -> None:
        for change in (
            {"history_complete": False},
            {"network": "mainnet"},
            {"block_hash": "11" * 32},
            {"height": False},
            {"by_level": {"EXPOSED_AT_REST": {"outputs": 0, "sats": -1}}},
            {"dormant_p2pk": {"min_blocks": 145}},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                observer.metrics(report() | change, (0, ANCHOR), 144, 3)

    def test_bad_arguments_cannot_emit_a_sample_or_echo_stdin(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                TOOL / "observe_regtest.py",
                "--rpc-port=0",
                "--binary=unused",
                "--dormant-blocks=144",
                "--burst-outputs=3",
            ],
            input=b"fixture:private\n",
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"private", result.stderr)

    def test_archive_limit_includes_newlines(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "archive"
            observer.write_lines(path, ["aa", "bb"], 6)
            self.assertEqual(path.read_bytes(), b"aa\nbb\n")
            with self.assertRaises(ValueError):
                observer.write_lines(path, ["aa", "bb"], 5)
