import hashlib
import subprocess
import sys
import tempfile
import time
import unittest
from importlib import import_module
from pathlib import Path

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
        self, final_hash: str = ANCHOR, sequence: int = 1, ids: tuple[str, ...] = ()
    ):
        super().__init__(1, b"fixture:only", time.monotonic() + 10)
        self.hashes = iter([ANCHOR, final_hash])
        self.views = iter([(1, []), (sequence, list(ids))])

    def rpc(self, method: str, *params: object) -> object:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": 0, "bestblockhash": next(self.hashes)}
        if method == "getrawmempool" and params == (False, True):
            sequence, ids = next(self.views)
            return {"txids": ids, "mempool_sequence": sequence}
        raise AssertionError(method)


class ObservationTests(unittest.TestCase):
    def test_reject_changed_endpoints_before_publishing(self) -> None:
        for node in (
            Replay(final_hash="01" * 32),
            Replay(sequence=3),
            Replay(ids=("ab" * 32,)),
        ):
            tip = node.tip()
            pool = node.mempool()
            with self.subTest(node=node), self.assertRaises(ValueError):
                node.verify(tip, pool)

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
