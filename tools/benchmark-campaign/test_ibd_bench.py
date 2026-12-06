#!/usr/bin/env python3
"""Unit tests for tools/benchmark-campaign/ibd_bench.py."""

from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from evidence import ContractError  # noqa: E402
from test_evidence import skip_unless_tempdir_publishable  # noqa: E402
from ibd_bench import (  # noqa: E402
    CAMPAIGN_SCHEMA,
    COMPARE_SCHEMA,
    ArchiveCorpus,
    DeterministicCorpusPeerServer,
    MSG_WITNESS_BLOCK,
    build_version_payload,
    compare_reports,
    double_sha256,
    encode_varint,
    frame_p2p_message,
    load_core_framed_corpus,
    main as ibd_main,
    _run_binary_p2p_arm,
    indexes_ready,
    parse_prometheus_text,
)

_CHATTY_NODE = '''import http.server, json, sys
args = sys.argv[1:]
rpc = args[args.index("--rpc-bind") + 1].rsplit(":", 1)
sys.stdout.write("x" * (4 << 20))
sys.stdout.flush()

class Rpc(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"result": {"blocks": 0}, "error": None}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

http.server.HTTPServer((rpc[0], int(rpc[1])), Rpc).serve_forever()
'''


def _sample_report(
    *,
    backend: str = "rocksdb",
    dbcache_mb: int = 256,
    corpus_id: str = "synthetic.spend-heavy.100x64",
    tip_p50: int = 200_000_000,
    idx_p50: int = 260_000_000,
    blocks_per_sec: float = 320.0,
    rss_bytes: int = 64 * 1024 * 1024,
) -> dict[str, object]:
    return {
        "schema": CAMPAIGN_SCHEMA,
        "revision": {"commit": "abc123", "branch": "dev", "dirty": False},
        "harness_result": {
            "schema": "ibd-harness-result-v1",
            "backend": backend,
            "dbcache_mb": dbcache_mb,
            "workloads": [
                {
                    "mode": "local-indexed",
                    "corpus": {"id": corpus_id},
                    "summary": {
                        "tip_wall_ns": {"n": 3, "p50": tip_p50, "p95": tip_p50, "p99": tip_p50, "max": tip_p50},
                        "index_ready_wall_ns": {"n": 3, "p50": idx_p50, "p95": idx_p50, "p99": idx_p50, "max": idx_p50},
                        "throughput_tip_p50": {"blocks_per_sec": blocks_per_sec},
                        "rss_peak_bytes": {"n": 3, "p50": rss_bytes},
                    },
                }
            ],
        },
    }


def _read_p2p_msg(sock: socket.socket, magic: bytes) -> tuple[str, bytes]:
    hdr = b""
    while len(hdr) < 24:
        chunk = sock.recv(24 - len(hdr))
        assert chunk
        hdr += chunk
    assert hdr[:4] == magic
    cmd = hdr[4:16].rstrip(b"\x00").decode("ascii")
    length = struct.unpack_from("<I", hdr, 16)[0]
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        assert chunk
        payload += chunk
    return cmd, payload


class IbdBenchTests(unittest.TestCase):
    def test_parse_prometheus_text(self) -> None:
        text = """
# HELP node_window_verify_seconds verify duration
# TYPE node_window_verify_seconds histogram
node_window_verify_seconds_sum 1.25
node_window_verify_seconds_count 10
storage_writes_total{backend="rocksdb",durability="atomic"} 42
"""
        parsed = parse_prometheus_text(text)
        self.assertEqual(parsed["node_window_verify_seconds_sum"], 1.25)
        self.assertEqual(parsed["node_window_verify_seconds_count"], 10.0)
        self.assertEqual(parsed['storage_writes_total{backend="rocksdb",durability="atomic"}'], 42.0)

    def test_compare_reports_computes_ratios_and_refuses_unmatched(self) -> None:
        base = _sample_report(tip_p50=200_000_000, idx_p50=300_000_000, blocks_per_sec=320.0)
        cand = _sample_report(tip_p50=100_000_000, idx_p50=150_000_000, blocks_per_sec=640.0)
        result, md = compare_reports(base, cand)
        self.assertEqual(result["schema"], COMPARE_SCHEMA)
        row = result["comparisons"][0]
        self.assertAlmostEqual(row["tip_p50_ratio_cand_over_base"], 0.5)
        self.assertAlmostEqual(row["index_ready_p50_ratio_cand_over_base"], 0.5)
        self.assertAlmostEqual(row["blocks_per_sec_ratio_cand_over_base"], 2.0)
        self.assertIn("`local-indexed`", md)

        wrong_cache = _sample_report(dbcache_mb=512)
        with self.assertRaises(ContractError):
            compare_reports(base, wrong_cache)

        wrong_corpus = _sample_report(corpus_id="synthetic.coinbase.0x64")
        with self.assertRaises(ContractError):
            compare_reports(base, wrong_corpus)

    def test_compare_refuses_a_missing_workload_mode(self) -> None:
        base = _sample_report()
        cand = _sample_report()
        cand["harness_result"]["workloads"] = []  # type: ignore[index]
        with self.assertRaises(ContractError):
            compare_reports(base, cand)

    def test_compare_reads_binary_corpus_identity_from_the_document(self) -> None:
        def binary_doc(archive_sha256: str) -> dict[str, object]:
            return {
                "schema": CAMPAIGN_SCHEMA,
                "backend": "rocksdb",
                "dbcache_mb": 256,
                "corpus": {"archive_sha256": archive_sha256, "stop_height": 10},
                "workloads": [
                    {"mode": "p2p-loopback", "summary": {"tip_wall_ns": {"p50_ns": 1}}},
                ],
            }

        compare_reports(binary_doc("aa"), binary_doc("aa"))
        with self.assertRaises(ContractError):
            compare_reports(binary_doc("aa"), binary_doc("bb"))

    def test_unmatched_comparison_is_labelled_diagnostic(self) -> None:
        base = _sample_report()
        cand = _sample_report(dbcache_mb=512)
        result, md = compare_reports(base, cand, allow_unmatched=True)
        self.assertFalse(result["matched"])
        self.assertTrue(result["mismatches"])
        self.assertIn("DIAGNOSTIC-UNMATCHED", md)

    def test_index_readiness_covers_a_scriptindex_only_node(self) -> None:
        ready = {"capabilities": [{"id": "txindex", "enabled": True, "state": "Ready"}]}
        catching_up = {
            "capabilities": [
                {
                    "id": "txindex",
                    "enabled": True,
                    "state": {"CatchingUp": {"processed_height": 5, "target_height": 10}},
                }
            ]
        }
        # scriptindex only: getindexinfo has no rows, readiness comes from getcapabilities.
        self.assertTrue(indexes_ready(ready, {}, 10))
        self.assertFalse(indexes_ready(catching_up, {}, 10))
        # txindex row behind the stop height is not ready even if the aggregate is.
        behind = {"txindex": {"synced": True, "best_block_height": 9}}
        self.assertFalse(indexes_ready(ready, behind, 10))
        disabled = {"capabilities": [{"id": "txindex", "enabled": False, "state": "Disabled"}]}
        self.assertFalse(indexes_ready(disabled, {}, 10))

    def test_non_genesis_corpus_is_refused(self) -> None:
        magic = bytes.fromhex("fabfb5da")
        block = b"\x01\x00\x00\x00" + b"\x00" * 76 + b"\x01\x00"
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "corpus.dat"
            manifest = Path(tmp) / "manifest.json"
            archive.write_bytes(magic + struct.pack("<I", len(block)) + block)
            manifest.write_text(
                json.dumps(
                    {
                        "network": "regtest",
                        "network_magic": magic.hex(),
                        "blocks": [{"height": 500, "payload_length": len(block)}],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ContractError):
                load_core_framed_corpus(archive, manifest)

    def test_load_corpus_and_deterministic_peer_server(self) -> None:
        magic = bytes.fromhex("fabfb5da")
        header0 = b"\x01\x00\x00\x00" + b"\x00" * 76
        block0 = header0 + b"\x01\x00"
        h0 = double_sha256(header0)
        header1 = b"\x01\x00\x00\x00" + h0 + b"\x11" * 44
        block1 = header1 + b"\x01\x00"
        h1 = double_sha256(header1)

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "corpus.dat"
            manifest = Path(tmp) / "manifest.json"
            rec0 = magic + struct.pack("<I", len(block0)) + block0
            rec1 = magic + struct.pack("<I", len(block1)) + block1
            archive.write_bytes(rec0 + rec1)
            manifest.write_text(
                json.dumps(
                    {
                        "network": "regtest",
                        "network_magic": magic.hex(),
                        "blocks": [
                            {"height": 0, "payload_length": len(block0)},
                            {"height": 1, "payload_length": len(block1)},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            corpus: ArchiveCorpus = load_core_framed_corpus(archive, manifest)
            self.assertEqual(corpus.stop_height, 1)
            self.assertEqual(len(corpus.ordered_hashes_le), 2)

        server = DeterministicCorpusPeerServer(corpus)
        server.start()
        try:
            with socket.create_connection(server.address, timeout=5.0) as client:
                cmd, _ = _read_p2p_msg(client, magic)
                self.assertEqual(cmd, "version")
                client.sendall(frame_p2p_message(magic, "version", build_version_payload(0)))
                seen = []
                while len(seen) < 3:
                    c, _ = _read_p2p_msg(client, magic)
                    seen.append(c)
                self.assertIn("verack", seen)
                client.sendall(frame_p2p_message(magic, "verack", b""))
                c, _ = _read_p2p_msg(client, magic)
                self.assertEqual(c, "sendheaders")

                # Request headers starting from genesis
                getheaders = struct.pack("<I", 70016) + encode_varint(1) + h0 + b"\x00" * 32
                client.sendall(frame_p2p_message(magic, "getheaders", getheaders))
                c, hdr_payload = _read_p2p_msg(client, magic)
                self.assertEqual(c, "headers")
                self.assertGreater(len(hdr_payload), 80)

                # Request block1 twice to verify duplicate request tracking
                inv = encode_varint(1) + struct.pack("<I", MSG_WITNESS_BLOCK) + h1
                client.sendall(frame_p2p_message(magic, "getdata", inv))
                c, blk_payload = _read_p2p_msg(client, magic)
                self.assertEqual(c, "block")
                self.assertEqual(blk_payload, block1)

                client.sendall(frame_p2p_message(magic, "getdata", inv))
                c, blk_payload2 = _read_p2p_msg(client, magic)
                self.assertEqual(c, "block")
                self.assertEqual(blk_payload2, block1)
        finally:
            server.stop()

        self.assertEqual(server.stats.unique_blocks_served, 1)
        self.assertEqual(server.stats.blocks_served, 2)
        self.assertEqual(server.stats.duplicate_block_requests, 1)

    def test_binary_arm_survives_more_node_output_than_a_pipe_holds(self) -> None:
        genesis = b"\x00" * 80
        genesis_hash = double_sha256(genesis)
        corpus = ArchiveCorpus(
            network="regtest",
            magic=bytes.fromhex("fabfb5da"),
            genesis_hash_le=genesis_hash,
            blocks_by_hash_le={genesis_hash: genesis},
            ordered_hashes_le=[genesis_hash],
            headers_by_height=[genesis],
            heights_by_hash_le={genesis_hash: 0},
            stop_height=0,
            stop_hash_hex=genesis_hash[::-1].hex(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            node = Path(tmp) / "chatty-node"
            node.write_text(f"#!{sys.executable}\n" + _CHATTY_NODE, encoding="utf-8")
            node.chmod(0o700)
            run = _run_binary_p2p_arm(
                node,
                corpus,
                dbcache_mb=16,
                backend="rocksdb",
                txindex=False,
                scriptindex="off",
                blockfilterindex=False,
                seed_datadir=None,
                timeout_s=20.0,
            )
        self.assertIsInstance(run["tip_wall_ns"], int)

    def test_compare_cli_publishes_json_and_markdown(self) -> None:
        skip_unless_tempdir_publishable(self)
        base = _sample_report(tip_p50=200_000_000)
        cand = _sample_report(tip_p50=150_000_000)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o755)
            base_path = root / "base.json"
            cand_path = root / "cand.json"
            json_out = root / "compare.json"
            md_out = root / "compare.md"
            base_path.write_text(json.dumps(base), encoding="utf-8")
            cand_path.write_text(json.dumps(cand), encoding="utf-8")
            rc = ibd_main(
                [
                    "compare",
                    "--baseline",
                    str(base_path),
                    "--candidate",
                    str(cand_path),
                    "--json-out",
                    str(json_out),
                    "--markdown-out",
                    str(md_out),
                ]
            )
            self.assertEqual(rc, 0)
            published = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(published["schema"], COMPARE_SCHEMA)
            self.assertIn("`local-indexed`", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
