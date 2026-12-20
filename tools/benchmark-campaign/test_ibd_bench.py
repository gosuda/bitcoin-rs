#!/usr/bin/env python3
"""Unit tests for tools/benchmark-campaign/ibd_bench.py."""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import call, patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from evidence import ContractError  # noqa: E402
from ibd_bench import (  # noqa: E402
    CAMPAIGN_SCHEMA,
    COMPARE_SCHEMA,
    ArchiveCorpus,
    DeterministicCorpusPeerServer,
    MSG_WITNESS_BLOCK,
    _binary_temp_mount,
    _mount_identity,
    _probe_binary_identity,
    _require_genesis_corpus_work,
    _require_terminal_tip,
    _run_binary_p2p_arm,
    _scrape_metrics,
    _seed_boundary,
    build_version_payload,
    compare_reports,
    double_sha256,
    encode_varint,
    frame_p2p_message,
    indexes_ready,
    load_core_framed_corpus,
    main as ibd_main,
    parse_prometheus_text,
)
from test_evidence import skip_unless_tempdir_publishable  # noqa: E402

_FULL_VALIDATION = """import argparse
parser = argparse.ArgumentParser(allow_abbrev=False)
validation = parser.add_mutually_exclusive_group(required=True)
validation.add_argument("--validation-mode", choices=["full"])
validation.add_argument("--assume-valid-height")
settings, _ = parser.parse_known_args()
if settings.validation_mode != "full":
    parser.error("replay requires full validation")
"""

_CHATTY_NODE = _FULL_VALIDATION + '''import http.server, json, sys, threading
args = sys.argv[1:]
assert "--v2transport=false" in args
rpc = args[args.index("--rpc-bind") + 1].rsplit(":", 1)
metrics = args[args.index("--metrics-bind") + 1].rsplit(":", 1)
if CHATTER_BYTES:
    sys.stdout.write("x" * CHATTER_BYTES)
    sys.stdout.flush()

class Rpc(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if REJECT_FIRST_AUTH and not getattr(self.server, "auth_rejected", False):
            self.server.auth_rejected = True
            self.send_error(401, "private RPC challenge")
            return
        body = json.dumps({"result": {"blocks": globals().get("HEIGHT", 0), "bestblockhash": TIP}, "error": None}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/metrics":
            self.send_error(404, "no metrics endpoint")
            return
        body = b"ibd_bench_stub_metric 1\\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

if SERVE_METRICS:
    threading.Thread(
        target=http.server.HTTPServer((metrics[0], int(metrics[1])), Metrics).serve_forever,
        daemon=True,
    ).start()
http.server.HTTPServer((rpc[0], int(rpc[1])), Rpc).serve_forever()
'''


_MAINNET_GENESIS_HEADER = bytes.fromhex(
    "01000000" + "00" * 32 + "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    + "29ab5f49ffff001d1dac2b7c"
)
_MAINNET_GENESIS_WORK = 0x100010001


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
    revision = {"source": "binary-build", "commit": "ab" * 20, "branch": "dev", "dirty": False}
    return {
        "schema": CAMPAIGN_SCHEMA,
        "revision": revision.copy(),
        "harness_binary_sha256": "78" * 32,
        "harness_result": {
            "schema": "ibd-harness-result-v1",
            "revision": revision,
            "backend": backend,
            "dbcache_mb": dbcache_mb,
            "delivery": "in-order",
            "peers": 4,
            "toolchain": {
                "source_commit": revision["commit"], "opt_level": "3",
                "profile": "release", "features": "test-seam", "allocator": "system",
                "rustc_version": "rustc 1.99.0", "os": "linux", "os_release": "6.8", "arch": "x86_64",
            },
            "mount": {"device": "/dev/sda", "mount_point": "/", "fstype": "ext4", "options": "rw"},
            "workloads": [
                {
                    "mode": "local-indexed",
                    "identity": {
                        "binary_sha256": "78" * 32,
                        "config_sha256": "12" * 32, "hardware": "CPU x8", "durability": "atomic-batch",
                    },
                    "corpus": {
                        "id": corpus_id,
                        "manifest_sha256": "34" * 32,
                        "start_height": 0,
                        "stop_height": 64,
                        "stop_hash": "56" * 32,
                    },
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


def _sh_quote(path: Path) -> str:
    return "'" + str(path).replace("'", "'\\''") + "'"


def _hanging_harness_source(own_pid_file: Path, child_pid_file: Path) -> str:
    return (
        "#!/bin/sh\n"
        f"echo $$ > {_sh_quote(own_pid_file)}\n"
        "sleep 600 &\n"
        f"echo $! > {_sh_quote(child_pid_file)}\n"
        "wait\n"
    )


def _hanging_harness_argv(root: Path) -> tuple[list[str], Path, Path]:
    harness = root / "hanging-harness"
    own_pid_file = root / "harness.pid"
    child_pid_file = root / "grandchild.pid"
    harness.write_text(
        _hanging_harness_source(own_pid_file, child_pid_file), encoding="utf-8"
    )
    harness.chmod(0o700)
    return [str(harness)], own_pid_file, child_pid_file


def _hanging_binary_source(pid_file: Path) -> str:
    return (
        f"#!{sys.executable}\n"
        "import hashlib, json, os, subprocess, sys, time\n"
        "from pathlib import Path\n"
        f"PID_FILE = {str(pid_file)!r}\n"
        f"{_FULL_VALIDATION}"
        "if '--benchmark-identity' in sys.argv:\n"
        "    print(json.dumps({\n"
        "        'identity': {\n"
        "            'binary_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),\n"
        "            'config_sha256': 'ab' * 32, 'hardware': 'fixture CPU', 'durability': 'atomic',\n"
        "        },\n"
        "        'revision': {'source': 'binary-build', 'commit': '12' * 20, 'dirty': False},\n"
        "        'toolchain': dict.fromkeys(('profile', 'opt_level', 'rustc_version',\n"
        "            'features', 'allocator', 'os', 'arch'), 'fixture'),\n"
        "    }))\n"
        "    sys.exit(0)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])\n"
        "Path(PID_FILE).write_text(f'{os.getpid()}\\n{child.pid}\\n', encoding='utf-8')\n"
        "time.sleep(600)\n"
    )


def _pid_dead(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return True
    return state in ("Z", "X")


def _wait_pid_dead(pid: int, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _pid_dead(pid):
            return True
        time.sleep(0.05)
    return _pid_dead(pid)


def _silent_kill(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _silent_killpg(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _run_cli(argv: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.Popen(
        [sys.executable, *argv],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _silent_killpg(proc.pid)
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        raise
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, err)


def _read_stub_pids(
    case: unittest.TestCase, own_pid_file: Path, child_pid_file: Path
) -> tuple[int, int]:
    case.assertTrue(own_pid_file.exists(), "stub did not start before the timeout")
    case.assertTrue(child_pid_file.exists(), "stub did not spawn before the timeout")
    harness_pid = int(own_pid_file.read_text(encoding="utf-8").strip())
    grandchild_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
    case.addCleanup(_silent_kill, harness_pid)
    case.addCleanup(_silent_kill, grandchild_pid)
    return harness_pid, grandchild_pid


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

        extra_mode = _sample_report()
        extra_mode["harness_result"]["workloads"].append(  # type: ignore[index]
            {
                "mode": "scheduler-replay",
                "corpus": {"id": "synthetic.spend-heavy.100x64"},
                "summary": {"tip_wall_ns": {"n": 3, "p50": 100_000_000}},
            }
        )
        with self.assertRaises(ContractError):
            compare_reports(base, extra_mode)

        diag_doc, diag_md = compare_reports(base, wrong_cache, allow_unmatched=True)
        self.assertTrue(diag_doc["diagnostic_unmatched"])
        self.assertTrue(diag_doc["mismatches"])
        self.assertIn("WARNING: diagnostic unmatched comparison", diag_md)

    def test_compare_reports_requires_matching_environment_and_build_identity(self) -> None:
        paths = (
            (("peers",), 8),
            (("delivery",), "reverse"),
            (("toolchain", "features"), "test-seam,zmq"),
            (("toolchain", "allocator"), "mimalloc"),
            (("toolchain", "os_release"), "6.9"),
            (("mount", "options"), "rw,noatime"),
            (("workloads", 0, "identity", "hardware"), "CPU x16"),
            (("workloads", 0, "identity", "config_sha256"), "ab" * 32),
        )
        for path, value in paths:
            with self.subTest(path=path):
                candidate = _sample_report()
                current = candidate["harness_result"]
                for part in path[:-1]:
                    current = current[part]
                current[path[-1]] = value
                with self.assertRaisesRegex(ContractError, str(path[-1])):
                    compare_reports(_sample_report(), candidate)

        old = _sample_report()
        del old["harness_result"]["toolchain"]["features"]
        with self.assertRaisesRegex(ContractError, "missing toolchain.features"):
            compare_reports(old, old)
        result, _ = compare_reports(old, old, allow_unmatched=True)
        self.assertTrue(result["diagnostic_unmatched"])

    def test_comparison_requires_each_corpus_identity_on_both_sides(self) -> None:
        for field in (None, "id", "manifest_sha256", "start_height", "stop_height", "stop_hash"):
            for missing_from in (("baseline",), ("candidate",), ("baseline", "candidate")):
                with self.subTest(field=field, missing_from=missing_from):
                    reports = {"baseline": _sample_report(), "candidate": _sample_report()}
                    for side in missing_from:
                        workload = reports[side]["harness_result"]["workloads"][0]
                        if field is None:
                            del workload["corpus"]
                        else:
                            del workload["corpus"][field]
                    baseline, candidate = reports["baseline"], reports["candidate"]
                    with self.assertRaises(ContractError):
                        compare_reports(baseline, candidate)
                    result, _ = compare_reports(baseline, candidate, allow_unmatched=True)
                    self.assertTrue(result["diagnostic_unmatched"])
                    self.assertTrue(
                        any(
                            f"corpus.{field or 'id'}" in mismatch
                            for mismatch in result["mismatches"]
                        )
                    )

    def test_equal_reports_cannot_hide_an_empty_or_inconsistent_measured_range(self) -> None:
        for start, stop, count in (
            (0, 0, 0), (3, 3, 0), (3, 2, 1), (0, 3, 4), (1, 3, 1), (1, 2, True),
        ):
            with self.subTest(start=start, stop=stop, count=count):
                wrapped = _sample_report()
                raw = wrapped["harness_result"]
                assert isinstance(raw, dict)
                raw["workloads"][0]["corpus"].update(
                    start_height=start, stop_height=stop, measured_blocks=count
                )
                with self.assertRaises(ContractError):
                    compare_reports(raw, wrapped)
                diagnostic, _ = compare_reports(raw, wrapped, allow_unmatched=True)
                self.assertTrue(diagnostic["diagnostic_unmatched"])

    def test_legacy_count_is_derived_from_each_producers_height_range(self) -> None:
        legacy = _sample_report()
        current = _sample_report()
        harness = current["harness_result"]
        assert isinstance(harness, dict)
        harness["workloads"][0]["corpus"]["measured_blocks"] = 64
        result, _ = compare_reports(legacy, current)
        self.assertFalse(result["diagnostic_unmatched"])

        raw = _sample_report()["harness_result"]
        assert isinstance(raw, dict)
        binary = {**raw, "schema": CAMPAIGN_SCHEMA, "binary_sha256": "78" * 32}
        corpus = raw["workloads"][0]["corpus"]
        corpus.update(start_height=100, stop_height=100, measured_blocks=1)
        legacy_corpus = {k: v for k, v in corpus.items() if k != "measured_blocks"}
        legacy = {**binary, "workloads": [{**raw["workloads"][0], "corpus": legacy_corpus}]}
        result, _ = compare_reports(legacy, binary)
        self.assertFalse(result["diagnostic_unmatched"])

    def test_window_label_cannot_hide_an_empty_replay(self) -> None:
        raw = _sample_report()["harness_result"]
        assert isinstance(raw, dict)
        workload = raw["workloads"][0]
        workload.update(
            schema="bitcoin-rs-window-attribution-v1",
            revision=raw["revision"],
            toolchain=raw["toolchain"],
        )
        workload["corpus"].update(start_height=64, measured_blocks=0)
        with self.assertRaises(ContractError):
            compare_reports(raw, raw)

    def test_first_archive_block_counts_only_above_genesis(self) -> None:
        raw = _sample_report()["harness_result"]
        assert isinstance(raw, dict)
        binary = {**raw, "schema": CAMPAIGN_SCHEMA, "binary_sha256": "78" * 32}
        corpus = raw["workloads"][0]["corpus"]
        corpus.update(start_height=100, stop_height=100, measured_blocks=1)
        result, _ = compare_reports(binary, binary)
        self.assertFalse(result["diagnostic_unmatched"])
        for start, stop, count in ((0, 0, 0), (100, 100, 0), (100, 101, 1)):
            with self.subTest(start=start, stop=stop, count=count):
                corpus.update(start_height=start, stop_height=stop, measured_blocks=count)
                with self.assertRaises(ContractError):
                    compare_reports(binary, binary)

    def test_comparison_rejects_a_runner_revision_or_digest_in_place_of_the_harness(self) -> None:
        for field in ("revision", "harness_binary_sha256"):
            candidate = _sample_report()
            if field == "revision":
                candidate[field] = {
                    "source": "binary-build", "commit": "de" * 20, "branch": "runner", "dirty": False,
                }
            else:
                candidate[field] = "ef" * 32
            with self.subTest(field=field):
                with self.assertRaises(ContractError):
                    compare_reports(_sample_report(), candidate)
                result, text = compare_reports(_sample_report(), candidate, allow_unmatched=True)
                self.assertTrue(result["diagnostic_unmatched"])
                self.assertIn("WARNING: diagnostic unmatched comparison", text)

    def test_raw_and_wrapped_reports_require_a_coherent_producing_build(self) -> None:
        for fault in ("missing revision", "wrong source", "wrong executable", "missing compiler"):
            report = _sample_report()
            raw = report["harness_result"]
            assert isinstance(raw, dict)
            if fault == "missing revision":
                del raw["revision"]
            elif fault == "wrong source":
                raw["toolchain"]["source_commit"] = "cd" * 20
            elif fault == "wrong executable":
                raw["workloads"][0]["identity"]["binary_sha256"] = "not a digest"
            else:
                del raw["toolchain"]["rustc_version"]
            for candidate in (raw, report):
                with self.subTest(fault=fault, schema=candidate["schema"]):
                    with self.assertRaises(ContractError):
                        compare_reports(_sample_report(), candidate)
                    result, _ = compare_reports(_sample_report(), candidate, allow_unmatched=True)
                    self.assertTrue(result["diagnostic_unmatched"])

    def test_compare_accepts_different_builds_of_the_same_workload(self) -> None:
        base = _sample_report()
        candidate = _sample_report()
        raw = candidate["harness_result"]
        assert isinstance(raw, dict)
        raw["revision"].update(commit="de" * 20, branch="HEAD", dirty=True)
        raw["toolchain"]["source_commit"] = raw["revision"]["commit"]
        raw["workloads"][0]["identity"]["binary_sha256"] = "ef" * 32
        candidate["revision"] = raw["revision"].copy()
        candidate["harness_binary_sha256"] = "ef" * 32
        for document in (raw, candidate):
            result, _ = compare_reports(base, document)
            self.assertFalse(result["diagnostic_unmatched"])
            self.assertEqual(result["candidate"]["revision"]["commit"], "de" * 20)
            self.assertEqual(result["baseline"]["revision"]["commit"], "ab" * 20)

    def test_binary_comparison_binds_each_workload_to_its_own_executable(self) -> None:
        def campaign(digest: str) -> dict[str, object]:
            raw = _sample_report()["harness_result"]
            assert isinstance(raw, dict)
            workload = raw["workloads"][0]
            return {
                **raw,
                "schema": CAMPAIGN_SCHEMA,
                "binary_sha256": digest,
                "workloads": [
                    {
                        **workload,
                        "mode": mode,
                        "identity": {**workload["identity"], "binary_sha256": digest},
                    }
                    for mode in ("local-no-index", "p2p-loopback")
                ],
            }

        baseline = campaign("ab" * 32)
        candidate = campaign("cd" * 32)
        result, _ = compare_reports(baseline, candidate)
        self.assertFalse(result["diagnostic_unmatched"])
        self.assertEqual([row["mode"] for row in result["comparisons"]], ["local-no-index", "p2p-loopback"])
        for fault in ("missing campaign", "missing workload", "mixed build", "malformed digest"):
            report = campaign("invalid" if fault == "malformed digest" else "cd" * 32)
            workloads = report["workloads"]
            assert isinstance(workloads, list)
            second = workloads[1]["identity"]
            if fault == "missing campaign":
                del report["binary_sha256"]
            elif fault == "missing workload":
                del second["binary_sha256"]
            elif fault == "mixed build":
                second["binary_sha256"] = baseline["binary_sha256"]
            for left, right in ((report, candidate), (baseline, report)):
                with self.subTest(fault=fault, arm="baseline" if left is report else "candidate"):
                    self.assertRaises(ContractError, compare_reports, left, right)
                    diagnostic, _ = compare_reports(left, right, allow_unmatched=True)
                    self.assertTrue(diagnostic["diagnostic_unmatched"])
                    self.assertTrue(any("binary_sha256" in reason for reason in diagnostic["mismatches"]))

    def test_comparison_never_silently_drops_an_unnamed_workload(self) -> None:
        for mode in (None, "", "  ", 7):
            report = _sample_report()
            raw = report["harness_result"]
            assert isinstance(raw, dict)
            raw["workloads"].append({**raw["workloads"][0], "mode": mode})
            for diagnostic in (False, True):
                with self.subTest(mode=mode, diagnostic=diagnostic), self.assertRaises(ContractError):
                    compare_reports(_sample_report(), report, allow_unmatched=diagnostic)

    def test_duplicate_workload_is_rejected_even_for_diagnostic_comparison(self) -> None:
        candidate = _sample_report()
        workloads = candidate["harness_result"]["workloads"]
        workloads.append(workloads[0])
        for allow_unmatched in (False, True):
            with self.assertRaisesRegex(ContractError, "duplicate workload mode"):
                compare_reports(_sample_report(), candidate, allow_unmatched=allow_unmatched)

    def test_probe_rejects_identity_for_a_different_binary(self) -> None:
        from subprocess import CompletedProcess

        cmd = ["bitcoin-rs", "--network", "regtest"]
        payload = json.dumps({"identity": {"binary_sha256": "ab" * 32}, "toolchain": {}})
        with patch("ibd_bench.subprocess.run", return_value=CompletedProcess(cmd, 0, payload, "")) as run:
            with self.assertRaisesRegex(ContractError, "does not match binary SHA-256"):
                _probe_binary_identity(cmd, "cd" * 32)
        self.assertEqual(run.call_args.args[0], [*cmd, "--benchmark-identity"])

    def test_probe_refuses_missing_or_invalid_build_source_revision(self) -> None:
        from subprocess import CompletedProcess

        cmd = ["bitcoin-rs", "--network", "regtest"]
        binary_sha256 = "ab" * 32
        report = {
            "identity": {
                "binary_sha256": binary_sha256,
                "config_sha256": "cd" * 32,
                "hardware": "fixture CPU",
                "durability": "atomic",
            },
            "toolchain": dict.fromkeys(
                ("profile", "opt_level", "rustc_version", "features", "allocator", "os", "arch"),
                "fixture",
            ),
        }
        for revision in (
            None,
            {"source": "binary-build", "commit": "abbrev", "dirty": False},
            {"source": "binary-build", "commit": "12" * 20, "dirty": "false"},
        ):
            with self.subTest(revision=revision):
                payload = json.dumps({**report, "revision": revision})
                with patch(
                    "ibd_bench.subprocess.run",
                    return_value=CompletedProcess(cmd, 0, payload, ""),
                ):
                    with self.assertRaises(ContractError):
                        _probe_binary_identity(cmd, binary_sha256)

    def test_mainnet_genesis_work_meets_exact_work_floor(self) -> None:
        header = _MAINNET_GENESIS_HEADER
        block_hash = bytes.fromhex(
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        )[::-1]
        corpus = ArchiveCorpus(
            network="mainnet", magic=bytes.fromhex("f9beb4d9"), genesis_hash_le=block_hash,
            blocks_by_hash_le={}, ordered_hashes_le=[block_hash], headers_by_height={0: header},
            ordered_hashes_by_height={0: block_hash}, heights_by_hash_le={block_hash: 0},
            start_height=0, stop_height=0, stop_hash_hex=block_hash[::-1].hex(),
            total_payload_bytes=0, total_txs=0,
        )
        _require_genesis_corpus_work(corpus, f"{_MAINNET_GENESIS_WORK:064x}")
        with self.assertRaises(ContractError):
            _require_genesis_corpus_work(corpus, f"{_MAINNET_GENESIS_WORK + 1:064x}")

    def test_public_archive_refuses_low_or_unreported_work_before_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive, manifest, binary = root / "archive", root / "manifest", root / "bitcoin-rs"
            output, started = root / "result.json", root / "replay-started"
            block = _MAINNET_GENESIS_HEADER + b"\x01"
            magic = bytes.fromhex("f9beb4d9")
            archive.write_bytes(magic + struct.pack("<I", len(block)) + block)
            manifest.write_text(json.dumps({
                "network": "mainnet", "network_magic": magic.hex(),
                "blocks": [{"height": 0, "offset": 0}],
            }), encoding="utf-8")
            args = [
                "run-binary", "--binary", str(binary), "--archive", str(archive),
                "--manifest", str(manifest), "--output", str(output), "--runs", "1",
            ]
            for floor in (None, "unknown", "00" * 32, f"{1 << 64:064x}"):
                with self.subTest(floor=floor):
                    floor_field = f"    'minimum_chain_work': {floor!r},\n" if floor is not None else ""
                    binary.write_text(
                        f"#!{sys.executable}\n"
                        "import hashlib, json, sys\n"
                        "from pathlib import Path\n"
                        "if '--benchmark-identity' not in sys.argv:\n"
                        f"    Path({str(started)!r}).touch()\n"
                        "    sys.exit(1)\n"
                        "print(json.dumps({\n"
                        "    'identity': {\n"
                        "        'binary_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),\n"
                        "        'config_sha256': 'ab' * 32, 'hardware': 'fixture CPU', 'durability': 'atomic',\n"
                        "    },\n"
                        "    'revision': {'source': 'binary-build', 'commit': '12' * 20, 'dirty': False},\n"
                        "    'toolchain': dict.fromkeys(('profile', 'opt_level', 'rustc_version',\n"
                        "        'features', 'allocator', 'os', 'arch'), 'fixture'),\n"
                        f"{floor_field}"
                        "}))\n",
                        encoding="utf-8",
                    )
                    binary.chmod(0o700)
                    stderr = StringIO()
                    with redirect_stderr(stderr):
                        self.assertEqual(ibd_main(args), 2)
                    self.assertIn("minimum chain work", stderr.getvalue())
                    self.assertFalse(started.exists())
                    self.assertFalse(output.exists())
            stderr = StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(ibd_main([*args, "--diagnostic-no-identity"]), 2)
            self.assertIn("minimum chain work", stderr.getvalue())
            self.assertFalse(started.exists())
            self.assertFalse(output.exists())

    def test_binary_reports_bind_the_probe_and_exclude_genesis_from_throughput(self) -> None:
        skip_unless_tempdir_publishable(self)
        from hashlib import sha256

        magic = bytes.fromhex("fabfb5da")
        genesis = bytes(80) + b"\x01"
        child = bytes(79) + b"\x01\x02"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "binary"
            binary.write_bytes(b"fixture binary")
            archive = root / "archive"
            archive.write_bytes(
                b"".join(magic + struct.pack("<I", len(block)) + block for block in (genesis, child))
            )
            manifest = root / "manifest"
            manifest.write_text(
                json.dumps({
                    "network": "regtest",
                    "network_magic": magic.hex(),
                    "blocks": [{"height": 0, "offset": 0}, {"height": 1, "offset": 8 + len(genesis)}],
                }),
                encoding="utf-8",
            )
            expected_identity = {
                "binary_sha256": sha256(b"fixture binary").hexdigest(),
                "config_sha256": "ab" * 32,
                "hardware": "fixture CPU x4",
                "durability": "atomic-batch",
            }
            toolchain = {
                "profile": "release", "opt_level": "3", "rustc_version": "rustc 1.99.0",
                "features": "ibd-bench", "allocator": "mimalloc", "os": "linux", "arch": "x86_64",
            }
            revisions = [
                {"source": "binary-build", "commit": "12" * 20, "dirty": False},
                {"source": "binary-build", "commit": "34" * 20, "dirty": True},
            ]

            def p2p_arm(binary_path, corpus, **kwargs):
                kwargs["probe_identity"]([str(binary_path)])
                return {"tip_wall_ns": 1_000_000_000, "index_ready_wall_ns": 1_000_000_000}

            run_args = [
                "run-binary", "--binary", str(binary), "--archive", str(archive),
                "--manifest", str(manifest), "--skip-offline", "--runs", "1",
            ]
            reports = []
            with (
                patch("ibd_bench._binary_temp_mount", return_value={
                    "device": "/dev/sda", "mount_point": "/", "fstype": "ext4", "options": "rw",
                }),
                patch(
                    "ibd_bench._probe_binary_identity",
                    side_effect=[(expected_identity, toolchain, revision, "00" * 32) for revision in revisions],
                ) as probe,
                patch("ibd_bench._run_binary_p2p_arm", side_effect=p2p_arm),
            ):
                for arm in ("control", "candidate"):
                    report = root / arm / "reports" / "result.json"
                    self.assertEqual(
                        ibd_main([*run_args, "--arm", arm, "--output", str(report)]), 0
                    )
                    reports.append(json.loads(report.read_text(encoding="utf-8")))
                probe_call = call([str(binary.resolve())], expected_identity["binary_sha256"])
                self.assertEqual(probe.call_args_list, [probe_call, probe_call])
                prior = report.read_bytes()
                self.assertEqual(ibd_main([*run_args, "--output", str(report)]), 2)
                self.assertEqual(report.read_bytes(), prior)
                unverified_report = root / "unverified-profile.json"
                self.assertEqual(
                    ibd_main([
                        *run_args, "--diagnostic-no-identity", "--profile", "release",
                        "--output", str(unverified_report),
                    ]),
                    2,
                )
                self.assertFalse(unverified_report.exists())
                diagnostic_report = root / "diagnostic.json"
                self.assertEqual(
                    ibd_main([
                        *run_args, "--diagnostic-no-identity", "--output", str(diagnostic_report),
                    ]),
                    0,
                )
                self.assertIsNone(json.loads(diagnostic_report.read_text(encoding="utf-8"))["revision"])
        self.assertEqual([report["revision"] for report in reports], revisions)
        workload = reports[0]["workloads"][0]
        self.assertEqual(workload["identity"], {
            **expected_identity,
            "corpus": {
                "id": "archive.regtest.0..1",
                "manifest_sha256": workload["corpus"]["manifest_sha256"],
            },
        })
        self.assertEqual(workload["corpus"]["measured_blocks"], 1)
        self.assertEqual(workload["corpus"]["committed_txs"], 2)
        self.assertEqual(workload["corpus"]["committed_block_bytes"], len(child))
        self.assertEqual(workload["summary"]["throughput_tip_p50"], {
            "blocks_per_sec": 1.0,
            "txs_per_sec": 2.0,
            "mib_per_sec": len(child) / 1024**2,
        })
        result, _ = compare_reports(*reports)
        self.assertFalse(result["diagnostic_unmatched"])
        no_level = {**reports[0], "toolchain": reports[0]["toolchain"].copy()}
        del no_level["toolchain"]["opt_level"]
        with self.assertRaisesRegex(ContractError, "toolchain.opt_level"):
            compare_reports(no_level, no_level)
        diagnostic, _ = compare_reports(no_level, no_level, allow_unmatched=True)
        self.assertTrue(diagnostic["diagnostic_unmatched"])
        legacy_report = {
            **reports[0],
            "revision": {"commit": "ab" * 20, "branch": "runner", "dirty": False},
        }
        with self.assertRaises(ContractError):
            compare_reports(legacy_report, reports[1])
        diagnostic, _ = compare_reports(legacy_report, reports[1], allow_unmatched=True)
        self.assertTrue(diagnostic["diagnostic_unmatched"])
        self.assertIsNone(diagnostic["baseline"]["revision"])

    def test_binary_rejects_volatile_mounts_unless_explicitly_allowed(self) -> None:
        path = Path("/mnt/Ram Disk/bench")
        mounts = "/dev/sda / ext4 rw 0 0\ntmp /mnt/Ram\\040Disk tmpfs rw 0 0\n"
        mount = _mount_identity(path, mounts)
        self.assertEqual(mount["mount_point"], "/mnt/Ram Disk")
        self.assertEqual(mount["fstype"], "tmpfs")
        for fstype in ("tmpfs", "ramfs"):
            with patch("ibd_bench._mount_identity", return_value={**mount, "fstype": fstype}), patch(
                "ibd_bench.Path.read_text", return_value=mounts
            ):
                with self.assertRaisesRegex(ContractError, fstype):
                    _binary_temp_mount(path, False)
                self.assertEqual(_binary_temp_mount(path, True)["fstype"], fstype)

    def test_nongenesis_corpus_and_peer_server(self) -> None:
        skip_unless_tempdir_publishable(self)
        magic = bytes.fromhex("fabfb5da")
        anchor_hash = double_sha256(b"anchor" * 14)
        header100 = b"\x01\x00\x00\x00" + anchor_hash + b"\x11" * 44
        block100 = header100 + b"\x01\x00"
        h100 = double_sha256(header100)
        header101 = b"\x01\x00\x00\x00" + h100 + b"\x22" * 44
        block101 = header101 + b"\x01\x00"
        h101 = double_sha256(header101)

        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw.bin"
            raw.write_bytes(
                struct.pack("<I", len(block100))
                + block100
                + struct.pack("<I", len(block101))
                + block101
            )
            archive = Path(tmp) / "corpus.dat"
            manifest = Path(tmp) / "manifest.json"
            rc = ibd_main(
                [
                    "prepare-corpus",
                    "--network",
                    "regtest",
                    "--input",
                    str(raw),
                    "--start-height",
                    "100",
                    "--archive-out",
                    str(archive),
                    "--manifest-out",
                    str(manifest),
                ]
            )
            self.assertEqual(rc, 0)
            doc = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual([entry["offset"] for entry in doc["blocks"]], [0, 8 + len(block100)])
            self.assertEqual(ibd_main(["verify-corpus", "--archive", str(archive), "--manifest", str(manifest)]), 0)
            corpus = load_core_framed_corpus(archive, manifest)
            self.assertEqual(corpus.start_height, 100)
            self.assertEqual(corpus.stop_height, 101)
            doc["blocks"][1]["offset"] += 1
            manifest.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(ContractError, "archive offset"):
                load_core_framed_corpus(archive, manifest)

        server = DeterministicCorpusPeerServer(corpus)
        server.start()
        try:
            with socket.create_connection(server.address, timeout=5.0) as client:
                cmd, _ = _read_p2p_msg(client, magic)
                self.assertEqual(cmd, "version")
                client.sendall(frame_p2p_message(magic, "version", build_version_payload(100)))
                seen = []
                while len(seen) < 3:
                    c, _ = _read_p2p_msg(client, magic)
                    seen.append(c)
                client.sendall(frame_p2p_message(magic, "verack", b""))
                c, _ = _read_p2p_msg(client, magic)
                self.assertEqual(c, "sendheaders")

                # Locator at anchor_hash (height 99) should begin serving at start_height=100.
                getheaders = struct.pack("<I", 70016) + encode_varint(1) + anchor_hash + b"\x00" * 32
                client.sendall(frame_p2p_message(magic, "getheaders", getheaders))
                c, hdr_payload = _read_p2p_msg(client, magic)
                self.assertEqual(c, "headers")
                self.assertEqual(hdr_payload[0], 2)
                self.assertEqual(hdr_payload[1:81], header100)
                self.assertEqual(hdr_payload[82:162], header101)
                _ = h101
        finally:
            server.stop()

    def test_prepare_corpus_preserves_preexisting_outputs(self) -> None:
        skip_unless_tempdir_publishable(self)
        initial = bytes(80) + b"\x01"
        replacement = b"\x01" + initial[1:]
        for existing in (("archive",), ("manifest",), ("archive", "manifest")):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source, archive, manifest = root / "source", root / "archive", root / "manifest"
                prepare = [
                    "prepare-corpus", "--network", "regtest", "--input", str(source),
                    "--archive-out", str(archive), "--manifest-out", str(manifest),
                ]
                if len(existing) == 2:
                    source.write_bytes(struct.pack("<I", len(initial)) + initial)
                    self.assertEqual(ibd_main(prepare), 0)
                else:
                    (root / existing[0]).write_bytes(existing[0].encode())
                before = {name: (root / name).read_bytes() for name in existing}
                source.write_bytes(struct.pack("<I", len(replacement)) + replacement)
                with redirect_stderr(StringIO()):
                    self.assertEqual(ibd_main(prepare), 2)
                for path in (archive, manifest):
                    if path.name in before:
                        self.assertEqual(path.read_bytes(), before[path.name])
                    else:
                        self.assertFalse(path.exists())
                if len(existing) == 2:
                    self.assertEqual(ibd_main([
                        "verify-corpus", "--archive", str(archive), "--manifest", str(manifest),
                    ]), 0)

    def test_prepare_corpus_does_not_leave_archive_when_manifest_cannot_publish(self) -> None:
        skip_unless_tempdir_publishable(self)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, archive = root / "source", root / "archive"
            manifest = root / "missing-parent" / "manifest"
            block = bytes(80) + b"\x01"
            source.write_bytes(struct.pack("<I", len(block)) + block)
            with redirect_stderr(StringIO()):
                self.assertEqual(ibd_main([
                    "prepare-corpus", "--network", "regtest", "--input", str(source),
                    "--archive-out", str(archive), "--manifest-out", str(manifest),
                ]), 2)
            self.assertFalse(archive.exists())
            self.assertFalse(manifest.exists())

    def test_run_refuses_incomplete_archive_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = ibd_main(
                [
                    "run",
                    "--archive",
                    str(Path(tmp) / "missing.dat"),
                    "--output",
                    str(Path(tmp) / "out.json"),
                ]
            )
            self.assertEqual(rc, 2)

    def test_run_binary_refuses_nongenesis_without_seed_datadir(self) -> None:
        skip_unless_tempdir_publishable(self)
        magic = bytes.fromhex("fabfb5da")
        header = b"\x01\x00\x00\x00" + b"\x00" * 76
        block = header + b"\x01\x00"
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw.bin"
            raw.write_bytes(struct.pack("<I", len(block)) + block)
            archive = Path(tmp) / "corpus.dat"
            manifest = Path(tmp) / "manifest.json"
            fake_bin = Path(tmp) / "bitcoin-rs"
            fake_bin.write_bytes(b"\x7fELF")
            self.assertEqual(
                ibd_main(
                    [
                        "prepare-corpus",
                        "--network",
                        "regtest",
                        "--input",
                        str(raw),
                        "--start-height",
                        "100",
                        "--archive-out",
                        str(archive),
                        "--manifest-out",
                        str(manifest),
                    ]
                ),
                0,
            )
            rc = ibd_main(
                [
                    "run-binary",
                    "--binary",
                    str(fake_bin),
                    "--archive",
                    str(archive),
                    "--manifest",
                    str(manifest),
                    "--output",
                    str(Path(tmp) / "out.json"),
                ]
            )
            self.assertEqual(rc, 2)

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
                            {"height": 0, "offset": 0, "payload_length": len(block0)},
                            {"height": 1, "offset": len(rec0), "payload_length": len(block1)},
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

    def test_indexes_ready_gates_on_aggregate_txindex_and_getindexinfo(self) -> None:
        ready = {
            "capabilities": [
                {"id": "txindex", "compiled": True, "enabled": True, "state": "Ready"},
            ]
        }
        catching_up = {
            "capabilities": [
                {
                    "id": "txindex",
                    "compiled": True,
                    "enabled": True,
                    "state": {"CatchingUp": {"processed_height": 5, "target_height": 10}},
                }
            ]
        }
        self.assertTrue(indexes_ready(ready, {}, 10))
        self.assertFalse(indexes_ready(catching_up, {}, 10))
        behind = {"txindex": {"synced": True, "best_block_height": 9}}
        self.assertFalse(indexes_ready(ready, behind, 10))
        self.assertTrue(
            indexes_ready(ready, {"txindex": {"synced": True, "best_block_height": 10}}, 10)
        )
        self.assertFalse(
            indexes_ready(ready, {"txindex": {"synced": False, "best_block_height": 10}}, 10)
        )
        disabled = {
            "capabilities": [
                {"id": "txindex", "compiled": True, "enabled": False, "state": "Disabled"}
            ]
        }
        self.assertFalse(indexes_ready(disabled, {}, 10))

    def test_seed_must_be_the_certified_parent_of_the_first_block(self) -> None:
        parent = double_sha256(b"parent")
        header = b"\x01\x00\x00\x00" + parent + b"\x11" * 44
        block_hash = double_sha256(header)
        corpus = ArchiveCorpus(
            network="regtest",
            magic=bytes.fromhex("fabfb5da"),
            genesis_hash_le=block_hash,
            blocks_by_hash_le={block_hash: header + b"\x00"},
            ordered_hashes_le=[block_hash],
            headers_by_height={100: header},
            ordered_hashes_by_height={100: block_hash},
            heights_by_hash_le={block_hash: 100},
            start_height=100,
            stop_height=100,
            stop_hash_hex=block_hash[::-1].hex(),
            total_payload_bytes=len(header) + 1,
            total_txs=0,
        )

        def seed(root: Path, height: int, tip: bytes) -> Path:
            root.mkdir()
            (root / "offline-full-validation-provenance.json").write_text(
                json.dumps({
                    "schema": "offline-full-validation-provenance-v1",
                    "height": height,
                    "tip_hash": tip[::-1].hex(),
                }),
                encoding="utf-8",
            )
            return root

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                _seed_boundary(seed(root / "good", 99, parent), corpus),
                {"height": 99, "hash": parent[::-1].hex()},
            )
            for name, height, tip in (
                ("wrong-hash", 99, double_sha256(b"other")),
                ("already-complete", 100, block_hash),
                ("behind", 98, parent),
            ):
                with self.subTest(seed=name), self.assertRaises(ContractError):
                    _seed_boundary(seed(root / name, height, tip), corpus)
            (root / "unprovenanced").mkdir()
            with self.assertRaises(ContractError):
                _seed_boundary(root / "unprovenanced", corpus)
            with self.assertRaises(ContractError):
                _seed_boundary(None, corpus)

    def test_terminal_tip_must_match_the_corpus_stop_block(self) -> None:
        corpus = ArchiveCorpus(
            network="regtest", magic=b"", genesis_hash_le=b"", blocks_by_hash_le={},
            ordered_hashes_le=[], headers_by_height={}, ordered_hashes_by_height={},
            heights_by_hash_le={}, start_height=0, stop_height=5, stop_hash_hex="ab" * 32,
            total_payload_bytes=0, total_txs=0,
        )
        _require_terminal_tip(5, "AB" * 32, corpus, "arm")
        for height, tip_hash in ((5, "cd" * 32), (6, "ab" * 32), (4, "ab" * 32), (5, None)):
            with self.subTest(height=height, tip_hash=tip_hash), self.assertRaises(ContractError):
                _require_terminal_tip(height, tip_hash, corpus, "arm")

    def test_readiness_timeout_retains_latest_rpc_error_without_printing_payload(self) -> None:
        corpus = ArchiveCorpus(
            network="regtest", magic=b"", genesis_hash_le=b"", blocks_by_hash_le={},
            ordered_hashes_le=[], headers_by_height={}, ordered_hashes_by_height={},
            heights_by_hash_le={}, start_height=0, stop_height=5, stop_hash_hex="ab" * 32,
            total_payload_bytes=0, total_txs=0,
        )
        rpc_error = RuntimeError("private RPC response detail")
        with (
            patch("ibd_bench.DeterministicCorpusPeerServer") as peer,
            patch("ibd_bench._pick_free_port", return_value=18443),
            patch("ibd_bench.subprocess.Popen") as popen,
            patch(
                "ibd_bench._rpc_call",
                side_effect=[ConnectionRefusedError(), rpc_error],
            ),
            patch("ibd_bench.time") as clock,
        ):
            peer.return_value.address = ("127.0.0.1", 18444)
            popen.return_value.poll.return_value = None
            clock.monotonic.side_effect = [0.0, 0.0, 0.05, 0.1]
            with self.assertRaises(TimeoutError) as timeout:
                _run_binary_p2p_arm(
                    Path("fixture-bitcoin-rs"),
                    corpus,
                    dbcache_mb=16,
                    backend="rocksdb",
                    txindex=False,
                    scriptindex="off",
                    blockfilterindex=False,
                    engine=None,
                    seed_datadir=None,
                    timeout_s=0.1,
                )
        self.assertIs(timeout.exception.__cause__, rpc_error)

        stderr = StringIO()
        with patch(
            "ibd_bench._run_binary_command", side_effect=timeout.exception
        ), redirect_stderr(stderr):
            self.assertEqual(
                ibd_main([
                    "run-binary", "--binary", "binary", "--archive", "archive",
                    "--manifest", "manifest", "--output", "output",
                ]),
                1,
            )
        self.assertIn("RuntimeError", stderr.getvalue())
        self.assertNotIn(str(rpc_error), stderr.getvalue())

    def test_rpc_authentication_rejection_cannot_recover_by_retrying(self) -> None:
        corpus = ArchiveCorpus(
            network="regtest", magic=bytes.fromhex("fabfb5da"), genesis_hash_le=b"",
            blocks_by_hash_le={}, ordered_hashes_le=[], headers_by_height={},
            ordered_hashes_by_height={}, heights_by_hash_le={}, start_height=0,
            stop_height=0, stop_hash_hex="ab" * 32, total_payload_bytes=0, total_txs=0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            node = Path(tmp) / "reject-first-rpc"
            node.write_text(
                f"#!{sys.executable}\nTIP = {corpus.stop_hash_hex!r}\n"
                f"CHATTER_BYTES = 0\nREJECT_FIRST_AUTH = True\nSERVE_METRICS = False\n{_CHATTY_NODE}",
                encoding="utf-8",
            )
            node.chmod(0o700)
            with self.assertRaises(ContractError) as rejected:
                _run_binary_p2p_arm(
                    node, corpus, dbcache_mb=16, backend="rocksdb", txindex=False,
                    scriptindex="off", blockfilterindex=False, engine=None,
                    seed_datadir=None, timeout_s=20.0,
                )
            self.assertIsInstance(rejected.exception.__cause__, PermissionError)
            self.assertNotIn("private RPC challenge", str(rejected.exception))

    def test_a_seed_already_at_the_stop_tip_cannot_claim_a_peer_download(self) -> None:
        header = b"\x01" * 80
        tip = double_sha256(header)
        corpus = ArchiveCorpus(
            network="regtest", magic=bytes.fromhex("fabfb5da"), genesis_hash_le=tip,
            blocks_by_hash_le={tip: header}, ordered_hashes_le=[tip], headers_by_height={100: header},
            ordered_hashes_by_height={100: tip}, heights_by_hash_le={tip: 100},
            start_height=100, stop_height=100, stop_hash_hex=tip[::-1].hex(),
            total_payload_bytes=len(header), total_txs=0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            seed = Path(tmp) / "seed"
            seed.mkdir()
            node = Path(tmp) / "already-synced"
            node.write_text(
                f"#!{sys.executable}\nTIP = {corpus.stop_hash_hex!r}\nHEIGHT = 100\n"
                f"CHATTER_BYTES = 0\nREJECT_FIRST_AUTH = False\nSERVE_METRICS = True\n{_CHATTY_NODE}",
                encoding="utf-8",
            )
            node.chmod(0o700)
            with self.assertRaisesRegex(ContractError, "served"):
                _run_binary_p2p_arm(
                    node, corpus, dbcache_mb=16, backend="rocksdb", txindex=False,
                    scriptindex="off", blockfilterindex=False, engine=None,
                    seed_datadir=seed, timeout_s=5.0,
                )

    def test_binary_arm_survives_more_node_output_than_a_pipe_holds(self) -> None:
        genesis = b"\x00" * 80
        genesis_hash = double_sha256(genesis)
        corpus = ArchiveCorpus(
            network="regtest",
            magic=bytes.fromhex("fabfb5da"),
            genesis_hash_le=genesis_hash,
            blocks_by_hash_le={genesis_hash: genesis},
            ordered_hashes_le=[genesis_hash],
            headers_by_height={0: genesis},
            ordered_hashes_by_height={0: genesis_hash},
            heights_by_hash_le={genesis_hash: 0},
            start_height=0,
            stop_height=0,
            stop_hash_hex=genesis_hash[::-1].hex(),
            total_payload_bytes=len(genesis),
            total_txs=0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            node = Path(tmp) / "chatty-node"
            node.write_text(
                f"#!{sys.executable}\nTIP = {corpus.stop_hash_hex!r}\n"
                f"CHATTER_BYTES = 4 << 20\nREJECT_FIRST_AUTH = False\nSERVE_METRICS = True\n{_CHATTY_NODE}",
                encoding="utf-8",
            )
            node.chmod(0o700)
            run = _run_binary_p2p_arm(
                node,
                corpus,
                dbcache_mb=16,
                backend="rocksdb",
                txindex=False,
                scriptindex="off",
                blockfilterindex=False,
                engine=None,
                seed_datadir=None,
                timeout_s=20.0,
            )
        self.assertIsInstance(run["tip_wall_ns"], int)
        self.assertEqual(run["prometheus_metrics"], {"ibd_bench_stub_metric": 1.0})

    def test_bounded_command_stops_the_process_group_on_timeout(self) -> None:
        from ibd_bench import _run_bounded

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            argv, own_pid_file, child_pid_file = _hanging_harness_argv(root)

            def _expired(_signum: int, _frame: object) -> None:
                raise AssertionError("bounded command ignored its timeout")

            previous = signal.signal(signal.SIGALRM, _expired)
            signal.alarm(120)
            try:
                started = time.monotonic()
                with self.assertRaisesRegex(ContractError, "timed out"):
                    _run_bounded(argv, label="test command", timeout_s=5)
                elapsed = time.monotonic() - started
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
            self.assertLess(elapsed, 60)
            harness_pid, grandchild_pid = _read_stub_pids(self, own_pid_file, child_pid_file)
            self.assertTrue(_pid_dead(harness_pid))
            self.assertTrue(_wait_pid_dead(grandchild_pid))

    def test_run_cli_returns_promptly_with_a_detached_pipe_holder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            grandchild_pid_file = root / "holder-grandchild.pid"
            stub = root / "detached-holder.py"
            stub.write_text(
                f"#!{sys.executable}\n"
                "import subprocess, sys, time\n"
                "from pathlib import Path\n"
                "grandchild = subprocess.Popen(\n"
                "    [sys.executable, '-c', 'import time; time.sleep(60)'],\n"
                "    start_new_session=True,\n"
                ")\n"
                f"Path({str(grandchild_pid_file)!r}).write_text(str(grandchild.pid))\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            def _cleanup_detached_holder() -> None:
                try:
                    _silent_kill(int(grandchild_pid_file.read_text(encoding="utf-8").strip()))
                except (OSError, ValueError):
                    pass
            self.addCleanup(_cleanup_detached_holder)
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                _run_cli([str(stub)], timeout=5)
            self.assertLess(time.monotonic() - started, 30.0)

    def test_prebuilt_run_attributes_the_executable_and_refuses_mixed_builds(self) -> None:
        from hashlib import sha256

        skip_unless_tempdir_publishable(self)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = root / "prebuilt"
            harness.write_text(
                f"#!{sys.executable}\n"
                "import hashlib, json, sys\n"
                "from pathlib import Path\n"
                "path = Path(__file__)\n"
                "doc = json.loads(path.with_suffix('.json').read_text(encoding='utf-8'))\n"
                "digest = hashlib.sha256(path.read_bytes()).hexdigest()\n"
                "doc['workloads'][0]['identity']['binary_sha256'] = digest\n"
                "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
                "out.write_text(json.dumps(doc), encoding='utf-8')\n",
                encoding="utf-8",
            )
            harness.chmod(0o700)
            raw = _sample_report()["harness_result"]
            assert isinstance(raw, dict)
            for case in ("original", "different executable", "missing revision", "window", "window drift", "empty suffix"):
                with self.subTest(case=case):
                    payload = raw.copy()
                    if case == "different executable":
                        workload = raw["workloads"][0]
                        other = {**workload["identity"], "binary_sha256": "fe" * 32}
                        second = {**workload, "mode": "local-no-index", "identity": other}
                        payload["workloads"] = [workload, second]
                    elif case == "empty suffix":
                        workload = raw["workloads"][0]
                        empty = {**workload["corpus"], "start_height": 64, "measured_blocks": 0}
                        payload["workloads"] = [{**workload, "corpus": empty}]
                    elif case == "missing revision":
                        del payload["revision"]
                    elif case in ("window", "window drift"):
                        window = {
                            "schema": "bitcoin-rs-window-attribution-v1",
                            "identity": raw["workloads"][0]["identity"],
                            "revision": raw["revision"],
                            "toolchain": raw["toolchain"].copy(),
                        }
                        if case == "window drift":
                            window["toolchain"]["opt_level"] = "0"
                        payload["workloads"] = [window]
                    harness.with_suffix(".json").write_text(json.dumps(payload), encoding="utf-8")
                    output = root / f"{case}.json"
                    result = _run_cli(
                        [
                            str(HERE / "ibd_bench.py"),
                            "run",
                            "--harness-bin",
                            str(harness),
                            "--output",
                            str(output),
                        ],
                        timeout=5,
                    )
                    if case not in ("original", "window"):
                        self.assertEqual(result.returncode, 2, result.stderr)
                        self.assertFalse(output.exists())
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    campaign = json.loads(output.read_text(encoding="utf-8"))
                    self.assertEqual(campaign["revision"], raw["revision"])
                    self.assertEqual(
                        campaign["harness_binary_sha256"],
                        sha256(harness.read_bytes()).hexdigest(),
                    )

    def test_run_command_times_out_a_hung_harness_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            argv, own_pid_file, child_pid_file = _hanging_harness_argv(root)
            output = root / "result.json"
            completed = _run_cli(
                [
                    str(HERE / "ibd_bench.py"),
                    "run",
                    "--harness-bin",
                    argv[0],
                    "--timeout-s",
                    "3",
                    "--output",
                    str(output),
                ],
                timeout=90,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn(b"timed out", completed.stderr)
            self.assertIn(b"harness command", completed.stderr)
            self.assertFalse(output.exists())
            harness_pid, grandchild_pid = _read_stub_pids(self, own_pid_file, child_pid_file)
            self.assertTrue(_pid_dead(harness_pid))
            self.assertTrue(_wait_pid_dead(grandchild_pid))

    def test_run_binary_offline_import_times_out_a_hung_binary(self) -> None:
        skip_unless_tempdir_publishable(self)
        magic = bytes.fromhex("fabfb5da")
        genesis = bytes(80) + b"\x01"
        second = bytes(79) + b"\x01\x02"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "binary"
            pid_file = root / "binary.pid"
            binary.write_text(_hanging_binary_source(pid_file), encoding="utf-8")
            binary.chmod(0o700)
            archive = root / "archive"
            archive.write_bytes(
                b"".join(
                    magic + struct.pack("<I", len(block)) + block for block in (genesis, second)
                )
            )
            manifest = root / "manifest"
            manifest.write_text(
                json.dumps(
                    {
                        "network": "regtest",
                        "network_magic": magic.hex(),
                        "blocks": [
                            {"height": 0, "offset": 0},
                            {"height": 1, "offset": 8 + len(genesis)},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            output = root / "result.json"
            completed = _run_cli(
                [
                    str(HERE / "ibd_bench.py"),
                    "run-binary",
                    "--binary",
                    str(binary),
                    "--archive",
                    str(archive),
                    "--manifest",
                    str(manifest),
                    "--runs",
                    "1",
                    "--offline-timeout-s",
                    "3",
                    "--allow-volatile-tmp",
                    "--output",
                    str(output),
                ],
                timeout=90,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn(b"timed out", completed.stderr)
            self.assertIn(b"offline import", completed.stderr)
            self.assertFalse(output.exists())
            pids = pid_file.read_text(encoding="utf-8").split()
            self.assertEqual(len(pids), 2, "stub did not spawn before the timeout")
            binary_pid, grandchild_pid = int(pids[0]), int(pids[1])
            self.addCleanup(_silent_kill, binary_pid)
            self.addCleanup(_silent_kill, grandchild_pid)
            self.assertTrue(_pid_dead(binary_pid))
            self.assertTrue(_wait_pid_dead(grandchild_pid))

    def test_terminating_the_runner_stops_the_harness_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            argv, own_pid_file, child_pid_file = _hanging_harness_argv(root)
            output = root / "result.json"
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(HERE / "ibd_bench.py"),
                    "run",
                    "--harness-bin",
                    argv[0],
                    "--timeout-s",
                    "600",
                    "--output",
                    str(output),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 60
                while not (own_pid_file.exists() and child_pid_file.exists()):
                    if proc.poll() is not None:
                        break
                    if time.monotonic() >= deadline:
                        self.fail("stub did not start: cannot test termination forwarding")
                    time.sleep(0.05)
                self.assertIsNone(proc.poll(), "runner exited before the termination signal")
                os.kill(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    self.fail("runner ignored SIGTERM")
                self.assertEqual(proc.returncode, -signal.SIGTERM)
                harness_pid, grandchild_pid = _read_stub_pids(
                    self, own_pid_file, child_pid_file
                )
            finally:
                _silent_killpg(proc.pid)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                for pid_file in (own_pid_file, child_pid_file):
                    try:
                        _silent_kill(int(pid_file.read_text(encoding="utf-8").strip()))
                    except (OSError, ValueError):
                        pass
            self.assertTrue(_pid_dead(harness_pid))
            self.assertTrue(_wait_pid_dead(grandchild_pid))
            self.assertFalse(output.exists())

    def test_terminating_the_runner_forwards_sigterm_before_sigkill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            harness = root / "term-trapping-harness"
            own_pid_file = root / "harness.pid"
            child_pid_file = root / "grandchild.pid"
            marker = root / "term-cleanup.marker"
            harness.write_text(
                "#!/bin/sh\n"
                f"echo $$ > {_sh_quote(own_pid_file)}\n"
                "sleep 600 &\n"
                f"echo $! > {_sh_quote(child_pid_file)}\n"
                f"trap 'echo cleaned > {_sh_quote(marker)}; exit 0' TERM\n"
                "wait\n",
                encoding="utf-8",
            )
            harness.chmod(0o700)
            output = root / "result.json"
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(HERE / "ibd_bench.py"),
                    "run",
                    "--harness-bin",
                    str(harness),
                    "--timeout-s",
                    "600",
                    "--output",
                    str(output),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 60
                while not (own_pid_file.exists() and child_pid_file.exists()):
                    if proc.poll() is not None:
                        break
                    if time.monotonic() >= deadline:
                        self.fail("stub did not start: cannot test termination forwarding")
                    time.sleep(0.05)
                self.assertIsNone(proc.poll(), "runner exited before the termination signal")
                os.kill(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    self.fail("runner ignored SIGTERM")
                self.assertEqual(proc.returncode, -signal.SIGTERM)
            finally:
                _silent_killpg(proc.pid)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
                for pid_file in (own_pid_file, child_pid_file):
                    try:
                        _silent_kill(int(pid_file.read_text(encoding="utf-8").strip()))
                    except (OSError, ValueError):
                        pass
            self.assertTrue(marker.exists(), "harness never saw SIGTERM before the kill")
            self.assertFalse(output.exists())

    def test_metrics_scrape_failure_fails_the_run(self) -> None:
        corpus = ArchiveCorpus(
            network="regtest", magic=bytes.fromhex("fabfb5da"), genesis_hash_le=b"",
            blocks_by_hash_le={}, ordered_hashes_le=[], headers_by_height={},
            ordered_hashes_by_height={}, heights_by_hash_le={}, start_height=0,
            stop_height=0, stop_hash_hex="ab" * 32, total_payload_bytes=0, total_txs=0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            node = Path(tmp) / "rpc-only-node"
            node.write_text(
                f"#!{sys.executable}\nTIP = {corpus.stop_hash_hex!r}\n"
                f"CHATTER_BYTES = 0\nREJECT_FIRST_AUTH = False\nSERVE_METRICS = False\n{_CHATTY_NODE}",
                encoding="utf-8",
            )
            node.chmod(0o700)
            with self.assertRaisesRegex(ContractError, "metrics scrape failed"):
                _run_binary_p2p_arm(
                    node,
                    corpus,
                    dbcache_mb=16,
                    backend="rocksdb",
                    txindex=False,
                    scriptindex="off",
                    blockfilterindex=False,
                    engine=None,
                    seed_datadir=None,
                    timeout_s=20.0,
                )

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


class ScrapeMetricsTests(unittest.TestCase):
    def scrape(self, status: int, body: bytes) -> dict[str, float]:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            return _scrape_metrics("127.0.0.1", server.server_address[1])
        finally:
            server.shutdown()
            server.server_close()

    def test_non_200_metrics_response_is_rejected(self) -> None:
        for status in (503, 500, 404):
            with self.subTest(status=status), self.assertRaises(ContractError):
                self.scrape(status, b"Service Unavailable\n")

    def test_metrics_response_without_samples_is_rejected(self) -> None:
        for body in (b"", b"# HELP ibd_bench_metric a help line\n", b"<html>proxy error</html>\n"):
            with self.subTest(body=body), self.assertRaises(ContractError):
                self.scrape(200, body)

    def test_metrics_response_with_samples_is_accepted(self) -> None:
        self.assertEqual(self.scrape(200, b"ibd_bench_stub_metric 1\n"), {"ibd_bench_stub_metric": 1.0})


if __name__ == "__main__":
    unittest.main()
