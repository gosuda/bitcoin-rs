#!/usr/bin/env python3
"""Reproducible IBD benchmark runner, P2P corpus peer, and revision comparator.

Coordinates the matched IBD measurement surfaces:
  1. In-process `sync_pipeline` replay workloads (`local-no-index`, `local-indexed`,
     `scheduler-replay`, and `window-attribution`) via `ibd_bench.py run`.
  2. Real compiled `bitcoin-rs` binary measurements (`offline_import` + controlled
     TCP P2P loopback against `DeterministicCorpusPeerServer`) via `ibd_bench.py run-binary`.
  3. Core-framed corpus preparation/verification (`prepare-corpus` / `verify-corpus`)
     and matched JSON/Markdown comparison (`compare`) using `evidence.py`.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, TypedDict

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from evidence import (  # noqa: E402
    ContractError,
    canonical_sha256,
    hash_regular_file,
    prepare_result_output,
    publish_corpus,
    publish_result,
    summarize,
)

CAMPAIGN_SCHEMA = "ibd-campaign-result-v1"
COMPARE_SCHEMA = "ibd-compare-result-v1"
HARNESS_SCHEMA = "ibd-harness-result-v1"

MSG_BLOCK = 2
MSG_WITNESS_BLOCK = (1 << 30) | MSG_BLOCK


class _ReadinessTimeout(TimeoutError):
    pass


def _p2p_command(name: str) -> bytes:
    encoded = name.encode("ascii")
    if len(encoded) > 12:
        raise ValueError(f"P2P command too long: {name}")
    return encoded + b"\x00" * (12 - len(encoded))


def _checksum(payload: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]


def frame_p2p_message(magic: bytes, command: str, payload: bytes) -> bytes:
    header = (
        magic
        + _p2p_command(command)
        + struct.pack("<I", len(payload))
        + _checksum(payload)
    )
    return header + payload


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFF_FFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        return struct.unpack_from("<H", buf, offset)[0], offset + 2
    if first == 0xFE:
        return struct.unpack_from("<I", buf, offset)[0], offset + 4
    return struct.unpack_from("<Q", buf, offset)[0], offset + 8


def build_version_payload(
    start_height: int,
    *,
    services: int = 1 | (1 << 3),
    nonce: int = 0x1944_1944,
    user_agent: bytes = b"/bitcoin-rs-ibd-bench:1.0/",
) -> bytes:
    version = 70016
    timestamp = int(time.time())
    addr_recv = struct.pack("<Q", services) + b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01" + struct.pack(">H", 8333)
    addr_from = struct.pack("<Q", services) + b"\x00" * 10 + b"\xff\xff\x7f\x00\x00\x01" + struct.pack(">H", 8333)
    return (
        struct.pack("<iQq", version, services, timestamp)
        + addr_recv
        + addr_from
        + struct.pack("<Q", nonce)
        + encode_varint(len(user_agent))
        + user_agent
        + struct.pack("<i?", start_height, True)
    )


def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


NETWORK_MAGICS: dict[str, bytes] = {
    "mainnet": bytes.fromhex("f9beb4d9"),
    "testnet": bytes.fromhex("0b110907"),
    "testnet3": bytes.fromhex("0b110907"),
    "testnet4": bytes.fromhex("1c163f28"),
    "signet": bytes.fromhex("0a03cf40"),
    "regtest": bytes.fromhex("fabfb5da"),
}


@dataclass
class ArchiveCorpus:
    network: str
    magic: bytes
    genesis_hash_le: bytes
    blocks_by_hash_le: dict[bytes, bytes]
    ordered_hashes_le: list[bytes]
    headers_by_height: dict[int, bytes]
    ordered_hashes_by_height: dict[int, bytes]
    heights_by_hash_le: dict[bytes, int]
    start_height: int
    stop_height: int
    stop_hash_hex: str
    total_payload_bytes: int
    total_txs: int

    @property
    def measured_blocks(self) -> int:
        return len(self.ordered_hashes_le) - int(self.start_height == 0)


def _count_block_txs(block_payload: bytes) -> int:
    if len(block_payload) <= 80:
        return 0
    tx_count, _ = decode_varint(block_payload, 80)
    return tx_count


def load_core_framed_corpus(archive_path: Path, manifest_path: Path) -> ArchiveCorpus:
    manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    network = str(manifest_raw["network"])
    magic = bytes.fromhex(str(manifest_raw["network_magic"]))
    if network in NETWORK_MAGICS and magic != NETWORK_MAGICS[network]:
        raise ContractError(
            f"network_magic {magic.hex()} disagrees with {network} ({NETWORK_MAGICS[network].hex()})"
        )
    entries = manifest_raw.get("blocks")
    if entries is None:
        entries = manifest_raw.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ContractError("manifest contains no blocks/entries")

    declared_archive_sha = manifest_raw.get("archive_sha256")
    if declared_archive_sha is not None:
        actual_archive_sha = hash_regular_file(archive_path)
        if actual_archive_sha != str(declared_archive_sha).lower():
            raise ContractError(
                f"archive_sha256 mismatch: expected {declared_archive_sha}, got {actual_archive_sha}"
            )
    declared_archive_bytes = manifest_raw.get("archive_bytes")
    if declared_archive_bytes is not None:
        actual_size = archive_path.stat().st_size
        if actual_size != int(declared_archive_bytes):
            raise ContractError(
                f"archive_bytes mismatch: expected {declared_archive_bytes}, got {actual_size}"
            )

    blocks_by_hash_le: dict[bytes, bytes] = {}
    ordered_hashes_le: list[bytes] = []
    headers_by_height: dict[int, bytes] = {}
    ordered_hashes_by_height: dict[int, bytes] = {}
    heights_by_hash_le: dict[bytes, int] = {}

    start_height = int(entries[0]["height"])
    declared_start = manifest_raw.get("start_height")
    if declared_start is not None and int(declared_start) != start_height:
        raise ContractError(
            f"manifest start_height ({declared_start}) mismatches first entry ({start_height})"
        )

    total_payload_bytes = 0
    total_txs = 0
    with archive_path.open("rb") as f:
        for idx, entry in enumerate(entries):
            height = int(entry["height"])
            expected_height = start_height + idx
            if height != expected_height:
                raise ContractError(
                    f"non-contiguous manifest height at index {idx}: expected {expected_height}, got {height}"
                )
            archive_offset = entry.get("offset")
            if type(archive_offset) is not int or archive_offset != f.tell():
                raise ContractError(f"missing or unpacked archive offset at height {height}")
            hdr = f.read(8)
            if len(hdr) != 8 or hdr[:4] != magic:
                raise ContractError(f"bad archive record header at height {height}")
            length = struct.unpack_from("<I", hdr, 4)[0]
            declared_len = entry.get("payload_length")
            if declared_len is not None and int(declared_len) != length:
                raise ContractError(
                    f"payload_length mismatch at height {height}: expected {declared_len}, got {length}"
                )
            payload = f.read(length)
            if len(payload) != length or len(payload) < 80:
                raise ContractError(f"truncated archive block at height {height}")
            header_bytes = payload[:80]
            h_le = double_sha256(header_bytes)
            declared_hash = entry.get("hash")
            if declared_hash is not None and h_le[::-1].hex() != str(declared_hash).lower():
                raise ContractError(
                    f"block hash mismatch at height {height}: expected {declared_hash}, got {h_le[::-1].hex()}"
                )
            blocks_by_hash_le[h_le] = payload
            ordered_hashes_le.append(h_le)
            headers_by_height[height] = header_bytes
            ordered_hashes_by_height[height] = h_le
            heights_by_hash_le[h_le] = height
            if height != 0:
                total_payload_bytes += length
                total_txs += _count_block_txs(payload)
        trailing = f.read(1)
        if trailing:
            raise ContractError("archive has trailing bytes beyond manifest entries")

    stop_height = int(entries[-1]["height"])
    declared_stop = manifest_raw.get("stop_height")
    if declared_stop is not None and int(declared_stop) != stop_height:
        raise ContractError(
            f"manifest stop_height ({declared_stop}) mismatches last entry ({stop_height})"
        )
    stop_hash_hex = ordered_hashes_le[-1][::-1].hex()
    return ArchiveCorpus(
        network=network,
        magic=magic,
        genesis_hash_le=ordered_hashes_le[0],
        blocks_by_hash_le=blocks_by_hash_le,
        ordered_hashes_le=ordered_hashes_le,
        headers_by_height=headers_by_height,
        ordered_hashes_by_height=ordered_hashes_by_height,
        heights_by_hash_le=heights_by_hash_le,
        start_height=start_height,
        stop_height=stop_height,
        stop_hash_hex=stop_hash_hex,
        total_payload_bytes=total_payload_bytes,
        total_txs=total_txs,
    )


@dataclass
class PeerServerStats:
    bytes_sent: int = 0
    bytes_received: int = 0
    blocks_served: int = 0
    unique_blocks_served: int = 0
    duplicate_block_requests: int = 0
    headers_batches_served: int = 0
    connections: int = 0
    seen_block_hashes: set[bytes] = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)


class DeterministicCorpusPeerServer:
    """In-process deterministic TCP P2P peer serving a loaded ArchiveCorpus."""

    def __init__(self, corpus: ArchiveCorpus, host: str = "127.0.0.1", port: int = 0) -> None:
        self.corpus = corpus
        self.stats = PeerServerStats()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.address: tuple[str, int] = self._sock.getsockname()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2.0)
        for t in self._threads:
            t.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self.stats.lock:
                self.stats.connections += 1
            t = threading.Thread(target=self._serve_conn, args=(conn,), daemon=True)
            self._threads.append(t)
            t.start()

    def _send(self, conn: socket.socket, command: str, payload: bytes) -> None:
        frame = frame_p2p_message(self.corpus.magic, command, payload)
        conn.sendall(frame)
        with self.stats.lock:
            self.stats.bytes_sent += len(frame)

    def _recv_exact(self, conn: socket.socket, size: int) -> bytes | None:
        chunks = []
        remaining = size
        while remaining > 0 and not self._stop.is_set():
            try:
                chunk = conn.recv(remaining)
            except TimeoutError:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        if remaining > 0:
            return None
        data = b"".join(chunks)
        with self.stats.lock:
            self.stats.bytes_received += len(data)
        return data

    def _recv_message(self, conn: socket.socket) -> tuple[str, bytes] | None:
        hdr = self._recv_exact(conn, 24)
        if hdr is None:
            return None
        magic = hdr[:4]
        if magic != self.corpus.magic:
            return None
        cmd = hdr[4:16].rstrip(b"\x00").decode("ascii", errors="replace")
        length = struct.unpack_from("<I", hdr, 16)[0]
        if length > 32 * 1024 * 1024:
            return None
        payload = self._recv_exact(conn, length)
        if payload is None:
            return None
        return cmd, payload

    def _serve_conn(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        try:
            self._send(
                conn,
                "version",
                build_version_payload(self.corpus.stop_height),
            )
            while not self._stop.is_set():
                msg = self._recv_message(conn)
                if msg is None:
                    break
                cmd, payload = msg
                if cmd == "version":
                    self._send(conn, "wtxidrelay", b"")
                    self._send(conn, "sendaddrv2", b"")
                    self._send(conn, "verack", b"")
                elif cmd == "verack":
                    self._send(conn, "sendheaders", b"")
                elif cmd == "ping":
                    self._send(conn, "pong", payload[:8])
                elif cmd == "getheaders":
                    self._handle_getheaders(conn, payload)
                elif cmd == "getdata":
                    self._handle_getdata(conn, payload)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_getheaders(self, conn: socket.socket, payload: bytes) -> None:
        if len(payload) < 37:
            return
        count, off = decode_varint(payload, 4)
        locator_hashes: list[bytes] = []
        for _ in range(min(count, 101)):
            if off + 32 > len(payload):
                break
            locator_hashes.append(payload[off : off + 32])
            off += 32
        hash_stop = payload[off : off + 32] if off + 32 <= len(payload) else b"\x00" * 32

        start_height = self.corpus.start_height
        for h in locator_hashes:
            if h in self.corpus.heights_by_hash_le:
                start_height = max(
                    self.corpus.start_height, self.corpus.heights_by_hash_le[h] + 1
                )
                break

        headers: list[bytes] = []
        h = start_height
        while h <= self.corpus.stop_height and len(headers) < 2000:
            header_bytes = self.corpus.headers_by_height.get(h)
            if header_bytes is None:
                break
            headers.append(header_bytes + b"\x00")
            if self.corpus.ordered_hashes_by_height[h] == hash_stop:
                break
            h += 1

        out = encode_varint(len(headers)) + b"".join(headers)
        self._send(conn, "headers", out)
        with self.stats.lock:
            self.stats.headers_batches_served += 1

    def _handle_getdata(self, conn: socket.socket, payload: bytes) -> None:
        if not payload:
            return
        count, off = decode_varint(payload, 0)
        for _ in range(count):
            if off + 36 > len(payload):
                break
            inv_type = struct.unpack_from("<I", payload, off)[0]
            inv_hash = payload[off + 4 : off + 36]
            off += 36
            if inv_type in (MSG_BLOCK, MSG_WITNESS_BLOCK):
                block_bytes = self.corpus.blocks_by_hash_le.get(inv_hash)
                if block_bytes is not None:
                    self._send(conn, "block", block_bytes)
                    with self.stats.lock:
                        self.stats.blocks_served += 1
                        if inv_hash in self.stats.seen_block_hashes:
                            self.stats.duplicate_block_requests += 1
                        else:
                            self.stats.seen_block_hashes.add(inv_hash)
                            self.stats.unique_blocks_served += 1


_PROM_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?|NaN|[+-]?Inf)$"
)


def parse_prometheus_text(text: str) -> dict[str, float]:
    """Parse Prometheus exposition text into flat metric_name[labels] -> value."""
    out: dict[str, float] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PROM_LINE_RE.match(line)
        if not match:
            continue
        name, labels, val_str = match.group(1), match.group(2) or "", match.group(3)
        try:
            val = float(val_str)
        except ValueError:
            continue
        key = f"{name}{labels}"
        out[key] = val
    return out


class BinarySourceRevision(TypedDict):
    source: Literal["binary-build"]
    commit: str
    dirty: bool


def _binary_source_revision(value: object) -> BinarySourceRevision | None:
    if not isinstance(value, dict) or value.get("source") != "binary-build":
        return None
    commit = value.get("commit")
    dirty = value.get("dirty")
    if not isinstance(commit, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        return None
    if not isinstance(dirty, bool):
        return None
    return {"source": "binary-build", "commit": commit, "dirty": dirty}


class _HarnessSourceRevision(BinarySourceRevision):
    branch: str


def _harness_source_revision(value: object) -> _HarnessSourceRevision:
    revision = _binary_source_revision(value)
    branch = value.get("branch") if isinstance(value, dict) else None
    if (
        revision is None
        or not isinstance(branch, str)
        or branch == "unknown"
        or not re.fullmatch(r"[^\s\x00]+", branch)
    ):
        raise ContractError("missing or invalid harness build source revision or branch")
    return {**revision, "branch": branch}


def _workload_binary_sha256(workload: object) -> str:
    identity = workload.get("identity") if isinstance(workload, dict) else None
    digest = identity.get("binary_sha256") if isinstance(identity, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ContractError("missing or invalid workload identity.binary_sha256")
    return digest


def _measured_blocks(corpus: object, schema: str) -> int:
    if not isinstance(corpus, dict):
        raise ContractError("missing corpus.id")
    start = corpus.get("start_height")
    stop = corpus.get("stop_height")
    if type(start) is not int or start < 0:
        raise ContractError("missing or invalid corpus.start_height")
    if type(stop) is not int or stop < 0:
        raise ContractError("missing or invalid corpus.stop_height")
    first = max(start, 1) if schema == CAMPAIGN_SCHEMA else start + 1
    expected = stop - first + 1
    count = corpus.get("measured_blocks", expected)
    if expected <= 0 or type(count) is not int or count != expected:
        raise ContractError(
            f"invalid corpus.measured_blocks {count!r} for heights {start}..{stop}"
        )
    return expected


def _harness_build_identity(report: object) -> tuple[_HarnessSourceRevision, str]:
    if (
        not isinstance(report, dict)
        or report.get("schema") != HARNESS_SCHEMA
        or "harness_result" in report
    ):
        raise ContractError("invalid harness result schema")
    revision = _harness_source_revision(report.get("revision"))
    toolchain = report.get("toolchain")
    if not isinstance(toolchain, dict) or toolchain.get("source_commit") != revision["commit"]:
        raise ContractError("harness toolchain.source_commit does not match the build revision")
    if toolchain.get("profile") not in ("debug", "release"):
        raise ContractError("missing or invalid harness toolchain.profile")
    if toolchain.get("opt_level") not in ("0", "1", "2", "3", "s", "z"):
        raise ContractError("missing or invalid harness toolchain.opt_level")
    rustc = toolchain.get("rustc_version")
    if not isinstance(rustc, str) or not re.fullmatch(
        r"rustc [0-9]+\.[0-9]+\.[0-9]+(?:[-+ ].+)?", rustc
    ):
        raise ContractError("missing or invalid harness toolchain.rustc_version")

    workloads = report.get("workloads")
    if not isinstance(workloads, list):
        raise ContractError("invalid harness workloads")
    binary_sha256 = None
    for workload in workloads:
        digest = _workload_binary_sha256(workload)
        window = workload.get("schema") == "bitcoin-rs-window-attribution-v1"
        if (window or "revision" in workload) and _harness_source_revision(workload.get("revision")) != revision:
            raise ContractError("workload revision does not match harness revision")
        if (window or "toolchain" in workload) and workload.get("toolchain") != toolchain:
            raise ContractError("workload toolchain does not match harness toolchain")
        if binary_sha256 is not None and digest != binary_sha256:
            raise ContractError("harness workloads disagree on identity.binary_sha256")
        binary_sha256 = digest
    if binary_sha256 is None:
        raise ContractError("report contains no workloads")
    return revision, binary_sha256


def _repo_root() -> Path:
    return HERE.parent.parent


_BOUND_POLL_S = 0.05
_TERMINATE_GRACE_S = 10.0

_bounded_process_groups: set[int] = set()


def _signal_bounded_group(pgid: int, signum: int) -> None:
    try:
        os.killpg(pgid, signum)
    except ProcessLookupError:
        pass


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _handle_bounded_termination(signum: int, _frame: Any) -> None:
    for pgid in tuple(_bounded_process_groups):
        _signal_bounded_group(pgid, signum)
    deadline = time.monotonic() + _TERMINATE_GRACE_S
    while time.monotonic() < deadline:
        if not any(_pgid_alive(pgid) for pgid in tuple(_bounded_process_groups)):
            break
        time.sleep(_BOUND_POLL_S)
    for pgid in tuple(_bounded_process_groups):
        _signal_bounded_group(pgid, signal.SIGKILL)
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def _stop_bounded_group(proc: subprocess.Popen[bytes]) -> None:
    _signal_bounded_group(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=_TERMINATE_GRACE_S)
    except subprocess.TimeoutExpired:
        pass
    _signal_bounded_group(proc.pid, signal.SIGKILL)
    try:
        proc.wait(timeout=_TERMINATE_GRACE_S)
    except subprocess.TimeoutExpired:
        pass


def _run_bounded(
    cmd: list[str], *, label: str, timeout_s: float, **popen_args: Any
) -> int:
    if not timeout_s > 0:
        raise ContractError(f"{label} timeout must be positive: {timeout_s!r}")
    proc = subprocess.Popen(cmd, start_new_session=True, **popen_args)
    _bounded_process_groups.add(proc.pid)
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ContractError(f"{label} timed out after {timeout_s:g}s")
            try:
                return proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                raise ContractError(f"{label} timed out after {timeout_s:g}s") from None
    except BaseException:
        _stop_bounded_group(proc)
        raise
    finally:
        _bounded_process_groups.discard(proc.pid)


def _run_harness_command(args: argparse.Namespace) -> int:
    if bool(args.archive) != bool(args.manifest):
        raise ContractError("--archive and --manifest must be passed together")
    root = _repo_root()
    output_path = Path(args.output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.NamedTemporaryFile(
        prefix="ibd-harness-", suffix=".json", delete=False
    ) as tmp:
        raw_out = Path(tmp.name)

    try:
        cmd: list[str]
        harness_bin = Path(args.harness_bin).resolve() if args.harness_bin else None
        if harness_bin is not None:
            binary_sha256 = hash_regular_file(harness_bin)
            cmd = [str(harness_bin)]
        else:
            binary_sha256 = None
            cmd = [
                "cargo",
                "bench",
                "--locked",
                "-p",
                "bitcoin-rs-node",
                "--no-default-features",
                "--features",
                ",".join(filter(None, ("ibd-bench", args.features))),
                "--bench",
                "sync_pipeline",
                "--",
            ]

        cmd.extend(
            [
                "--mode",
                args.mode,
                "--corpus-profile",
                args.corpus_profile,
                "--blocks",
                str(args.blocks),
                "--seed-blocks",
                str(args.seed_blocks),
                "--warmup",
                str(args.warmup),
                "--runs",
                str(args.runs),
                "--peers",
                str(args.peers),
                "--delivery",
                args.delivery,
                "--backend",
                args.backend,
                "--dbcache",
                str(args.dbcache),
                "--arm",
                args.arm,
                "--output",
                str(raw_out),
            ]
        )
        if args.archive and args.manifest:
            cmd.extend(["--archive", str(Path(args.archive).resolve())])
            cmd.extend(["--manifest", str(Path(args.manifest).resolve())])
        if args.allow_volatile_tmp:
            cmd.append("--allow-volatile-tmp")

        env = os.environ.copy()
        if args.engine:
            env["BITCOIN_RS_VALIDATION_ENGINE"] = args.engine

        returncode = _run_bounded(cmd, label="harness command", timeout_s=args.timeout_s, cwd=root, env=env)
        if returncode != 0:
            return returncode

        if harness_bin is not None and hash_regular_file(harness_bin) != binary_sha256:
            raise ContractError("harness binary changed during the campaign")
        try:
            harness_doc = json.loads(raw_out.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ContractError("cannot read harness result") from error
    finally:
        raw_out.unlink(missing_ok=True)

    revision, measured_sha256 = _harness_build_identity(harness_doc)
    for workload in harness_doc["workloads"]:
        if (
            workload.get("schema") != "bitcoin-rs-window-attribution-v1"
            or "mode" in workload
            or "corpus" in workload
        ):
            _measured_blocks(workload.get("corpus"), HARNESS_SCHEMA)
    if binary_sha256 is not None and measured_sha256 != binary_sha256:
        raise ContractError("harness identity does not match binary SHA-256")
    campaign_doc: dict[str, Any] = {
        "schema": CAMPAIGN_SCHEMA,
        "revision": revision,
        "harness_binary_sha256": measured_sha256,
        "harness_result": harness_doc,
    }
    campaign_doc["result_sha256"] = canonical_sha256(campaign_doc)
    publish_result(campaign_doc, output_path)
    print(f"published {output_path}")
    return 0


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _rpc_call(host: str, port: int, user: str, password: str, method: str) -> Any:
    import base64

    auth = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        body = json.dumps({"jsonrpc": "1.0", "id": "ibd", "method": method, "params": []})
        conn.request(
            "POST",
            "/",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Basic {auth}",
            },
        )
        with conn.getresponse() as resp:
            if resp.status == http.client.UNAUTHORIZED:
                raise PermissionError(f"RPC {method} authentication rejected")
            raw = resp.read()
        parsed = json.loads(raw.decode("utf-8"))
        if parsed.get("error"):
            raise RuntimeError(f"RPC {method} error: {parsed['error']}")
        return parsed.get("result")
    finally:
        conn.close()


def _scrape_metrics(host: str, port: int) -> dict[str, float]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        if resp.status != http.client.OK:
            raise ContractError(f"metrics endpoint returned HTTP {resp.status}")
        body = resp.read().decode("utf-8", errors="replace")
        metrics = parse_prometheus_text(body)
        if not metrics:
            raise ContractError("metrics endpoint returned no samples")
        return metrics
    finally:
        conn.close()


def _host_clk_tck() -> int:
    try:
        hz = os.sysconf("SC_CLK_TCK")
        if isinstance(hz, int) and hz > 0:
            return hz
    except (AttributeError, ValueError, OSError):
        pass
    return 100


def _read_log_tail(path: Path, max_bytes: int = 4096) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    if len(raw) > max_bytes:
        raw = raw[-max_bytes:]
    return raw.decode("utf-8", errors="replace").strip()


def _dir_tree_sha256(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file():
            h.update(f"F:{rel}:".encode("utf-8"))
            h.update(bytes.fromhex(hash_regular_file(p)))
        elif p.is_dir():
            h.update(f"D:{rel}:".encode("utf-8"))
    return h.hexdigest()


def _read_proc_metrics(pid: int) -> dict[str, int | None]:
    cpu_ticks: int | None = None
    rss_peak_bytes: int | None = None
    io_read_bytes: int | None = None
    io_write_bytes: int | None = None
    try:
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        after_comm = stat_txt.rsplit(")", 1)[1].split()
        cpu_ticks = int(after_comm[11]) + int(after_comm[12])
    except (OSError, IndexError, ValueError):
        pass
    try:
        status_txt = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        for line in status_txt.splitlines():
            if line.startswith("VmHWM:"):
                rss_peak_bytes = int(line.split()[1]) * 1024
                break
    except (OSError, IndexError, ValueError):
        pass
    try:
        io_txt = Path(f"/proc/{pid}/io").read_text(encoding="utf-8")
        vals: dict[str, int] = {}
        for line in io_txt.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                vals[k.strip()] = int(v.strip())
        io_read_bytes = vals.get("read_bytes")
        if "write_bytes" in vals:
            io_write_bytes = max(
                0, vals["write_bytes"] - vals.get("cancelled_write_bytes", 0)
            )
    except (OSError, ValueError):
        pass
    hz = _host_clk_tck()
    return {
        "cpu_ns": (cpu_ticks * 1_000_000_000) // hz if cpu_ticks is not None else None,
        "rss_peak_bytes": rss_peak_bytes,
        "io_read_bytes": io_read_bytes,
        "io_write_bytes": io_write_bytes,
    }


def indexes_ready(capabilities: Any, index_info: Any, stop_height: int) -> bool:
    """True once every enabled index is ready at ``stop_height``.

    ``getindexinfo`` lists only txindex and the block filter index, so a
    scriptindex-only node returns ``{}``. The aggregate derived-index state
    from ``getcapabilities`` covers every enabled projection, including the
    script index; ``getindexinfo`` rows, when present, must also be synced at
    the stop height.
    """
    rows = capabilities.get("capabilities", []) if isinstance(capabilities, dict) else []
    enabled = [row for row in rows if isinstance(row, dict) and row.get("enabled")]
    if not enabled or any(row.get("state") != "Ready" for row in enabled):
        return False
    if not isinstance(index_info, dict):
        return False
    return all(
        bool(entry.get("synced")) and int(entry.get("best_block_height", -1)) >= stop_height
        for entry in index_info.values()
    )


def _run_binary_p2p_arm(
    binary: Path,
    corpus: ArchiveCorpus,
    *,
    dbcache_mb: int,
    backend: str,
    txindex: bool,
    scriptindex: str,
    blockfilterindex: bool,
    engine: str | None,
    seed_datadir: Path | None,
    timeout_s: float,
    temp_root: Path | None = None,
    probe_identity: Callable[[list[str]], None] | None = None,
) -> dict[str, Any]:
    if corpus.start_height > 0 and seed_datadir is None:
        raise ContractError(
            f"corpus starts at height {corpus.start_height} (> 0) and requires --seed-datadir"
        )
    server = DeterministicCorpusPeerServer(corpus)
    server.start()
    peer_host, peer_port = server.address
    rpc_port = _pick_free_port()
    metrics_port = _pick_free_port()
    p2p_port = _pick_free_port()
    rpc_user = "ibdbench"
    rpc_pass = "ibdbenchpass"

    with tempfile.TemporaryDirectory(prefix="ibd-p2p-bin-", dir=temp_root) as tmp:
        data_dir = Path(tmp) / "node"
        stdout_log = Path(tmp) / "node.stdout.log"
        stderr_log = Path(tmp) / "node.stderr.log"
        if seed_datadir is not None:
            shutil.copytree(seed_datadir, data_dir)
        else:
            data_dir.mkdir(parents=True, exist_ok=True)

        cmd = [
            str(binary),
            "--network",
            corpus.network,
            "--data-dir",
            str(data_dir),
            "--storage-backend",
            backend,
            "--dbcache-mb",
            str(dbcache_mb),
            "--validation-mode",
            "full",
            "--p2p-listen",
            f"127.0.0.1:{p2p_port}",
            "--dns-seeds-enabled=false",
            "--v2transport=false",
            "--connect",
            f"{peer_host}:{peer_port}",
            "--rpc-bind",
            f"127.0.0.1:{rpc_port}",
            "--rpc-user",
            rpc_user,
            "--rpc-password",
            rpc_pass,
            "--metrics-bind",
            f"127.0.0.1:{metrics_port}",
            f"--txindex={'true' if txindex else 'false'}",
            f"--blockfilterindex={'true' if blockfilterindex else 'false'}",
            f"--scriptindex={'false' if scriptindex == 'off' else scriptindex}",
        ]
        if engine:
            cmd.extend(["--validation-engine", engine])

        tip_wall_ns: int | None = None
        index_ready_wall_ns: int | None = None
        prom_metrics: dict[str, float] = {}
        proc_stats: dict[str, int | None] = {}
        indexes_enabled = txindex or scriptindex != "off" or blockfilterindex
        expected_index_keys: list[str] = []
        if txindex:
            expected_index_keys.append("txindex")
        if blockfilterindex:
            expected_index_keys.append("basic block filter index")

        with stdout_log.open("wb") as out_f, stderr_log.open("wb") as err_f:
            proc = None
            try:
                if probe_identity is not None:
                    probe_identity(cmd)
                started_ns = time.monotonic_ns()
                proc = subprocess.Popen(cmd, stdout=out_f, stderr=err_f)
                deadline = time.monotonic() + timeout_s
                last_rpc_error: Exception | None = None
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        err_f.flush()
                        raise RuntimeError(
                            f"bitcoin-rs exited prematurely ({proc.returncode}): {_read_log_tail(stderr_log)}"
                        )
                    try:
                        info = _rpc_call("127.0.0.1", rpc_port, rpc_user, rpc_pass, "getblockchaininfo")
                        blocks = int(info.get("blocks", -1))
                        if tip_wall_ns is None and blocks >= corpus.stop_height:
                            tip_wall_ns = time.monotonic_ns() - started_ns
                            _require_terminal_tip(blocks, info.get("bestblockhash"), corpus, "p2p loopback")
                            if not indexes_enabled:
                                index_ready_wall_ns = tip_wall_ns
                                break
                        if tip_wall_ns is not None and indexes_enabled:
                            caps = _rpc_call("127.0.0.1", rpc_port, rpc_user, rpc_pass, "getcapabilities")
                            idx_info = _rpc_call("127.0.0.1", rpc_port, rpc_user, rpc_pass, "getindexinfo")
                            has_expected_keys = isinstance(idx_info, dict) and all(
                                k in idx_info for k in expected_index_keys
                            )
                            if has_expected_keys and indexes_ready(caps, idx_info, corpus.stop_height):
                                index_ready_wall_ns = time.monotonic_ns() - started_ns
                                break
                    except ContractError:
                        raise
                    except PermissionError as error:
                        raise ContractError("RPC authentication rejected") from error
                    except Exception as error:
                        last_rpc_error = error
                    time.sleep(0.05)
                else:
                    err_f.flush()
                    rpc_detail = (
                        f"; last readiness RPC error: {type(last_rpc_error).__name__}"
                        if last_rpc_error is not None
                        else ""
                    )
                    raise _ReadinessTimeout(
                        f"timed out after {timeout_s}s waiting for height {corpus.stop_height}{rpc_detail}: {_read_log_tail(stderr_log)}"
                    ) from last_rpc_error

                try:
                    prom_metrics = _scrape_metrics("127.0.0.1", metrics_port)
                except ContractError:
                    raise
                except Exception as error:
                    raise ContractError(
                        "metrics scrape failed on "
                        f"127.0.0.1:{metrics_port}: {type(error).__name__}"
                    ) from error
                proc_stats = _read_proc_metrics(proc.pid)
            finally:
                if proc is not None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                server.stop()

        storage_bytes = sum(
            p.stat().st_size for p in data_dir.rglob("*") if p.is_file()
        )

    with server.stats.lock:
        bytes_sent = server.stats.bytes_sent
        unique_blocks = server.stats.unique_blocks_served
        blocks_served = server.stats.blocks_served
        duplicate_requests = server.stats.duplicate_block_requests
        genesis_served = (
            corpus.start_height == 0
            and corpus.genesis_hash_le in server.stats.seen_block_hashes
        )

    delivered = unique_blocks - int(genesis_served)
    if delivered != corpus.measured_blocks:
        raise ContractError(
            f"peer served {delivered} of {corpus.measured_blocks} measured blocks"
        )

    return {
        "tip_wall_ns": tip_wall_ns,
        "index_ready_wall_ns": index_ready_wall_ns,
        "cpu_ns": proc_stats.get("cpu_ns"),
        "rss_peak_bytes": proc_stats.get("rss_peak_bytes"),
        "io_read_bytes": proc_stats.get("io_read_bytes"),
        "io_write_bytes": proc_stats.get("io_write_bytes"),
        "storage_bytes": storage_bytes,
        "network_bytes_sent": bytes_sent,
        "unique_blocks_served": unique_blocks,
        "blocks_served": blocks_served,
        "duplicate_block_requests": duplicate_requests,
        "network_bytes_per_unique_block": (
            bytes_sent / unique_blocks if unique_blocks > 0 else None
        ),
        "prometheus_metrics": prom_metrics,
    }


def _rate_per_sec(count: int | float, wall_ns: int | None) -> float | None:
    if wall_ns is None or wall_ns <= 0:
        return None
    return count / (wall_ns / 1e9)


def _mount_identity(path: Path, mounts: str) -> dict[str, str]:
    def unescape(field: str) -> str:
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), field)

    best: dict[str, str] | None = None
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        device, point, fstype, options = map(unescape, fields[:4])
        if path.is_relative_to(Path(point)) and (
            best is None or len(point) >= len(best["mount_point"])
        ):
            best = {"device": device, "mount_point": point, "fstype": fstype, "options": options}
    if best is None:
        raise ContractError(f"no mount holds {path}")
    return best


def _binary_temp_mount(path: Path, allow_volatile: bool) -> dict[str, str] | None:
    try:
        mount = _mount_identity(path, Path("/proc/self/mounts").read_text(encoding="utf-8"))
    except (OSError, ContractError) as error:
        if not allow_volatile:
            raise ContractError(f"cannot verify temporary storage for {path}: {error}") from error
        return None
    if mount["fstype"] in {"tmpfs", "ramfs"} and not allow_volatile:
        raise ContractError(f"{path} is on {mount['fstype']}: set TMPDIR to a disk-backed directory")
    return mount


def _seed_boundary(seed_dir: Path | None, corpus: ArchiveCorpus) -> dict[str, Any] | None:
    if corpus.start_height == 0:
        if seed_dir is not None:
            raise ContractError("a genesis-rooted corpus must not use --seed-datadir")
        return None
    if seed_dir is None:
        raise ContractError(
            f"non-genesis corpus (start_height={corpus.start_height}) requires --seed-datadir"
        )
    record_path = seed_dir / "offline-full-validation-provenance.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ContractError(f"seed has no readable full-validation provenance: {record_path}") from error
    if not isinstance(record, dict) or record.get("schema") != "offline-full-validation-provenance-v1":
        raise ContractError("seed provenance has an unknown schema")
    height = record.get("height")
    tip_hash = record.get("tip_hash")
    if type(height) is not int or not isinstance(tip_hash, str):
        raise ContractError("seed provenance lacks height or tip_hash")
    if height != corpus.start_height - 1:
        raise ContractError(
            f"seed tip height {height} is not the corpus predecessor {corpus.start_height - 1}"
        )
    parent = corpus.headers_by_height[corpus.start_height][4:36][::-1].hex()
    if tip_hash.lower() != parent:
        raise ContractError(f"seed tip {tip_hash} is not the parent {parent} of the first corpus block")
    return {"height": height, "hash": parent}


def _require_terminal_tip(height: Any, tip_hash: Any, corpus: ArchiveCorpus, arm: str) -> None:
    if height != corpus.stop_height or not isinstance(tip_hash, str) or tip_hash.lower() != corpus.stop_hash_hex:
        raise ContractError(
            f"{arm} ended at height {height!r} hash {tip_hash!r}, "
            f"expected {corpus.stop_height} {corpus.stop_hash_hex}"
        )


def _require_genesis_corpus_work(corpus: ArchiveCorpus, floor_hex: object) -> None:
    if (
        not isinstance(floor_hex, str)
        or not re.fullmatch(r"[0-9a-f]{64}", floor_hex)
        or (minimum_work := int(floor_hex, 16)) == 0
    ):
        raise ContractError("binary did not report valid public-network minimum chain work")
    target_space = 1 << 256
    chain_work = 0
    previous_hash = bytes(32)
    for height, header in corpus.headers_by_height.items():
        if header[4:36] != previous_hash:
            raise ContractError(f"corpus headers are not continuous at height {height}")
        bits = struct.unpack_from("<I", header, 72)[0]
        mantissa = bits & 0x7fffff
        shift = 8 * ((bits >> 24) - 3)
        target = mantissa << shift if shift >= 0 else mantissa >> -shift
        block_hash = corpus.ordered_hashes_by_height[height]
        if (
            bits & 0x800000
            or not 0 < target < target_space
            or int.from_bytes(block_hash, "little") > target
        ):
            raise ContractError(f"invalid corpus header proof of work at height {height}")
        chain_work += target_space // (target + 1)
        previous_hash = block_hash
    if chain_work < minimum_work:
        raise ContractError(
            f"{corpus.network} corpus ends at height {corpus.stop_height} below minimum chain work"
        )


def _probe_binary_identity(
    cmd: list[str], binary_sha256: str
) -> tuple[dict[str, Any], dict[str, Any], BinarySourceRevision, object]:
    try:
        completed = subprocess.run(
            [*cmd, "--benchmark-identity"], capture_output=True, text=True, timeout=30, check=False
        )
    except subprocess.TimeoutExpired as error:
        raise ContractError("binary benchmark identity probe timed out") from error
    if completed.returncode != 0:
        raise ContractError(
            f"benchmark identity probe failed: {completed.stderr[-2048:].strip()}; "
            "build bitcoin-rs with --features ibd-bench or use --diagnostic-no-identity"
        )
    try:
        doc = json.loads(completed.stdout)
        identity = doc["identity"]
        toolchain = doc["toolchain"]
    except (TypeError, KeyError, ValueError) as error:
        raise ContractError("invalid benchmark identity from binary") from error
    if not isinstance(identity, dict) or not isinstance(toolchain, dict):
        raise ContractError("invalid benchmark identity from binary")
    if identity.get("binary_sha256") != binary_sha256:
        raise ContractError("benchmark identity does not match binary SHA-256")
    for values, keys in (
        (identity, ("config_sha256", "hardware", "durability")),
        (toolchain, ("profile", "opt_level", "rustc_version", "features", "allocator", "os", "arch")),
    ):
        for key in keys:
            if not isinstance(values.get(key), str) or not values[key]:
                raise ContractError(f"binary did not report benchmark identity {key}")
    if not re.fullmatch(r"[0-9a-f]{64}", identity["config_sha256"]):
        raise ContractError("binary reported an invalid configuration SHA-256")
    revision = _binary_source_revision(doc.get("revision"))
    if revision is None:
        raise ContractError(
            "binary did not report a valid build source revision; "
            "rebuild bitcoin-rs or use --diagnostic-no-identity"
        )
    return identity, toolchain, revision, doc.get("minimum_chain_work")


def _run_binary_command(args: argparse.Namespace) -> int:
    if args.diagnostic_no_identity and args.profile is not None:
        raise ContractError("--profile requires a benchmark identity probe")
    binary = Path(args.binary).resolve()
    archive = Path(args.archive).resolve()
    manifest = Path(args.manifest).resolve()
    output = Path(args.output).absolute()
    binary_sha256 = hash_regular_file(binary)
    archive_sha256 = hash_regular_file(archive)
    manifest_sha256 = hash_regular_file(manifest)
    corpus = load_core_framed_corpus(archive, manifest)

    if corpus.network not in NETWORK_MAGICS:
        raise ContractError(f"unsupported network: {corpus.network}")
    source_revision: BinarySourceRevision | None = None
    if corpus.network != "regtest" and corpus.start_height == 0:
        if args.diagnostic_no_identity:
            raise ContractError(
                "public-network genesis replay requires the binary minimum chain work probe"
            )
        _, _, source_revision, floor_hex = _probe_binary_identity(
            [str(binary), "--network", corpus.network], binary_sha256
        )
        _require_genesis_corpus_work(corpus, floor_hex)

    measured_blocks = corpus.measured_blocks
    if measured_blocks <= 0:
        raise ContractError("a replay requires at least one block after genesis")

    seed_dir = Path(args.seed_datadir).resolve() if args.seed_datadir else None
    seed_tip = _seed_boundary(seed_dir, corpus)
    temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    mount = _binary_temp_mount(temp_root, args.allow_volatile_tmp)
    prepare_result_output(output)
    binary_identities: dict[str, dict[str, Any]] = {}
    build_identity: dict[str, Any] = {}

    def capture_identity(mode: str, cmd: list[str]) -> None:
        nonlocal source_revision
        if args.diagnostic_no_identity:
            return
        identity, toolchain, revision, _ = _probe_binary_identity(cmd, binary_sha256)
        if source_revision is not None and source_revision != revision:
            raise ContractError("binary source revision changed within the campaign")
        source_revision = revision
        if build_identity and build_identity != toolchain:
            raise ContractError("binary build identity changed within the campaign")
        if args.profile is not None and args.profile != toolchain["profile"]:
            raise ContractError(f"requested profile {args.profile!r}, got {toolchain['profile']!r}")
        build_identity.update(toolchain)
        identity = {
            **identity,
            "corpus": {"id": corpus_meta["id"], "manifest_sha256": manifest_sha256},
        }
        previous = binary_identities.setdefault(mode, identity)
        if previous != identity:
            raise ContractError(f"binary identity changed between runs of {mode}")

    seed_datadir_sha256 = _dir_tree_sha256(seed_dir) if seed_dir is not None else None
    measured_mib = corpus.total_payload_bytes / (1024.0 * 1024.0)
    seed_blocks_count = corpus.start_height if corpus.start_height > 0 else 0
    corpus_meta: dict[str, Any] = {
        "id": f"archive.{corpus.network}.{corpus.start_height}..{corpus.stop_height}",
        "network": corpus.network,
        "start_height": corpus.start_height,
        "stop_height": corpus.stop_height,
        "stop_hash": corpus.stop_hash_hex,
        "seed_blocks": seed_blocks_count,
        "seed_datadir_sha256": seed_datadir_sha256,
        "seed_tip": seed_tip,
        "measured_blocks": measured_blocks,
        "committed_txs": corpus.total_txs,
        "committed_block_bytes": corpus.total_payload_bytes,
        "archive_sha256": archive_sha256,
        "manifest_sha256": manifest_sha256,
    }
    engine_label = args.engine or "native"
    offline_cfg = {
        "backend": args.backend,
        "dbcache_mb": args.dbcache,
        "txindex": False,
        "scriptindex": "off",
        "blockfilterindex": False,
        "indexes_enabled": False,
        "assume_valid_height": 0,
        "validation_mode": "full",
        "validation_engine": engine_label,
    }
    p2p_cfg = {
        "backend": args.backend,
        "dbcache_mb": args.dbcache,
        "txindex": bool(args.txindex),
        "scriptindex": args.scriptindex,
        "blockfilterindex": bool(args.blockfilterindex),
        "indexes_enabled": bool(args.txindex or args.scriptindex != "off" or args.blockfilterindex),
        "assume_valid_height": 0,
        "validation_mode": "full",
        "validation_engine": engine_label,
        "v2_transport": False,
    }

    offline_walls: list[int] = []
    offline_runs: list[dict[str, Any]] = []
    p2p_walls: list[int] = []
    p2p_idx_walls: list[int] = []
    p2p_rss_peaks: list[int] = []
    p2p_runs: list[dict[str, Any]] = []

    for run_idx in range(args.runs):
        if not args.skip_offline:
            with tempfile.TemporaryDirectory(prefix="ibd-offline-bin-", dir=temp_root) as tmp:
                data_dir = Path(tmp) / "node"
                stdout_log = Path(tmp) / "offline.stdout.log"
                stderr_log = Path(tmp) / "offline.stderr.log"
                if seed_dir is not None:
                    shutil.copytree(seed_dir, data_dir)
                state_path = Path(tmp) / "state.json"
                cmd = [
                    str(binary),
                    "--network",
                    corpus.network,
                    "--data-dir",
                    str(data_dir),
                    "--storage-backend",
                    args.backend,
                    "--dbcache-mb",
                    str(args.dbcache),
                    "--validation-mode",
                    "full",
                    "--txindex=false",
                    "--scriptindex=false",
                    "--blockfilterindex=false",
                    "--corpus",
                    str(archive),
                    "--manifest",
                    str(manifest),
                    "--state",
                    str(state_path),
                ]
                cmd.extend(["--validation-engine", engine_label])
                capture_identity("local-no-index", cmd)
                with stdout_log.open("wb") as out_f, stderr_log.open("wb") as err_f:
                    t0 = time.monotonic_ns()
                    returncode = _run_bounded(
                        cmd, label="offline import", timeout_s=args.offline_timeout_s,
                        stdout=out_f, stderr=err_f,
                    )
                    wall_ns = time.monotonic_ns() - t0
                if returncode != 0:
                    raise RuntimeError(
                        f"offline_import failed (rc={returncode}): {_read_log_tail(stderr_log)}"
                    )
                certified = json.loads(state_path.read_text(encoding="utf-8"))
                _require_terminal_tip(
                    certified.get("height"), certified.get("bestblock"), corpus, "offline import"
                )
                storage_bytes = sum(
                    p.stat().st_size for p in data_dir.rglob("*") if p.is_file()
                )
                offline_walls.append(wall_ns)
                offline_runs.append(
                    {
                        "run": run_idx + 1,
                        "tip_wall_ns": wall_ns,
                        "storage_bytes": storage_bytes,
                        "certified_state": certified,
                    }
                )

        p2p_run = _run_binary_p2p_arm(
            binary,
            corpus,
            dbcache_mb=args.dbcache,
            backend=args.backend,
            txindex=args.txindex,
            scriptindex=args.scriptindex,
            blockfilterindex=args.blockfilterindex,
            engine=engine_label,
            seed_datadir=seed_dir,
            timeout_s=args.timeout_s,
            temp_root=temp_root,
            probe_identity=lambda cmd: capture_identity("p2p-loopback", cmd),
        )
        p2p_run["run"] = run_idx + 1
        assert isinstance(p2p_run["tip_wall_ns"], int)
        assert isinstance(p2p_run["index_ready_wall_ns"], int)
        p2p_walls.append(p2p_run["tip_wall_ns"])
        p2p_idx_walls.append(p2p_run["index_ready_wall_ns"])
        if isinstance(p2p_run.get("rss_peak_bytes"), int):
            p2p_rss_peaks.append(p2p_run["rss_peak_bytes"])
        p2p_runs.append(p2p_run)

    p2p_tip_summary = summarize(p2p_walls)
    p2p_idx_summary = summarize(p2p_idx_walls)
    p2p_summary_doc: dict[str, Any] = {
        "tip_wall_ns": p2p_tip_summary,
        "index_ready_wall_ns": p2p_idx_summary,
        "throughput_tip_p50": {
            "blocks_per_sec": _rate_per_sec(measured_blocks, p2p_tip_summary["p50_ns"]),
            "txs_per_sec": _rate_per_sec(corpus.total_txs, p2p_tip_summary["p50_ns"]),
            "mib_per_sec": _rate_per_sec(measured_mib, p2p_tip_summary["p50_ns"]),
        },
    }
    if p2p_rss_peaks:
        p2p_summary_doc["rss_peak_bytes"] = {
            key.removesuffix("_ns"): value for key, value in summarize(p2p_rss_peaks).items()
        }

    workloads: list[dict[str, Any]] = []
    if not args.skip_offline:
        offline_tip_summary = summarize(offline_walls)
        workloads.append(
            {
                "mode": "local-no-index",
                "identity": binary_identities.get("local-no-index"),
                "config": offline_cfg,
                "corpus": corpus_meta,
                "summary": {
                    "tip_wall_ns": offline_tip_summary,
                    "throughput_tip_p50": {
                        "blocks_per_sec": _rate_per_sec(measured_blocks, offline_tip_summary["p50_ns"]),
                        "txs_per_sec": _rate_per_sec(corpus.total_txs, offline_tip_summary["p50_ns"]),
                        "mib_per_sec": _rate_per_sec(measured_mib, offline_tip_summary["p50_ns"]),
                    },
                },
                "runs": offline_runs,
            }
        )
    workloads.append(
        {
            "mode": "p2p-loopback",
            "identity": binary_identities.get("p2p-loopback"),
            "config": p2p_cfg,
            "corpus": corpus_meta,
            "summary": p2p_summary_doc,
            "runs": p2p_runs,
        }
    )

    if hash_regular_file(binary) != binary_sha256:
        raise ContractError("benchmark binary changed during the campaign")
    doc: dict[str, Any] = {
        "schema": CAMPAIGN_SCHEMA,
        "revision": source_revision,
        "arm": args.arm,
        "binary_sha256": binary_sha256,
        "backend": args.backend,
        "dbcache_mb": args.dbcache,
        "peers": 1,
        "toolchain": {
            "profile": None,
            "engine": engine_label,
            "os": platform.system().lower(),
            "os_release": platform.release(),
            "arch": platform.machine(),
            **build_identity,
        },
        "mount": mount,
        "corpus": corpus_meta,
        "workloads": workloads,
    }
    doc["result_sha256"] = canonical_sha256(doc)
    publish_result(doc, output)
    print(f"published {output}")
    return 0


def _extract_workloads(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    schema = doc.get("schema")
    if schema not in (CAMPAIGN_SCHEMA, HARNESS_SCHEMA):
        raise ContractError(f"unsupported benchmark result schema: {schema!r}")
    inner = doc.get("harness_result", doc) if schema == CAMPAIGN_SCHEMA else doc
    if not isinstance(inner, dict) or not isinstance(inner.get("workloads"), list):
        raise ContractError("report contains no workloads")

    toolchain = inner.get("toolchain") if isinstance(inner.get("toolchain"), dict) else {}
    top_corpus = inner.get("corpus") if isinstance(inner.get("corpus"), dict) else {}
    meta = {
        "backend": inner.get("backend"),
        "dbcache_mb": inner.get("dbcache_mb"),
        "delivery": inner.get("delivery"),
        "peers": inner.get("peers"),
        "toolchain": toolchain,
        "mount": inner.get("mount") if isinstance(inner.get("mount"), dict) else {},
        "revision": None,
        "top_corpus": top_corpus,
    }
    by_mode: dict[str, dict[str, Any]] = {}
    for w in inner["workloads"]:
        mode = w.get("mode") if isinstance(w, dict) else None
        if not isinstance(mode, str) or not mode.strip():
            raise ContractError("missing or invalid workload mode")
        if mode in by_mode:
            raise ContractError(f"duplicate workload mode: {mode!r}")
        by_mode[mode] = w
    return meta, by_mode


def _ratio(cand: float | int | None, base: float | int | None) -> float | None:
    if cand is None or base is None or base == 0:
        return None
    return float(cand) / float(base)


def compare_reports(
    baseline_doc: dict[str, Any],
    candidate_doc: dict[str, Any],
    *,
    allow_unmatched: bool = False,
) -> tuple[dict[str, Any], str]:
    base_meta, base_modes = _extract_workloads(baseline_doc)
    cand_meta, cand_modes = _extract_workloads(candidate_doc)

    if not base_modes or not cand_modes:
        raise ContractError("report contains no workloads")
    base_schema = HARNESS_SCHEMA if "harness_result" in baseline_doc else baseline_doc["schema"]
    cand_schema = HARNESS_SCHEMA if "harness_result" in candidate_doc else candidate_doc["schema"]

    mismatches: list[str] = []

    def _record_mismatch(msg: str) -> None:
        if not allow_unmatched:
            raise ContractError(msg)
        mismatches.append(msg)

    def _match(label: str, baseline: Any, candidate: Any, *, required: bool = False) -> None:
        if required and any(
            not isinstance(value, str) or value.strip() in {"", "unknown"}
            for value in (baseline, candidate)
        ):
            _record_mismatch(f"missing {label}: baseline={baseline!r} vs candidate={candidate!r}")
        elif baseline != candidate:
            _record_mismatch(f"unmatched {label}: baseline={baseline!r} vs candidate={candidate!r}")

    for arm, doc, meta in (
        ("baseline", baseline_doc, base_meta),
        ("candidate", candidate_doc, cand_meta),
    ):
        wrapped = doc["schema"] == CAMPAIGN_SCHEMA
        try:
            if wrapped and "harness_result" not in doc and "harness_binary_sha256" not in doc:
                meta["revision"] = _binary_source_revision(doc.get("revision"))
                if meta["revision"] is None:
                    raise ContractError("missing campaign source revision")
                for workload in doc["workloads"]:
                    if _workload_binary_sha256(workload) != doc.get("binary_sha256"):
                        raise ContractError("campaign binary_sha256 does not match workload identity")
                continue
            revision, digest = _harness_build_identity(doc.get("harness_result") if wrapped else doc)
            if wrapped:
                if _harness_source_revision(doc.get("revision")) != revision:
                    raise ContractError("campaign revision does not match harness revision")
                if doc.get("harness_binary_sha256") != digest:
                    raise ContractError("campaign harness_binary_sha256 does not match harness workloads")
            meta["revision"] = revision
        except ContractError as error:
            _record_mismatch(f"{arm}: {error}")
    for key in ("backend", "dbcache_mb", "delivery", "peers"):
        _match(key, base_meta.get(key), cand_meta.get(key))

    for key in ("profile", "opt_level", "rustc_version", "features", "allocator", "os", "os_release", "arch"):
        _match(f"toolchain.{key}", base_meta["toolchain"].get(key),
               cand_meta["toolchain"].get(key), required=True)
    for key in ("fstype", "device", "mount_point", "options"):
        _match(f"mount.{key}", base_meta["mount"].get(key),
               cand_meta["mount"].get(key), required=True)
    if any(meta["mount"].get("fstype") in {"tmpfs", "ramfs"} for meta in (base_meta, cand_meta)):
        _record_mismatch("volatile storage is diagnostic only")

    if set(base_modes.keys()) != set(cand_modes.keys()):
        _record_mismatch(
            f"unmatched workload modes: baseline={sorted(base_modes.keys())!r} vs candidate={sorted(cand_modes.keys())!r}"
        )

    comparisons: list[dict[str, Any]] = []
    table_lines = [
        "| Workload | Tip p50 (ms) Base -> Cand | Tip Ratio | IdxReady p50 (ms) Base -> Cand | IdxRatio | Blocks/s Base -> Cand | Peak RSS (MiB) Base -> Cand |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for mode, base_w in base_modes.items():
        cand_w = cand_modes.get(mode)
        if cand_w is None:
            continue

        base_identity = base_w.get("identity") or {}
        cand_identity = cand_w.get("identity") or {}
        for key in ("config_sha256", "hardware", "durability"):
            bv = base_identity.get(key) if isinstance(base_identity, dict) else None
            cv = cand_identity.get(key) if isinstance(cand_identity, dict) else None
            if key == "config_sha256":
                bv = bv if isinstance(bv, str) and re.fullmatch(r"[0-9a-f]{64}", bv) else None
                cv = cv if isinstance(cv, str) and re.fullmatch(r"[0-9a-f]{64}", cv) else None
            elif key == "hardware":
                bv = None if isinstance(bv, str) and bv.startswith("unknown-cpu") else bv
                cv = None if isinstance(cv, str) and cv.startswith("unknown-cpu") else cv
            _match(f"identity.{key} for {mode}", bv, cv, required=True)

        base_corpus = base_w.get("corpus") if isinstance(base_w.get("corpus"), dict) else base_meta["top_corpus"]
        cand_corpus = cand_w.get("corpus") if isinstance(cand_w.get("corpus"), dict) else cand_meta["top_corpus"]
        try:
            baseline_count = _measured_blocks(base_corpus, base_schema)
            candidate_count = _measured_blocks(cand_corpus, cand_schema)
        except ContractError as error:
            _record_mismatch(f"{mode}: {error}")
        else:
            _match(f"corpus.measured_blocks for {mode}", baseline_count, candidate_count)
        for ckey in (
            "id",
            "archive_sha256",
            "manifest_sha256",
            "start_height",
            "stop_height",
            "stop_hash",
            "seed_blocks",
            "seed_datadir_sha256",
        ):
            bv = base_corpus.get(ckey) if isinstance(base_corpus, dict) else None
            cv = cand_corpus.get(ckey) if isinstance(cand_corpus, dict) else None
            label = f"corpus.{ckey} for {mode}"
            if ckey in ("manifest_sha256", "stop_hash"):
                bv = bv if isinstance(bv, str) and re.fullmatch(r"[0-9a-f]{64}", bv) else None
                cv = cv if isinstance(cv, str) and re.fullmatch(r"[0-9a-f]{64}", cv) else None
            _match(label, bv, cv, required=ckey in ("id", "manifest_sha256", "stop_hash"))

        base_cfg = base_w.get("config") if isinstance(base_w.get("config"), dict) else {}
        cand_cfg = cand_w.get("config") if isinstance(cand_w.get("config"), dict) else {}
        for cfg_key in (
            "backend",
            "dbcache_mb",
            "txindex",
            "scriptindex",
            "blockfilterindex",
            "indexes_enabled",
            "assume_valid_height",
            "validation_mode",
            "validation_engine",
            "v2_transport",
        ):
            bv = base_cfg.get(cfg_key)
            cv = cand_cfg.get(cfg_key)
            if bv != cv:
                _record_mismatch(
                    f"unmatched config.{cfg_key} for {mode}: {bv!r} vs {cv!r}"
                )

        b_sum = base_w.get("summary", {})
        c_sum = cand_w.get("summary", {})
        b_tip_p50 = b_sum.get("tip_wall_ns", {}).get("p50") or b_sum.get("tip_wall_ns", {}).get("p50_ns")
        c_tip_p50 = c_sum.get("tip_wall_ns", {}).get("p50") or c_sum.get("tip_wall_ns", {}).get("p50_ns")
        b_idx_p50 = b_sum.get("index_ready_wall_ns", {}).get("p50") or b_sum.get("index_ready_wall_ns", {}).get("p50_ns")
        c_idx_p50 = c_sum.get("index_ready_wall_ns", {}).get("p50") or c_sum.get("index_ready_wall_ns", {}).get("p50_ns")
        b_bps = b_sum.get("throughput_tip_p50", {}).get("blocks_per_sec")
        c_bps = c_sum.get("throughput_tip_p50", {}).get("blocks_per_sec")
        b_rss = b_sum.get("rss_peak_bytes", {}).get("p50")
        c_rss = c_sum.get("rss_peak_bytes", {}).get("p50")

        tip_ratio = _ratio(c_tip_p50, b_tip_p50)
        idx_ratio = _ratio(c_idx_p50, b_idx_p50)
        bps_ratio = _ratio(c_bps, b_bps)
        rss_ratio = _ratio(c_rss, b_rss)

        comparisons.append(
            {
                "mode": mode,
                "baseline_tip_p50_ns": b_tip_p50,
                "candidate_tip_p50_ns": c_tip_p50,
                "tip_p50_ratio_cand_over_base": tip_ratio,
                "baseline_index_ready_p50_ns": b_idx_p50,
                "candidate_index_ready_p50_ns": c_idx_p50,
                "index_ready_p50_ratio_cand_over_base": idx_ratio,
                "baseline_blocks_per_sec_p50": b_bps,
                "candidate_blocks_per_sec_p50": c_bps,
                "blocks_per_sec_ratio_cand_over_base": bps_ratio,
                "baseline_rss_peak_p50_bytes": b_rss,
                "candidate_rss_peak_p50_bytes": c_rss,
                "rss_peak_ratio_cand_over_base": rss_ratio,
            }
        )

        fmt_ms = lambda ns: f"{ns / 1e6:.2f}" if isinstance(ns, (int, float)) else "-"
        fmt_ratio = lambda r: f"{r:.3f}x" if isinstance(r, float) else "-"
        fmt_bps = lambda v: f"{v:.1f}" if isinstance(v, (int, float)) else "-"
        fmt_mib = lambda b: f"{b / (1024 * 1024):.1f}" if isinstance(b, (int, float)) else "-"

        table_lines.append(
            f"| `{mode}` | {fmt_ms(b_tip_p50)} -> {fmt_ms(c_tip_p50)} | {fmt_ratio(tip_ratio)} | "
            f"{fmt_ms(b_idx_p50)} -> {fmt_ms(c_idx_p50)} | {fmt_ratio(idx_ratio)} | "
            f"{fmt_bps(b_bps)} -> {fmt_bps(c_bps)} | {fmt_mib(b_rss)} -> {fmt_mib(c_rss)} |"
        )

    header_lines: list[str] = []
    if mismatches:
        header_lines.append(
            "> **WARNING: diagnostic unmatched comparison** (`--allow-unmatched` bypassed identity checks):"
        )
        for m in mismatches:
            header_lines.append(f"> - {m}")
        header_lines.append("")

    result: dict[str, Any] = {
        "schema": COMPARE_SCHEMA,
        "diagnostic_unmatched": bool(mismatches),
        "mismatches": mismatches,
        "baseline": {k: v for k, v in base_meta.items() if k != "top_corpus"},
        "candidate": {k: v for k, v in cand_meta.items() if k != "top_corpus"},
        "comparisons": comparisons,
    }
    return result, "\n".join(header_lines + table_lines)


def _prepare_corpus_command(args: argparse.Namespace) -> int:
    network = args.network
    if network not in NETWORK_MAGICS:
        raise ContractError(f"unsupported network: {network}")
    magic = NETWORK_MAGICS[network]
    src = Path(args.input).resolve()
    archive_out = Path(args.archive_out)
    manifest_out = Path(args.manifest_out)
    archive_out = archive_out.parent.resolve() / archive_out.name
    manifest_out = manifest_out.parent.resolve() / manifest_out.name
    if archive_out == manifest_out:
        raise ContractError("archive and manifest outputs must be distinct")
    for output in (archive_out, manifest_out):
        if os.path.lexists(output):
            raise ContractError(f"output already exists: {output}")
    raw = src.read_bytes()

    blocks_meta: list[dict[str, Any]] = []
    out_chunks: list[bytes] = []
    offset = 0
    archive_offset = 0
    height = args.start_height
    while offset < len(raw):
        if args.input_format == "core-framed":
            if offset + 8 > len(raw):
                raise ContractError(f"truncated record header at offset {offset}")
            rec_magic = raw[offset : offset + 4]
            if rec_magic != magic:
                raise ContractError(
                    f"magic mismatch at offset {offset}: expected {magic.hex()}, got {rec_magic.hex()}"
                )
            length = struct.unpack_from("<I", raw, offset + 4)[0]
            offset += 8
        else:
            if offset + 4 > len(raw):
                raise ContractError(f"truncated length prefix at offset {offset}")
            length = struct.unpack_from("<I", raw, offset)[0]
            offset += 4
        if offset + length > len(raw) or length < 80:
            raise ContractError(f"truncated block payload at height {height} (len={length})")
        payload = raw[offset : offset + length]
        offset += length
        block_hash_hex = double_sha256(payload[:80])[::-1].hex()
        out_chunks.append(magic + struct.pack("<I", length) + payload)
        blocks_meta.append(
            {
                "height": height,
                "hash": block_hash_hex,
                "offset": archive_offset,
                "payload_length": length,
            }
        )
        archive_offset += 8 + length
        height += 1

    if not blocks_meta:
        raise ContractError("input corpus contains zero blocks")

    archive_bytes_data = b"".join(out_chunks)
    archive_out.parent.mkdir(parents=True, exist_ok=True)
    archive_sha256 = hashlib.sha256(archive_bytes_data).hexdigest()

    manifest_doc = {
        "schema": "core-framed-archive-manifest-v1",
        "network": network,
        "network_magic": magic.hex(),
        "start_height": blocks_meta[0]["height"],
        "stop_height": blocks_meta[-1]["height"],
        "archive_sha256": archive_sha256,
        "archive_bytes": len(archive_bytes_data),
        "blocks": blocks_meta,
    }
    publish_corpus(archive_out, archive_bytes_data, manifest_out, manifest_doc)
    print(
        f"prepared {len(blocks_meta)} blocks (heights {manifest_doc['start_height']}..={manifest_doc['stop_height']})"
    )
    return 0


def _verify_corpus_command(args: argparse.Namespace) -> int:
    archive = Path(args.archive).resolve()
    manifest = Path(args.manifest).resolve()
    corpus = load_core_framed_corpus(archive, manifest)
    summary = {
        "network": corpus.network,
        "start_height": corpus.start_height,
        "stop_height": corpus.stop_height,
        "stop_hash": corpus.stop_hash_hex,
        "blocks": len(corpus.ordered_hashes_le),
        "archive_sha256": hash_regular_file(archive),
        "manifest_sha256": hash_regular_file(manifest),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _compare_command(args: argparse.Namespace) -> int:
    base_doc = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    cand_doc = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    result, markdown = compare_reports(
        base_doc, cand_doc, allow_unmatched=args.allow_unmatched
    )
    print(markdown)
    if args.json_out:
        out_path = Path(args.json_out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        publish_result(result, out_path)
    if args.markdown_out:
        md_path = Path(args.markdown_out).resolve()
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(markdown + "\n", encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ibd_bench.py",
        description="Reproducible IBD benchmark harness runner and revision comparator",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the in-process Rust IBD harness across workloads")
    run_p.add_argument("--mode", default="all", choices=["smoke", "local-no-index", "local-indexed", "scheduler-replay", "window-attribution", "all"])
    run_p.add_argument("--corpus-profile", default="spend-heavy", choices=["coinbase", "spend-heavy"])
    run_p.add_argument("--blocks", type=int, default=64)
    run_p.add_argument("--seed-blocks", type=int, default=100)
    run_p.add_argument("--warmup", type=int, default=1)
    run_p.add_argument("--runs", type=int, default=3)
    run_p.add_argument("--peers", type=int, default=4)
    run_p.add_argument("--delivery", default="in-order", choices=["in-order", "reverse"])
    run_p.add_argument("--backend", default="rocksdb", choices=["rocksdb", "surrealkv", "mdbx"])
    run_p.add_argument("--dbcache", type=int, default=256)
    run_p.add_argument("--features", default="zmq")
    run_p.add_argument("--engine", default=None)
    run_p.add_argument("--harness-bin", default=None)
    run_p.add_argument("--archive", default=None)
    run_p.add_argument("--manifest", default=None)
    run_p.add_argument("--arm", default="candidate")
    run_p.add_argument("--allow-volatile-tmp", action="store_true")
    run_p.add_argument("--output", required=True)
    run_p.add_argument("--timeout-s", type=float, default=3600.0, help="stop the harness command, including the cargo build, after this many seconds")
    run_p.set_defaults(func=_run_harness_command)

    bin_p = sub.add_parser("run-binary", help="Run compiled bitcoin-rs binary offline and P2P loopback IBD")
    bin_p.add_argument("--binary", required=True)
    bin_p.add_argument("--archive", required=True)
    bin_p.add_argument("--manifest", required=True)
    bin_p.add_argument("--seed-datadir", default=None)
    bin_p.add_argument("--skip-offline", action="store_true")
    bin_p.add_argument("--backend", default="rocksdb")
    bin_p.add_argument("--dbcache", type=int, default=256)
    bin_p.add_argument("--txindex", action="store_true")
    bin_p.add_argument("--scriptindex", default="off", choices=["off", "utxo", "full"])
    bin_p.add_argument("--blockfilterindex", action="store_true")
    bin_p.add_argument("--engine", default=None)
    bin_p.add_argument("--profile", help="require this binary build profile")
    bin_p.add_argument(
        "--diagnostic-no-identity",
        action="store_true",
        help="allow binaries without a complete build identity for diagnostic runs",
    )
    bin_p.add_argument("--runs", type=int, default=3)
    bin_p.add_argument("--timeout-s", type=float, default=300.0, help="bound each loopback readiness wait after this many seconds")
    bin_p.add_argument("--offline-timeout-s", type=float, default=3600.0, help="stop each offline import after this many seconds")
    bin_p.add_argument(
        "--allow-volatile-tmp", action="store_true", help="allow unverified or volatile storage for diagnostics"
    )
    bin_p.add_argument("--arm", default="candidate")
    bin_p.add_argument("--output", required=True)
    bin_p.set_defaults(func=_run_binary_command)

    prep_p = sub.add_parser("prepare-corpus", help="Build a Core-framed archive and manifest JSON")
    prep_p.add_argument("--network", required=True, choices=sorted(NETWORK_MAGICS.keys()))
    prep_p.add_argument("--input", required=True)
    prep_p.add_argument("--input-format", default="raw", choices=["raw", "core-framed"])
    prep_p.add_argument("--start-height", type=int, default=0)
    prep_p.add_argument("--archive-out", required=True)
    prep_p.add_argument("--manifest-out", required=True)
    prep_p.set_defaults(func=_prepare_corpus_command)

    ver_p = sub.add_parser("verify-corpus", help="Verify a Core-framed archive against its manifest")
    ver_p.add_argument("--archive", required=True)
    ver_p.add_argument("--manifest", required=True)
    ver_p.set_defaults(func=_verify_corpus_command)

    cmp_p = sub.add_parser("compare", help="Compare two IBD benchmark JSON reports")
    cmp_p.add_argument("--baseline", required=True)
    cmp_p.add_argument("--candidate", required=True)
    cmp_p.add_argument("--json-out", default=None)
    cmp_p.add_argument("--markdown-out", default=None)
    cmp_p.add_argument("--allow-unmatched", action="store_true")
    cmp_p.set_defaults(func=_compare_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ContractError as err:
        print(f"contract error: {err}", file=sys.stderr)
        return 2
    except _ReadinessTimeout as err:
        print(f"benchmark error: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _handle_bounded_termination)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _handle_bounded_termination)
    raise SystemExit(main())
