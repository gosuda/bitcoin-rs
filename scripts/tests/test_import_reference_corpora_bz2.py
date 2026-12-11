"""Output-cap regressions for import_reference_corpora._bz2.

_bz2 expands untrusted .bz2 payloads (a swapped or hostile archive is a
decompression bomb) before the seed bound is applied. Expansion must stop at
a hard cap with a named error instead of allocating the full blob. Legitimate
payloads, including multi-stream archives, must round-trip byte-identically
against the bz2 reference implementation.
"""

import bz2
import os
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import import_reference_corpora as corpora


class Bz2CapTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.had_cap = hasattr(corpora, "_BZ2_MAX_BYTES")
        self.previous_cap = getattr(corpora, "_BZ2_MAX_BYTES", None)
        self.addCleanup(self._restore_cap)

    def _restore_cap(self):
        if self.had_cap:
            corpora._BZ2_MAX_BYTES = self.previous_cap
        elif hasattr(corpora, "_BZ2_MAX_BYTES"):
            delattr(corpora, "_BZ2_MAX_BYTES")

    def _write_bz2(self, name, payload):
        path = self.root / name
        path.write_bytes(bz2.compress(payload))
        return path

    def test_expansion_past_cap_raises_named_error(self):
        payload = bytes(65536)
        path = self._write_bz2("bomb.bz2", payload)
        corpora._BZ2_MAX_BYTES = 1024
        try:
            result = corpora._bz2(path)
        except corpora.Bz2LimitError:
            return
        self.fail(
            f"expansion past the cap returned {len(result)} bytes instead of raising"
        )

    def test_large_bomb_never_materializes_full_blob(self):
        payload = bytes(8 * 1024 * 1024)
        path = self._write_bz2("big-bomb.bz2", payload)
        corpora._BZ2_MAX_BYTES = 1024
        tracemalloc.start()
        try:
            with self.assertRaises(corpora.Bz2LimitError):
                corpora._bz2(path)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 2 * 1024 * 1024)

    def test_legitimate_payload_round_trips_under_cap(self):
        payload = b"0123456789abcdef" * 256
        raw = bz2.compress(payload)
        path = self.root / "seed.bz2"
        path.write_bytes(raw)
        corpora._BZ2_MAX_BYTES = len(payload) + 1024
        self.assertEqual(corpora._bz2(path), payload)
        self.assertEqual(corpora._bz2(path), bz2.decompress(raw))

    def test_concatenated_streams_round_trip(self):
        first = b"first-stream-payload" * 100
        second = b"second-stream-payload" * 100
        raw = bz2.compress(first) + bz2.compress(second)
        path = self.root / "multi.bz2"
        path.write_bytes(raw)
        self.assertEqual(corpora._bz2(path), first + second)
        self.assertEqual(corpora._bz2(path), bz2.decompress(raw))

    def test_concatenated_streams_spanning_read_chunks_round_trip(self):
        parts = [os.urandom(150_000), os.urandom(90_000), os.urandom(70_000)]
        raw = b"".join(bz2.compress(part) for part in parts)
        path = self.root / "chunked.bz2"
        path.write_bytes(raw)
        self.assertEqual(corpora._bz2(path), b"".join(parts))
        self.assertEqual(corpora._bz2(path), bz2.decompress(raw))

    def test_trailing_garbage_after_stream_is_ignored(self):
        payload = b"stream-payload" * 100
        raw = bz2.compress(payload) + b"not-a-bzip2-trailer"
        path = self.root / "trailer.bz2"
        path.write_bytes(raw)
        self.assertEqual(corpora._bz2(path), payload)
        self.assertEqual(corpora._bz2(path), bz2.decompress(raw))

    def test_trailing_garbage_after_concatenated_streams_is_ignored(self):
        first = b"first-stream-payload" * 100
        second = b"second-stream-payload" * 100
        raw = bz2.compress(first) + bz2.compress(second) + b"\x00junk"
        path = self.root / "multi-trailer.bz2"
        path.write_bytes(raw)
        self.assertEqual(corpora._bz2(path), first + second)
        self.assertEqual(corpora._bz2(path), bz2.decompress(raw))

    def test_corrupt_trailing_stream_discards_partial_output(self):
        first = b"first-stream-payload" * 100
        second = os.urandom(2 * 1024 * 1024)
        corrupt = bytearray(bz2.compress(second))
        corrupt[-1] ^= 0xFF
        raw = bz2.compress(first) + bytes(corrupt)
        path = self.root / "corrupt-trailer.bz2"
        path.write_bytes(raw)
        self.assertEqual(corpora._bz2(path), first)

    def test_large_compressed_input_is_streamed_not_read_whole(self):
        payload = os.urandom(2 * 1024 * 1024)
        path = self._write_bz2("incompressible.bz2", payload)
        corpora._BZ2_MAX_BYTES = 1024
        tracemalloc.start()
        try:
            with self.assertRaises(corpora.Bz2LimitError):
                corpora._bz2(path)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 1024 * 1024)

    def test_truncated_stream_raises(self):
        payload = b"truncated-payload" * 100
        raw = bz2.compress(payload)[:-8]
        path = self.root / "cut.bz2"
        path.write_bytes(raw)
        with self.assertRaises(ValueError):
            corpora._bz2(path)

    def test_empty_file_returns_empty(self):
        path = self.root / "empty.bz2"
        path.write_bytes(b"")
        self.assertEqual(corpora._bz2(path), b"")


if __name__ == "__main__":
    unittest.main()
