"""Offline regressions for the P2P overlay interop scripts.

No live daemon is launched: the recorder is checked statically against the
Python 3.11 grammar it must run under, its snapshot writer is exercised
functionally, and the interop driver is checked for its tor-gencert digest
pin and its evidence-preserving cleanup.
"""

import ast
import json
import os
import runpy
import socket
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
RECORDER = REPO / "scripts/overlay_recorder.py"
DRIVER = REPO / "scripts/run-p2p-overlay-interop.sh"
CAMPAIGN = REPO / "scripts/overlay-interop.py"

sys.path.insert(0, str(REPO / "scripts"))
from overlay_recorder import write_snapshot


class OverlayRecorderTest(unittest.TestCase):
    def test_parses_on_python_311_grammar(self):
        source = RECORDER.read_text()
        ast.parse(source, feature_version=(3, 11))


class OverlayRecorderAtomicWriteTest(unittest.TestCase):
    def test_planted_tmp_symlink_leaves_victim_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            victim = root / "victim.json"
            victim.write_bytes(b'{"sentinel": true}')
            output = root / "observations.json"
            os.symlink(victim, root / "observations.json.tmp")
            done = root / "done.json"
            write_snapshot(
                str(output), str(done), [{"direction": "c2s"}], {"hello": "v"}
            )
            self.assertEqual(victim.read_bytes(), b'{"sentinel": true}')
            self.assertFalse(output.is_symlink())
            snapshot = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["socks"], [{"direction": "c2s"}])
            marker = json.loads(done.read_text(encoding="utf-8"))
            self.assertTrue(marker["complete"])


class OverlayInteropDriverTest(unittest.TestCase):
    def test_tor_gencert_digest_pin_enforced(self):
        source = DRIVER.read_text()
        self.assertIn("--tor-gencert-sha256", source)
        self.assertIn('sha256sum "${TOR_GENCERT_BIN}"', source)
        self.assertIn("tor-gencert pin mismatch", source)
        # tor-gencert has no --version flag (-v is verbose); probing it
        # would fail every real run at the pin.
        self.assertNotIn('"${TOR_GENCERT_CMD[@]}" --version', source)

    def test_evidence_inside_workdir_is_kept_on_success(self):
        source = DRIVER.read_text()
        self.assertIn("evidence_in_workdir", source)
        self.assertIn('EVIDENCE="${WORKDIR}/evidence.json"', source)
        self.assertIn("((evidence_in_workdir == 0))", source)


class OverlayRestartEvidenceTest(unittest.TestCase):
    def test_private_mesh_copies_router_file_logs_on_failure(self) -> None:
        from unittest.mock import MagicMock
        module = runpy.run_path(str(CAMPAIGN))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            evidence = root / "evidence"
            evidence.mkdir()
            router_log = state / "mesh" / "r0" / "log" / "i2pd.log"
            router_log.parent.mkdir(parents=True)
            router_log.write_text("sam router diagnostic\n", encoding="utf-8")
            fake_bin = root / "i2pd"
            fake_bin.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            def fail_wait(*_args: object) -> None:
                raise RuntimeError("sam startup timeout")
            module["private_mesh"].__wrapped__.__globals__["socket"] = MagicMock()
            module["private_mesh"].__wrapped__.__globals__["run_group"] = lambda *_args: 0
            module["private_mesh"].__wrapped__.__globals__["launch"] = lambda *_args: object()
            module["private_mesh"].__wrapped__.__globals__["wait_owned_sam"] = fail_wait
            with self.assertRaisesRegex(RuntimeError, "sam startup timeout"):
                with module["private_mesh"]({"i2pd": fake_bin}, state, evidence):
                    pass
            self.assertEqual(
                (evidence / "r0-i2pd.log").read_text(encoding="utf-8"),
                "sam router diagnostic\n",
            )

    def test_missing_private_binary_is_blocked_not_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "evidence"
            argv = [str(CAMPAIGN), "--private-i2pd", str(Path(tmp) / "missing"),
                    "--evidence", str(output)]
            with patch.object(sys, "argv", argv), redirect_stdout(StringIO()):
                self.assertEqual(runpy.run_path(str(CAMPAIGN))["main"](), 2)
            report = json.loads((output / "outcomes.json").read_text())
            self.assertEqual(report["i2pd"]["status"], "BLOCKED")
            self.assertIn("i2pd", report["i2pd"]["reason"])

    def test_only_the_selected_backend_and_both_directions_qualify(self) -> None:
        classify = runpy.run_path(str(CAMPAIGN))["node_outcome"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steps = ["started", "same_receiver", "connected", "forward_header",
                     "forward_block", "reverse_header", "reverse_block", "complete"]
            (root / "ivnp").write_text("\n".join(steps))
            self.assertEqual(classify(root, "ivnp")["status"], "PASS")
            self.assertEqual(classify(root, "i2pd")["status"], "FAIL")
            (root / "i2pd").write_text("started\ninitial_nodes_ready\nnot-a-checkpoint\ninitial_service\n")
            partial = classify(root, "i2pd")
            self.assertEqual(partial["status"], "FAIL")
            self.assertEqual(partial["progress"], ["initial_nodes_ready", "initial_service"])
            for missing in steps:
                with self.subTest(missing=missing):
                    (root / "i2pd").write_text(
                        "\n".join(step for step in steps if step != missing)
                        + "\nelapsed_ms=150000\n"
                    )
                    self.assertEqual(classify(root, "i2pd")["status"], "FAIL")
            for elapsed, expected in [(150000, "PASS"), (149999, "FAIL"), (151001, "FAIL")]:
                with self.subTest(elapsed=elapsed):
                    (root / "i2pd").write_text("\n".join(steps) + f"\nelapsed_ms={elapsed}\n")
                    self.assertEqual(classify(root, "i2pd")["status"], expected)

    def test_only_session_registration_can_wait_for_identity_release(self) -> None:
        campaign = runpy.run_path(str(CAMPAIGN))
        for prefix, fields, error_type in (
            (b"SESSION STATUS", b"RESULT=DUPLICATED_DEST", campaign["DestinationBusy"]),
            (b"STREAM STATUS", b"RESULT=DUPLICATED_DEST", ValueError),
            (b"SESSION STATUS", b"RESULT=DUPLICATED_ID", ValueError),
            (b"SESSION STATUS", b"RESULT=DUPLICATED_DEST RESULT=OK", ValueError),
        ):
            client, peer = socket.socketpair()
            with self.subTest(prefix=prefix, fields=fields), client, peer:
                peer.sendall(prefix + b" " + fields + b"\n")
                with self.assertRaises(ValueError) as caught:
                    campaign["read_reply"](client, prefix, time.monotonic() + 1)
                self.assertIs(type(caught.exception), error_type)

    def test_only_exact_stream_status_can_reach_payload_exchange(self) -> None:
        command = runpy.run_path(str(CAMPAIGN))["command"]
        for fields in (b"RESULT=OK", b"RESULT=OKX", b"RESULT=OK RESULT=TIMEOUT", b"RESULT=TIMEOUT"):
            client, peer = socket.socketpair()
            with self.subTest(fields=fields), client, peer:
                peer.sendall(b"STREAM STATUS " + fields + b"\n")
                args = (client, b"STREAM CONNECT ID=local", b"STREAM STATUS", time.monotonic() + 1)
                if fields == b"RESULT=OK":
                    self.assertEqual(command(*args)[b"RESULT"], b"OK")
                else:
                    with self.assertRaises(ValueError):
                        command(*args)

    def test_stream_ok_without_matching_payload_does_not_count(self) -> None:
        transfer = runpy.run_path(str(CAMPAIGN))["transfer"]
        block = bytes(range(160))
        for prefix, header, complete in [(b"", False, False), (block[:80], True, False),
                                         (block, True, True)]:
            sender, receiver = socket.socketpair()
            with self.subTest(length=len(prefix)), sender, receiver:
                result = {"connected": True}
                if not complete:
                    sender.sendall(prefix + b"\xff")
                    with self.assertRaises(ValueError):
                        transfer(sender, receiver, block, time.monotonic() + 1, result)
                else:
                    transfer(sender, receiver, block, time.monotonic() + 1, result)
                self.assertEqual(result["header"], header)
                self.assertEqual(result["block"], complete)


if __name__ == "__main__":
    unittest.main()
