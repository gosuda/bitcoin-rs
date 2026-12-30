"""Offline checks for the Core differential driver's workdir and verifier."""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/run-p2p-core-interop.sh"

# Runs in place of bitcoind: reads -datadir=<dir> from its arguments and
# writes "clean" to <workdir>/verdict only when every node datadir is empty
# at launch, and records whether Core was asked to run BIP324 v2. Exits 0
# either way so the driver keeps going.
STUB_BITCOIND = """\
#!/bin/sh
datadir=""
v2=off
for arg in "$@"; do
  case "${arg}" in
    -datadir=*) datadir="${arg#-datadir=}" ;;
    -v2transport=1) v2=on ;;
  esac
done
workdir=$(dirname "${datadir}")
verdict=clean
for node in core rs rs-v2 rs-inbound rs-v1; do
  if [ -n "$(ls -A "${workdir}/${node}" 2>/dev/null)" ]; then
    verdict=stale
  fi
done
printf '%s\\n' "${verdict}" > "${workdir}/verdict"
printf '%s\\n' "${v2}" > "${workdir}/v2transport"
exit 0
"""


FLUSHING_CORE = r"""
import os
import signal
import socket
import sys
from pathlib import Path

pipe = socket.socket(fileno=int(sys.argv[1]))
datadir = Path(next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("-datadir=")))

def flush(signum, frame):
    pipe.sendall(b"stopping\n")
    if pipe.recv(1) == b"!":
        (datadir / "flushed").touch()
        pipe.sendall(b"flushed\n")
    sys.exit(0)

signal.alarm(4)
signal.signal(signal.SIGTERM, flush)
pipe.sendall(os.fsencode(datadir) + b"\n")
signal.pause()
"""


VERDICT = REPO / "scripts/core-interop-verdict.py"
CASE = "core_interop_live::live_bitcoin_core_p2p_interop_matches_contract"
PASS_REPORT = (
    f"\nrunning 1 test\ntest {CASE} ... ok\n\n"
    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
    "37 filtered out; finished in 0.00s\n\n"
)
FAKE_CARGO = """\
import os
import sys
from pathlib import Path

Path("invoked").touch()
args = sys.argv[1:]
split = args.index("--")
if not (
    args[0] == "test"
    and args[args.index("-p") + 1] == "bitcoin-rs-p2p"
    and args[args.index("--test") + 1] == "suite"
    and os.environ["EXPECTED_CASE"] in args
    and {"--ignored", "--exact"} <= set(args[split + 1:])
    and os.environ["P2P_CORE_INTEROP_EVIDENCE"] == os.environ["EXPECTED_PATH"]
    and "RUSTC_WRAPPER" not in os.environ
    and "CARGO_BUILD_BUILD_DIR" not in os.environ
):
    sys.exit(91)
print("private cargo diagnostic", file=sys.stderr)
sys.stdout.write(os.environ["REPORT"])
sys.exit(int(os.environ["CARGO_EXIT"]))
"""


class CoreInteropVerdictTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        cargo = self.root / "cargo"
        cargo.write_text(f"#!{sys.executable}\n{FAKE_CARGO}", encoding="utf-8")
        cargo.chmod(0o755)
        self.capture = self.root / "capture with spaces.json"
        self.capture.write_bytes(b'{"peer": "private capture data"}\n')
        self.receipt = Path(f"{self.capture}.verdict.json")

    def verdict(
        self, report: str, *, cargo_exit: int = 0, option: str = ""
    ) -> tuple[int, dict[str, object]]:
        original = self.capture.read_bytes()
        self.receipt.write_bytes(b'{"status":"pass","stale":true}')
        result = subprocess.run(
            [
                sys.executable,
                str(VERDICT),
                "--evidence",
                self.capture.name,
                *([option] if option else []),
            ],
            cwd=self.root,
            check=False,
            env={
                "PATH": str(self.root),
                "EXPECTED_CASE": CASE,
                "EXPECTED_PATH": str(self.capture),
                "REPORT": report,
                "CARGO_EXIT": str(cargo_exit),
                "RUSTC_WRAPPER": "unexpected",
                "CARGO_BUILD_BUILD_DIR": "unexpected",
            },
            capture_output=True,
            timeout=4,
        )
        self.assertEqual(self.capture.read_bytes(), original)
        raw = self.receipt.read_text(encoding="utf-8")
        for excluded in ("stale", "private", str(self.root), "test result:"):
            self.assertNotIn(excluded, raw)
        receipt = json.loads(raw)
        self.assertEqual(receipt["verifier"], CASE)
        return result.returncode, receipt

    def test_only_the_exact_ignored_case_can_pass(self) -> None:
        code, receipt = self.verdict(PASS_REPORT)
        self.assertEqual(code, 0)
        self.assertEqual(receipt["status"], "pass")
        self.assertEqual(receipt["matched_passes"], 1)
        self.assertEqual(receipt["cargo_exit_code"], 0)

    def test_zero_selected_or_wrong_case_cannot_pass(self) -> None:
        for report in (
            (
                "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; "
                "0 measured; 38 filtered out; finished in 0.00s\n\n"
            ),
            PASS_REPORT.replace(CASE, CASE + "_other"),
            PASS_REPORT.replace("1 passed", "0 passed"),
        ):
            with self.subTest(report=report):
                code, receipt = self.verdict(report)
                self.assertNotEqual(code, 0)
                self.assertEqual(receipt["status"], "fail")
                self.assertEqual(receipt["matched_passes"], 0)
                self.assertEqual(receipt["cargo_exit_code"], 0)

    def test_missing_ignored_failed_or_malformed_report_cannot_pass(self) -> None:
        for report in (
            "",
            PASS_REPORT.replace("... ok", "... ignored"),
            PASS_REPORT.replace("... ok", "... FAILED"),
            PASS_REPORT.replace("0 failed", "1 failed"),
            PASS_REPORT.replace("running 1 test", "running 0 tests"),
            PASS_REPORT.partition("test result:")[0],
            PASS_REPORT + PASS_REPORT,
        ):
            with self.subTest(report=report):
                code, receipt = self.verdict(report)
                self.assertNotEqual(code, 0)
                self.assertEqual(receipt["status"], "fail")
                self.assertEqual(receipt["cargo_exit_code"], 0)

    def test_cargo_failure_preserves_capture_and_exit_even_after_pass_text(self) -> None:
        for report in (PASS_REPORT.replace("... ok", "... FAILED"), PASS_REPORT):
            with self.subTest(report=report):
                code, receipt = self.verdict(report, cargo_exit=101)
                self.assertEqual(code, 101)
                self.assertEqual(receipt["status"], "fail")
                self.assertEqual(receipt["cargo_exit_code"], 101)

    def test_skip_and_new_attempt_invalidate_previous_pass_without_cargo(self) -> None:
        for option in ("--prepare", "--skip-verifier"):
            with self.subTest(option=option):
                code, receipt = self.verdict(PASS_REPORT, option=option)
                self.assertEqual(code, 0)
                self.assertEqual(receipt["status"], "unverified")
                self.assertEqual(receipt["matched_passes"], 0)
                self.assertIsNone(receipt["cargo_exit_code"])
                self.assertFalse((self.root / "invoked").exists())

    def test_malformed_capture_is_retained_but_cannot_pass(self) -> None:
        self.capture.write_bytes(b'{"peer": "private partial capture')
        code, receipt = self.verdict(PASS_REPORT)
        self.assertNotEqual(code, 0)
        self.assertEqual(receipt["status"], "fail")
        self.assertIsNone(receipt["cargo_exit_code"])
        self.assertFalse((self.root / "invoked").exists())


class RunP2pCoreInteropTest(unittest.TestCase):
    def test_invalid_timeout_cannot_reset_an_existing_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workdir = Path(temporary) / "run"
            marker = workdir / "core" / "previous-run"
            marker.parent.mkdir(parents=True)
            for value in ("bogus", "0", "-1", "1.5", "1+2", "9" * 18, "9" * 40):
                with self.subTest(timeout=value):
                    marker.write_bytes(b"keep")
                    result = subprocess.run(
                        [
                            "bash",
                            str(SCRIPT),
                            "--bitcoind-command",
                            "false",
                            "--workdir",
                            str(workdir),
                            "--timeout-seconds",
                            value,
                        ],
                        check=False,
                        capture_output=True,
                        timeout=4,
                    )
                    self.assertTrue(marker.is_file())
                    self.assertEqual(marker.read_bytes(), b"keep")
                    self.assertEqual(result.returncode, 2)

    def test_interrupt_removes_temporary_workdir_only_after_core_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            datadir = self.interrupt_startup(Path(temporary))
            self.assertFalse(datadir.parent.exists())

    def test_interrupt_waits_for_the_writer_behind_a_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            launcher = root / "run.sh"
            launcher.write_text('#!/bin/sh\nset -eu\n"$@"\nexit 0\n', encoding="utf-8")
            datadir = self.interrupt_startup(root, launcher=("sh", str(launcher)))
            self.assertFalse(datadir.parent.exists())

    def test_interrupt_leaves_kept_workdir_flushed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            datadir = self.interrupt_startup(root, "--workdir", str(root / "run"))
            self.assertTrue((datadir / "flushed").is_file())

    def interrupt_startup(
        self, root: Path, *args: str, launcher: tuple[str, ...] = ()
    ) -> Path:
        stub = root / "flushing-core.py"
        stub.write_text(FLUSHING_CORE, encoding="utf-8")
        parent, child = socket.socketpair()
        with parent, child, parent.makefile("rb") as events:
            parent.settimeout(2)
            command = " ".join(
                (*launcher, sys.executable, str(stub), str(child.fileno()))
            )
            run = subprocess.Popen(
                ["bash", str(SCRIPT), "--bitcoind-command", command, *args],
                pass_fds=(child.fileno(),),
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            child.close()
            try:
                ready = events.readline()
                self.assertTrue(ready, "Core never started")
                datadir = Path(os.fsdecode(ready.rstrip(b"\n")))
                run.terminate()
                self.assertEqual(events.readline(), b"stopping\n")
                with self.assertRaises(subprocess.TimeoutExpired):
                    run.wait(timeout=0.2)
                self.assertTrue(datadir.is_dir())
                parent.sendall(b"!")
                self.assertEqual(events.readline(), b"flushed\n")
                self.assertNotEqual(run.wait(timeout=2), 0)
                return datadir
            finally:
                if run.poll() is None:
                    os.killpg(run.pid, signal.SIGKILL)
                    run.wait(timeout=2)

    def test_datadirs_are_empty_when_core_launches(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workdir = root / "workdir"
            stub = root / "stub-bitcoind"
            stub.write_text(STUB_BITCOIND)
            stub.chmod(0o755)
            for node_dir in ("core", "rs", "rs-v2", "rs-inbound", "rs-v1"):
                stale = workdir / node_dir / "stale-epoch-state"
                stale.parent.mkdir(parents=True)
                stale.write_text("restored by rust-cache\n")

            result = subprocess.run(
                [
                    "bash",
                    str(SCRIPT),
                    "--bitcoind-command",
                    str(stub),
                    "--workdir",
                    str(workdir),
                    "--timeout-seconds",
                    "008",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("starting bitcoind", result.stdout)
            verdict = (workdir / "verdict").read_text().strip()
            self.assertEqual(
                "clean",
                verdict,
                "node datadirs were not reset before bitcoind launched",
            )
            self.assertEqual(
                "on",
                (workdir / "v2transport").read_text().strip(),
                "Core must run with BIP324 v2 for the transport legs",
            )


if __name__ == "__main__":
    unittest.main()
