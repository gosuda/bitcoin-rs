import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


class ConsumerTargetTests(unittest.TestCase):
    def test_relative_tmpdir_gives_consumers_an_absolute_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            script = root / "scripts" / "ci-pr.sh"
            script.parent.mkdir()
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            script.chmod(0o755)
            scratch = root / "relative tmp"
            scratch.mkdir()
            cargo = root / "cargo"
            cargo.write_text(
                '#!/bin/sh\n'
                'if [ -n "${BITCOIN_RS_G17_TARGET:-}" ]; then\n'
                '  if mkdir "$BITCOIN_RS_G17_TARGET" 2>/dev/null; then state=fresh; else state=reused; fi\n'
                '  printf "%s %s\\n" "$BITCOIN_RS_G17_TARGET" "$state" >> observed\n'
                '  exit "$RESULT"\n'
                'fi\n'
            )
            cargo.chmod(0o755)
            for lane in ("test-binary", "test-workspace"):
                for code in (0, 1):
                    with self.subTest(lane=lane, code=code):
                        env = {
                            "PATH": os.pathsep.join((str(root), os.defpath)),
                            "TMPDIR": scratch.name,
                            "RESULT": str(code),
                            "BITCOIN_RS_G17_SCRATCH": str(root / "inherited scratch"),
                        }
                        run = subprocess.run(
                            ["bash", str(script), lane], cwd=root, env=env, capture_output=True
                        )
                        self.assertEqual(run.returncode, code, run.stderr)
                        observed = root / "observed"
                        target_text, state = observed.read_text().strip().rsplit(None, 1)
                        target = Path(target_text)
                        observed.unlink()
                        self.assertEqual(state, "fresh")
                        self.assertEqual(target.parent.parent, scratch)
                        self.assertFalse(target.parent.exists())

    def test_composite_lanes_reuse_one_consumer_target_for_binary_and_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            script = root / "scripts" / "ci-pr.sh"
            script.parent.mkdir()
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            script.chmod(0o755)
            scratch = root / "relative tmp"
            scratch.mkdir()
            cargo = root / "cargo"
            cargo.write_text(
                '#!/bin/sh\n'
                'if [ -n "${BITCOIN_RS_G17_TARGET:-}" ]; then\n'
                '  if mkdir "$BITCOIN_RS_G17_TARGET" 2>/dev/null; then state=fresh; else state=reused; fi\n'
                '  printf "%s %s\\n" "$BITCOIN_RS_G17_TARGET" "$state" >> observed\n'
                'fi\n'
            )
            cargo.chmod(0o755)
            env = {
                "PATH": os.pathsep.join((str(root), os.defpath)),
                "TMPDIR": scratch.name,
            }
            for lane in ("test", "deep"):
                with self.subTest(lane=lane):
                    run = subprocess.run(
                        ["bash", str(script), lane], cwd=root, env=env, capture_output=True
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                    observed = root / "observed"
                    observations = [
                        line.rsplit(None, 1)
                        for line in observed.read_text().splitlines()
                    ]
                    observed.unlink()
                    self.assertEqual(len(observations), 2)
                    self.assertEqual(observations[0][1], "fresh")
                    self.assertEqual(observations[1][1], "reused")
                    self.assertEqual(observations[0][0], observations[1][0])
                    target = Path(observations[0][0])
                    self.assertEqual(target.parent.parent, scratch)
                    self.assertFalse(target.parent.exists())

    def test_explicit_relative_shared_scratch_becomes_absolute(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            script = root / "scripts" / "ci-pr.sh"
            script.parent.mkdir()
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            script.chmod(0o755)
            cargo = root / "cargo"
            cargo.write_text(
                '#!/bin/sh\n'
                'if [ -n "${BITCOIN_RS_G17_TARGET:-}" ]; then\n'
                '  printf "%s\n" "$BITCOIN_RS_G17_TARGET" > observed\n'
                'fi\n'
            )
            cargo.chmod(0o755)
            env = {"PATH": os.pathsep.join((str(root), os.defpath))}
            run = subprocess.run(
                ["bash", str(script), "test-binary", "--shared-g17-scratch=shared scratch"],
                cwd=root,
                env=env,
                capture_output=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            target = Path((root / "observed").read_text().strip())
            self.assertTrue(target.is_absolute())
            self.assertEqual(target, root / "shared scratch" / "target")

    def test_usage_documents_shared_g17_scratch(self):
        script = Path(__file__).resolve().parents[1] / "ci-pr.sh"
        run = subprocess.run(["bash", str(script)], capture_output=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn(b"test-binary [--shared-g17-scratch=PATH]", run.stderr)
        self.assertIn(b"test-workspace [--shared-g17-scratch=PATH]", run.stderr)

    def test_interrupted_deep_lane_removes_shared_consumer_scratch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            script = root / "scripts" / "ci-pr.sh"
            script.parent.mkdir()
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            script.chmod(0o755)
            scratch = root / "relative tmp"
            scratch.mkdir()
            cargo = root / "cargo"
            cargo.write_text(
                '#!/bin/sh\n'
                'if [ -n "${BITCOIN_RS_G17_TARGET:-}" ]; then\n'
                '  printf "%s\\n" "$BITCOIN_RS_G17_TARGET" >> observed\n'
                '  sleep 30\n'
                'fi\n'
            )
            cargo.chmod(0o755)
            env = {
                "PATH": os.pathsep.join((str(root), os.defpath)),
                "TMPDIR": scratch.name,
            }
            process = subprocess.Popen(
                ["bash", str(script), "deep"],
                cwd=root,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            target = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    observed = root / "observed"
                    if observed.exists():
                        lines = [line for line in observed.read_text().splitlines() if line]
                        if lines:
                            target = Path(lines[0])
                            break
                    time.sleep(0.01)
                self.assertIsNotNone(target)
                os.killpg(process.pid, signal.SIGINT)
                process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(target.parent.parent, scratch)
            self.assertFalse(target.parent.exists())


if __name__ == "__main__":
    unittest.main()
