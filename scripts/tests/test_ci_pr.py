import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


class ConsumerTargetTests(unittest.TestCase):
    def test_relative_tmpdir_gives_consumers_an_absolute_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            script = root / "scripts" / "ci-pr.sh"
            script.parent.mkdir()
            shutil.copyfile(Path(__file__).resolve().parents[1] / script.name, script)
            scratch = root / "relative tmp"
            scratch.mkdir()
            forge = root / "forge"
            forge.write_text(
                '#!/bin/sh\n'
                'if [ -n "${BITCOIN_RS_G17_TARGET:-}" ]; then\n'
                '  mkdir "$BITCOIN_RS_G17_TARGET" || exit 1\n'
                '  echo "$BITCOIN_RS_G17_TARGET" > observed\n'
                '  exit "$RESULT"\n'
                'fi\n'
            )
            forge.chmod(0o755)
            for lane in ("test-binary", "test-workspace"):
                for code in (0, 1):
                    with self.subTest(lane=lane, code=code):
                        env = {
                            "PATH": os.pathsep.join((str(root), os.defpath)),
                            "TMPDIR": scratch.name,
                            "RESULT": str(code),
                        }
                        run = subprocess.run(
                            ["bash", str(script), lane], cwd=root, env=env, capture_output=True
                        )
                        self.assertEqual(run.returncode, code, run.stderr)
                        observed = root / "observed"
                        target = Path(observed.read_text().strip())
                        observed.unlink()
                        self.assertEqual(target.parent.parent, scratch)
                        self.assertFalse(target.parent.exists())


if __name__ == "__main__":
    unittest.main()
