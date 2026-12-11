"""Regressions for scripts/ci-setup.sh shared-path races and reruns.

The `changed` gate wrote its diff to a fixed /tmp path, so two concurrent
invocations on one runner grepped each other's file set. The `corpus` fetch
cloned into a fixed directory, so a rerun failed on the existing checkout.
Both tests drive the script through a stubbed git binary.
"""

import os
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "ci-setup.sh"
SHARED_CHANGED = Path("/tmp/changed.txt")

GIT_STUB = """#!/usr/bin/env bash
set -u
state="${STUB_STATE:?}"
case "$1" in
  fetch)
    role="${STUB_ROLE:?}"
    touch "$state/fetched-$role"
    exit 0
    ;;
  diff)
    role="${STUB_ROLE:?}"
    cat "${STUB_DIFF:?}"
    touch "$state/emitted-$role"
    if [ "$role" = a ]; then
      for _ in $(seq 1 600); do
        [ -e "$state/b-done" ] && break
        sleep 0.1
      done
      [ -e "$state/b-done" ] || exit 99
    fi
    exit 0
    ;;
  clone)
    dest=""
    for arg in "$@"; do dest="$arg"; done
    if [ -n "${FUZZ_CORPUS_CHECKOUT:-}" ]; then dest="$FUZZ_CORPUS_CHECKOUT"; fi
    if [ -e "$dest" ]; then
      echo "fatal: destination path '$dest' already exists" >&2
      exit 128
    fi
    mkdir -p "$dest/corpus" "$dest/.git"
    printf 'seed' > "$dest/corpus/seed-a"
    exit 0
    ;;
  -C)
    dest="$2"
    shift 2
    case "$1" in
      fetch) touch "$dest/.fetch-done" ;;
      reset) touch "$dest/.reset-done" ;;
      *) exit 99 ;;
    esac
    exit 0
    ;;
  *)
    exit 99
    ;;
esac
"""


class CiSetupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        git = self.bin / "git"
        git.write_text(GIT_STUB, encoding="utf-8")
        git.chmod(git.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.base_env = dict(os.environ)
        self.base_env["PATH"] = str(self.bin) + os.pathsep + self.base_env.get("PATH", "")
        self.base_env["GITHUB_EVENT_NAME"] = "pull_request"
        self.base_env["GITHUB_BASE_REF"] = "main"
        self.base_env["STUB_STATE"] = str(self.state)
        self.shared_original = SHARED_CHANGED.read_bytes() if SHARED_CHANGED.exists() else None
        self.addCleanup(self._drop_shared_changed)

    def _drop_shared_changed(self):
        if self.shared_original is None:
            if SHARED_CHANGED.exists():
                SHARED_CHANGED.unlink()
        else:
            SHARED_CHANGED.write_bytes(self.shared_original)

    def _popen_changed(self, role, diff_path):
        env = dict(self.base_env)
        env["STUB_ROLE"] = role
        env["STUB_DIFF"] = str(diff_path)
        return subprocess.Popen(
            ["bash", str(SCRIPT), "changed", "^fuzz/"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    def test_changed_concurrent_invocations_read_their_own_diff(self):
        diff_a = self.root / "diff-a.txt"
        diff_a.write_text("fuzz/fuzz_targets/script_eval.rs\n", encoding="utf-8")
        diff_b = self.root / "diff-b.txt"
        diff_b.write_text("docs/book/intro.md\n", encoding="utf-8")
        proc_a = self._popen_changed("a", diff_a)
        try:
            for _ in range(600):
                if (self.state / "emitted-a").exists():
                    break
                time.sleep(0.1)
            self.assertTrue(
                (self.state / "emitted-a").exists(),
                "stub a never emitted its diff",
            )
            proc_b = self._popen_changed("b", diff_b)
            try:
                out_b, err_b = proc_b.communicate(timeout=180)
            finally:
                (self.state / "b-done").touch()
            out_a, err_a = proc_a.communicate(timeout=180)
        finally:
            if proc_a.poll() is None:
                proc_a.kill()
        self.assertEqual(proc_b.returncode, 1, msg=f"stderr: {err_b}\nstdout: {out_b}")
        self.assertEqual(proc_a.returncode, 0, msg=f"stderr: {err_a}\nstdout: {out_a}")

    def test_corpus_second_run_updates_existing_checkout(self):
        checkout = self.root / "checkout"
        env = dict(self.base_env)
        env["FUZZ_CORPUS_CHECKOUT"] = str(checkout)
        first = subprocess.run(
            ["bash", str(SCRIPT), "corpus"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        self.assertEqual(first.returncode, 0, msg=f"stderr: {first.stderr}")
        second = subprocess.run(
            ["bash", str(SCRIPT), "corpus"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        self.assertEqual(second.returncode, 0, msg=f"stderr: {second.stderr}")
        self.assertTrue((checkout / "corpus" / "seed-a").is_file())
        self.assertTrue((checkout / ".fetch-done").is_file())
        self.assertTrue((checkout / ".reset-done").is_file())


if __name__ == "__main__":
    unittest.main()
