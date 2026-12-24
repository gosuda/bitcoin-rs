"""CI path selection, simultaneous checks and corpus refresh."""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "ci-setup.sh"
SHARED_CHANGED = Path("/tmp/changed.txt")

GIT_STUB = """#!/usr/bin/env bash
set -u
state="${STUB_STATE:?}"
case "$1" in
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
      remote) [ "$2" = get-url ] && [ "$3" = origin ] || exit 99; printf '%s\n' "${STUB_ORIGIN:-https://github.com/gosuda/bitcoin-rs-fuzz-corpus.git}" ;;
      status) [ "${STUB_STATUS_FAIL:-}" = "" ] || exit 1; [ "${STUB_STATUS:-}" = "" ] || cat "$STUB_STATUS"; exit 0 ;;
      *) exit 99 ;;
    esac
    exit 0
    ;;
  *)
    exit 99
    ;;
esac
"""


class ChangedPathTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": temp.name,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_BASE_REF": "main",
            "CI_RETRY_DELAY": "0",
        }
        self.git("init", "-q", "--template=", "--object-format=sha1", "-b", "main")
        self.assertEqual(
            Path(self.git("rev-parse", "--show-toplevel")).resolve(),
            self.root.resolve(),
        )
        self.commit("fuzz/input")
        self.env["CI_BASE_SHA"] = self.git("rev-parse", "HEAD")

    def git(self, *args: str, payload: str = "") -> str:
        return subprocess.run(
            ["git", *args],
            cwd=self.root,
            env=self.env,
            input=payload.encode("utf-8"),
            capture_output=True,
            check=True,
            timeout=5,
        ).stdout.decode("utf-8").strip()

    def commit(self, path: str) -> None:
        self.git(
            "fast-import",
            "--quiet",
            payload=(
                "commit refs/heads/main\n"
                "committer Test <ci@example.invalid> 1 +0000\n"
                "data 4\ntest\n"
                + ("from refs/heads/main^0\n" if "CI_BASE_SHA" in self.env else "")
                + f"deleteall\nM 100644 inline {path}\ndata 1\nx\n\ndone\n"
            ),
        )

    def invoke(self, *args: str) -> int:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            check=False,
            timeout=5,
        ).returncode

    def invoke_in(self, cwd: Path, *args: str) -> int:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=cwd,
            env=self.env,
            capture_output=True,
            check=False,
            timeout=5,
        ).returncode

    def test_rename_checks_both_paths_against_the_event_base(self) -> None:
        self.commit("docs/input")
        self.assertEqual(self.invoke("changed", "^fuzz/"), 0)
        self.assertEqual(self.invoke("changed", "^deploy/"), 1)
        self.assertEqual(self.invoke("changed", "^docs/input$"), 0)
        self.env["CI_BASE_SHA"] = self.git("rev-parse", "HEAD")
        self.assertEqual(self.invoke("changed", "^docs/"), 1)

    def test_newline_in_filename_does_not_split_or_hide_the_path(self) -> None:
        self.commit(r'"docs/file\nscripts/ci-pr.sh"')
        self.assertEqual(self.invoke("changed", "^docs/"), 0)
        self.assertEqual(self.invoke("changed", "^deploy/"), 1)

    def test_shared_inputs_select_an_unrelated_job(self) -> None:
        for path in (
            ".github/workflows/ci.yml",
            "forge",
            "scripts/ci-pr.sh",
            "scripts/ci-setup.sh",
        ):
            with self.subTest(path=path):
                self.commit(path)
                self.assertEqual(self.invoke("changed", "^deploy/"), 0)

    def test_invalid_comparison_never_looks_unchanged(self) -> None:
        self.assertEqual(self.invoke(), 2)
        self.assertEqual(self.invoke("changed"), 2)
        self.assertEqual(self.invoke("changed", ""), 2)
        self.assertEqual(self.invoke("changed", "["), 2)
        for invalid in ("main", "f" * 40, ""):
            with self.subTest(base=invalid):
                self.env["CI_BASE_SHA"] = invalid
                self.assertEqual(self.invoke("changed", "^fuzz/"), 2)
        del self.env["CI_BASE_SHA"]
        self.assertEqual(self.invoke("changed", "^fuzz/"), 2)
        for event in ("push", "merge_group", "workflow_dispatch"):
            self.env["GITHUB_EVENT_NAME"] = event
            self.assertEqual(self.invoke("changed", "^fuzz/"), 0)

    def test_shallow_merge_uses_the_base_parent_when_the_event_base_is_absent(
        self,
    ) -> None:
        base = self.env["CI_BASE_SHA"]
        identity = (
            "-c",
            "user.name=Test",
            "-c",
            "user.email=ci@example.invalid",
            "-c",
            "commit.gpgsign=false",
        )
        self.git(*identity, "checkout", "-q", "-b", "feature")
        (self.root / "fuzz").mkdir(exist_ok=True)
        (self.root / "fuzz" / "feature").write_text("x", encoding="utf-8")
        self.git(*identity, "add", "fuzz/feature")
        self.git(*identity, "commit", "-q", "-m", "feature")
        self.git(*identity, "checkout", "-q", "main")
        (self.root / "deploy").mkdir(parents=True)
        (self.root / "deploy" / "advance").write_text("x", encoding="utf-8")
        self.git(*identity, "add", "deploy/advance")
        self.git(*identity, "commit", "-q", "-m", "advance")
        self.git(*identity, "merge", "-q", "--no-ff", "feature", "-m", "merge")
        clone = self.root / "clone"
        subprocess.run(
            [
                "git",
                "clone",
                "-q",
                "--depth",
                "2",
                "--branch",
                "main",
                f"file://{self.root}",
                str(clone),
            ],
            env=self.env,
            capture_output=True,
            check=True,
            timeout=30,
        )
        missing = subprocess.run(
            ["git", "-C", str(clone), "cat-file", "-e", f"{base}^{{commit}}"],
            env=self.env,
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(self.invoke_in(clone, "changed", "^fuzz/"), 0)
        self.assertEqual(self.invoke_in(clone, "changed", "^deploy/"), 1)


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
        self.base_env["CI_BASE_SHA"] = "1" * 40
        self.base_env["STUB_STATE"] = str(self.state)
        self.shared_original = SHARED_CHANGED.read_bytes() if SHARED_CHANGED.exists() else None
        self.addCleanup(self._drop_shared_changed)

    def _forge_setup(self, glibc):
        shutil.copy2(REPO_ROOT / "forge", self.root / "forge")
        for name, body in {
            "uname": "echo Linux",
            "getconf": 'echo "glibc $TEST_GLIBC"',
            "rustup": """
                touch rustup-started
                case "$1" in
                    which) [ "${RUSTUP_AUTO_INSTALL:-1}" = 0 ] || touch global-install; exit 1 ;;
                    toolchain) [ "${RUSTUP_HOME:-}" = "$PWD/.forge/rustup" ] || touch global-install ;;
                    run) echo "host: x86_64-unknown-linux-gnu" ;;
                esac
            """,
            "curl": """
                while [ "$#" -gt 1 ]; do
                    if [ "$1" = -o ]; then
                        echo unverified > "$2"
                        touch downloaded
                        exit 0
                    fi
                    shift
                done
                exit 2
            """,
            "tar": "touch extracted",
        }.items():
            stub = self.bin / name
            stub.write_text("#!/bin/sh\nset -e\n" + body + "\n")
            stub.chmod(0o755)
        return subprocess.run(
            ["bash", str(SCRIPT), "forge"],
            cwd=self.root,
            env=dict(self.base_env, TEST_GLIBC=glibc),
            capture_output=True,
            timeout=5,
        )

    def test_forge_rejects_bookworm_before_installing_tools(self):
        run = self._forge_setup("2.36")
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse((self.root / "rustup-started").exists())
        self.assertFalse((self.root / "downloaded").exists())

    def test_forge_rejects_a_bad_download_before_extraction(self):
        run = self._forge_setup("2.39")
        self.assertTrue((self.root / "downloaded").exists(), run.stderr)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse((self.root / "extracted").exists())
        self.assertFalse((self.root / "global-install").exists())

    def _drop_shared_changed(self):
        if self.shared_original is None:
            if SHARED_CHANGED.is_symlink() or SHARED_CHANGED.exists():
                SHARED_CHANGED.unlink()
        else:
            if SHARED_CHANGED.is_symlink():
                SHARED_CHANGED.unlink()
            try:
                fd = os.open(
                    SHARED_CHANGED,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                    0o666,
                )
            except OSError:
                return
            with os.fdopen(fd, "wb") as f:
                f.write(self.shared_original)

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
        diff_a.write_bytes(b"fuzz/fuzz_targets/script_eval.rs\0")
        diff_b = self.root / "diff-b.txt"
        diff_b.write_bytes(b"docs/book/intro.md\0")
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

    def test_corpus_refuses_to_reset_a_checkout_it_did_not_clone(self):
        checkout = self.root / "checkout"
        (checkout / "corpus").mkdir(parents=True)
        (checkout / ".git").mkdir(parents=True)
        (checkout / "corpus" / "local-edit").write_text("keep", encoding="utf-8")
        env = dict(self.base_env)
        env["FUZZ_CORPUS_CHECKOUT"] = str(checkout)
        result = subprocess.run(
            ["bash", str(SCRIPT), "corpus"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        self.assertEqual(result.returncode, 2, msg=f"stderr: {result.stderr}")
        self.assertIn("refusing", result.stderr)
        self.assertEqual(
            (checkout / "corpus" / "local-edit").read_text(encoding="utf-8"), "keep"
        )
        self.assertFalse((checkout / ".fetch-done").exists())
        self.assertFalse((checkout / ".reset-done").exists())

    def test_corpus_refuses_to_reset_an_owned_checkout_with_local_changes(self):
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
        (checkout / "corpus" / "seed-a").write_text("edit", encoding="utf-8")
        status = self.root / "status.txt"
        status.write_text(" M corpus/seed-a\n", encoding="utf-8")
        env["STUB_STATUS"] = str(status)
        second = subprocess.run(
            ["bash", str(SCRIPT), "corpus"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        self.assertEqual(second.returncode, 2, msg=f"stderr: {second.stderr}")
        self.assertEqual(
            (checkout / "corpus" / "seed-a").read_text(encoding="utf-8"), "edit"
        )
        self.assertFalse((checkout / ".reset-done").exists())

    def test_corpus_refuses_when_status_fails(self):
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
        env["STUB_STATUS_FAIL"] = "1"
        (checkout / "corpus" / "seed-a").write_text("edit", encoding="utf-8")
        second = subprocess.run(
            ["bash", str(SCRIPT), "corpus"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        self.assertEqual(second.returncode, 2, msg=f"stderr: {second.stderr}")
        self.assertIn("refusing", second.stderr)
        self.assertEqual(
            (checkout / "corpus" / "seed-a").read_text(encoding="utf-8"), "edit"
        )
        self.assertFalse((checkout / ".reset-done").exists())

    def test_corpus_refuses_to_reset_an_owned_checkout_with_a_foreign_origin(self):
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
        env["STUB_ORIGIN"] = "https://example.invalid/other.git"
        second = subprocess.run(
            ["bash", str(SCRIPT), "corpus"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )
        self.assertEqual(second.returncode, 2, msg=f"stderr: {second.stderr}")
        self.assertIn("foreign origin", second.stderr)
        self.assertFalse((checkout / ".reset-done").exists())

    def test_drop_shared_changed_replaces_symlink_without_touching_target(self):
        setup_original = self.shared_original
        try:
            probe = self.root / "probe"
            probe.write_text("victim", encoding="utf-8")
            link = self.root / "link"
            link.symlink_to(probe)
            self.shared_original = b"original"
            with unittest.mock.patch.object(sys.modules[__name__], "SHARED_CHANGED", link):
                self._drop_shared_changed()
            self.assertEqual(probe.read_text(encoding="utf-8"), "victim")
            self.assertFalse(link.is_symlink())
            self.assertEqual(link.read_bytes(), b"original")
            link.unlink()
            link.symlink_to(probe)
            recorded_flags = []
            real_open = os.open

            def swap_then_open(path, flags, *args):
                recorded_flags.append(flags)
                if link.is_symlink() or link.exists():
                    link.unlink()
                link.symlink_to(probe)
                return real_open(path, flags, *args)

            with unittest.mock.patch.object(
                sys.modules[__name__], "SHARED_CHANGED", link
            ), unittest.mock.patch.object(os, "open", side_effect=swap_then_open):
                self._drop_shared_changed()
            self.assertTrue(recorded_flags)
            self.assertTrue(any(flags & os.O_NOFOLLOW for flags in recorded_flags))
            self.assertEqual(probe.read_text(encoding="utf-8"), "victim")
        finally:
            self.shared_original = setup_original


if __name__ == "__main__":
    unittest.main()
