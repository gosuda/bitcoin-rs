#!/usr/bin/env python3
"""Verify qualification separately from the campaign's shell exit status."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINNED_COMMIT = "9be056a8a72b624dae9623b2f7bded92c2a21c91"
STAMP = f"core_tag=v31.1\ncore_commit={PINNED_COMMIT}\n"
CASE = """\
import sys
from pathlib import Path

work = Path(next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--tmpdir=')))
work.mkdir()
name = Path(__file__).stem
(work / 'started').write_text(name, encoding='utf-8')
print(name)
raise SystemExit({'skipped': 77, 'failed': 1, 'example_test': 77, 'interface_usdt_net': 77, 'interface_usdt_validation': 77}.get(name, 0))
"""


class QualificationTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.dest = self.root / "extracted"
        self.tests = self.dest / "test" / "functional"
        (self.tests / "test_framework").mkdir(parents=True)
        for name in ("create_cache", "alpha", "beta", "skipped", "failed"):
            (self.tests / f"{name}.py").write_text(CASE, encoding="utf-8")
        (self.tests / "rpc_getchaintips.py").write_text(CASE, encoding="utf-8")
        self.binary = Path(sys.executable).resolve()
        self.env = {
            "BITCOIN_RS_BIN": str(self.binary),
            "BITCOIN_RS_NO_STOP_WAIT_SHIM": "1",
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.stamp = self.dest / "PROVENANCE"
        self.stamp.write_text(STAMP, encoding="utf-8")
        self.results = self.root / "results"

    def invoke(self, *tests: str, jobs: int = 2, required: tuple[str, ...] = ()) -> int:
        command = [
            sys.executable,
            str(ROOT / "bin" / "runner.py"),
            "--tests",
            *tests,
            "--dest",
            str(self.dest),
            "--config",
            str(self.results / "config.ini"),
            "--template",
            str(ROOT / "config.ini"),
            "--results-dir",
            str(self.results),
            "--jobs",
            str(jobs),
            "--timeout",
            "5",
        ]
        if required:
            manifest = self.root / "required.txt"
            manifest.write_text("\n".join(required), encoding="utf-8")
            command.extend(["--required-file", str(manifest)])
        result = subprocess.run(
            command,
            env=self.env,
            cwd=self.root,
            timeout=20,
            capture_output=True,
            text=True,
            check=False,
        )
        report = self.results / "report.json"
        self.assertTrue(report.is_file(), result.stderr)
        self.report = json.loads(report.read_text(encoding="utf-8"))
        return result.returncode

    def assert_no_children(self) -> None:
        self.assertFalse((self.results / "cache-create").exists())
        self.assertFalse((self.results / "cache-create-logs").exists())
        self.assertFalse((self.results / "tmp").exists())

    def test_missing_or_wrong_identity_precedes_cache_and_test_children(self) -> None:
        for label, stamp in (
            ("PROVENANCE", None),
            ("core_tag", f"core_commit={PINNED_COMMIT}\n"),
            ("core_commit", "core_tag=v31.1\n"),
            ("core_tag", STAMP.replace("v31.1", "v30.0")),
            ("core_commit", STAMP.replace(PINNED_COMMIT, "b" * 40)),
            ("core_commit", "core_commit=unverified\n" + STAMP),
            ("core_tag", "core_tag=unverified\n" + STAMP),
        ):
            with self.subTest(stamp=stamp):
                if stamp is None:
                    self.stamp.unlink()
                else:
                    self.stamp.write_text(stamp, encoding="utf-8")
                self.assertEqual(self.invoke("alpha", "beta"), 2)
                self.assertFalse(self.report["qualified"])
                self.assertIn(label, " ".join(self.report["errors"]))
                self.assert_no_children()

    def test_non_text_stamp_cannot_launch_children(self) -> None:
        self.stamp.write_bytes(b"\xff")
        self.assertEqual(self.invoke("alpha", "beta"), 2)
        self.assertFalse(self.report["qualified"])
        self.assert_no_children()

    def wrap(self, *tests: str, jobs: int) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "bash", str(ROOT / "run.sh"),
                "--dest", str(self.dest),
                "--results-dir", str(self.results),
                "--jobs", str(jobs), "--timeout", "5", *tests,
            ],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_wrapper_subset_cannot_qualify_the_clean_list(self) -> None:
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                wrapped = self.wrap("rpc_getchaintips.py", "alpha", jobs=jobs)
                self.assertEqual(wrapped.returncode, 0, wrapped.stderr)
                node = self.dest / "bin" / "bitcoind"
                self.assertTrue(node.is_symlink())
                self.assertTrue(node.samefile(ROOT / "bin" / "bitcoind-wrapper"))
                report = json.loads((self.results / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(report["totals"]["pass"], 2)
                self.assertFalse(report["qualified"])
                coverage = report["qualification"]
                self.assertEqual(coverage["passed"], ["rpc_getchaintips"])
                self.assertIn("feature_help", coverage["missing"])
                for name in ("example_test", "interface_usdt_net", "interface_usdt_validation"):
                    self.assertNotIn(name, coverage["required"])
                self.assertEqual((self.results / "cache-create" / "started").is_file(), jobs == 2)

    def test_wrapper_full_clean_list_can_qualify_when_framework_skips_are_excluded(self) -> None:
        candidates = [
            line.strip() for line in (ROOT / "tests" / "clean-candidates.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        for name in candidates:
            path = self.tests / name
            if not path.exists():
                path.write_text(CASE, encoding="utf-8")
        wrapped = self.wrap(jobs=8)
        self.assertEqual(wrapped.returncode, 0, wrapped.stderr)
        report = json.loads((self.results / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["totals"]["skip"], 3)
        coverage = report["qualification"]
        for name in ("example_test", "interface_usdt_net", "interface_usdt_validation"):
            self.assertNotIn(name, coverage["required"])
        self.assertEqual(coverage["coverage"], "complete")
        self.assertTrue(report["qualified"])
        self.assertTrue(coverage["qualified"])

    def test_aliases_and_ambiguous_names_never_launch_children(self) -> None:
        (self.tests / "alias.py").symlink_to("alpha.py")
        (self.tests / "linked.py").hardlink_to(self.tests / "alpha.py")
        for name in ("./alpha", "test_framework/../alpha", r".\alpha", "", ".py", ".", "..",
                     " alpha", "alpha ", "alpha.py.py", "alias", "linked"):
            with self.subTest(name=name):
                self.assertEqual(self.invoke("alpha", name), 2)
                self.assertFalse(self.report["qualified"])
                self.assert_no_children()
                wrapped = self.wrap("alpha", name, jobs=2)
                self.assertEqual(wrapped.returncode, 2, wrapped.stderr)
                self.assertFalse((self.dest / "bin" / "bitcoind").is_symlink())
                self.assert_no_children()

    def test_invalid_required_name_prevents_cache_and_cases(self) -> None:
        for name in ("./alpha", r"folder\alpha", ".py", "alpha.py.py", "alpha.py"):
            with self.subTest(name=name):
                self.assertEqual(self.invoke("alpha", "beta", required=("alpha", name)), 2)
                self.assertFalse(self.report["qualified"])
                self.assert_no_children()

    def test_missing_binary_digest_cannot_qualify_passing_cases(self) -> None:
        del self.env["BITCOIN_RS_BIN"]
        self.assertEqual(self.invoke("alpha"), 0)
        self.assertIsNone(self.report["bitcoin_rs_bin_sha256"])
        self.assertEqual(self.report["qualification"]["passed"], ["alpha"])
        self.assertEqual(self.report["qualification"]["coverage"], "complete")
        self.assertFalse(self.report["qualified"])
        self.assertFalse(self.report["qualification"]["qualified"])

    def test_failure_outside_required_list_prevents_qualification(self) -> None:
        self.assertEqual(self.invoke("alpha", "failed", required=("alpha",)), 1)
        self.assertEqual(self.report["qualification"]["passed"], ["alpha"])
        self.assertEqual(self.report["qualification"]["failed"], ["failed"])
        self.assertFalse(self.report["qualified"])
        self.assertFalse(self.report["qualification"]["qualified"])

    def test_cache_failure_replaces_current_success_and_preserves_previous_evidence(self) -> None:
        self.assertEqual(self.invoke("alpha", "beta"), 0)
        self.assertTrue(self.report["qualified"])
        prior = {name: (self.results / name).read_bytes() for name in
                 ("report.json", "report.md", "tmp/alpha.stdout.log", "cache-create/started")}
        (self.tests / "create_cache.py").write_text("raise SystemExit(3)\n", encoding="utf-8")
        self.assertEqual(self.invoke("alpha", "beta"), 3)
        self.assertFalse(self.report["qualified"])
        self.assertEqual(self.report["tests"], [])
        self.assertEqual(self.report["qualification"]["missing"], ["alpha", "beta"])
        self.assertIn("create_cache.py", " ".join(self.report["errors"]))
        self.assertIn("qualified: False", (self.results / "report.md").read_text(encoding="utf-8"))
        self.assertFalse((self.results / "tmp").exists())
        previous, = self.results.glob("previous-*")
        for name, contents in prior.items():
            self.assertEqual((previous / name).read_bytes(), contents)
        self.assertEqual(self.invoke("beta", jobs=1), 0)
        self.assertTrue(self.report["qualified"])
        self.assertEqual((previous / "report.json").read_bytes(), prior["report.json"])

    def test_concurrent_wrapper_cannot_replace_an_active_attempt(self) -> None:
        nested = [
            "bash", str(ROOT / "run.sh"), "--dest", str(self.dest),
            "--results-dir", str(self.results), "--jobs", "1", "beta",
        ]
        (self.tests / "overlap.py").write_text(
            "import subprocess\n"
            f"result = subprocess.run({nested!r}, timeout=4, capture_output=True, check=False)\n"
            "print(result.returncode)\n",
            encoding="utf-8",
        )
        self.assertEqual(self.invoke("overlap"), 0)
        self.assertTrue(self.report["qualified"])
        self.assertEqual(self.report["tests"][0]["stdout_tail"], "2")
        self.assertFalse((self.results / "tmp" / "beta").exists())

    def test_wrapper_preflight_failure_does_not_leave_a_previous_success_current(self) -> None:
        self.assertEqual(self.invoke("alpha"), 0)
        self.assertTrue(self.report["qualified"])
        del self.env["BITCOIN_RS_BIN"]
        wrapped = self.wrap("alpha", jobs=1)
        self.assertEqual(wrapped.returncode, 2, wrapped.stderr)
        report = json.loads((self.results / "report.json").read_text(encoding="utf-8"))
        self.assertFalse(report["qualified"])
        self.assertEqual(report["tests"], [])
        self.assert_no_children()

    def test_normalized_duplicates_rejected_by_runner_and_wrapper(self) -> None:
        for jobs in (1, 2):
            with self.subTest(jobs=jobs):
                self.assertEqual(self.invoke("alpha", "alpha.py", jobs=jobs), 2)
                self.assertIn("duplicate", " ".join(self.report["errors"]))
                self.assertFalse(self.report["qualified"])
                wrapped = self.wrap("alpha.py", "alpha", jobs=jobs)
                self.assertEqual(wrapped.returncode, 2, wrapped.stderr)
                self.assertIn("duplicate", wrapped.stderr)
                self.assertFalse((self.dest / "bin" / "bitcoind").is_symlink())
                self.assert_no_children()

    def test_distinct_cases_have_independent_logs_and_verified_identity(self) -> None:
        self.assertEqual(self.invoke("beta.py", "alpha"), 0)
        self.assertTrue(self.report["qualified"])
        self.assertEqual(self.report["core_tag"], "v31.1")
        self.assertEqual(self.report["core_commit"], PINNED_COMMIT)
        self.assertEqual(
            self.report["bitcoin_rs_bin_sha256"],
            hashlib.sha256(self.binary.read_bytes()).hexdigest(),
        )
        self.assertCountEqual(
            self.report["client_patches"], ["wallet_generate", "rpc_plumbing"]
        )
        self.assertEqual(self.report["disabled_client_patches"], ["stop_wait"])
        self.assertEqual(self.report["qualification"]["passed"], ["beta", "alpha"])
        self.assertEqual(
            [row["name"] for row in self.report["tests"]], ["alpha", "beta"]
        )
        self.assertEqual(self.report["qualification"]["coverage"], "complete")
        self.assertEqual(
            self.report["totals"], {"pass": 2, "skip": 0, "fail": 0, "total": 2}
        )
        for name in ("alpha", "beta"):
            tmp = self.results / "tmp"
            self.assertEqual((tmp / name / "started").read_text(encoding="utf-8"), name)
            self.assertEqual(
                (tmp / f"{name}.stdout.log").read_text(encoding="utf-8").strip(), name
            )

    def test_skipped_missing_or_failed_cases_cannot_qualify(self) -> None:
        for selected, required, status, code in (
            ("skipped", "skipped", "skipped", 0),
            ("alpha", "absent", "missing", 0),
            ("failed", "failed", "failed", 1),
        ):
            with self.subTest(status=status):
                self.results = self.root / status
                self.assertEqual(self.invoke(selected, required=(required,)), code)
                self.assertFalse(self.report["qualified"])
                qualification = self.report["qualification"]
                self.assertEqual(qualification["coverage"], "incomplete")
                self.assertEqual(qualification[status], [required])
                self.assertEqual(qualification["passed"], [])
                self.assertEqual(
                    self.report["tests"][0]["exit_code"],
                    {"skipped": 77, "missing": 0, "failed": 1}[status],
                )


if __name__ == "__main__":
    unittest.main()
