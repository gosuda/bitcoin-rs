"""Exercise the IBD stage verdict without building or running a benchmark."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CAMPAIGN = ROOT / "tools" / "benchmark-campaign"
sys.path.insert(0, str(CAMPAIGN))
from test_ibd_bench import _sample_report

sys.path.pop(0)


MANUAL = {
    ("smoke",): ("smoke.json", "smoke-window.json"),
    ("measure",): ("measure.json",),
    ("measure", "baseline.json"): ("measure.json", "compare.json", "compare.md"),
}

REQUIRED_RESULTS = tuple((args, name) for args, names in MANUAL.items() for name in names)

BENCHMARK_PRODUCER = '''import json
import os
import sys
from pathlib import Path


def output(flag: str) -> Path:
    return Path(sys.argv[sys.argv.index(flag) + 1])


def publish(document: dict[str, object], path: Path) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


if sys.argv[1] == "compare":
    sys.path.insert(0, os.environ["CAMPAIGN"])
    import ibd_bench

    ibd_bench.publish_result = publish
    status = ibd_bench.main()
    if status:
        sys.exit(status)
    paths = [output("--json-out"), output("--markdown-out")]
elif "--output" in sys.argv:
    path = output("--output")
    path.parent.mkdir(parents=True, exist_ok=True)
    candidate = json.loads(Path("candidate.json").read_text(encoding="utf-8"))
    if path.name == "smoke-window.json":
        candidate["harness_result"]["workloads"] = [{
            "schema": "bitcoin-rs-window-attribution-v1",
            "arm": "control", "scenario": "steady",
            "identity": candidate["harness_result"]["workloads"][0]["identity"],
            "summary": {"wall_ns": {"n": 1, "p50": 500}},
        }]
    publish(candidate if sys.argv[1] == "run" else candidate["harness_result"], path)
    paths = [path]
else:
    sys.exit(37 if os.environ["FAIL"] == "check" else 0)

for path in paths:
    if path.name == os.environ["OMIT"]:
        path.unlink()
    if path.name == os.environ["CORRUPT"]:
        path.write_text(os.environ["PAYLOAD"], encoding="utf-8")
    if path.name == os.environ["FAIL"]:
        sys.exit(37)
'''


def replay_report(*, corpus_id: str | None = None, tip_p50: int = 200_000_000) -> dict[str, object]:
    if corpus_id is None:
        report = _sample_report(tip_p50=tip_p50)
    else:
        report = _sample_report(corpus_id=corpus_id, tip_p50=tip_p50)
    harness = report["harness_result"]
    assert isinstance(harness, dict)
    row = harness["workloads"][0]
    harness["workloads"] = [
        {**row, "mode": mode}
        for mode in ("local-indexed", "local-no-index", "scheduler-replay")
    ]
    return report


class IbdStageTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.script = self.root / "scripts" / "ci-ibd.sh"
        self.script.parent.mkdir()
        shutil.copyfile(ROOT / "scripts" / "ci-ibd.sh", self.script)
        campaign = self.root / "tools" / "benchmark-campaign" / "ibd_bench.py"
        campaign.parent.mkdir(parents=True)
        campaign.write_text(BENCHMARK_PRODUCER, encoding="utf-8")
        campaign.with_name("test_canonical.py").write_text("from test_evidence import CanonicalBytesTests\n", encoding="utf-8")
        cargo = self.root / "cargo"
        cargo.write_text('#!/bin/sh\nexec "$PYTHON" tools/benchmark-campaign/ibd_bench.py "$@"\n', encoding="utf-8")
        cargo.chmod(0o700)
        (self.root / "candidate.json").write_text(json.dumps(replay_report()), encoding="utf-8")
        self.caller = self.root / "caller"
        self.caller.mkdir()
        self.baseline = self.caller / "baseline.json"
        self.baseline.write_text(json.dumps(replay_report(tip_p50=400_000_000)), encoding="utf-8")

    def stage(self, *args: str, **faults: str) -> subprocess.CompletedProcess[str]:
        self.output = Path(tempfile.mkdtemp(prefix="IBD results ", dir=self.caller))
        if stale := faults.pop("STALE", ""):
            (self.output / stale).write_bytes(b"previous attempt")
        return subprocess.run(
            ["bash", str(self.script), *args], cwd=self.caller, timeout=5,
            capture_output=True, text=True, check=False,
            env={
                "PATH": f"{self.root}{os.pathsep}{os.defpath}",
                "PYTHON": sys.executable,
                "PYTHONDONTWRITEBYTECODE": "1",
                "CAMPAIGN": str(CAMPAIGN),
                "PYTHONPATH": str(CAMPAIGN),
                "IBD_OUTPUT_DIR": self.output.name,
                "OMIT": "", "CORRUPT": "", "FAIL": "",
                **faults,
            },
        )

    def test_check_needs_no_artifacts_and_propagates_failure(self) -> None:
        result = self.stage("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("test_matches_json_oracle_for_documents_without_decimal", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.stage("check", FAIL="check").returncode, 37)

    def test_complete_manual_stages_publish_the_requested_results(self) -> None:
        for args, required in MANUAL.items():
            with self.subTest(args=args):
                result = self.stage(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual({p.name for p in self.output.iterdir()}, set(required))
                if "compare.md" in required:
                    report = json.loads((self.output / "compare.json").read_text(encoding="utf-8"))
                    self.assertEqual(report["comparisons"][0]["tip_p50_ratio_cand_over_base"], 0.5)

    def test_every_omitted_result_makes_the_stage_incomplete(self) -> None:
        for args, missing in REQUIRED_RESULTS:
            with self.subTest(args=args, missing=missing):
                result = self.stage(*args, OMIT=missing)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(missing, result.stderr)
                expected = set() if missing == "measure.json" else set(MANUAL[args]) - {missing}
                self.assertEqual({p.name for p in self.output.iterdir()}, expected)

    def test_prior_results_neither_qualify_nor_get_overwritten(self) -> None:
        for args, stale in REQUIRED_RESULTS:
            with self.subTest(args=args, stale=stale):
                result = self.stage(*args, STALE=stale)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(stale, result.stderr)
                self.assertEqual((self.output / stale).read_bytes(), b"previous attempt")

    def test_failed_producers_keep_their_status_and_partial_output(self) -> None:
        for args, failed in (
            (("smoke",), "smoke-window.json"),
            (("measure",), "measure.json"),
            (("measure", "baseline.json"), "compare.json"),
        ):
            with self.subTest(args=args):
                result = self.stage(*args, FAIL=failed, CORRUPT=failed, PAYLOAD="partial")
                self.assertEqual(result.returncode, 37, result.stderr)
                self.assertEqual((self.output / failed).read_bytes(), b"partial")

    def test_malformed_or_empty_results_are_not_evidence(self) -> None:
        for args, name, payload in (
            (("smoke",), "smoke.json", "{"),
            (("smoke",), "smoke-window.json", "{}"),
            (("measure",), "measure.json", '{"schema":"ibd-campaign-result-v1"}'),
            (("measure", "baseline.json"), "compare.json", '{"schema":"ibd-compare-result-v1"}'),
            (("measure", "baseline.json"), "compare.md", "  "),
        ):
            with self.subTest(name=name):
                result = self.stage(*args, CORRUPT=name, PAYLOAD=payload)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(name, result.stderr)
                self.assertEqual((self.output / name).read_text(encoding="utf-8"), payload)

    def test_incomplete_workload_rows_fail_without_comparison(self) -> None:
        for stage, name in (("smoke", "smoke.json"), ("smoke", "smoke-window.json"),
                            ("measure", "measure.json")):
            with self.subTest(name=name):
                campaign = _sample_report()
                harness = campaign["harness_result"]
                if name == "smoke-window.json":
                    harness["workloads"] = [{"schema": "bitcoin-rs-window-attribution-v1",
                                             "arm": "control", "scenario": "steady"}]
                else:
                    harness["workloads"].append({})
                payload = json.dumps(campaign if stage == "measure" else harness)
                result = self.stage(stage, CORRUPT=name, PAYLOAD=payload)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(name, result.stderr)

    def test_missing_or_repeated_replay_modes_stop_before_comparison(self) -> None:
        for args, name in (
            (("smoke",), "smoke.json"),
            (("measure",), "measure.json"),
            (("measure", "baseline.json"), "measure.json"),
        ):
            for selection in ((0,), (0, 1, 1), (0, 1, 2, 2)):
                with self.subTest(args=args, selection=selection):
                    campaign = replay_report()
                    harness = campaign["harness_result"]
                    assert isinstance(harness, dict)
                    workloads = harness["workloads"]
                    harness["workloads"] = [workloads[index] for index in selection]
                    result = self.stage(
                        *args,
                        CORRUPT=name,
                        PAYLOAD=json.dumps(campaign if name == "measure.json" else harness),
                    )
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(name, result.stderr)
                    self.assertFalse((self.output / "compare.json").exists())
                    self.assertFalse((self.output / "compare.md").exists())

    def test_changed_workload_fails_before_any_ratio(self) -> None:
        changed = replay_report(corpus_id="other-corpus", tip_p50=400_000_000)
        self.baseline.write_text(json.dumps(changed), encoding="utf-8")
        result = self.stage("measure", "baseline.json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("corpus.id", result.stderr)
        self.assertNotRegex(result.stdout + result.stderr, r"\d+\.\d+x")
        self.assertEqual({p.name for p in self.output.iterdir()}, {"measure.json"})


if __name__ == "__main__":
    unittest.main()
