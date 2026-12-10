"""Offline policy checks for CI stabilization hardening.

No network, Docker, or cluster is needed: every check parses the workflow
and script text that the stabilization commits own. Run with the lint
stage: `python3 -m unittest discover -s scripts/tests -p 'test_*.py' -v`.
"""

import re
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
GITHUB_CI = WORKFLOWS / "ci.yml"
DEPOT_CI = REPO / ".depot" / "workflows" / "ci.yml"
BOOK = WORKFLOWS / "book.yml"
DAILY_FUZZ = WORKFLOWS / "daily-fuzz.yml"
IMAGE = WORKFLOWS / "image.yml"
CHART = WORKFLOWS / "chart.yml"
DEPLOY_CHECK = REPO / "scripts" / "deploy-check.sh"
CI_SETUP = REPO / "scripts" / "ci-setup.sh"
SCHEMA_DIR = (
    REPO / "deploy" / "kubeconform-schemas" / "v1.33.0-standalone-strict"
)


def job_timeouts(path):
    """Map each top-level job in a workflow file to its timeout-minutes."""
    jobs = {}
    current = None
    in_jobs = False
    for line in path.read_text().splitlines():
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            current = None
            continue
        if in_jobs and re.match(r"^\S", line):
            in_jobs = False
            current = None
            continue
        if not in_jobs:
            continue
        job = re.match(r"^  (\S[^:]*):", line)
        if job:
            current = job.group(1)
            jobs[current] = None
            continue
        timeout = re.match(r"^    timeout-minutes:\s*(\d+)\s*$", line)
        if timeout and current is not None:
            jobs[current] = int(timeout.group(1))
    return jobs


class WorkflowTimeoutsTest(unittest.TestCase):
    def test_every_github_job_has_a_timeout(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            with self.subTest(workflow=path.name):
                for job, minutes in job_timeouts(path).items():
                    self.assertIsNotNone(minutes, job)
                    self.assertGreater(minutes, 0, job)

    def test_book_and_fuzz_matrix_timeouts(self):
        self.assertEqual(job_timeouts(BOOK)["build"], 15)
        self.assertEqual(job_timeouts(BOOK)["deploy"], 15)
        self.assertEqual(job_timeouts(DAILY_FUZZ)["fuzz-matrix"], 5)


class CargoRetryCacheTest(unittest.TestCase):
    def test_net_retry_raised_in_both_ci_envs(self):
        for path in (GITHUB_CI, DEPOT_CI):
            with self.subTest(workflow=str(path)):
                self.assertIn('CARGO_NET_RETRY: "5"', path.read_text())

    def test_registry_and_advisory_db_caches_are_lock_keyed(self):
        text = GITHUB_CI.read_text()
        self.assertIn("path: ~/.cargo/registry", text)
        self.assertIn("path: ~/.cargo/advisory-dbs", text)
        self.assertIn("hashFiles('Cargo.lock')", text)


class PollDeadlineTest(unittest.TestCase):
    def test_no_short_fixed_count_polls_remain(self):
        for path in (GITHUB_CI, DEPOT_CI, DEPLOY_CHECK):
            with self.subTest(file=path.name):
                text = path.read_text()
                self.assertNotIn("seq 1 60", text)
                self.assertNotIn("seq 1 30", text)

    def test_deadline_loops_replaced_them(self):
        text = DEPLOY_CHECK.read_text()
        self.assertIn("wait_for_log_text", text)
        self.assertIn("$(now_s) + 300", text)
        for path in (GITHUB_CI, DEPOT_CI):
            self.assertIn("SECONDS + 300", path.read_text())


class PublishRetryTest(unittest.TestCase):
    def test_image_push_retries_each_tag(self):
        text = IMAGE.read_text()
        self.assertIn("for attempt in 1 2 3", text)
        self.assertIn('if docker push "$tag"; then return 0; fi', text)

    def test_chart_check_retries_and_verifies_version(self):
        text = CHART.read_text()
        self.assertIn("for attempt in 1 2 3", text)
        self.assertIn('if [ "$remote_version" != "$version" ]', text)
        self.assertIn("if helm push", text)


class KubeconformLocalTest(unittest.TestCase):
    def test_six_rendered_kinds_are_vendored(self):
        self.assertTrue(SCHEMA_DIR.is_dir())
        self.assertEqual(
            sorted(path.name for path in SCHEMA_DIR.glob("*.json")),
            [
                "configmap-v1.json",
                "ingress-networking-v1.json",
                "networkpolicy-networking-v1.json",
                "pod-v1.json",
                "service-v1.json",
                "statefulset-apps-v1.json",
            ],
        )

    def test_lint_uses_local_schemas_without_skip(self):
        text = DEPLOY_CHECK.read_text()
        self.assertIn('-schema-location "$kubeconform_schemas"', text)
        self.assertIn('-kubernetes-version "$kubeconform_version"', text)
        self.assertIn("kubeconform_version=1.33.0", text)
        self.assertNotIn("ignore-missing-schemas", text)


class NightlyPinTest(unittest.TestCase):
    CALLERS = (
        GITHUB_CI,
        DEPOT_CI,
        REPO / "scripts" / "check-dep-range.sh",
        REPO / "scripts" / "run-fuzz-campaign.sh",
        REPO / "scripts" / "import-qa-assets.sh",
        REPO / "scripts" / "import-reference-corpora.sh",
    )

    def test_ci_setup_pins_and_prints_the_nightly(self):
        text = CI_SETUP.read_text()
        self.assertRegex(text, r'BITCOIN_RS_NIGHTLY_PIN="nightly-\d{4}-\d{2}-\d{2}"')
        self.assertIn("nightly-pin", text)
        self.assertNotIn("toolchain install nightly ", text)

    def test_no_bare_floating_nightly_remains_in_callers(self):
        for path in self.CALLERS:
            with self.subTest(file=path.name):
                text = path.read_text()
                self.assertNotIn("+nightly", text)
                self.assertNotIn("RUSTUP_TOOLCHAIN=nightly", text)


class InstallerChecksumTest(unittest.TestCase):
    def test_every_installer_line_has_a_full_sha256_digest(self):
        pins = re.findall(r"^\s*\w+\)\s+(?:tool|binary)\s+(\S+)\s+\"[^\"]+\"\s+([0-9a-f]+)\s*;;", CI_SETUP.read_text(), re.M)
        self.assertEqual(sorted(name for name, _ in pins), ["cargo-deny", "cargo-fuzz", "cargo-nextest", "helm", "kind", "kubeconform", "mdbook"])
        for name, digest in pins:
            with self.subTest(tool=name):
                self.assertRegex(digest, r"\A[0-9a-f]{64}\Z", name)


if __name__ == "__main__":
    unittest.main()
