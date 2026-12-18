"""IBD-02: a Git revision must belong to the package that reports it."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def build_revision(hook: Path, env: dict[str, str]) -> tuple[str, str]:
    output = subprocess.run(
        [hook],
        cwd=hook.parent,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout
    values = dict(
        line.removeprefix("cargo:rustc-env=").split("=", 1)
        for line in output.splitlines()
        if line.startswith("cargo:rustc-env=")
    )
    return values["IBD_BUILD_SOURCE_COMMIT"], values["IBD_BUILD_SOURCE_DIRTY"]


class BuildIdentityTests(unittest.TestCase):
    def git(self, *args: str, payload: str = "") -> str:
        return subprocess.run(
            ["git", *args],
            cwd=self.root,
            env=self.env,
            input=payload,
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
        ).stdout.strip()

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "-q", "--template=", "-b", "main")
        root = Path(self.git("rev-parse", "--show-toplevel"))
        self.assertEqual(root.resolve(), self.root)
        self.git(
            "fast-import",
            "--quiet",
            payload=(
                "commit refs/heads/main\ncommitter Fixture <ci@example.invalid> 1 +0000\n"
                "data 4\ntest\nM 100644 inline Cargo.toml\ndata 11\n[workspace]\n\ndone\n"
            ),
        )
        self.git("read-tree", "HEAD")
        self.git("checkout-index", "Cargo.toml")

    def test_binary_cannot_claim_an_untracked_revision(self) -> None:
        self.assert_package_revision("bin/bitcoin-rs")

    def test_harness_cannot_claim_an_untracked_revision(self) -> None:
        self.assert_package_revision("crates/node")

    def assert_package_revision(self, member: str) -> None:
        head = self.git("rev-parse", "HEAD")
        package = self.root / member
        package.mkdir(parents=True)
        manifest = package / "Cargo.toml"
        manifest.write_bytes((ROOT / member / "Cargo.toml").read_bytes())
        hook = package / "build-script"
        subprocess.run(
            ["rustc", "--edition=2024", ROOT / member / "build.rs", "-o", hook],
            cwd=package,
            env=self.env,
            check=True,
            timeout=15,
        )
        build = dict(
            self.env,
            CARGO_MANIFEST_DIR=str(package),
            CARGO_FEATURE_IBD_BENCH="1",
            PROFILE="debug",
            OPT_LEVEL="0",
            RUSTC="rustc",
        )
        self.assertEqual(build_revision(hook, build), ("", ""))
        self.git("update-index", "--add", "--", f"{member}/Cargo.toml")
        self.assertEqual(build_revision(hook, build), (head, "true"))
