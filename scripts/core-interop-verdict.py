"""Run the ignored Core contract test and publish only its verdict beside the capture."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Literal

VERIFIER = "core_interop_live::live_bitcoin_core_p2p_interop_matches_contract"
SINGLE_PASS_REPORT = re.compile(
    rb"\n*running 1 test\ntest " + re.escape(VERIFIER.encode("ascii"))
    + rb" \.\.\. ok\n+test result: ok\. 1 passed; 0 failed; 0 ignored; "
    rb"0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s\n*"
)


def has_capture(evidence: Path) -> bool:
    try:
        with evidence.open(encoding="utf-8") as capture:
            return isinstance(json.load(capture), dict)
    except (OSError, ValueError):
        return False


def run_verifier(evidence: Path) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env.pop("RUSTC_WRAPPER", None)
    env.pop("CARGO_BUILD_BUILD_DIR", None)
    env["P2P_CORE_INTEROP_EVIDENCE"] = str(evidence)
    return subprocess.run(
        [
            "cargo", "test", "--locked", "--profile", "quickstart", "-p", "bitcoin-rs-p2p",
            "--test", "suite", VERIFIER, "--", "--ignored", "--exact", "--format", "pretty",
            "--color", "never",
        ],
        env=env,
        stdout=subprocess.PIPE,
        timeout=600,
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare", action="store_true", help="invalidate a prior verdict before capture")
    mode.add_argument("--skip-verifier", action="store_true")
    args = parser.parse_args()
    evidence = args.evidence.absolute()
    receipt = Path(f"{evidence}.verdict.json")

    def record(
        status: Literal["pass", "fail", "unverified"],
        reason: str,
        cargo_exit_code: int | None = None,
        matched_passes: int = 0,
    ) -> None:
        with tempfile.NamedTemporaryFile("w", dir=receipt.parent, encoding="utf-8", delete=False) as out:
            json.dump({
                "verifier": VERIFIER,
                "status": status,
                "reason": reason,
                "cargo_exit_code": cargo_exit_code,
                "matched_passes": matched_passes,
            }, out)
            out.write("\n")
        os.replace(out.name, receipt)

    if args.prepare:
        record("unverified", "capture_pending")
        return 0

    if not has_capture(evidence):
        record("fail", "invalid_capture")
        return 1
    if args.skip_verifier:
        record("unverified", "skipped")
        return 0

    record("unverified", "verifier_pending")
    try:
        result = run_verifier(evidence)
    except subprocess.TimeoutExpired as error:
        record("fail", "timeout")
        if error.stdout:
            sys.stdout.buffer.write(error.stdout)
        return 124
    except OSError:
        record("fail", "cargo_unavailable")
        return 127

    matched = int(SINGLE_PASS_REPORT.fullmatch(result.stdout.replace(b"\r\n", b"\n")) is not None)
    code = result.returncode
    if code != 0:
        record("fail", "cargo_failed", code, matched)
        sys.stdout.buffer.write(result.stdout)
        return code if code > 0 else 128 - code
    if not matched:
        record("fail", "unexpected_test_report", code)
        sys.stdout.buffer.write(result.stdout)
        print("error: expected exactly one passing Core contract test", file=sys.stderr)
        return 1
    record("pass", "verified", code, matched)
    return 0


if __name__ == "__main__":
    sys.exit(main())
