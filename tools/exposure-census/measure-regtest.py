import argparse
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import time

_SAMPLE_INTERVAL_S = 0.05
_POST_KILL_WAIT_S = 30.0


def allocated_bytes(directory):
    total = 0
    for root, _, files in os.walk(directory):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_blocks * 512
            except FileNotFoundError:
                continue
    return total


def main():
    repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Measure the Core regtest-200 census on Linux")
    parser.add_argument("--binary", type=Path, default=repo / "target/debug/exposure-census")
    parser.add_argument("--work-dir", type=Path, default=repo / "target")
    parser.add_argument("--timeout-seconds", type=float, default=600.0)
    args = parser.parse_args()
    if not args.timeout_seconds > 0:
        parser.error("--timeout-seconds must be positive")
    if not sys.platform.startswith("linux"):
        parser.error("the resource counters in this fixture use Linux units")
    fixture = repo / "testdata/storage/fixtures/core-v2"
    pin = json.loads((fixture / "provenance.json").read_text())["dumptxoutset"]
    genesis_file = repo / "tools/p2pk-scan/examples/regtest-p2pk.blocks.hex"
    with tempfile.TemporaryDirectory(dir=args.work_dir) as directory:
        work = Path(directory)
        scratch = work / "scratch"
        scratch.mkdir()
        blocks = work / "blocks.hex"
        with genesis_file.open() as source, blocks.open("w") as dest:
            dest.write(source.readline())
            for block in json.loads((fixture / "blocks200.json").read_text()):
                print(block, file=dest)
        cmd = [args.binary.resolve(), "--network", "regtest", "--height", str(pin["base_height"]),
               "--block-hash", pin["base_hash"], "--blocks", blocks, "--snapshot", fixture / "core200.dat",
               "--snapshot-format", "core-v2", "--scratch-dir", scratch]
        peak_scratch = 0
        start = time.monotonic()
        deadline = start + args.timeout_seconds
        child = subprocess.Popen(cmd, stdout=subprocess.PIPE, start_new_session=True)
        try:
            while True:
                peak_scratch = max(peak_scratch, allocated_bytes(scratch))
                try:
                    report, _ = child.communicate(timeout=_SAMPLE_INTERVAL_S)
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= deadline:
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        try:
                            child.communicate(timeout=_POST_KILL_WAIT_S)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(child.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            try:
                                child.stdout.close()
                            except OSError:
                                pass
                            try:
                                child.wait(timeout=_POST_KILL_WAIT_S)
                            except subprocess.TimeoutExpired:
                                pass
                        print(
                            f"census child exceeded the {args.timeout_seconds:g}s timeout",
                            file=sys.stderr,
                        )
                        return 1
        finally:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                child.stdout.close()
            except OSError:
                pass
        elapsed = time.monotonic() - start
        if child.returncode:
            return child.returncode
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        print(json.dumps({
            "wall_seconds": round(elapsed, 6),
            "user_cpu_seconds": usage.ru_utime,
            "system_cpu_seconds": usage.ru_stime,
            "peak_rss_kib": usage.ru_maxrss,
            "sampled_peak_scratch_allocated_bytes": peak_scratch,
            "filesystem_input_blocks": usage.ru_inblock,
            "filesystem_output_blocks": usage.ru_oublock,
            "block_export_bytes": blocks.stat().st_size,
            "snapshot_bytes": (fixture / "core200.dat").stat().st_size,
            "report_bytes": len(report),
        }), file=sys.stderr)
        sys.stdout.buffer.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
