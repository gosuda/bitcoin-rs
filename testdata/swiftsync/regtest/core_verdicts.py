"""Submit the SwiftSync regtest fixture to Bitcoin Core; record its verdicts.

Usage: core_verdicts.py BITCOIND BITCOIN_CLI FIXTURE_DIR OUT_FILE [--legacy-short]

By default, FIXTURE_DIR is written by the ignored bitcoin-rs-storage-convert test
swiftsync::tests::export_regtest_fixture_for_the_core_oracle, and the node uses the
default Bitcoin Core 31.1 regtest activations. Use --legacy-short for the fixture
written by swiftsync::tests::export_short_fixture_for_the_core_oracle to keep BIP34
inactive for the repeated-coinbase cases.
"""

import argparse
import decimal
import hashlib
import json
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

LEGACY_SHORT_ACTIVATION = ["bip34@500", "dersig@1251", "cltv@1351", "csv@432", "segwit@0"]
MEDIANTIME_HEIGHTS = [1, 10, 11, 419, 434, 438, 439, 440, 443, 444, 449, 1380]


def free_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description="Record Bitcoin Core SwiftSync verdicts")
    parser.add_argument("bitcoind", type=pathlib.Path)
    parser.add_argument("bitcoin_cli", type=pathlib.Path)
    parser.add_argument("fixture", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--legacy-short", action="store_true")
    args = parser.parse_args()
    datadir = tempfile.mkdtemp(prefix="swiftsync-core-")
    flags = ["-listen=0", "-dnsseed=0", "-fixedseeds=0", "-server", "-printtoconsole=0"]
    activation_flags = (
        [f"-testactivationheight={item}" for item in LEGACY_SHORT_ACTIVATION]
        if args.legacy_short
        else []
    )
    flags.extend(activation_flags)
    node_args = ["-regtest", f"-datadir={datadir}"]

    def cli(*cli_args, stdin=None):
        result = subprocess.run(
            [args.bitcoin_cli, *node_args, *cli_args],
            input=stdin,
            capture_output=True,
            text=True,
        )
        return result.returncode, result.stdout.strip() or result.stderr.strip()

    node = None
    try:
        for _ in range(10):
            node_args = ["-regtest", f"-datadir={datadir}", f"-rpcport={free_loopback_port()}"]
            node = subprocess.Popen([args.bitcoind, *node_args, *flags])
            for _ in range(50):
                if node.poll() is not None:
                    break
                if cli("getblockcount")[0] == 0:
                    break
                time.sleep(0.2)
            if node.poll() is None and cli("getblockcount")[0] == 0:
                break
            if node.poll() is None:
                node.terminate()
            node.wait(timeout=60)
            node = None
        else:
            raise SystemExit("bitcoind did not start on a free loopback port")
        for line in (args.fixture / "blocks.txt").read_text().splitlines():
            height, block = line.split(" ")
            code, result = cli("-stdin", "submitblock", stdin=block + "\n")
            if code != 0 or result:
                raise SystemExit(f"Core rejected base block {height}: {result}")
        tip_hash = cli("getbestblockhash")[1]
        tip_height = int(cli("getblockcount")[1])
        info = json.loads(cli("gettxoutsetinfo", "muhash")[1], parse_float=decimal.Decimal)
        lines = [
            f"# {cli('-version')[1].splitlines()[0]}",
            f"# bitcoind sha256 {hashlib.sha256(args.bitcoind.read_bytes()).hexdigest()}",
            f"# flags {' '.join(activation_flags) or '(none)'}",
            f"tip {tip_height} {tip_hash}",
            "utxo {} {} {}".format(
                info["txouts"], int(info["total_amount"] * 100_000_000), info["muhash"]
            ),
        ]
        for height in [h for h in MEDIANTIME_HEIGHTS if h <= tip_height]:
            header = json.loads(cli("getblockheader", cli("getblockhash", str(height))[1])[1])
            lines.append(f"mediantime {height} {header['mediantime']}")
        for line in (args.fixture / "variants.txt").read_text().splitlines():
            name, height, digest, block = line.split(" ")
            if hashlib.sha256(bytes.fromhex(block)).hexdigest() != digest:
                raise SystemExit(f"variant {name} bytes do not match its digest")
            code, replaced = cli("getblockhash", height)
            if code != 0:
                raise SystemExit(f"variant {name}: getblockhash {height} failed: {replaced}")
            code, _ = cli("invalidateblock", replaced)
            if code != 0:
                raise SystemExit(f"variant {name}: invalidateblock {replaced} failed")
            code, result = cli("-stdin", "submitblock", stdin=block + "\n")
            if code != 0:
                raise SystemExit(f"variant {name}: submitblock failed: {result}")
            code, _ = cli("reconsiderblock", replaced)
            if code != 0:
                raise SystemExit(f"variant {name}: reconsiderblock {replaced} failed")
            if cli("getbestblockhash")[1] != tip_hash:
                raise SystemExit(f"tip did not return after variant {name}")
            lines.append(f"variant {name} {height} {digest} {result or 'accepted'}")
        args.out.write_text("\n".join(lines) + "\n")
    finally:
        if node is not None:
            if node.poll() is None:
                cli("stop")
            node.wait(timeout=60)
        shutil.rmtree(datadir, ignore_errors=True)


if __name__ == "__main__":
    main()
