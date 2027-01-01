"""Offline fixture tests for the deploy-check restart and continuity rules (#2201).

Invariants under attack, at the public seam of sourcing deploy-check.sh and
running its stages against local stub commands (no Docker, network, or
deployment is touched):

- wait_healthy must enforce the expected restart count from the same single
  inspection before accepting health: healthy+1 fails when 0 is expected,
  starting+1 fails, and healthy+1 passes only when 1 is expected.
- Chain continuity is a unique non-genesis block hash and its coinbase
  output: a height-0 block is rejected, and any different hash/output fails.
- compose_stage with stubbed docker/curl must rebind the container ID after
  a clean stop/start, restore the stopped archive into a different owned
  volume, still see the identical marker, prove the original volume digest
  unchanged, and remove only volumes created for this run.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "deploy-check.sh"

MARKER_ADDRESS = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
GENESIS_HASH = "11" * 32
MARKER_HASH = "aa" * 32
FRESH_HASH = "bb" * 32
COINBASE_TXID = "cc" * 32
EXPECTED_MARKER = f"{MARKER_HASH}|{COINBASE_TXID}|{MARKER_ADDRESS}|5000000000"
TXOUT = {
    "bestblock": MARKER_HASH,
    "confirmations": 1,
    "coinbase": True,
    "value": 50.0,
    "scriptPubKey": {"address": MARKER_ADDRESS},
}


def block_json(height, block_hash, txid=COINBASE_TXID, address=MARKER_ADDRESS, value=50.0):
    return json.dumps(
        {
            "jsonrpc": "1.0",
            "id": "deploy-check",
            "result": {
                "hash": block_hash,
                "height": height,
                "tx": [
                    {
                        "txid": txid,
                        "vout": [
                            {"n": 0, "value": value, "scriptPubKey": {"address": address}}
                        ],
                    }
                ],
            },
        }
    )


DOCKER_STUB = r"""#!/usr/bin/env bash
printf 'docker %s\n' "$*" >>"$FAKE_STATE/calls.log"
if [ "${FAKE_DOCKER_MODE:-compose}" = "snapshot" ]; then
  idx=$(cat "$FAKE_STATE/inspect_calls" 2>/dev/null || echo 0)
  idx=$((idx + 1))
  printf '%s' "$idx" >"$FAKE_STATE/inspect_calls"
  line=$(sed -n "${idx}p" "$FAKE_STATE/snapshots" 2>/dev/null || true)
  [ -n "$line" ] || line=$(tail -n 1 "$FAKE_STATE/snapshots")
  printf '%s\n' "$line"
  exit 0
fi
cmd="${1:-}"
case "$cmd" in
  compose)
    shift
    project=""
    projdir=""
    restore=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --project-directory) projdir="$2"; shift 2 ;;
        -p) project="$2"; shift 2 ;;
        -f)
          if [[ "$2" == */compose.restore.yaml ]]; then
            restore=$(sed -n 's/^    name: //p' "$2")
          fi
          shift 2
          ;;
        *) break ;;
      esac
    done
    sub="${1:-}"; shift || true
    printf '%s' "$project" >"$FAKE_STATE/project"
    case "$sub" in
      config)
        grep -q '^BITCOIN_RS_RPC_PASSWORD=.\+' "$projdir/.env"
        ;;
      up)
        n=$(cat "$FAKE_STATE/counter" 2>/dev/null || echo 0)
        n=$((n + 1))
        printf '%s' "$n" >"$FAKE_STATE/counter"
        printf 'cid-%s' "$n" >"$FAKE_STATE/current_cid"
        if [ "${NODE_RPC_HOST_PORT:-}" = 0 ] && [ "${NODE_P2P_HOST_PORT:-}" = 0 ]; then
          printf '%s' "$((42000 + n))" >"$FAKE_STATE/rpc_port"
        else
          sed -n 's/^NODE_RPC_PORT=//p' "$projdir/.env" >"$FAKE_STATE/rpc_port"
        fi
        vol="$FAKE_STATE/volumes/${restore:-${project}_data}"
        stage=mine
        if [ -n "$restore" ]; then
          stage=restore
          [ -d "$vol" ] || exit 1
        else
          if [ -f "$vol/data.txt" ]; then stage=restart; fi
          mkdir -p "$vol"
          case "${FAKE_COLLISION:-}" in
            unlabeled|foreign|conflict|inspect)
              printf 'keep\n' >"$vol/keep.txt"
              case "$FAKE_COLLISION" in
                foreign) printf 'com.docker.compose.project=other\n' >"$vol.labels" ;;
                conflict) printf 'com.docker.compose.project=other\nbitcoin-rs-check.owner=%s\n' "$project" >"$vol.labels" ;;
                inspect) printf 'com.docker.compose.project=%s\n' "$project" >"$vol.labels" ;;
              esac
              printf 'volume collision\n' >&2
              exit 1
              ;;
          esac
          [ -f "$vol/CURRENT_SCHEMA" ] || printf '1\n' >"$vol/CURRENT_SCHEMA"
          [ -f "$vol/data.txt" ] || printf 'chain-data\n' >"$vol/data.txt"
          printf 'com.docker.compose.project=%s\n' "$project" >"$vol.labels"
        fi
        printf '%s' "$stage" >"$FAKE_STATE/stage"
        if [ "$stage" = "${FAKE_LOSE_BLOCK_AT:-}" ]; then
          rm -f "$vol/marker.json"
        fi
        printf '%s' "$vol" >"$FAKE_STATE/active_volume"
        ;;
      ps)
        cat "$FAKE_STATE/current_cid"
        ;;
      port)
        port=$(sed -n 's/^NODE_RPC_PORT=//p' "$projdir/.env" | head -n 1)
        [ "$2" = "$port" ] || exit 1
        printf '127.0.0.1:%s\n' "$(cat "$FAKE_STATE/rpc_port")"
        ;;
      logs)
        printf 'bitcoin-rs node booting\nbitcoin-rs node exited cleanly\nrestored chainstate checkpoint\n'
        ;;
      stop)
        : >"$FAKE_STATE/$(cat "$FAKE_STATE/current_cid").stopped"
        ;;
      down)
        ;;
      *)
        printf 'unexpected compose subcommand %s\n' "$sub" >>"$FAKE_STATE/calls.log"
        exit 1
        ;;
    esac
    ;;
  inspect)
    shift
    fmt=""
    name=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --format) fmt="$2"; shift 2 ;;
        *) name="$1"; shift ;;
      esac
    done
    case "$fmt" in
      *ExitCode*) printf '0\n' ;;
      *)
        if [ -f "$FAKE_STATE/$name.stopped" ]; then
          printf 'exited|none|0|false\n'
        else
          printf 'running|healthy|0|true\n'
        fi
        ;;
    esac
    ;;
  volume)
    shift
    sub="${1:-}"; shift || true
    case "$sub" in
      inspect)
        fmt=""
        name=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --format) fmt="$2"; shift 2 ;;
            *) name="$1"; shift ;;
          esac
        done
        [ -d "$FAKE_STATE/volumes/$name" ] || exit 1
        labels="$FAKE_STATE/volumes/$name.labels"
        if [ -z "$fmt" ]; then
          printf '%s\n' "$name"
        elif [ -f "$labels" ]; then
          awk -F= '
            $1 == "com.docker.compose.project" { project = $2 }
            $1 == "bitcoin-rs-check.owner" { owner = $2 }
            $1 == "bitcoin-rs-check.role" { role = $2 }
            END { printf "%s|%s|%s\n", project, owner, role }
          ' "$labels" || exit 1
          if [ "${FAKE_COLLISION:-}" = inspect ]; then exit 1; fi
        else
          printf '||\n'
        fi
        ;;
      create)
        name=""
        labels_tmp="$FAKE_STATE/.create-labels"
        : >"$labels_tmp"
        while [ $# -gt 0 ]; do
          case "$1" in
            --label) printf '%s\n' "$2" >>"$labels_tmp"; shift 2 ;;
            *) name="$1"; shift ;;
          esac
        done
        mkdir -p "$FAKE_STATE/volumes/$name"
        if [ "${FAKE_COLLISION:-}" = restore ]; then
          printf 'keep\n' >"$FAKE_STATE/volumes/$name/keep.txt"
          printf '%s' "$name" >"$FAKE_STATE/claimant"
        else
          cat "$labels_tmp" >"$FAKE_STATE/volumes/$name.labels"
        fi
        printf '%s\n' "$name"
        ;;
      rm)
        name=""
        for a in "$@"; do name="$a"; done
        rm -rf -- "$FAKE_STATE/volumes/$name" "$FAKE_STATE/volumes/$name.labels"
        ;;
      *)
        exit 1
        ;;
    esac
    ;;
  run)
    shift
    vol=""
    backup=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --rm) shift ;;
        -v)
          case "$2" in
            *:/data*) vol=$(printf '%s' "$2" | cut -d: -f1) ;;
            *:/backup*) backup=$(printf '%s' "$2" | cut -d: -f1) ;;
          esac
          shift 2
          ;;
        *) break ;;
      esac
    done
    shift
    vol_dir="$FAKE_STATE/volumes/$vol"
    rest="$*"
    case "$rest" in
      *CURRENT_SCHEMA*)
        cat "$vol_dir/CURRENT_SCHEMA"
        ;;
      *"tar -C /data -czf"*)
        tar -C "$vol_dir" -czf "$backup/data.tgz" .
        ;;
      *"tar --sort=name"*)
        cd "$vol_dir" || exit 1
        if [[ "$vol" == *_restore-* ]]; then
          export DIGEST_STAGE=restored
        elif [ "$(cat "$FAKE_STATE/stage")" = restore ]; then
          export DIGEST_STAGE=original_after
        else
          export DIGEST_STAGE=original_before
        fi
        "${@//\/data/.}"
        ;;
      *"tar -C /data -xzf"*)
        tar -C "$vol_dir" -xzf "$backup/data.tgz"
        if [ "${FAKE_MUTATE_ORIGINAL:-0}" = "1" ]; then
          for d in "$FAKE_STATE"/volumes/*_data; do
            [ -d "$d" ] && printf 'tampered\n' >>"$d/data.txt"
          done
        fi
        ;;
      *)
        printf 'unexpected docker run: %s\n' "$rest" >>"$FAKE_STATE/calls.log"
        exit 1
        ;;
    esac
    ;;
  *)
    printf 'unexpected docker command: %s\n' "$cmd" >>"$FAKE_STATE/calls.log"
    exit 1
    ;;
esac
"""

CURL_STUB = r"""#!/usr/bin/env bash
printf 'curl %s\n' "$*" >>"$FAKE_STATE/calls.log"
[[ "${!#}" == "http://127.0.0.1:$(cat "$FAKE_STATE/rpc_port")/" ]] || exit 1
payload=""
while [ $# -gt 0 ]; do
  case "$1" in
    --data) payload="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s\n' "$payload" >>"$FAKE_STATE/rpc.log"
active=$(cat "$FAKE_STATE/active_volume") || exit 1
[[ "$active" == "$FAKE_STATE"/volumes/* ]] || exit 1
marker="$active/marker.json"
height=0
if [ -s "$marker" ]; then height=1; fi
case "$payload" in
  *'"method":"getblockcount"'*)
    printf '{"jsonrpc":"1.0","id":"x","result":%s}' "$height"
    ;;
  *'"method":"generatetoaddress"'*)
    if [ "${FAKE_CHAIN:-normal}" = "normal" ]; then
      printf '%s' '__MARKER_BLOCK__' >"$marker" || exit 1
      printf '{"jsonrpc":"1.0","id":"x","result":["__MARKER_HASH__"]}'
    else
      printf '{"jsonrpc":"1.0","id":"x","result":[]}'
    fi
    ;;
  *'"method":"getbestblockhash"'*)
    if [ "$height" = "1" ]; then
      printf '{"jsonrpc":"1.0","id":"x","result":"__MARKER_HASH__"}'
    else
      printf '{"jsonrpc":"1.0","id":"x","result":"__GENESIS_HASH__"}'
    fi
    ;;
  *'"method":"getblockhash"'*)
    case "$payload" in
      *'"params":[0]'*)
        printf '{"jsonrpc":"1.0","id":"x","result":"__GENESIS_HASH__"}'
        ;;
      *'"params":[1]'*)
        if [ "$height" = "1" ]; then
          printf '{"jsonrpc":"1.0","id":"x","result":"__MARKER_HASH__"}'
        else
          printf '{"jsonrpc":"1.0","id":"x","result":null,"error":{"code":-8,"message":"block height out of range"}}'
        fi
        ;;
    esac
    ;;
  *'"method":"gettxout"'*)
    if [[ "$payload" != *'"params":["__COINBASE_TXID__",0,false]'* ]] || [ "$height" != 1 ]; then
      printf '{"result":null}'
    elif [ "$(cat "$FAKE_STATE/stage")" = "${FAKE_TXOUT_AT:-}" ]; then
      printf '%s' "$FAKE_TXOUT_REPLY"
    else
      printf '%s' '__TXOUT_REPLY__'
    fi
    ;;
  *'"method":"getblock"'*)
    hash=$(printf '%s' "$payload" | sed -n 's/.*"params":\["\([^"]*\)".*/\1/p')
    if [ "$hash" = "__MARKER_HASH__" ] && [ "$height" = "1" ]; then
      cat "$marker" || exit 1
    elif [ "$hash" = "__GENESIS_HASH__" ]; then
      printf '%s' '__GENESIS_BLOCK__'
    else
      printf '{"jsonrpc":"1.0","id":"x","result":null,"error":{"code":-5,"message":"block not found"}}'
    fi
    ;;
  *)
    printf '{"jsonrpc":"1.0","id":"x","result":null,"error":{"code":-32601,"message":"stub"}}'
    ;;
esac
printf '\n'
"""


class DeployCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="deploy-check-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.state = self.tmp / "state"
        (self.state / "volumes").mkdir(parents=True)
        self._write_exe("docker", DOCKER_STUB)
        curl = (
            CURL_STUB.replace("__MARKER_HASH__", MARKER_HASH)
            .replace("__GENESIS_HASH__", GENESIS_HASH)
            .replace("__COINBASE_TXID__", COINBASE_TXID)
            .replace("__TXOUT_REPLY__", json.dumps({"result": TXOUT}))
            .replace("__MARKER_BLOCK__", block_json(1, MARKER_HASH))
            .replace("__GENESIS_BLOCK__", block_json(0, GENESIS_HASH))
        )
        self._write_exe("curl", curl)

    def _write_exe(self, name, text):
        path = self.bin / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def env(self, **extra):
        merged = os.environ.copy()
        merged["PATH"] = f"{self.bin}:{merged['PATH']}"
        merged["FAKE_STATE"] = str(self.state)
        merged["DEPLOY_CHECK_POLL_SECONDS"] = "0"
        merged.update(extra)
        return merged

    def bash(self, body, extra_env=None, stdin=""):
        return subprocess.run(
            ["bash", "-c", body],
            cwd=self.tmp,
            env=self.env(**(extra_env or {})),
            input=stdin,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )

    def sourced(self, body, extra_env=None, stdin=""):
        return self.bash(f'source {shlex.quote(str(SCRIPT))}; {body}', extra_env, stdin)

    def snapshot_run(self, lines, expected):
        (self.state / "snapshots").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (self.state / "inspect_calls").write_text("0", encoding="utf-8")
        result = self.sourced(
            f"wait_healthy cid-a {expected}",
            {"FAKE_DOCKER_MODE": "snapshot"},
        )
        calls = int((self.state / "inspect_calls").read_text(encoding="utf-8"))
        return result, calls

    def test_healthy_restart_count_accepted_only_at_expected_count(self):
        for count in (0, 1):
            with self.subTest(count=count):
                result, calls = self.snapshot_run([f"running|healthy|{count}|true"], count)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(calls, 1)

    def test_healthy_with_unexpected_restart_fails_from_one_inspection(self):
        result, calls = self.snapshot_run(["running|healthy|1|true"], 0)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected restart count: 1", result.stdout + result.stderr)
        self.assertEqual(calls, 1)

    def test_starting_with_unexpected_restart_fails(self):
        result, _calls = self.snapshot_run(["starting|starting|1|true"], 0)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected restart count: 1", result.stdout + result.stderr)

    def test_starting_polls_until_healthy_at_expected_count(self):
        result, calls = self.snapshot_run(
            ["starting|starting|0|true", "running|healthy|0|true"], 0
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, 2)

    def test_marker_parse_records_hash_txid_address_and_value(self):
        result = self.sourced("marker_from_block_json", stdin=block_json(1, MARKER_HASH))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), EXPECTED_MARKER)

    def test_marker_parse_rejects_genesis_block(self):
        result = self.sourced("marker_from_block_json", stdin=block_json(0, GENESIS_HASH))
        self.assertNotEqual(result.returncode, 0)

    def test_marker_match_rejects_fresh_chain_and_empty_data(self):
        captured_fresh = f"{FRESH_HASH}|{COINBASE_TXID}|{MARKER_ADDRESS}|5000000000"
        changed_output = f"{MARKER_HASH}|{COINBASE_TXID}|{MARKER_ADDRESS}|4999999999"
        body = "require_marker_match %s %s %s"
        for actual in (captured_fresh, changed_output, ""):
            with self.subTest(actual=actual):
                result = self.sourced(
                    body
                    % (
                        shlex.quote(EXPECTED_MARKER),
                        shlex.quote(actual),
                        shlex.quote("replacement"),
                    )
                )
                self.assertNotEqual(result.returncode, 0)
        result = self.sourced(
            body
            % (
                shlex.quote(EXPECTED_MARKER),
                shlex.quote(EXPECTED_MARKER),
                shlex.quote("replacement"),
            )
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def run_compose_stage(self, extra_env=None):
        root = Path(tempfile.mkdtemp(dir=self.tmp))
        (root / "scripts").mkdir(parents=True)
        compose = root / "deploy" / "compose"
        compose.mkdir(parents=True)
        shutil.copy(SCRIPT, root / "scripts" / "deploy-check.sh")
        (compose / ".env.example").write_text(
            "BITCOIN_RS_NETWORK=regtest\n"
            "NODE_P2P_PORT=18444\n"
            "NODE_RPC_PORT=18443\n"
            "BITCOIN_RS_RPC_USER=operator\n"
            "BITCOIN_RS_RPC_PASSWORD=\n",
            encoding="utf-8",
        )
        for name in ("compose.yaml", "compose.metrics.yaml", "compose.public.yaml"):
            (compose / name).write_text("services: {}\n", encoding="utf-8")
        return self.bash(
            f"bash {shlex.quote(str(root / 'scripts' / 'deploy-check.sh'))} compose test-image",
            extra_env,
        )

    def calls_log(self):
        path = self.state / "calls.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def test_compose_stage_rebinds_restarts_and_restores_into_new_volume(self):
        foreign = self.state / "volumes" / "foreign_data"
        foreign.mkdir(parents=True)
        (foreign / "keep.txt").write_text("keep\n", encoding="utf-8")

        result = self.run_compose_stage()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        calls = self.calls_log()
        self.assertIn("cid-2", calls)
        self.assertIn("cid-3", calls)
        for port in (42001, 42002, 42003):
            self.assertIn(f"http://127.0.0.1:{port}/", calls)
        create = re.search(r"docker volume create .* (\S+_restore-\S+)", calls)
        if create is None:
            self.fail(f"no restore volume created:\n{calls}")
        active = Path((self.state / "active_volume").read_text(encoding="utf-8"))
        self.assertEqual(active, self.state / "volumes" / create.group(1))
        self.assertNotIn("_data", create.group(1))
        rpc = (self.state / "rpc.log").read_text(encoding="utf-8")
        self.assertIn(f'[1,"{MARKER_ADDRESS}"]', rpc)
        remaining = sorted(p.name for p in (self.state / "volumes").iterdir())
        self.assertEqual(remaining, ["foreign_data"])
        self.assertEqual((foreign / "keep.txt").read_text(encoding="utf-8"), "keep\n")

    def test_compose_detects_marker_loss_at_each_reopen(self) -> None:
        for stage, label in (
            ("restart", "compose after clean stop/start"),
            ("restore", "compose after archive restore"),
        ):
            with self.subTest(stage=stage):
                result = self.run_compose_stage({"FAKE_LOSE_BLOCK_AT": stage})
                self.assertIn(f"compose: marker {EXPECTED_MARKER}", result.stdout)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(label, result.stderr)
                self.assertEqual(list((self.state / "volumes").iterdir()), [])

    def test_compose_requires_unspent_coin_even_when_block_survives(self) -> None:
        for stage, label, reply in (
            ("mine", None, {}),
            ("mine", None, {"result": {**TXOUT, "confirmations": True}}),
            ("restart", "compose after clean stop/start", {"result": None}),
            ("restore", "compose after archive restore", {"result": None}),
            ("restore", "compose after archive restore", {"result": {**TXOUT, "value": 49.0}}),
        ):
            with self.subTest(stage=stage, reply=reply):
                result = self.run_compose_stage(
                    {"FAKE_TXOUT_AT": stage, "FAKE_TXOUT_REPLY": json.dumps(reply)}
                )
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("gettxout", result.stderr)
                self.assertIn(COINBASE_TXID, result.stderr)
                if label is None:
                    self.assertNotIn("compose: marker", result.stdout)
                else:
                    self.assertIn(f"compose: marker {EXPECTED_MARKER}", result.stdout)
                    self.assertIn(label, result.stderr)

    def test_compose_rejects_failed_tar_even_with_matching_digest(self) -> None:
        tar = shutil.which("tar")
        if tar is None:
            self.fail("tar is required for the archive fixture")
        self._write_exe(
            "tar",
            f'#!/usr/bin/env bash\n{shlex.quote(tar)} "$@" || exit $?\n'
            'if [ "${DIGEST_STAGE:-}" = "$FAIL_DIGEST_AT" ]; then\n'
            '  echo "tar failed at $DIGEST_STAGE" >&2\n'
            '  exit 42\n'
            'fi\n',
        )
        for stage in ("original_before", "restored", "original_after"):
            with self.subTest(stage=stage):
                result = self.run_compose_stage({"FAIL_DIGEST_AT": stage})
                self.assertIn(f"tar failed at {stage}", result.stderr)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(list((self.state / "volumes").iterdir()), [])

    def test_kind_interrupt_during_create_deletes_only_reserved_cluster(self) -> None:
        self._write_exe("kubectl", "#!/bin/sh\nexit 1\n")
        self._write_exe(
            "kind",
            r"""#!/usr/bin/env bash
printf 'kind %s\n' "$*" >>"$FAKE_STATE/calls.log"
case "$1 $2" in
  "get clusters")
    case "$FAKE_KIND" in
      collision) echo "$cluster" ;;
      unavailable) exit 1 ;;
      interrupt|wait_timeout) echo another-cluster ;;
    esac
    ;;
  "create cluster")
    printf '%s' "$4" >"$FAKE_STATE/partial_cluster"
    if [ "$FAKE_KIND" = wait_timeout ]; then exit 1; fi
    kill -TERM "$PPID"
    exit 143
    ;;
  "delete cluster")
    [ "$(cat "$FAKE_STATE/partial_cluster")" = "$4" ] || exit 1
    rm "$FAKE_STATE/partial_cluster"
    ;;
  *) exit 1 ;;
esac
""",
        )
        for mode in ("collision", "unavailable", "wait_timeout", "interrupt"):
            with self.subTest(mode=mode):
                (self.state / "calls.log").write_text("", encoding="utf-8")
                result = self.sourced(
                    "export cluster; kind_stage test-image",
                    {"FAKE_KIND": mode},
                )
                self.assertNotEqual(result.returncode, 0)
                calls = self.calls_log()
                self.assertIn("kind get clusters", calls)
                if mode in ("interrupt", "wait_timeout"):
                    self.assertFalse((self.state / "partial_cluster").exists())
                    create = re.search(
                        r"kind create cluster --name (bitcoin-rs-check-[0-9a-f]+) ", calls
                    )
                    if create is None:
                        self.fail(f"no test cluster created:\n{calls}")
                    name = create.group(1)
                    self.assertEqual(
                        [line for line in calls.splitlines() if line.startswith("kind delete")],
                        [f"kind delete cluster --name {name}"],
                    )
                else:
                    self.assertNotIn("kind create", calls)
                    self.assertNotIn("kind delete", calls)

    def test_compose_collision_preserves_unproven_volume(self) -> None:
        for collision in ("unlabeled", "foreign", "conflict", "inspect", "restore"):
            with self.subTest(collision=collision):
                result = self.run_compose_stage({"FAKE_COLLISION": collision})
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                if collision == "restore":
                    name = (self.state / "claimant").read_text(encoding="utf-8")
                    self.assertIn("cannot confirm ownership of the restore volume", result.stderr)
                else:
                    project = (self.state / "project").read_text(encoding="utf-8")
                    name = f"{project}_data"
                    self.assertIn("volume collision", result.stderr)
                volume = self.state / "volumes" / name
                self.assertEqual((volume / "keep.txt").read_text(encoding="utf-8"), "keep\n")
                self.assertEqual(list(volume.iterdir()), [volume / "keep.txt"])
                self.assertNotIn(f"docker volume rm {name}\n", self.calls_log())

    def test_compose_stage_fails_when_restore_tampers_with_original(self):
        result = self.run_compose_stage({"FAKE_MUTATE_ORIGINAL": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "original volume digest changed", result.stdout + result.stderr
        )

    def test_compose_stage_fails_on_empty_data(self):
        result = self.run_compose_stage({"FAKE_CHAIN": "empty"})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
