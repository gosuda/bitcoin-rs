use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin_rs_e2e::differential::mine_common_chain;
use bitcoin_rs_e2e::{Kind, ProcessNode, SpawnOptions};
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
enum TestError {
    #[error(transparent)]
    Harness(#[from] bitcoin_rs_e2e::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] sonic_rs::Error),
    #[error("{0}")]
    Missing(&'static str),
}

struct Pair {
    core: ProcessNode,
    node: ProcessNode,
    auth: tempfile::TempDir,
}

impl Pair {
    fn monitor_command(&self, polls: &str) -> Command {
        let auth = self.auth.path().join("auth");
        let mut command = Command::new(env!("CARGO_BIN_EXE_divergence-monitor"));
        command
            .arg("--local-url")
            .arg(format!("http://{}", self.node.rpc_addr))
            .arg("--local-auth-file")
            .arg(&auth)
            .arg("--reference-url")
            .arg(format!("http://{}", self.core.rpc_addr))
            .arg("--reference-auth-file")
            .arg(&auth)
            .args(["--polls", polls, "--confirm-depth", "2"]);
        command
    }

    fn monitor_output(&self, polls: &str, extra: &[&str]) -> Result<Output, TestError> {
        let output = self.monitor_command(polls).args(extra).output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("parity"),
            "credentials reached the log: {stderr}"
        );
        Ok(output)
    }

    fn monitor(&self, extra: &[&str]) -> Result<(Option<i32>, Value, Vec<u8>), TestError> {
        let output = self.monitor_output("1", extra)?;
        Ok((
            output.status.code(),
            sonic_rs::from_slice(&output.stdout)?,
            output.stderr,
        ))
    }

    fn confirmed_polls(&self) -> Result<[Value; 2], TestError> {
        let output = self.monitor_output(
            "2",
            &[
                "--set-quarantine",
                "--interval-secs",
                "1",
                "--request-timeout-secs",
                "1",
            ],
        )?;
        assert_eq!(output.status.code(), Some(5));
        let mut lines = output.stdout.split_inclusive(|byte| *byte == b'\n');
        let mut next = || -> Result<Value, TestError> {
            let line = lines
                .next()
                .ok_or(TestError::Missing("missing monitor poll"))?;
            let report = sonic_rs::from_slice(line)?;
            assert_eq!(text(&report, &["status"]), Some("confirmed"), "{report:?}");
            Ok(report)
        };
        let reports = [next()?, next()?];
        assert!(lines.next().is_none(), "unexpected extra monitor poll");
        Ok(reports)
    }

    fn monitor_with_closed_stdout(&self) -> Result<Option<i32>, TestError> {
        let (reader, writer) = std::io::pipe()?;
        drop(reader);
        Ok(self
            .monitor_command("1")
            .stdout(writer)
            .output()?
            .status
            .code())
    }
}

fn text<'a>(value: &'a Value, pointer: &[&str]) -> Option<&'a str> {
    let mut cursor = value;
    for key in pointer {
        cursor = cursor.get(*key)?;
    }
    cursor.as_str()
}

fn first_finding(report: &Value) -> Option<&Value> {
    report
        .get("references")
        .and_then(|references| references.as_array())
        .and_then(|references| references.first())
        .and_then(|reference| reference.get("findings"))
        .and_then(|findings| findings.as_array())
        .and_then(|findings| findings.first())
}

fn write_auth(dir: &Path) -> std::io::Result<()> {
    std::fs::write(dir.join("auth"), "parity:parity\n")
}

fn assert_saved_record(node: &mut ProcessNode, block: &str) -> Result<(), TestError> {
    let quarantine = node.rpc("getconsensusquarantine", &json!([]))?;
    assert_eq!(
        quarantine.get("quarantined").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(
        quarantine
            .get("unsaved_record")
            .is_some_and(|reason| reason.is_null())
    );
    assert_eq!(text(&quarantine, &["record", "blockhash"]), Some(block));
    assert_eq!(
        text(&quarantine, &["record", "source"]),
        Some("divergence-monitor")
    );
    assert_eq!(
        quarantine
            .get("record")
            .and_then(|record| record.get("height"))
            .and_then(|height| height.as_u64()),
        Some(2)
    );
    Ok(())
}

#[test]
fn unpaired_reference_arguments_are_usage_errors() -> Result<(), TestError> {
    let directory = tempfile::tempdir()?;
    let missing_auth = directory.path().join("missing");
    for (urls, auth_files, code) in [(2, 1, 2), (1, 2, 2), (1, 1, 1)] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_divergence-monitor"));
        command
            .args(["--local-url", "http://127.0.0.1:8332"])
            .arg("--local-auth-file")
            .arg(&missing_auth);
        for _ in 0..urls {
            command.args(["--reference-url", "http://127.0.0.1:8333"]);
        }
        for _ in 0..auth_files {
            command.arg("--reference-auth-file").arg(&missing_auth);
        }
        assert_eq!(command.output()?.status.code(), Some(code));
    }
    Ok(())
}

// CORE-08
#[test]
fn remote_plain_http_requires_the_cli_opt_in() -> Result<(), TestError> {
    let directory = tempfile::tempdir()?;
    write_auth(directory.path())?;
    let auth = directory.path().join("auth");
    let command = |opt_in: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_divergence-monitor"));
        command
            .args(["--local-url", "http://192.0.2.10:8332"])
            .arg("--local-auth-file")
            .arg(&auth)
            .args(["--reference-url", "http://192.0.2.11:8332"])
            .arg("--reference-auth-file")
            .arg(&auth)
            .args([
                "--polls",
                "1",
                "--interval-secs",
                "1",
                "--request-timeout-secs",
                "1",
            ]);
        if opt_in {
            command.arg("--allow-insecure-remote-rpc");
        }
        command.output()
    };

    let refused = command(false)?;
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("remote plain HTTP") && stderr.contains("--allow-insecure-remote-rpc"),
        "{stderr}"
    );

    let allowed = command(true)?;
    assert_eq!(allowed.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&allowed.stderr);
    assert!(!stderr.contains("remote plain HTTP"), "{stderr}");
    let report: Value = sonic_rs::from_slice(&allowed.stdout)?;
    assert_eq!(text(&report, &["status"]), Some("inconclusive"));
    Ok(())
}

fn common_pair(options: &SpawnOptions<'_>) -> Result<(Pair, PathBuf, String), TestError> {
    let mut core = ProcessNode::spawn(Kind::Core)?;
    let datadir = tempfile::tempdir()?;
    let record_dir = datadir.path().join("node");
    let mut node = ProcessNode::spawn_in_datadir(Kind::BitcoinRs, options, datadir)?;
    mine_common_chain(&mut core, &mut node, 3)?;
    let second = core
        .rpc("getblockhash", &json!([2]))?
        .as_str()
        .ok_or(TestError::Missing("getblockhash is not a string"))?
        .to_owned();
    let auth = tempfile::tempdir()?;
    write_auth(auth.path())?;
    Ok((Pair { core, node, auth }, record_dir, second))
}

fn check_operator_clear(pair: &mut Pair, record_dir: &Path, second: &str) -> Result<(), TestError> {
    let record = record_dir.join("consensus-quarantine.json");
    let persisted = std::fs::read(&record)?;
    let evidence: Value = sonic_rs::from_slice(&persisted)?;
    assert_eq!(text(&evidence, &["source"]), Some("divergence-monitor"));
    assert_eq!(text(&evidence, &["block_hash"]), Some(second));
    pair.core.rpc("reconsiderblock", &json!([second]))?;
    let (code, report, _) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!((code, text(&report, &["status"])), (Some(0), Some("clear")));
    assert_eq!(report["local"]["quarantined"], json!(true));
    assert!(report.get("quarantine").is_some_and(|v| v.is_null()));
    assert_saved_record(&mut pair.node, second)?;
    assert_eq!(std::fs::read(&record)?, persisted);
    let cleared = pair.node.rpc(
        "clearconsensusquarantine",
        &json!(["divergence-monitor process test"]),
    )?;
    assert_eq!(cleared["changed"], json!(true));
    assert_eq!(cleared["quarantined"], json!(false));
    assert!(!record.try_exists()?);
    assert_eq!(
        std::fs::read(record_dir.join("consensus-quarantine.cleared.json"))?,
        persisted
    );
    Ok(())
}

// CORE-08, CORE-09
#[test]
fn a_core_reference_pair_reports_agreement_then_each_injected_verdict_conflict()
-> Result<(), TestError> {
    let (mut pair, record_dir, second) = common_pair(&SpawnOptions::default())?;

    let (code, report, _) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!((code, text(&report, &["status"])), (Some(0), Some("clear")));
    assert_eq!(pair.monitor_with_closed_stdout()?, Some(6));

    pair.core.rpc("invalidateblock", &json!([second]))?;
    let [report, saved] = pair.confirmed_polls()?;
    let finding = first_finding(&report).ok_or(TestError::Missing("no finding"))?;
    assert_eq!(
        text(finding, &["kind"]),
        Some("local-accepts-reference-rejects")
    );
    assert_eq!(text(finding, &["block", "hash"]), Some(second.as_str()));
    let request = report
        .get("quarantine")
        .ok_or(TestError::Missing("no quarantine request"))?;
    assert_eq!(
        request.get("quarantined").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(
        request
            .get("unsaved_record")
            .is_some_and(|reason| reason.is_null())
    );
    assert!(request.get("error").is_some_and(|error| error.is_null()));
    assert_eq!(saved["local"]["quarantined"], json!(true));
    assert!(
        saved["local"]
            .get("unsaved_record")
            .is_some_and(|v| v.is_null())
    );
    assert!(saved.get("quarantine").is_some_and(|v| v.is_null()));
    assert_saved_record(&mut pair.node, &second)?;
    assert_eq!(pair.monitor_with_closed_stdout()?, Some(5));

    pair.node.rpc(
        "clearconsensusquarantine",
        &json!(["divergence-monitor process test"]),
    )?;
    let staging = record_dir.join("consensus-quarantine.json.tmp");
    std::fs::create_dir(&staging)?;
    let [failed, retry] = pair.confirmed_polls()?;
    assert_eq!(retry["local"]["quarantined"], json!(true));
    assert!(text(&retry, &["local", "unsaved_record"]).is_some());
    for report in [&failed, &retry] {
        let request = report
            .get("quarantine")
            .ok_or(TestError::Missing("no quarantine request"))?;
        assert_eq!(
            request.get("quarantined").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(text(request, &["unsaved_record"]).is_some());
        assert!(text(request, &["error"]).is_some_and(|error| error.contains("-32603")));
    }
    let quarantine = pair.node.rpc("getconsensusquarantine", &json!([]))?;
    assert_eq!(
        quarantine.get("quarantined").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(text(&quarantine, &["unsaved_record"]).is_some());

    std::fs::remove_dir(&staging)?;
    let (code, report, _) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!(
        (code, text(&report, &["status"])),
        (Some(5), Some("confirmed"))
    );
    assert_saved_record(&mut pair.node, &second)?;

    check_operator_clear(&mut pair, &record_dir, &second)?;
    pair.node.rpc("invalidateblock", &json!([second]))?;
    let (code, report, stderr) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!(
        (code, text(&report, &["status"])),
        (Some(4), Some("suspected"))
    );
    let finding = first_finding(&report).ok_or(TestError::Missing("no finding"))?;
    assert_eq!(
        text(finding, &["kind"]),
        Some("reference-accepts-local-rejects")
    );
    assert_eq!(
        text(finding, &["local_verdict"]),
        Some("operator-invalidated")
    );
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        stderr
            .split(|character: char| !character.is_ascii_alphanumeric() && character != '-')
            .any(|word| word == "operator-invalidated"),
        "{stderr}"
    );
    assert_eq!(text(finding, &["block", "hash"]), Some(second.as_str()));
    let quarantine = pair.node.rpc("getconsensusquarantine", &json!([]))?;
    assert_eq!(
        quarantine.get("quarantined").and_then(|v| v.as_bool()),
        Some(false)
    );

    pair.core.stop()?;
    pair.node.stop()?;
    Ok(())
}

// CORE-09
#[cfg(feature = "test-seam")]
#[test]
fn unanswered_set_is_not_repeated_while_a_generated_block_holds_the_clear_guard()
-> Result<(), TestError> {
    use std::time::{Duration, Instant};

    use bitcoin_rs_e2e::rpc::Connection;

    let binary = std::env::var_os("BITCOIN_RS_NODE").ok_or(TestError::Missing(
        "set BITCOIN_RS_NODE to the test-seam binary",
    ))?;
    let (mut pair, record_dir, second) = common_pair(&SpawnOptions {
        binary: Some(Path::new(&binary)),
        ..SpawnOptions::default()
    })?;
    pair.core.rpc("invalidateblock", &json!([second]))?;
    let staging = record_dir.join("consensus-quarantine.json.tmp");
    std::fs::create_dir(&staging)?;
    let record = record_dir.join("consensus-quarantine.json");
    let addr = pair.node.rpc_addr;
    let (pending, mined) =
        std::thread::scope(|scope| -> Result<_, TestError> {
            let gate = tempfile::Builder::new()
                .prefix("test-hold-generated-submit")
                .rand_bytes(0)
                .tempdir_in(&record_dir)?;
            let miner = scope.spawn(move || {
                Connection::new(addr).rpc(
                    &json!({
                        "jsonrpc": "1.0", "id": "guard", "method": "generateblock",
                        "params": ["raw(51)", [], true],
                    }),
                    ("parity", "parity"),
                    Instant::now() + Duration::from_secs(35),
                )
            });
            let held = gate.path().join("held");
            let entered = pair.node.wait_for(
                "generated submit clear guard (build bitcoin-rs with --features test-seam)",
                Duration::from_secs(10),
                |_| {
                    let entered = held.try_exists()?;
                    Ok((entered || miner.is_finished()).then_some(entered))
                },
            )?;
            if !entered {
                let reply = miner
                    .join()
                    .map_err(|_| TestError::Missing("miner panicked"))??;
                return Err(bitcoin_rs_e2e::Error::Assertion(format!(
                "generateblock finished before the guard witness; check the node test-seam: {reply}"
            )).into());
            }

            let started = Instant::now();
            let [first, suppressed] = pair.confirmed_polls()?;
            // The one-second interval alone can age a blocked set past one second.
            assert!(
                started.elapsed() >= Duration::from_secs(2),
                "the two polls ended before the request deadline plus the poll interval"
            );
            assert_eq!(first["local"]["quarantined"], json!(false));
            assert!(text(&first, &["quarantine", "error"])
            .is_some_and(|error| error.starts_with("the node sent no reply to the request")));
            assert_eq!(suppressed["local"]["quarantined"], json!(true));
            assert!(text(&suppressed, &["local", "unsaved_record"]).is_some());
            assert_eq!(
                text(&suppressed, &["quarantine", "error"]),
                Some("no request sent because an earlier request has no answer")
            );
            for report in [&first, &suppressed] {
                assert_eq!(report["quarantine"]["quarantined"], json!(true));
                assert!(text(report, &["quarantine", "unsaved_record"]).is_some());
            }

            let info = pair.node.rpc("getrpcinfo", &json!([]))?;
            let active = info["active_commands"]
                .as_array()
                .ok_or(TestError::Missing("missing active RPC commands"))?;
            let mut blocked_sets = active
                .iter()
                .filter(|call| text(call, &["method"]) == Some("setconsensusquarantine"));
            let set = blocked_sets
                .next()
                .ok_or(TestError::Missing("no blocked quarantine set"))?;
            assert!(set["duration"].as_u64().is_some_and(|us| us >= 1_000_000));
            assert!(
                blocked_sets.next().is_none(),
                "a duplicate set is waiting on the guard"
            );
            assert!(
                active
                    .iter()
                    .any(|call| text(call, &["method"]) == Some("generateblock"))
            );
            let pending = pair.node.rpc("getconsensusquarantine", &json!([]))?;
            assert_eq!(pending["quarantined"], json!(true));
            assert!(text(&pending, &["unsaved_record"]).is_some());
            assert_eq!(
                text(&pending, &["record", "blockhash"]),
                Some(second.as_str())
            );
            assert!(!record.try_exists()?);
            gate.close()?;
            let mined = miner
                .join()
                .map_err(|_| TestError::Missing("miner panicked"))??;
            Ok((pending, mined))
        })?;
    assert!(mined["error"].is_null(), "{mined:?}");
    let hash = text(&mined, &["result", "hash"]).ok_or(TestError::Missing("no generated hash"))?;
    assert_eq!(pair.node.rpc("getbestblockhash", &json!([]))?, json!(hash));

    std::fs::remove_dir(&staging)?;
    let saved = pair.node.wait_for(
        "maintenance saved the original quarantine record and the set returned",
        Duration::from_secs(10),
        |node| {
            let info = node.rpc("getrpcinfo", &json!([]))?;
            if !info["active_commands"].as_array().is_some_and(|active| {
                active
                    .iter()
                    .all(|call| text(call, &["method"]) != Some("setconsensusquarantine"))
            }) {
                return Ok(None);
            }
            let status = node.rpc("getconsensusquarantine", &json!([]))?;
            Ok(status["unsaved_record"].is_null().then_some(status))
        },
    )?;
    assert_eq!(saved["record"], pending["record"]);
    let evidence: Value = sonic_rs::from_slice(&std::fs::read(&record)?)?;
    let original = &pending["record"];
    for key in ["source", "reason", "set_at", "detail"] {
        assert_eq!(evidence[key], original[key], "persisted {key} changed");
    }
    assert_eq!(evidence["block_hash"], original["blockhash"]);
    assert_eq!(evidence["block_height"], original["height"]);
    assert!(
        !record_dir
            .join("consensus-quarantine.cleared.json")
            .try_exists()?
    );
    assert_saved_record(&mut pair.node, &second)?;
    check_operator_clear(&mut pair, &record_dir, &second)?;
    pair.core.stop()?;
    pair.node.stop()?;
    Ok(())
}
