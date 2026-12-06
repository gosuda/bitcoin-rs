use std::path::Path;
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
    fn monitor(&self, extra: &[&str]) -> Result<(Option<i32>, Value), TestError> {
        let auth = self.auth.path().join("auth");
        let output: Output = Command::new(env!("CARGO_BIN_EXE_divergence-monitor"))
            .arg("--local-url")
            .arg(format!("http://{}", self.node.rpc_addr))
            .arg("--local-auth-file")
            .arg(&auth)
            .arg("--reference-url")
            .arg(format!("http://{}", self.core.rpc_addr))
            .arg("--reference-auth-file")
            .arg(&auth)
            .args(["--polls", "1", "--confirm-depth", "2"])
            .args(extra)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("parity"),
            "credentials reached the log: {stderr}"
        );
        Ok((output.status.code(), sonic_rs::from_slice(&output.stdout)?))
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

// CORE-08, CORE-09
#[test]
fn a_core_reference_pair_reports_agreement_then_each_injected_verdict_conflict()
-> Result<(), TestError> {
    let mut core = ProcessNode::spawn(Kind::Core)?;
    let datadir = tempfile::tempdir()?;
    let record_dir = datadir.path().join("node");
    let mut node =
        ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &SpawnOptions::default(), datadir)?;
    mine_common_chain(&mut core, &mut node, 3)?;
    let second = core
        .rpc("getblockhash", &json!([2]))?
        .as_str()
        .ok_or(TestError::Missing("getblockhash is not a string"))?
        .to_owned();
    let auth = tempfile::tempdir()?;
    write_auth(auth.path())?;
    let mut pair = Pair { core, node, auth };

    let (code, report) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!((code, text(&report, &["status"])), (Some(0), Some("clear")));

    pair.core.rpc("invalidateblock", &json!([second]))?;
    let (code, report) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!(
        (code, text(&report, &["status"])),
        (Some(5), Some("confirmed"))
    );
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
    assert_saved_record(&mut pair.node, &second)?;

    pair.node.rpc(
        "clearconsensusquarantine",
        &json!(["divergence-monitor process test"]),
    )?;
    let staging = record_dir.join("consensus-quarantine.json.tmp");
    std::fs::create_dir(&staging)?;
    let (code, report) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!(
        (code, text(&report, &["status"])),
        (Some(5), Some("confirmed"))
    );
    let request = report
        .get("quarantine")
        .ok_or(TestError::Missing("no quarantine request"))?;
    assert_eq!(
        request.get("quarantined").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(text(request, &["unsaved_record"]).is_some());
    assert!(text(request, &["error"]).is_some_and(|error| error.contains("-32603")));
    let quarantine = pair.node.rpc("getconsensusquarantine", &json!([]))?;
    assert_eq!(
        quarantine.get("quarantined").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(text(&quarantine, &["unsaved_record"]).is_some());

    std::fs::remove_dir(&staging)?;
    let (code, report) = pair.monitor(&["--set-quarantine"])?;
    assert_eq!(
        (code, text(&report, &["status"])),
        (Some(5), Some("confirmed"))
    );
    assert_saved_record(&mut pair.node, &second)?;

    pair.core.rpc("reconsiderblock", &json!([second]))?;
    pair.node.rpc(
        "clearconsensusquarantine",
        &json!(["divergence-monitor process test"]),
    )?;
    pair.node.rpc("invalidateblock", &json!([second]))?;
    let (code, report) = pair.monitor(&["--set-quarantine"])?;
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
