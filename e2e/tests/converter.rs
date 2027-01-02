use std::fs;
use std::process::Command;

use bitcoin_rs_e2e::Result;
use bitcoin_rs_e2e::node::bitcoin_rs_storage_convert_binary;
use tempfile::TempDir;

#[test]
fn conversion_refuses_retired_schema_epochs_without_changing_source() -> Result<()> {
    for epoch in 2..=8u32 {
        let datadir = TempDir::new()?;
        let from = datadir.path().join("from");
        let to = datadir.path().join("to");
        fs::create_dir_all(&from)?;
        fs::write(from.join("CURRENT_SCHEMA"), format!("{epoch}\n"))?;

        let output = Command::new(bitcoin_rs_storage_convert_binary()?)
            .arg("--from")
            .arg(&from)
            .arg("--to")
            .arg(&to)
            .output()?;

        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("unknown or unsupported schema epoch: {epoch}")),
            "epoch {epoch} refusal stderr: {stderr}"
        );
        assert_eq!(
            fs::read(from.join("CURRENT_SCHEMA"))?,
            format!("{epoch}\n").into_bytes()
        );
        assert_eq!(fs::read_dir(&from)?.count(), 1);
    }
    Ok(())
}
