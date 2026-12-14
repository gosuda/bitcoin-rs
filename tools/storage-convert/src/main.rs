mod block_recode;
mod cli;
mod convert;
mod error;
mod fs_util;
mod legacy_undo;
mod rebuild;
mod report;
mod snapshot;
mod source;
mod swiftsync;
mod target;

use clap::Parser;
use std::io::{self, Write};
use std::process::ExitCode;

use cli::{CliArgs, Command};
use convert::run_conversion;
use rebuild::run_rebuild_index;

fn snapshot_outcome(outcome: Result<String, snapshot::BootstrapError>) -> ExitCode {
    write_outcome(outcome, snapshot::BootstrapError::kind, io::stdout().lock())
}

#[cfg(any(test, feature = "ibd-research"))]
fn ibd_outcome(
    outcome: Result<swiftsync::ibd::Report, swiftsync::ibd::Error>,
    output: impl Write,
) -> ExitCode {
    let outcome = outcome.and_then(|report| {
        sonic_rs::to_string_pretty(&report)
            .map_err(snapshot::BootstrapError::ReportEncode)
            .map_err(Into::into)
    });
    write_outcome(outcome, swiftsync::ibd::Error::kind, output)
}

fn write_outcome<E: std::fmt::Display>(
    outcome: Result<String, E>,
    kind: fn(&E) -> &'static str,
    mut output: impl Write,
) -> ExitCode {
    let (line, code) = match outcome {
        Ok(json) => (json, ExitCode::SUCCESS),
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "bitcoin-rs-storage-convert: {error}");
            let refusal = sonic_rs::json!({"error": kind(&error), "message": error.to_string()});
            (refusal.to_string(), ExitCode::FAILURE)
        }
    };
    match writeln!(output, "{line}").and_then(|()| output.flush()) {
        Ok(()) => code,
        Err(_) => ExitCode::FAILURE,
    }
}

fn main() -> ExitCode {
    let args = CliArgs::parse();

    let outcome = match &args.command {
        #[cfg(any(test, feature = "ibd-research"))]
        Some(Command::SwiftsyncIbd(request)) => {
            return ibd_outcome(request.run(), io::stdout().lock());
        }
        Some(Command::RebuildIndex { datadir, budget_mb }) => {
            let budget_bytes =
                usize::try_from(budget_mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX);
            run_rebuild_index(datadir, budget_bytes).map(|report| {
                sonic_rs::to_string_pretty(&report).map(|json| (json, "rebuild-index report"))
            })
        }
        Some(Command::SnapshotExport {
            datadir,
            network,
            out,
            utxo_only,
        }) => {
            return snapshot_outcome(snapshot::parse_network(network).and_then(|network| {
                snapshot::run_snapshot_export(&snapshot::ExportRequest {
                    datadir,
                    network,
                    out,
                    utxo_only: *utxo_only,
                })
                .and_then(|report| {
                    sonic_rs::to_string_pretty(&report)
                        .map_err(snapshot::BootstrapError::ReportEncode)
                })
            }));
        }
        Some(Command::SnapshotImport {
            network,
            manifest,
            chunks,
            blocks,
            to,
            trust_manifest_sha256,
        }) => {
            let run = || {
                let network = snapshot::parse_network(network)?;
                let trust = trust_manifest_sha256
                    .as_deref()
                    .map(snapshot::parse_trust_value)
                    .transpose()?;
                let report = snapshot::run_snapshot_import(&snapshot::ImportRequest {
                    network,
                    manifest,
                    chunks,
                    blocks,
                    to,
                    trust,
                })?;
                sonic_rs::to_string_pretty(&report).map_err(snapshot::BootstrapError::ReportEncode)
            };
            return snapshot_outcome(run());
        }
        Some(Command::SwiftsyncImport {
            network,
            manifest,
            chunks,
            blocks,
            to,
            trust_manifest_sha256,
        }) => {
            let run = || {
                let network = snapshot::parse_network(network)?;
                let trust = trust_manifest_sha256
                    .as_deref()
                    .map(snapshot::parse_trust_value)
                    .transpose()?;
                let report = swiftsync::run_swiftsync_import(&swiftsync::ImportRequest {
                    network,
                    manifest,
                    chunks,
                    blocks,
                    to,
                    trust,
                })?;
                sonic_rs::to_string_pretty(&report).map_err(snapshot::BootstrapError::ReportEncode)
            };
            return snapshot_outcome(run());
        }
        Some(Command::SwiftsyncExport {
            network,
            blocks,
            tip,
            height,
            chunk_blocks,
            out,
        }) => {
            let run = || {
                let network = snapshot::parse_network(network)?;
                let tip = snapshot::parse_display_hash("--tip", &tip.to_ascii_lowercase())?;
                let report = swiftsync::run_swiftsync_export(&swiftsync::ExportRequest {
                    network,
                    blocks,
                    tip,
                    height: *height,
                    chunk_blocks: *chunk_blocks,
                    out,
                })?;
                sonic_rs::to_string_pretty(&report).map_err(snapshot::BootstrapError::ReportEncode)
            };
            return snapshot_outcome(run());
        }
        None => run_conversion(args).map(|report| {
            sonic_rs::to_string_pretty(&report).map(|json| (json, "conversion report"))
        }),
    };

    match outcome {
        Ok(Ok((json, label))) => {
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            match writeln!(handle, "{json}").and_then(|()| handle.flush()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "bitcoin-rs-storage-convert: {label} output failed: {err}"
                    );
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Err(err)) => {
            let stderr = io::stderr();
            let mut handle = stderr.lock();
            let _ = writeln!(
                handle,
                "bitcoin-rs-storage-convert: failed to serialize report: {err}"
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            let stderr = io::stderr();
            let mut handle = stderr.lock();
            let _ = writeln!(handle, "bitcoin-rs-storage-convert: {err}");
            ExitCode::FAILURE
        }
    }
}
