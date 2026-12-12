mod monitor;
mod rpc;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory as _, Parser};
use log::{Level, LevelFilter, Log, Metadata, Record};
use thiserror::Error;

use crate::monitor::{Finding, Monitor, Report, Settings, Status};
use crate::rpc::{ConfigError, Endpoint, describe};

#[derive(Debug, Parser)]
#[command(
    name = "divergence-monitor",
    about = "Compare a bitcoin-rs node with reference nodes and report consensus divergence",
    long_about = "Polls the local bitcoin-rs node and each reference node over JSON-RPC. \
        Writes one JSON status line per poll to standard output and alarms to the log. \
        Exit status after --polls: 0 clear, 3 inconclusive, 4 suspected, 5 confirmed, \
        1 setup failure, 2 usage error. If writing a status line fails, exits with \
        the worst observed status (3 to 5), or 6 if every poll was clear. \
        Credentials come only from auth files that hold \
        one user:password line, such as a cookie file."
)]
struct Args {
    #[arg(long, value_name = "URL")]
    local_url: String,
    #[arg(long, value_name = "FILE")]
    local_auth_file: PathBuf,
    #[arg(long = "reference-url", value_name = "URL", required = true)]
    reference_urls: Vec<String>,
    #[arg(long = "reference-auth-file", value_name = "FILE", required = true)]
    reference_auth_files: Vec<PathBuf>,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    interval_secs: u64,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    polls: Option<u64>,
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u64).range(1..=1_000))]
    confirm_depth: u64,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(2..=1_000))]
    stall_polls: u64,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
    request_timeout_secs: u64,
    #[arg(long)]
    set_quarantine: bool,
    #[arg(long)]
    allow_insecure_remote_rpc: bool,
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Error)]
enum SetupError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("--stall-polls does not fit this platform")]
    StallPolls(#[source] std::num::TryFromIntError),
    #[error("cannot install the logger: {0}")]
    Logger(log::SetLoggerError),
}

struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            let _stderr_gone = writeln!(
                std::io::stderr(),
                "{} {} divergence-monitor: {}",
                now(),
                record.level(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn describe_finding(finding: &Finding) -> String {
    match finding {
        Finding::ReferenceAcceptsLocalRejects {
            block,
            local_verdict,
            confirmations,
        } => format!(
            "the reference has block {} at height {} in its active chain with {confirmations} confirmations; this node rejects it ({})",
            block.hash,
            block.height,
            local_verdict.as_str()
        ),
        Finding::LocalAcceptsReferenceRejects {
            block,
            branch_start,
            rejected_tip,
            confirmations,
        } => format!(
            "this node has block {} at height {} in its active chain with {confirmations} confirmations; the reference rejects it in the invalid branch that starts at height {branch_start} and ends at tip {rejected_tip}",
            block.hash, block.height
        ),
        Finding::ChainsDifferAtBuriedHeight {
            height,
            local_hash,
            reference_hash,
            ancestor_height,
            ..
        } => format!(
            "active chains differ at buried height {height} (local {local_hash}, reference {reference_hash}); last common height {ancestor_height}"
        ),
        Finding::LocalTipStalled {
            local_height,
            reference_height,
            polls,
        } => format!(
            "the local tip stayed at height {local_height} for {polls} polls while the reference tip was above it, at height {reference_height}"
        ),
    }
}

fn log_report(report: &Report) {
    if let Some(error) = &report.local_error {
        log::warn!("the local node is unavailable this poll: {error}");
        return;
    }
    for reference in &report.references {
        for graded in &reference.findings {
            let level = if graded.status == Status::Confirmed {
                Level::Error
            } else {
                Level::Warn
            };
            log::log!(
                level,
                "{} divergence against {}: {}",
                graded.status.as_str(),
                reference.name,
                describe_finding(&graded.finding)
            );
        }
        if let Some(error) = &reference.error {
            log::warn!(
                "reference {} is inconclusive this poll: {error}",
                reference.name
            );
        }
    }
    if let Some(request) = &report.quarantine {
        match (&request.error, request.quarantined, &request.unsaved_record) {
            (_, Some(true), Some(reason)) if request.unanswered => log::error!(
                "the local node is in consensus quarantine, but its record is not written and a restart would lose it ({reason}); the request has no answer, and the node can still be waiting for its work in progress to end, so the monitor does not repeat it while the node is quarantined"
            ),
            (_, Some(true), None) if request.unanswered => log::error!(
                "the local node is in consensus quarantine, but the request has no answer, and the node can still be waiting for its work in progress to end; the monitor does not repeat it while the node is quarantined"
            ),
            (None, Some(true), None) => {
                log::error!("the local node is in consensus quarantine at this monitor's request");
            }
            (_, Some(true), Some(reason)) => log::error!(
                "the local node is in consensus quarantine, but its record is not written and a restart would lose it ({reason}); the monitor repeats the request at each confirmed poll until the node answers without an error"
            ),
            (Some(error), Some(true), None) => log::error!(
                "the local node is in consensus quarantine, but the request answered an error: {error}"
            ),
            (error, Some(false), _) => log::error!(
                "the consensus quarantine request failed: {}",
                error.as_deref().unwrap_or("the node stayed clear")
            ),
            (error, None, _) => log::error!(
                "the consensus quarantine request failed, and the quarantine state of the local node is unknown because it could not be read back: {}",
                error.as_deref().unwrap_or("no error text")
            ),
        }
    }
    if report.status == Status::Clear {
        log::debug!("poll clear");
    }
}

fn run(args: Args) -> Result<ExitCode, SetupError> {
    log::set_logger(&LOGGER).map_err(SetupError::Logger)?;
    log::set_max_level(if args.verbose {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    });
    let timeout = Duration::from_secs(args.request_timeout_secs);
    let endpoint = |url: &str, auth: &PathBuf| {
        if args.allow_insecure_remote_rpc {
            Endpoint::new_insecure_remote(url, auth, timeout)
        } else {
            Endpoint::new(url, auth, timeout)
        }
    };
    let local = endpoint(&args.local_url, &args.local_auth_file)?;
    let references = args
        .reference_urls
        .iter()
        .zip(&args.reference_auth_files)
        .map(|(url, auth)| endpoint(url, auth))
        .collect::<Result<Vec<_>, _>>()?;
    let mut monitor = Monitor::new(
        local,
        references,
        Settings {
            confirm_depth: args.confirm_depth,
            stall_polls: usize::try_from(args.stall_polls).map_err(SetupError::StallPolls)?,
            set_quarantine: args.set_quarantine,
            poll_budget: Duration::from_secs(
                args.interval_secs
                    .saturating_mul(2)
                    .max(args.request_timeout_secs),
            ),
        },
    );
    let mut worst = Status::Clear;
    let mut done = 0_u64;
    loop {
        let report = monitor.poll(now());
        log_report(&report);
        worst = worst.max(report.status);
        let output = {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{}", report.json()).and_then(|()| stdout.flush())
        };
        if let Err(error) = output {
            log::error!("cannot write the status line: {}", describe(&error));
            return Ok(ExitCode::from(if worst == Status::Clear {
                6
            } else {
                worst.exit_code()
            }));
        }
        done += 1;
        if args.polls.is_some_and(|polls| done >= polls) {
            return Ok(ExitCode::from(worst.exit_code()));
        }
        std::thread::sleep(Duration::from_secs(args.interval_secs));
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.reference_urls.len() != args.reference_auth_files.len() {
        Args::command()
            .error(
                clap::error::ErrorKind::ValueValidation,
                "give one --reference-auth-file for each --reference-url",
            )
            .exit();
    }
    match run(args) {
        Ok(code) => code,
        Err(error) => {
            let _stderr_gone = writeln!(
                std::io::stderr(),
                "divergence-monitor: {}",
                describe(&error)
            );
            ExitCode::FAILURE
        }
    }
}
