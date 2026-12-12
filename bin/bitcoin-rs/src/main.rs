#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]

use std::process::ExitCode;

#[cfg(feature = "ibd-bench")]
mod benchmark_identity;
mod config;
use config::BinError;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(test)]
#[allow(clippy::result_large_err)]
fn load(
    args: impl IntoIterator<Item = impl Into<std::ffi::OsString> + Clone>,
    vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Result<bitcoin_rs_node::NodeConfig, tests::TestError> {
    let cli = <config::CliArgs as clap::Parser>::try_parse_from(args)?;
    Ok(config::resolve(cli, vars)?)
}

struct ErrorChain<'a>(&'a dyn std::error::Error);

impl std::fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)?;
        let mut current = self.0.source();
        while let Some(source) = current {
            write!(f, ": {source}")?;
            current = source.source();
        }
        Ok(())
    }
}

/// The `-version` output: one line carrying this node's own name and
/// workspace version. Core's `feature_help.py` (v31.1) asserts only exit 0
/// and the word "version" on stdout, so Core's license paragraph is not
/// imitated (a fixed copyright year would also go stale).
fn version_notice() -> String {
    format!(
        "bitcoin-rs daemon version {version}\n",
        version = env!("CARGO_PKG_VERSION")
    )
}

fn main() -> ExitCode {
    let args = std::env::args_os().map(|arg| {
        if arg == "-deprecatedrpc=bip125" {
            "--deprecatedrpc=bip125".into()
        } else {
            arg
        }
    });
    let cli = match <config::CliArgs as clap::Parser>::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    if cli.version {
        print!("{}", version_notice());
        return ExitCode::SUCCESS;
    }
    let import = (cli.corpus.clone(), cli.manifest.clone(), cli.state.clone());
    #[cfg(feature = "ibd-bench")]
    let probe = cli.benchmark_identity;
    let result = config::resolve(cli, std::env::vars_os()).and_then(|config| {
        #[cfg(feature = "ibd-bench")]
        if probe {
            let offline = match &import {
                (Some(_), Some(_), Some(_)) => true,
                (None, None, None) => false,
                _ => return Err(BinError::IncompleteOfflineImportArguments),
            };
            return benchmark_identity::print(config, offline).map_err(BinError::from);
        }
        match import {
            (Some(corpus), Some(manifest), Some(state)) => {
                bitcoin_rs_node::offline_import::run_offline_import(
                    config, &corpus, &manifest, &state,
                )
                .map_err(BinError::from)
            }
            (None, None, None) => {
                bitcoin_rs_node::run(config, bitcoin_rs_node::RuntimeInputs::default())
                    .map_err(BinError::from)
            }
            _ => Err(BinError::IncompleteOfflineImportArguments),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Core's init errors print `Error: <message>` on stderr
            // (`InitError` -> `noui.cpp`); the functional framework matches
            // startup failures against exactly that shape.
            eprintln!("Error: {}", ErrorChain(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests;
