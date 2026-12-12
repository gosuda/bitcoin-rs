#[test]
fn asmap_path_uses_the_existing_configuration_precedence() {
    let config = resolved(
        &[
            "bitcoin-rs",
            "--network",
            "regtest",
            "--asmap",
            "/tmp/cli-asmap",
        ],
        &[("BITCOIN_RS_ASMAP", "/tmp/environment-asmap")],
    );
    assert_eq!(
        config.p2p.asmap,
        Some(std::path::PathBuf::from("/tmp/cli-asmap"))
    );
    let config = load_file(
        "--config",
        "network = \"regtest\"\nasmap = \"/tmp/toml-asmap\"\n",
        &[],
        std::iter::empty(),
    )
    .unwrap_or_else(|error| panic!("valid config: {error}"));
    assert_eq!(
        config.p2p.asmap,
        Some(std::path::PathBuf::from("/tmp/toml-asmap"))
    );
}

// FP-03
#[test]
fn measurement_options_are_not_node_options() {
    use clap::Parser as _;
    for option in [
        "--measure-storage",
        "--measure-storage-output",
        "--measure-storage-stop-height",
        "--measure-storage-stop-hash",
        "--storage-high-water-bytes",
    ] {
        let error = super::config::CliArgs::try_parse_from(["bitcoin-rs", option])
            .err()
            .unwrap_or_else(|| panic!("measurement option accepted: {option}"));
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }
}
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;

use bitcoin_rs_chain::ValidationMode;
use bitcoin_rs_node::{Auth, ConfigError, Network, ScriptIndexMode};

#[derive(Debug, thiserror::Error)]
pub(crate) enum TestError {
    #[error(transparent)]
    Bin(#[from] crate::config::BinError),
    #[error(transparent)]
    Clap(#[from] clap::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    AddrParse(#[from] std::net::AddrParseError),
}

#[test]
fn deprecated_rpc_requires_the_bip125_name() -> Result<(), TestError> {
    for (flag, valid, invalid) in [
        ("--bitcoin-conf", "deprecatedrpc=bip125", "deprecatedrpc=1"),
        (
            "--config",
            "deprecated_rpc='bip125'",
            "deprecated_rpc='other'",
        ),
    ] {
        let config = load_file(flag, valid, &[], std::iter::empty())?;
        assert!(config.rpc.allow_bip125_argument);
        assert!(load_file(flag, invalid, &[], std::iter::empty()).is_err());
    }
    let config = resolved(&["bitcoin-rs"], &[("BITCOIN_RS_DEPRECATED_RPC", "bip125")]);
    assert!(config.rpc.allow_bip125_argument);
    assert!(super::load(["bitcoin-rs", "--deprecatedrpc=other"], std::iter::empty()).is_err());
    Ok(())
}

fn resolved(args: &[&str], vars: &[(&str, &str)]) -> bitcoin_rs_node::NodeConfig {
    super::load(
        args.iter().copied(),
        vars.iter()
            .map(|(key, value)| (OsString::from(*key), OsString::from(*value))),
    )
    .unwrap_or_else(|error| panic!("valid configuration: {error}"))
}

fn load_file(
    flag: &str,
    text: &str,
    args: &[&str],
    vars: impl Iterator<Item = (OsString, OsString)>,
) -> Result<bitcoin_rs_node::NodeConfig, TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config");
    std::fs::write(&path, text)?;
    let mut argv = vec![
        OsString::from("bitcoin-rs"),
        OsString::from(flag),
        path.into_os_string(),
    ];
    argv.extend(args.iter().map(OsString::from));
    super::load(argv, vars)
}

#[test]
fn bitcoin_conf_is_applied_before_environment_and_cli() {
    let config = load_file("--bitcoin-conf", "prune=777\n", &[], std::iter::empty())
        .unwrap_or_else(|error| panic!("valid bitcoin.conf configuration: {error}"));

    assert_eq!(config.storage.prune_target_mb, 777);
}

#[test]
fn removed_chainstate_journal_table_fails_as_unknown_key() -> Result<(), TestError> {
    let accepted = load_file(
        "--config",
        "persist_mempool = false\n",
        &[],
        std::iter::empty(),
    )?;
    assert!(!accepted.persist_mempool);
    let result = load_file(
        "--config",
        "[chainstate_journal]\nblocks = 10\n",
        &[],
        std::iter::empty(),
    );
    assert!(
        matches!(
            result,
            Err(TestError::Bin(
                crate::config::BinError::ParseTomlConfig { .. }
            ))
        ),
        "a removed [chainstate_journal] table must fail the TOML load as a parse error"
    );
    Ok(())
}

#[test]
fn mempool_persistence_resolves_toml_environment_and_cli() -> Result<(), TestError> {
    let config = load_file(
        "--config",
        "persist_mempool = false\n",
        &[],
        std::iter::empty(),
    )?;
    assert!(!config.persist_mempool);
    let config = load_file(
        "--config",
        "persist_mempool = true\n",
        &[],
        [(
            OsString::from("BITCOIN_RS_PERSIST_MEMPOOL"),
            OsString::from("false"),
        )]
        .into_iter(),
    )?;
    assert!(!config.persist_mempool);
    let config = resolved(
        &["bitcoin-rs", "--persist-mempool=true"],
        &[("BITCOIN_RS_PERSIST_MEMPOOL", "false")],
    );
    assert!(config.persist_mempool);
    assert!(!resolved(&["bitcoin-rs", "--persist-mempool=false"], &[]).persist_mempool);
    let config = load_file(
        "--config",
        "mempool_snapshot_max_mb = 128\n",
        &[],
        std::iter::empty(),
    )?;
    assert_eq!(config.mempool_snapshot_max_bytes, 128 * 1024 * 1024);
    let config = load_file(
        "--config",
        "mempool_snapshot_max_mb = 128\n",
        &[],
        [(
            OsString::from("BITCOIN_RS_MEMPOOL_SNAPSHOT_MAX_MB"),
            OsString::from("256"),
        )]
        .into_iter(),
    )?;
    assert_eq!(config.mempool_snapshot_max_bytes, 256 * 1024 * 1024);
    let config = resolved(
        &["bitcoin-rs", "--mempool-snapshot-max-mb=512"],
        &[("BITCOIN_RS_MEMPOOL_SNAPSHOT_MAX_MB", "256")],
    );
    assert_eq!(config.mempool_snapshot_max_bytes, 512 * 1024 * 1024);
    let config = load_file(
        "--config",
        "mempool_snapshot_restore_timeout_secs = 120\n",
        &[],
        std::iter::empty(),
    )?;
    assert_eq!(config.mempool_snapshot_restore_timeout_secs, 120);
    let config = load_file(
        "--config",
        "mempool_snapshot_restore_timeout_secs = 120\n",
        &[],
        [(
            OsString::from("BITCOIN_RS_MEMPOOL_SNAPSHOT_RESTORE_TIMEOUT_SECS"),
            OsString::from("180"),
        )]
        .into_iter(),
    )?;
    assert_eq!(config.mempool_snapshot_restore_timeout_secs, 180);
    let config = resolved(
        &["bitcoin-rs", "--mempool-snapshot-restore-timeout-secs=240"],
        &[("BITCOIN_RS_MEMPOOL_SNAPSHOT_RESTORE_TIMEOUT_SECS", "180")],
    );
    assert_eq!(config.mempool_snapshot_restore_timeout_secs, 240);
    Ok(())
}

#[test]
fn bitcoin_conf_is_overridden_by_cli() {
    let config = load_file(
        "--bitcoin-conf",
        "prune=777\n",
        &["--prune-target-mb", "600"],
        std::iter::empty(),
    )
    .unwrap_or_else(|error| panic!("valid layered configuration: {error}"));

    assert_eq!(config.storage.prune_target_mb, 600);
}

#[test]
fn bitcoin_conf_prune_one_enables_manual_pruning_only() {
    let manual = load_file("--bitcoin-conf", "prune=1\n", &[], std::iter::empty())
        .unwrap_or_else(|error| panic!("prune=1 must be accepted as manual mode: {error}"));
    assert_eq!(manual.storage.prune_target_mb, 1);
    assert_eq!(
        manual.storage.prune_mode(),
        bitcoin_rs_node::config::PruneMode::Manual
    );

    let below_minimum = load_file("--bitcoin-conf", "prune=549\n", &[], std::iter::empty());
    assert!(
        below_minimum.is_err(),
        "prune below 550 MiB must be refused: {below_minimum:?}"
    );
}

#[test]
fn earlier_toml_connect_survives_later_cli_network() {
    let config = load_file(
        "--config",
        "connect = [\"10.0.0.5:8333\"]\n",
        &["--network", "regtest"],
        std::iter::empty(),
    )
    .unwrap_or_else(|error| panic!("valid layered configuration: {error}"));

    assert_eq!(config.network, Network::Regtest);
    assert_eq!(
        config.p2p.connect,
        vec!["10.0.0.5:8333"],
        "a later bare CLI network selection fills profile fields, it does not reset them"
    );
}

#[test]
fn environment_is_overridden_by_cli() {
    let config = resolved(
        &[
            "bitcoin-rs",
            "--network",
            "regtest",
            "--data-dir",
            "/tmp/cli-node",
            "--rpc-user",
            "cli-user",
        ],
        &[
            ("BITCOIN_RS_NETWORK", "testnet4"),
            ("BITCOIN_RS_DATA_DIR", "/tmp/env-node"),
            ("BITCOIN_RS_RPC_USER", "env-user"),
            ("BITCOIN_RS_RPC_PASSWORD", "secret-for-testing"),
        ],
    );

    assert_eq!(config.network, Network::Regtest);
    assert_eq!(config.data_dir, std::path::PathBuf::from("/tmp/cli-node"));
    assert_eq!(
        config.rpc.auth,
        Auth::Basic {
            user: "cli-user".to_owned(),
            password: "secret-for-testing".to_owned(),
        }
    );
}

#[test]
fn nonloopback_rpc_requires_explicit_auth_on_cli() {
    let error = match super::load(
        ["bitcoin-rs", "--rpc-bind", "0.0.0.0:8332"],
        std::iter::empty::<(OsString, OsString)>(),
    ) {
        Ok(_) => panic!("network-exposed RPC without operator credentials must fail"),
        Err(error) => error,
    };
    let TestError::Bin(crate::config::BinError::Config(error)) = error else {
        panic!("expected a configuration error: {error}");
    };
    assert!(
        matches!(error, ConfigError::RpcNonLoopbackNeedsAuth),
        "unexpected configuration error: {error}"
    );

    let config = resolved(
        &["bitcoin-rs", "--rpc-bind", "0.0.0.0:8332"],
        &[("BITCOIN_RS_RPC_PASSWORD", "runtime-only-secret")],
    );
    assert_eq!(
        config.rpc.auth,
        Auth::Basic {
            user: "bitcoin-rs".to_owned(),
            password: "runtime-only-secret".to_owned(),
        }
    );
}

#[test]
fn public_listener_cli_overrides_environment_and_file() -> Result<(), TestError> {
    let config = load_file(
        "--config",
        "public_bind = '127.0.0.1:8080'\nrpc_max_connections = 4\npublic_max_connections = 32\n",
        &[
            "--public-bind",
            "0.0.0.0:9090",
            "--public-max-connections",
            "16",
        ],
        [
            (
                OsString::from("BITCOIN_RS_PUBLIC_BIND"),
                OsString::from("127.0.0.1:8081"),
            ),
            (
                OsString::from("BITCOIN_RS_RPC_MAX_CONNECTIONS"),
                OsString::from("8"),
            ),
            (
                OsString::from("BITCOIN_RS_PUBLIC_MAX_CONNECTIONS"),
                OsString::from("24"),
            ),
        ]
        .into_iter(),
    )?;
    assert_eq!(config.rpc.public_bind, Some("0.0.0.0:9090".parse()?));
    assert_eq!(config.rpc.max_connections, 8);
    assert_eq!(config.rpc.public_max_connections, 16);
    Ok(())
}

#[test]
fn environment_parses_script_index() {
    let config = resolved(&["bitcoin-rs"], &[("BITCOIN_RS_SCRIPTINDEX", "full")]);

    assert_eq!(config.indexes.script_index, ScriptIndexMode::Full);
}

#[test]
fn esplora_query_limit_resolves_and_rejects_zero() -> Result<(), TestError> {
    assert_eq!(
        resolved(&["bitcoin-rs"], &[]).rpc.esplora_max_queries,
        bitcoin_rs_wire::esplora::DEFAULT_MAX_QUERIES.get()
    );
    let config = load_file(
        "--config",
        "esplora_max_queries = 3\n",
        &[],
        std::iter::empty(),
    )?;
    assert_eq!(config.rpc.esplora_max_queries, 3);
    let config = load_file(
        "--config",
        "esplora_max_queries = 3\n",
        &["--esplora-max-queries", "1"],
        [(
            OsString::from("BITCOIN_RS_ESPLORA_MAX_QUERIES"),
            OsString::from("4"),
        )]
        .into_iter(),
    )?;
    assert_eq!(config.rpc.esplora_max_queries, 1);
    let config = resolved(&["bitcoin-rs"], &[("BITCOIN_RS_ESPLORA_MAX_QUERIES", "4")]);
    assert_eq!(config.rpc.esplora_max_queries, 4);
    assert!(
        load_file(
            "--config",
            "esplora_max_queries = 0\n",
            &[],
            std::iter::empty()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn scripthash_limit_defaults_and_cli_override_environment() {
    assert!(
        load_file(
            "--bitcoin-conf",
            "scripthash-limit=-1",
            &[],
            std::iter::empty()
        )
        .is_err()
    );
    for (flag, text) in [
        ("--config", "scripthash_limit = 7000"),
        ("--bitcoin-conf", "scripthash-limit=7000"),
    ] {
        let config = load_file(flag, text, &[], std::iter::empty())
            .unwrap_or_else(|error| panic!("valid script query limit: {error}"));
        assert_eq!(config.indexes.scripthash_limit, 7000);
    }
    assert_eq!(
        resolved(&["bitcoin-rs"], &[]).indexes.scripthash_limit,
        25_000
    );
    assert_eq!(
        resolved(
            &["bitcoin-rs"],
            &[("BITCOIN_RS_SCRIPTHASH_LIMIT", "100000")]
        )
        .indexes
        .scripthash_limit,
        100_000
    );
    assert_eq!(
        resolved(
            &["bitcoin-rs", "--scripthash-limit=5000"],
            &[("BITCOIN_RS_SCRIPTHASH_LIMIT", "100000")]
        )
        .indexes
        .scripthash_limit,
        5000
    );
}

#[test]
fn environment_parses_script_index_utxo() {
    let config = resolved(&["bitcoin-rs"], &[("BITCOIN_RS_SCRIPTINDEX", "utxo")]);

    assert_eq!(config.indexes.script_index, ScriptIndexMode::Utxo);
}

#[test]
fn fast_sync_defaults_off_and_enables_from_flag_or_environment() {
    let config = resolved(&["bitcoin-rs"], &[]);
    assert!(!config.p2p.fast_sync);

    let config = resolved(&["bitcoin-rs", "--fast-sync"], &[]);
    assert!(config.p2p.fast_sync);

    let config = resolved(
        &["bitcoin-rs", "--fast-sync=false"],
        &[("BITCOIN_RS_FAST_SYNC", "true")],
    );
    assert!(!config.p2p.fast_sync);
}

#[test]
fn v2_transport_defaults_on_and_disables_from_every_surface() {
    let config = resolved(&["bitcoin-rs"], &[]);
    assert!(config.p2p.v2_transport);

    let config = resolved(&["bitcoin-rs", "--v2transport=false"], &[]);
    assert!(!config.p2p.v2_transport);

    let config = resolved(&["bitcoin-rs"], &[("BITCOIN_RS_V2_TRANSPORT", "false")]);
    assert!(!config.p2p.v2_transport);

    let config = resolved(
        &["bitcoin-rs", "--v2transport"],
        &[("BITCOIN_RS_V2_TRANSPORT", "false")],
    );
    assert!(config.p2p.v2_transport, "the flag outranks the environment");

    for (flag, text) in [
        ("--config", "v2_transport = false\n"),
        ("--bitcoin-conf", "v2transport=0\n"),
    ] {
        let config = load_file(flag, text, &[], std::iter::empty())
            .unwrap_or_else(|error| panic!("valid {flag} configuration: {error}"));
        assert!(!config.p2p.v2_transport, "{flag}");
    }
}

// VAL-01
#[test]
fn validation_engine_defaults_to_native_and_layers_flag_over_environment() {
    use bitcoin_rs_node::ValidationEngine;

    let config = resolved(&["bitcoin-rs"], &[]);
    assert_eq!(config.validation.engine, ValidationEngine::Native);

    let config = resolved(
        &["bitcoin-rs", "--validation-engine", "native"],
        &[("BITCOIN_RS_VALIDATION_ENGINE", "kernel")],
    );
    assert_eq!(config.validation.engine, ValidationEngine::Native);
}

#[test]
#[cfg(feature = "p2mr-pqsig")]
fn bip360_p2mr_experiment_is_off_by_default_and_read_from_every_layer() {
    assert!(
        !resolved(&["bitcoin-rs", "--network", "regtest"], &[])
            .validation
            .bip360_p2mr_experiment
    );
    let flag = resolved(
        &[
            "bitcoin-rs",
            "--network",
            "regtest",
            "--bip360-p2mr-experiment",
        ],
        &[],
    );
    assert!(flag.validation.bip360_p2mr_experiment);
    let environment = resolved(
        &["bitcoin-rs", "--network", "regtest"],
        &[("BITCOIN_RS_BIP360_P2MR_EXPERIMENT", "true")],
    );
    assert!(environment.validation.bip360_p2mr_experiment);
    let toml = load_file(
        "--config",
        "bip360_p2mr_experiment = true\n",
        &["--network", "regtest"],
        std::iter::empty(),
    )
    .unwrap_or_else(|error| panic!("valid --config configuration: {error}"));
    assert!(toml.validation.bip360_p2mr_experiment);
    let mainnet = super::load(
        ["bitcoin-rs", "--bip360-p2mr-experiment"].map(OsString::from),
        std::iter::empty(),
    );
    assert!(
        matches!(
            &mainnet,
            Err(TestError::Bin(crate::config::BinError::Config(
                ConfigError::ExperimentProfile(
                    bitcoin_rs_consensus::verify_block::ExperimentProfileError::Network {
                        network: "mainnet"
                    }
                )
            )))
        ),
        "the default mainnet selection refuses the experiment: {:?}",
        mainnet.err()
    );
}

#[test]
fn validation_mode_defaults_to_assume_valid_and_layers_flag_over_environment() {
    let config = resolved(&["bitcoin-rs"], &[]);
    assert_eq!(config.validation.mode, ValidationMode::AssumeValid);

    let config = resolved(
        &["bitcoin-rs", "--validation-mode", "full"],
        &[("BITCOIN_RS_VALIDATION_MODE", "assume-valid")],
    );
    assert_eq!(config.validation.mode, ValidationMode::Full);
    assert_eq!(ValidationMode::parse("lenient"), None);
    assert_eq!(
        ValidationMode::parse("fast"),
        None,
        "the removed fast mode is refused"
    );
}

#[test]
fn toml_groups_zmq_topics_by_endpoint() {
    let config = load_file(
        "--config",
        r#"
[[notifications.zmq]]
endpoint = "tcp://127.0.0.1:28332"
topics = ["hashblock", "rawblock", "sequence"]

[[notifications.zmq]]
endpoint = "tcp://127.0.0.1:28333"
topics = ["hashtx", "rawtx"]
hwm = 5000
"#,
        &[],
        std::iter::empty(),
    )
    .unwrap_or_else(|error| panic!("valid toml configuration: {error}"));

    let endpoints = &config.notifications.zmq;
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[0].endpoint, "tcp://127.0.0.1:28332");
    assert_eq!(
        endpoints[0].effective_hwm(),
        16,
        "a default rawblock endpoint is capped by the byte budget"
    );
    assert_eq!(endpoints[1].effective_hwm(), 5_000);
}

#[test]
fn legacy_flat_zmq_toml_is_rejected() {
    let error = match load_file(
        "--config",
        r#"zmqpubhashblock = ["tcp://127.0.0.1:28332"]"#,
        &[],
        std::iter::empty(),
    ) {
        Ok(_) => panic!("legacy flat ZMQ keys must not be silently accepted"),
        Err(error) => error,
    };
    let TestError::Bin(crate::config::BinError::ParseTomlConfig { .. }) = error else {
        panic!("expected a TOML parse error: {error}");
    };
}

#[test]
fn cli_network_profile_precedes_cli_explicit_p2p_overrides() {
    let config = resolved(
        &[
            "bitcoin-rs",
            "--network",
            "drynet4",
            "--p2p-magic",
            "01020304",
            "--connect",
            "127.0.0.1:8333",
            "--dns-seeds-enabled",
            "false",
        ],
        &[],
    );

    assert_eq!(config.network, Network::Mainnet);
    assert_eq!(config.p2p.magic, [1, 2, 3, 4]);
    assert_eq!(config.p2p.connect, vec!["127.0.0.1:8333"]);
    assert!(!config.p2p.dns_seeds_enabled);
}

// IDX-01
#[test]
fn cli_scriptindex_flag_enables_full_index() {
    let config = resolved(&["bitcoin-rs", "--txindex=false", "--scriptindex"], &[]);

    assert!(!config.indexes.txindex);
    assert_eq!(config.indexes.script_index, ScriptIndexMode::Full);
}

// IDX-01
#[test]
fn cli_scriptindex_utxo_enables_live_only_index() {
    let config = resolved(
        &["bitcoin-rs", "--txindex=false", "--scriptindex=utxo"],
        &[],
    );

    assert!(!config.indexes.txindex);
    assert_eq!(config.indexes.script_index, ScriptIndexMode::Utxo);
}

#[test]
fn cli_parses_socket_and_peer_lists() {
    let config = resolved(
        &[
            "bitcoin-rs",
            "--network",
            "regtest",
            "--p2p-listen",
            "127.0.0.1:18444",
            "--metrics-bind",
            "127.0.0.1:19090",
            "--dns-seeds-enabled=false",
            "--connect",
            "localhost:18444,10.0.0.2:8333",
        ],
        &[],
    );

    assert_eq!(
        config.p2p.listen,
        vec![
            "127.0.0.1:18444"
                .parse()
                .unwrap_or_else(|error| panic!("socket address: {error}"))
        ]
    );
    assert_eq!(
        config.observability.metrics_bind,
        Some(
            "127.0.0.1:19090"
                .parse()
                .unwrap_or_else(|error| panic!("socket address: {error}")),
        )
    );
    assert!(!config.p2p.dns_seeds_enabled);
    assert_eq!(config.p2p.connect, vec!["localhost:18444", "10.0.0.2:8333"]);
}

#[test]
fn environment_cookie_auth_is_resolved_and_redacted() {
    let config = resolved(
        &["bitcoin-rs"],
        &[("BITCOIN_RS_RPC_COOKIE", "/secret/.cookie")],
    );

    assert_eq!(
        config.rpc.auth,
        Auth::Cookie {
            path: std::path::PathBuf::from("/secret/.cookie")
        }
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains("/secret/.cookie"));
}

#[cfg(unix)]
#[test]
fn unrelated_non_utf8_environment_value_is_ignored() {
    let config = super::load(
        ["bitcoin-rs"],
        std::iter::once((OsString::from("UNRELATED"), OsString::from_vec(vec![0xff]))),
    )
    .unwrap_or_else(|error| panic!("unrelated environment variable: {error}"));

    assert_eq!(config.network, Network::Mainnet);
}

#[cfg(unix)]
#[test]
fn known_non_utf8_environment_value_is_rejected() {
    let error = match super::load(
        ["bitcoin-rs"],
        std::iter::once((
            OsString::from("BITCOIN_RS_DATA_DIR"),
            OsString::from_vec(vec![0xff]),
        )),
    ) {
        Ok(_) => panic!("known environment variable must be valid UTF-8"),
        Err(error) => error,
    };

    let TestError::Bin(crate::config::BinError::Config(error)) = error else {
        panic!("expected a configuration error: {error}");
    };
    let ConfigError::EnvNotUtf8 { key } = error else {
        panic!("expected a non-UTF-8 environment error: {error}");
    };
    assert_eq!(key, "BITCOIN_RS_DATA_DIR");
}

/// Core's `-version` leg of `feature_help.py` (v31.1) asserts exit 0 and the
/// word "version" on stdout. The flag short-circuits before any datadir
/// work and prints one line carrying this node's workspace version.
#[test]
fn version_flag_short_circuits_with_the_node_version_line() {
    use clap::Parser as _;
    let cli = super::config::CliArgs::try_parse_from(["bitcoin-rs", "--version"])
        .unwrap_or_else(|error| panic!("--version must parse: {error}"));
    assert!(cli.version);

    let notice = super::version_notice();
    assert_eq!(
        notice.trim_end().split('\n').count(),
        1,
        "the version notice is one line: {notice:?}"
    );
    assert!(
        notice.contains("version"),
        "feature_help.py's -version assertion"
    );
    let reported = notice
        .split_whitespace()
        .find(|token| {
            token
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
        .unwrap_or_else(|| panic!("the notice carries a numeric version token: {notice:?}"));
    assert_eq!(
        reported,
        env!("CARGO_PKG_VERSION"),
        "the notice reports the workspace version: {notice:?}"
    );
    assert!(
        notice.contains("bitcoin-rs") && notice.contains(env!("CARGO_PKG_VERSION")),
        "the notice carries this node's name and version: {notice:?}"
    );
    assert!(
        !notice.contains("Bitcoin Core") && !notice.contains("v31."),
        "no Core identity or version is imitated: {notice:?}"
    );
}
