mod census;
mod classify;
mod dormant;
mod evidence;
mod legacy;
mod snapshot;

use std::io::{self, BufRead, BufReader, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use bitcoin_rs_consensus::primitives::{BlockHash, Hash256, Network};
use bitcoin_rs_storage::utxo::record::UtxoRecord;
use bitcoin_rs_storage::utxo::snapshot::hash_serialized_3_snapshot;
use bitcoin_rs_storage::{CoinStore, RocksDbStore};
use clap::{ArgGroup, Parser};
use serde::Serialize;

use census::{
    Anchor, Breakdown, Census, DRAFT_REV, Error, MatchWriter, SCHEMA_VERSION, Totals, VECTOR_REV,
};
use dormant::Dormant;
use evidence::Disclosures;
use snapshot::{Format, SnapshotInfo};

#[derive(Parser)]
#[command(about = "Count UTXOs by BIP 362 v0.8.1 exposure at a fixed block",
    group(ArgGroup::new("data").required(true).multiple(true).args(["blocks", "snapshot"])))]
struct Args {
    #[arg(long, value_parser = parse_network, help = "Validated chain network (mainnet, testnet3, testnet4, signet, regtest)")]
    network: Network,
    #[arg(
        long,
        default_value = "bitcoin",
        help = "Consensus rule profile of the source chain or snapshot (only bitcoin is supported)"
    )]
    rule_profile: String,
    #[arg(long, help = "Inclusive height of the evaluated block")]
    height: u32,
    #[arg(long, help = "Expected active-chain block hash at that height")]
    block_hash: BlockHash,
    #[arg(
        long,
        help = "Validated active-chain export, one raw hex block per line from genesis through the anchor (- for stdin)"
    )]
    blocks: Option<PathBuf>,
    #[arg(
        long,
        requires_all = ["blocks", "mempool"],
        help = "Minimum age in blocks for direct P2PK spends in the tip and mempool"
    )]
    dormant_blocks: Option<NonZeroU32>,
    #[arg(
        long,
        requires = "dormant_blocks",
        help = "Mempool export with one txid and raw transaction hex per line, separated by a space"
    )]
    mempool: Option<PathBuf>,
    #[arg(
        long,
        help = "Matching immutable UTXO snapshot; alone gives partial disclosure history"
    )]
    snapshot: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "native-v4")]
    snapshot_format: Format,
    #[arg(
        long,
        help = "Expected hash_serialized_3 from the validated state (required for a native snapshot without the block archive)"
    )]
    utxo_hash: Option<Hash256>,
    #[arg(long, help = "Parent directory for a new temporary research database")]
    scratch_dir: Option<PathBuf>,
    #[arg(
        long,
        help = "Compare the 975019 snapshot under the earlier census rules using its three published tables"
    )]
    legacy_tables: Option<PathBuf>,
}

fn parse_network(s: &str) -> Result<Network, String> {
    [
        Network::Mainnet,
        Network::Testnet3,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ]
    .into_iter()
    .find(|n| n.identity_name() == s)
    .ok_or_else(|| format!("unknown network {s}"))
}

#[derive(Serialize)]
struct Report {
    schema_version: &'static str,
    network: &'static str,
    height: u32,
    block_hash: String,
    hash_serialized_3: String,
    draft_revision: &'static str,
    reference_vectors_revision: &'static str,
    history: &'static str,
    history_complete: bool,
    utxo_basis: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<SnapshotInfo>,
    #[serde(flatten)]
    census: Breakdown,
    #[serde(skip_serializing_if = "Option::is_none")]
    dormant_p2pk: Option<Dormant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    published_utxo_total: Option<Totals>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy: Option<legacy::Comparison>,
}

fn replay_archive(
    args: &Args,
    anchor: Anchor,
    coins: &CoinStore,
    writer: &mut MatchWriter<'_>,
) -> Result<(Option<Hash256>, Option<Dormant>), Error> {
    let Some(path) = &args.blocks else {
        return Ok((None, None));
    };
    let source: Box<dyn BufRead> = if path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(BufReader::new(census::open_input(path)?))
    };
    let mempool = args
        .mempool
        .as_deref()
        .map(dormant::read_mempool)
        .transpose()?;
    let mut dormant = args.dormant_blocks.map(Dormant::new);
    census::replay(
        source,
        census::Replay {
            anchor,
            coins,
            writer,
            dormant: dormant.as_mut(),
        },
    )?;
    if let (Some(report), Some(pool)) = (&mut dormant, mempool) {
        report.observe_mempool(pool, coins, anchor.height)?;
    }
    let hash = hash_serialized_3_snapshot(&*coins.scan_snapshot()?, Some(anchor.height))?;
    if args.utxo_hash.is_some_and(|expected| expected != hash) {
        return Err(Error::Input(
            "replayed UTXO commitment differs from --utxo-hash".into(),
        ));
    }
    Ok((Some(hash), dormant))
}

fn run(args: &Args) -> Result<Report, Error> {
    let rule_profile = census::validate_rule_profile(&args.rule_profile)?;
    let anchor = Anchor {
        network: args.network,
        height: args.height,
        hash: args.block_hash,
    };
    if args.legacy_tables.is_some() && !anchor.published() {
        return Err(Error::Input(
            "the published disclosure tables apply only to mainnet block 975019 at its pinned hash"
                .into(),
        ));
    }
    let mut legacy = args
        .legacy_tables
        .as_deref()
        .map(legacy::Legacy::open)
        .transpose()?;
    let temp = tempfile::Builder::new()
        .prefix("bitcoin-rs-exposure-")
        .tempdir_in(args.scratch_dir.clone().unwrap_or_else(std::env::temp_dir))?;
    let db = Arc::new(RocksDbStore::open_with_cache(temp.path(), 64 << 20)?);
    let coins = CoinStore::open(db.clone(), 32 << 20);
    let mut writer = MatchWriter::new(&*db);
    let complete = args.blocks.is_some();
    let (replay_hash, dormant_p2pk) = replay_archive(args, anchor, &coins, &mut writer)?;
    let expected = args.utxo_hash.or(replay_hash);
    let mut first_pass = None;
    if !complete && let Some(path) = &args.snapshot {
        first_pass = Some(snapshot::visit(
            path,
            args.snapshot_format,
            anchor,
            expected,
            |_, record| {
                let mut disclosures = Disclosures::default();
                for output in record.outputs() {
                    disclosures.output(output.script_pubkey);
                }
                writer.add(&disclosures)
            },
        )?);
        writer.flush()?;
    }
    let mut census = Census::new(rule_profile);
    let mut count = |record: &UtxoRecord| -> Result<(), Error> {
        for output in record.outputs() {
            census.observe(output.script_pubkey, output.value, complete, &*db)?;
            if let Some(old) = &mut legacy {
                old.observe(output.script_pubkey, output.value)?;
            }
        }
        Ok(())
    };
    let (hash_serialized_3, snapshot) = if let Some(path) = &args.snapshot {
        let info = snapshot::visit(path, args.snapshot_format, anchor, expected, |_, record| {
            count(record)
        })?;
        if first_pass.is_some_and(|first| first != info) {
            return Err(Error::Input("snapshot changed between passes".into()));
        }
        (info.hash_serialized_3.clone(), Some(info))
    } else {
        census::visit_replayed(&coins, &mut count)?;
        let hash = replay_hash
            .ok_or_else(|| Error::Input("supply a block archive or UTXO snapshot".into()))?;
        (hash.to_string_be(), None)
    };
    let census = census.finish()?;
    if snapshot.as_ref().is_some_and(|s| s.total != census.total) {
        return Err(Error::Input(
            "output count or satoshi sum differs from supplied snapshot".into(),
        ));
    }
    let history = if complete {
        "active-chain block export from genesis"
    } else {
        "surviving output scripts only"
    };
    let utxo_basis = match (complete, snapshot.is_some()) {
        (true, true) => "replay cross-checked against supplied snapshot",
        (true, false) => "UTXO snapshot reconstructed from genesis",
        _ => "supplied snapshot",
    };
    Ok(Report {
        schema_version: SCHEMA_VERSION,
        network: anchor.network.identity_name(),
        height: anchor.height,
        block_hash: anchor.hash.to_string(),
        hash_serialized_3,
        draft_revision: DRAFT_REV,
        reference_vectors_revision: VECTOR_REV,
        history,
        history_complete: complete,
        utxo_basis,
        snapshot,
        census,
        dormant_p2pk,
        published_utxo_total: anchor.published().then_some(Totals {
            outputs: 163_658_747,
            sats: 2_010_920_736_373_994,
        }),
        legacy: legacy.map(legacy::Legacy::report),
    })
}

fn main() -> ExitCode {
    let result = run(&Args::parse()).and_then(|report| {
        let bytes = sonic_rs::to_vec_pretty(&report)?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(&bytes)?;
        stdout.write_all(b"\n")?;
        Ok(())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("exposure-census: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use bitcoin_rs_consensus::verify_block::BIP360_P2MR_PROFILE_NAME;
    use bitcoin_rs_storage::{KvStore, MemoryKvStore};

    use super::*;

    fn replay_error(blocks: &Path, mempool: &Path) -> Error {
        let args = Args {
            network: Network::Regtest,
            rule_profile: "bitcoin".to_owned(),
            height: 0,
            block_hash: BlockHash::default(),
            blocks: Some(blocks.to_owned()),
            dormant_blocks: Some(NonZeroU32::MIN),
            mempool: Some(mempool.to_owned()),
            snapshot: None,
            snapshot_format: Format::NativeV4,
            utxo_hash: None,
            scratch_dir: None,
            legacy_tables: None,
        };
        let store: Arc<dyn KvStore> = Arc::new(MemoryKvStore::new());
        let coins = CoinStore::open(Arc::clone(&store), 1024);
        let mut writer = MatchWriter::new(&*store);
        match replay_archive(
            &args,
            Anchor {
                network: Network::Regtest,
                height: 0,
                hash: BlockHash::default(),
            },
            &coins,
            &mut writer,
        ) {
            Err(error) => error,
            Ok(_) => panic!("malformed archive must fail"),
        }
    }

    #[test]
    fn unsupported_rule_profile_fails_before_touching_scratch_dir() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let missing_scratch = dir.path().join("never-created");
        let args = Args {
            network: Network::Regtest,
            rule_profile: BIP360_P2MR_PROFILE_NAME.to_owned(),
            height: 0,
            block_hash: BlockHash::default(),
            blocks: Some(dir.path().join("missing-blocks.hex")),
            dormant_blocks: None,
            mempool: None,
            snapshot: None,
            snapshot_format: Format::NativeV4,
            utxo_hash: None,
            scratch_dir: Some(missing_scratch.clone()),
            legacy_tables: None,
        };
        match run(&args) {
            Err(Error::Input(message)) => {
                assert!(message.contains(BIP360_P2MR_PROFILE_NAME), "{message}");
            }
            Err(other) => panic!("expected input refusal, got {other:?}"),
            Ok(_) => panic!("experimental rule profile must fail"),
        }
        assert!(!missing_scratch.exists());
        Ok(())
    }

    #[test]
    fn missing_mempool_fails_before_block_replay() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let blocks = dir.path().join("blocks.hex");
        fs::write(&blocks, b"not-a-block\n")?;
        let mempool = dir.path().join("missing-mempool.hex");
        let error = replay_error(&blocks, &mempool);
        assert!(
            matches!(error, Error::Open { ref path, .. } if *path == mempool),
            "{error:?}"
        );
        Ok(())
    }

    #[test]
    fn malformed_mempool_fails_before_malformed_block() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let blocks = dir.path().join("blocks.hex");
        let mempool = dir.path().join("mempool.hex");
        fs::write(&blocks, b"not-a-block\n")?;
        fs::write(&mempool, b"not-an-id not-hex\n")?;

        let error = replay_error(&blocks, &mempool);
        assert!(matches!(error, Error::Hash(_)), "{error:?}");

        fs::write(&mempool, b"")?;
        let error = replay_error(&blocks, &mempool);
        assert!(
            matches!(&error, Error::Block { height: 0, source } if matches!(**source, Error::Hex(_))),
            "{error:?}"
        );
        Ok(())
    }
}
