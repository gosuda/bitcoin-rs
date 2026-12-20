use crate::chain::TipSnapshot;
pub use crate::checkpoint::validate_conversion_checkpoint_artifacts;
use bitcoin_rs_storage::ScriptAttestation;
use bitcoin_rs_storage::checkpoint::CheckpointLoadError;
use bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER;
use bitcoin_rs_storage::utxo::UtxoSet;
use std::path::{Path, PathBuf};

pub const STALE_RESTORE_ERROR_THRESHOLD: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeSource {
    Cold,
    Checkpoint,
}

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Checkpoint(#[from] CheckpointLoadError),
    #[error(transparent)]
    Chain(#[from] crate::chain::ChainError),
    #[error(transparent)]
    Utxo(#[from] bitcoin_rs_storage::utxo::UtxoError),
    #[error(transparent)]
    Storage(#[from] bitcoin_rs_storage::StorageError),
    #[error("read the script attestation of the durable head")]
    AttestationRead {
        #[source]
        source: bitcoin_rs_storage::StorageError,
    },
    #[error("mark the datadir for full revalidation")]
    MarkFullRevalidation {
        #[source]
        source: bitcoin_rs_storage::recovery_evidence::EvidenceError,
    },
    #[error("open data_dir {path}")]
    OpenDataDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("validate CURRENT_SCHEMA for datadir {path}")]
    ValidateSchema {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "runtime checkpoint is missing its engine image; recover a complete checkpoint or resync into a new datadir"
    )]
    CheckpointEngineImageMissing,
    #[error(
        "full validation requires an unpruned datadir; restart with --validation-mode assume-valid or resync"
    )]
    PrunedDatadirNeedsFullValidation,
}

pub fn requires_full_revalidation(data_dir: &Path) -> bool {
    data_dir.join(FULL_REVALIDATION_MARKER).is_file()
}

pub fn require_full_script_attestation(
    data_dir: &Path,
    mode: crate::ValidationMode,
    head: Option<&bitcoin_rs_storage::DurableHead>,
    store: &dyn bitcoin_rs_storage::DurableHeadStore,
    pruned: bool,
) -> Result<(), RecoveryError> {
    let Some(head) = head else {
        return Ok(());
    };
    if mode != crate::ValidationMode::Full {
        if let Ok(attested) = store.load_attestation(head)
            && attested < ScriptAttestation::Full
        {
            tracing::warn!(
                attested = ?attested,
                height = head.height,
                "the stored assume-valid chain is not fully script-validated; blocks the fast path skipped stay unverified"
            );
        }
        return Ok(());
    }
    let attested = store
        .load_attestation(head)
        .map_err(|source| RecoveryError::AttestationRead { source })?;
    if attested >= ScriptAttestation::Full {
        return Ok(());
    }
    if pruned {
        return Err(RecoveryError::PrunedDatadirNeedsFullValidation);
    }
    tracing::warn!(
        attested = ?attested,
        "the stored chain was not fully script-validated; rebuilding it with full validation"
    );
    bitcoin_rs_storage::recovery_evidence::mark_full_revalidation_at(data_dir)
        .map_err(|source| RecoveryError::MarkFullRevalidation { source })?;
    Ok(())
}

pub struct InitialChainstate {
    pub utxo: UtxoSet,
    pub coin_stats: bitcoin_rs_storage::utxo::stats::CoinStats,
    pub tree: crate::chain::BlockTree,
    pub applied_tip: Option<TipSnapshot>,
    pub resume_source: ResumeSource,
}

/// Restore source plus the checkpoint generation's engine snapshot.
///
/// `engine` carries the coin, undo and body-index rows the checkpointed engine
/// held at its head; `None` means cold (no engine image) and the restore wipes
/// the derived coin namespace so replay from genesis refills it.
pub struct RestoredState {
    pub initial: InitialChainstate,
    pub engine: Option<std::sync::Arc<dyn bitcoin_rs_storage::KvStore>>,
    pub(crate) _scratch: Option<crate::checkpoint::EngineScratch>,
}

/// Installs a restored state into `chain` before any replayed block runs.
///
/// Warm: copies absent `UndoData`, `BlockBodies` and `Coins` rows from the
/// checkpoint engine snapshot into the chain engine; existing rows, the live
/// durable head and its attestation stay authoritative. Cold: wipes the derived
/// coin namespace and leaves head, undo and body-index rows in place. The
/// resident UtxoSet is replaced but never seeds the engine.
pub fn install_restored_state(
    chain: &mut crate::Chainstate,
    restored: RestoredState,
    mode: crate::ValidationMode,
) -> Result<(), RecoveryError> {
    install_engine_checkpoint(chain, restored.engine.as_ref())?;
    chain.validation_mode = mode;
    chain.coin_stats = std::sync::Arc::new(
        bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(restored.initial.coin_stats),
    );
    chain.coins.track_coin_stats((*chain.coin_stats).clone());
    let mut utxo = restored.initial.utxo;
    utxo.track_coin_stats((*chain.coin_stats).clone());
    chain.utxo = std::sync::Arc::new(utxo);
    *chain.block_tree.write() = restored.initial.tree;
    let tip_arc = restored.initial.applied_tip.map(std::sync::Arc::new);
    chain.applied_tip.store(tip_arc.clone());
    chain.chain_tip.store(tip_arc);
    chain.chain_events = std::sync::Arc::new(crate::events::ChainEventPublisher::detached(1));
    Ok(())
}

/// Installs a checkpoint's engine image into the chain engine before boot replay.
///
/// `Some(image)` copies the commit-batch families (`UndoData`, `BlockBodies`)
/// and the coin namespace (through `CoinStore`, so the resident cache stays
/// coherent) out of the image; `None` wipes the derived coin namespace so a
/// genesis replay refills it. The live durable head row is never touched.
pub fn install_engine_checkpoint(
    chain: &crate::Chainstate,
    engine: Option<&std::sync::Arc<dyn bitcoin_rs_storage::KvStore>>,
) -> Result<(), bitcoin_rs_storage::StorageError> {
    use bitcoin_rs_storage::ColumnFamily::{BlockBodies, Coins, UndoData};

    const KEY_SPACE_END: &[u8] = bitcoin_rs_storage::coins::COIN_KEYSPACE_END;
    /// Column families `CommitAuthority::commit_prefix` writes; nothing else
    /// in the engine belongs to the restored chain state.
    const COMMIT_BATCH_FAMILIES: [bitcoin_rs_storage::ColumnFamily; 2] = [UndoData, BlockBodies];
    let target = chain.commit_authority.store();
    let Some(snapshot) = engine else {
        target.delete_range(Coins, &[], KEY_SPACE_END)?;
        return chain.coins.ingest_sorted(std::iter::empty());
    };
    const HEIGHT_BYTES_START: usize = 1;
    let prune_line = bitcoin_rs_storage::pruning::load_pruneheight(&**target)?
        .or(
            bitcoin_rs_storage::pruning::load_executed_frontier(&**target)?
                .map(|frontier| frontier.height()),
        )
        .unwrap_or(0);
    let below_prune_line = |key: &[u8]| -> bool {
        let prefix = key.first().copied();
        prefix.is_some_and(|prefix| prefix == b'b' || prefix == b'u')
            && height_bytes(key, HEIGHT_BYTES_START).is_some_and(|height| height < prune_line)
    };
    let snap = snapshot.snapshot()?;
    for cf in COMMIT_BATCH_FAMILIES {
        let mut batch = target.new_batch();
        {
            let held = target.snapshot()?;
            for row in absent_rows(snap.iter_prefix(cf, &[])?, held.iter_prefix(cf, &[])?) {
                let (key, value) = row?;
                if !below_prune_line(&key) {
                    batch.put(cf, &key, &value);
                }
            }
        }
        target.write_durable(batch)?;
    }
    let held = target.snapshot()?;
    let mut source_error = None;
    let image_coins = snap.iter_prefix(Coins, &[])?.map(|row| {
        let (key, value) = row?;
        bitcoin_rs_storage::CoinKey::from_slice(&key)?;
        Ok((key, value))
    });
    let absent_coins =
        absent_rows(Box::new(image_coins), held.iter_prefix(Coins, &[])?).map_while(|row| {
            let coin = row.and_then(|(key, value)| {
                Ok((
                    bitcoin_rs_storage::CoinKey::from_slice(&key)?,
                    bytes::Bytes::from(value),
                ))
            });
            coin.map_err(|error| source_error = Some(error)).ok()
        });
    chain.coins.ingest_sorted(absent_coins)?;
    source_error.map_or(Ok(()), Err)
}

fn absent_rows<'a>(
    image: bitcoin_rs_storage::KvIter<'a>,
    mut target: bitcoin_rs_storage::KvIter<'a>,
) -> impl Iterator<Item = Result<bitcoin_rs_storage::KvPair, bitcoin_rs_storage::StorageError>> + 'a
{
    const UNORDERED: bitcoin_rs_storage::StorageError =
        bitcoin_rs_storage::StorageError::InvalidOperation(
            "engine image install keys are not strictly ascending",
        );
    let mut held: Option<Vec<u8>> = None;
    let mut exhausted = false;
    let mut last_image: Option<Vec<u8>> = None;
    image.filter_map(move |row| {
        let (key, value) = match row {
            Ok(row) => row,
            Err(error) => return Some(Err(error)),
        };
        match &mut last_image {
            Some(last) if *last >= key => return Some(Err(UNORDERED)),
            Some(last) => last.clone_from(&key),
            None => last_image = Some(key.clone()),
        }
        while !exhausted && held.as_ref().is_none_or(|held| *held < key) {
            match target.next().transpose() {
                Ok(next) => {
                    let next = next.map(|(next, _)| next);
                    if held
                        .as_ref()
                        .zip(next.as_ref())
                        .is_some_and(|(held, next)| held >= next)
                    {
                        return Some(Err(UNORDERED));
                    }
                    exhausted = next.is_none();
                    held = next;
                }
                Err(error) => return Some(Err(error)),
            }
        }
        (held.as_ref() != Some(&key)).then_some(Ok((key, value)))
    })
}

fn height_bytes(key: &[u8], start: usize) -> Option<u32> {
    let end = start + 4;
    if key.len() < end {
        return None;
    }
    let mut bytes = [0_u8; 4];
    bytes.copy_from_slice(&key[start..end]);
    Some(u32::from_be_bytes(bytes))
}

/// Resolves the rolling coin stats of a restored chainstate.
///
/// The restore seeds the listener with the stats published at the restore
/// base. Boot reconciliation replays blocks between that base and the durable
/// head and keeps the head, so a replay batch writes no coin statistics row and
/// adds no change to the listener: a cold restore rebuilds every coin row, and
/// a warm restore mixes the coin rows of the head with checkpoint rows that the
/// replay deletes. When the restored base differs
/// from the durable head, the listener is reseeded from the coin statistics row
/// of the head, or from a full scan of the committed coin set at the head when
/// recovery does not accept the row (RCV-22), before boot recovery publishes a
/// checkpoint or the next commit advances it.
pub fn settle_restored_coin_stats(
    chainstate: &crate::Chainstate,
    restored_tip: Option<&TipSnapshot>,
) -> Result<(), RecoveryError> {
    let head = chainstate.durable_head.load()?;
    let Some(head) = head else {
        return Ok(());
    };
    if restored_tip.is_some_and(|tip| tip.hash == head.tip) {
        return Ok(());
    }
    let applied = chainstate.applied_tip.load_full();
    let Some(applied) = applied.as_ref().filter(|tip| tip.hash == head.tip) else {
        return Ok(());
    };
    let stats = match chainstate.coins.committed_stats(&head)? {
        Some(stats) => stats,
        None => engine_coin_stats(chainstate.coins.store().as_ref(), applied)?,
    };
    chainstate.coin_stats.reset(stats);
    Ok(())
}

fn engine_coin_stats(
    engine: &dyn bitcoin_rs_storage::KvStore,
    tip: &crate::chain::TipSnapshot,
) -> Result<bitcoin_rs_storage::utxo::stats::CoinStats, RecoveryError> {
    use bitcoin_rs_storage::utxo::SnapshotCoinObserver;
    let mut accumulator =
        bitcoin_rs_storage::utxo::stats::CoinStatsAccumulator::with_parallel_muhash(tip.height);
    for item in engine.iter_prefix(bitcoin_rs_storage::ColumnFamily::Coins, &[])? {
        let (key, value) = item?;
        let key = bitcoin_rs_storage::CoinKey::from_slice(&key)?;
        let record = bitcoin_rs_storage::utxo::record::UtxoRecord::from_encoded(
            &key,
            value.into_boxed_slice(),
        )?;
        let txid = record.txid();
        for out in record.outputs() {
            accumulator.observe_coin(bitcoin_rs_storage::utxo::SnapshotCoin {
                txid,
                vout: out.vout,
                value: out.value,
                script_pubkey: out.script_pubkey,
                height: out.height,
                coinbase: out.coinbase,
            });
        }
    }
    let mut stats = accumulator.into_stats();
    stats.tx_count = tip.chain_tx_count.to_wire();
    Ok(stats)
}

fn restored_state(restored: crate::checkpoint::RestoredChainstate) -> RestoredState {
    let crate::checkpoint::RestoredChainstate {
        utxo,
        coin_stats,
        tree,
        applied_tip,
        engine,
        engine_scratch,
    } = restored;
    RestoredState {
        initial: InitialChainstate {
            utxo,
            coin_stats,
            tree,
            applied_tip: Some(applied_tip),
            resume_source: ResumeSource::Checkpoint,
        },
        engine,
        _scratch: engine_scratch,
    }
}

fn cold_initial_chainstate(
    _network: bitcoin_rs_consensus::primitives::Network,
) -> InitialChainstate {
    InitialChainstate {
        utxo: UtxoSet::new(),
        coin_stats: bitcoin_rs_storage::utxo::stats::CoinStats::default(),
        tree: crate::chain::BlockTree::new(),
        applied_tip: None,
        resume_source: ResumeSource::Cold,
    }
}

fn no_checkpoint_cold_start(
    _data_dir: &Path,
    network: bitcoin_rs_consensus::primitives::Network,
) -> Result<InitialChainstate, RecoveryError> {
    tracing::info!(
        restore_source = "cold",
        reason = "no_complete_checkpoint",
        "chainstate restore selected"
    );
    Ok(cold_initial_chainstate(network))
}

fn open_checkpoint_data_dir(data_dir: &Path) -> Result<cap_std::fs::Dir, RecoveryError> {
    let checkpoint_data_dir =
        bitcoin_rs_storage::checkpoint::fs::open_data_dir(data_dir).map_err(|source| {
            RecoveryError::OpenDataDir {
                path: data_dir.to_path_buf(),
                source,
            }
        })?;
    bitcoin_rs_storage::checkpoint::fs::ensure_current_schema(&checkpoint_data_dir).map_err(
        |source| RecoveryError::ValidateSchema {
            path: data_dir.to_path_buf(),
            source,
        },
    )?;
    Ok(checkpoint_data_dir)
}

fn header_checkpoint_config(
    network: bitcoin_rs_consensus::primitives::Network,
) -> crate::checkpoint::headers::HeaderCheckpointConfig {
    crate::checkpoint::headers::HeaderCheckpointConfig {
        network,
        genesis: network.genesis_block_hash(),
    }
}

fn full_revalidation_cold_start(
    network: bitcoin_rs_consensus::primitives::Network,
) -> InitialChainstate {
    tracing::warn!(
        restore_source = "cold",
        reason = "fork_below_checkpoint_base",
        "chainstate restore requires full validation"
    );
    cold_initial_chainstate(network)
}

pub fn prepare_initial_chainstate(
    data_dir: &Path,
    network: bitcoin_rs_consensus::primitives::Network,
) -> Result<InitialChainstate, RecoveryError> {
    Ok(prepare_initial_state_with_engine(data_dir, network)?.initial)
}

pub fn prepare_initial_state_with_engine(
    data_dir: &Path,
    network: bitcoin_rs_consensus::primitives::Network,
) -> Result<RestoredState, RecoveryError> {
    let checkpoint_data_dir = open_checkpoint_data_dir(data_dir)?;
    let checkpoint_config = header_checkpoint_config(network);
    if requires_full_revalidation(data_dir) {
        return Ok(RestoredState {
            initial: full_revalidation_cold_start(network),
            engine: None,
            _scratch: None,
        });
    }
    let checkpoint_load = crate::checkpoint::load_checkpoint_from_dir_with_path(
        &checkpoint_data_dir,
        Some(data_dir),
        checkpoint_config,
        bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT,
    )?;
    let crate::checkpoint::CheckpointLoad::Complete(restored) = checkpoint_load else {
        return Ok(RestoredState {
            initial: no_checkpoint_cold_start(data_dir, network)?,
            engine: None,
            _scratch: None,
        });
    };
    if restored.engine.is_none() {
        return Err(RecoveryError::CheckpointEngineImageMissing);
    }
    Ok(restored_state(*restored))
}

pub struct ConvertedCheckpoint<'a> {
    pub headers: &'a [bitcoin_rs_consensus::header_rules::BlockHeader],
    pub tip_height: u32,
    pub tip_hash: bitcoin_rs_consensus::primitives::Hash256,
    pub chain_tx_count: u64,
    pub stats: bitcoin_rs_storage::utxo::stats::CoinStats,
}

#[derive(Debug, thiserror::Error)]
pub enum ConvertedCheckpointError {
    #[error("source checkpoint does not load")]
    Source(#[source] CheckpointLoadError),
    #[error("source datadir has no complete checkpoint to extend")]
    SourceNotComplete,
    #[error("suffix headers do not extend the source checkpoint tree")]
    Headers(#[source] crate::chain::ChainError),
    #[error("durable head {hash} at height {height} is missing from the header tree")]
    TipNotInTree { hash: String, height: u32 },
    #[error("header tree node height {tree} does not match the durable head height {head}")]
    HeightMismatch { tree: u32, head: u32 },
    #[error("checkpoint publication failed")]
    Publish(#[source] crate::CheckpointError),
    #[error("checkpoint publication skipped: no applied tip")]
    Skipped,
    #[error(
        "converted engine coins do not match the pinned commitment: expected {expected}, found {found}"
    )]
    EngineCommitmentMismatch { expected: String, found: String },
    #[error("converted engine coins are unreadable")]
    Coins(#[source] bitcoin_rs_storage::utxo::UtxoError),
    #[error("converted engine store is unreadable")]
    Engine(#[source] bitcoin_rs_storage::StorageError),
}

pub fn publish_converted_checkpoint(
    source_data_dir: &cap_std::fs::Dir,
    target_data_dir: &cap_std::fs::Dir,
    target_host_dir: &Path,
    network: bitcoin_rs_consensus::primitives::Network,
    checkpoint: ConvertedCheckpoint<'_>,
    engine: &dyn bitcoin_rs_storage::KvStore,
) -> Result<(), ConvertedCheckpointError> {
    let config = header_checkpoint_config(network);
    let source = match crate::checkpoint::load_conversion_source_from_dir(
        source_data_dir,
        config,
        bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT,
    )
    .map_err(ConvertedCheckpointError::Source)?
    {
        crate::checkpoint::CheckpointLoad::Complete(restored) => restored,
        crate::checkpoint::CheckpointLoad::Cold => {
            return Err(ConvertedCheckpointError::SourceNotComplete);
        }
    };
    let mut tree = source.tree;
    crate::chain::accept_headers(
        &mut tree,
        checkpoint.headers,
        network,
        0,
        crate::chain::HeaderValidationMode::HistoricalReplay,
    )
    .map_err(ConvertedCheckpointError::Headers)?;
    let tip_id =
        tree.lookup(checkpoint.tip_hash)
            .ok_or_else(|| ConvertedCheckpointError::TipNotInTree {
                hash: checkpoint.tip_hash.to_string_be(),
                height: checkpoint.tip_height,
            })?;
    let node = tree
        .node(tip_id)
        .map_err(ConvertedCheckpointError::Headers)?;
    if node.height != checkpoint.tip_height {
        return Err(ConvertedCheckpointError::HeightMismatch {
            tree: node.height,
            head: checkpoint.tip_height,
        });
    }
    let chainwork = node.chainwork;
    let hash = node.hash;
    let chain_tx_count = crate::chain::ChainTxCount::from_wire(checkpoint.chain_tx_count);
    tree.restore_chain_tx_count(tip_id, chain_tx_count)
        .map_err(ConvertedCheckpointError::Headers)?;
    let applied = TipSnapshot {
        tip_id,
        height: checkpoint.tip_height,
        chainwork,
        hash,
        chain_tx_count,
    };
    let listener = bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(checkpoint.stats);
    let block_tree = parking_lot::RwLock::new(tree);
    let written = crate::checkpoint::write_checkpoint_with_store(
        target_data_dir,
        config,
        &block_tree,
        &listener,
        Some(&applied),
        crate::checkpoint::CheckpointStoreTarget {
            store: engine,
            host_data_dir: target_host_dir,
        },
    )
    .map_err(ConvertedCheckpointError::Publish)?;
    match written {
        crate::checkpoint::CheckpointWrite::Published { .. } => Ok(()),
        crate::checkpoint::CheckpointWrite::SkippedNoAppliedTip => {
            Err(ConvertedCheckpointError::Skipped)
        }
    }
}

/// Checks whether the target datadir holds a checkpoint the snapshot base
/// resumes from. It mirrors the restart predicate: the base sits on the
/// checkpoint ancestry, and a checkpoint at the base carries the pinned
/// coins and transaction count.
pub fn snapshot_base_checkpoint_compatible(
    target_data_dir: &cap_std::fs::Dir,
    target_host_dir: Option<&Path>,
    network: bitcoin_rs_consensus::primitives::Network,
    pinned: &bitcoin_rs_consensus::primitives::AssumeUtxoData,
) -> Result<bool, ConvertedCheckpointError> {
    let config = header_checkpoint_config(network);
    let loaded = crate::checkpoint::load_checkpoint_from_dir_with_path(
        target_data_dir,
        target_host_dir,
        config,
        bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT,
    )
    .map_err(ConvertedCheckpointError::Source)?;
    let crate::checkpoint::CheckpointLoad::Complete(restored) = loaded else {
        return Ok(false);
    };
    let compatible = restored
        .tree
        .node_at_height_from(restored.applied_tip.tip_id, pinned.height)
        .and_then(|id| restored.tree.node(id).ok())
        .is_some_and(|node| node.hash == pinned.block_hash);
    if !compatible {
        return Ok(false);
    }
    if restored.applied_tip.height == pinned.height
        && !checkpoint_image_matches_pin(restored.engine.as_ref(), pinned)?
    {
        return Ok(false);
    }
    if restored.applied_tip.height == pinned.height
        && restored.applied_tip.chain_tx_count.to_wire() != pinned.chain_tx_count
    {
        return Ok(false);
    }
    Ok(true)
}

fn checkpoint_image_matches_pin(
    engine: Option<&std::sync::Arc<dyn bitcoin_rs_storage::KvStore>>,
    pinned: &bitcoin_rs_consensus::primitives::AssumeUtxoData,
) -> Result<bool, ConvertedCheckpointError> {
    let Some(image) = engine else {
        return Ok(false);
    };
    let snapshot = image.snapshot().map_err(ConvertedCheckpointError::Engine)?;
    let coins_match = bitcoin_rs_storage::utxo::snapshot::hash_serialized_3_snapshot(
        snapshot.as_ref(),
        Some(pinned.height),
    )
    .map_err(ConvertedCheckpointError::Coins)?
        == pinned.hash_serialized;
    Ok(coins_match)
}

/// Publishes a checkpoint at the snapshot base from converted engine coins
/// after the caller verified the retired archive. The header linkage and
/// proof of work check runs here, the engine coin hash must equal the
/// pinned commitment, and CURRENT is written last.
pub fn publish_snapshot_base_checkpoint(
    target_data_dir: &cap_std::fs::Dir,
    target_host_dir: &Path,
    network: bitcoin_rs_consensus::primitives::Network,
    headers: &[bitcoin_rs_consensus::header_rules::BlockHeader],
    pinned: &bitcoin_rs_consensus::primitives::AssumeUtxoData,
    engine: &dyn bitcoin_rs_storage::KvStore,
) -> Result<(), ConvertedCheckpointError> {
    let config = header_checkpoint_config(network);
    let mut tree = crate::chain::BlockTree::new();
    crate::chain::accept_headers(
        &mut tree,
        headers,
        network,
        0,
        crate::chain::HeaderValidationMode::HistoricalReplay,
    )
    .map_err(ConvertedCheckpointError::Headers)?;
    let tip_id =
        tree.lookup(pinned.block_hash)
            .ok_or_else(|| ConvertedCheckpointError::TipNotInTree {
                hash: pinned.block_hash.to_string_be(),
                height: pinned.height,
            })?;
    let node = tree
        .node(tip_id)
        .map_err(ConvertedCheckpointError::Headers)?;
    if node.height != pinned.height {
        return Err(ConvertedCheckpointError::HeightMismatch {
            tree: node.height,
            head: pinned.height,
        });
    }
    let chainwork = node.chainwork;
    let hash = node.hash;
    let chain_tx_count = crate::chain::ChainTxCount::from_wire(pinned.chain_tx_count);
    tree.restore_chain_tx_count(tip_id, chain_tx_count)
        .map_err(ConvertedCheckpointError::Headers)?;
    let rows = engine
        .iter_prefix(bitcoin_rs_storage::ColumnFamily::Coins, &[])
        .map_err(ConvertedCheckpointError::Engine)?;
    let commitment = bitcoin_rs_storage::coins::CoinCommitment::from_rows(
        rows,
        pinned.height,
        Some(pinned.height),
    )
    .map_err(ConvertedCheckpointError::Coins)?;
    if commitment.hash_serialized != pinned.hash_serialized {
        return Err(ConvertedCheckpointError::EngineCommitmentMismatch {
            expected: pinned.hash_serialized.to_string_be(),
            found: commitment.hash_serialized.to_string_be(),
        });
    }
    let mut stats = commitment.stats;
    stats.tx_count = pinned.chain_tx_count;
    let applied = TipSnapshot {
        tip_id,
        height: pinned.height,
        chainwork,
        hash,
        chain_tx_count,
    };
    let listener = bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(stats);
    let block_tree = parking_lot::RwLock::new(tree);
    let written = crate::checkpoint::write_checkpoint_with_store(
        target_data_dir,
        config,
        &block_tree,
        &listener,
        Some(&applied),
        crate::checkpoint::CheckpointStoreTarget {
            store: engine,
            host_data_dir: target_host_dir,
        },
    )
    .map_err(ConvertedCheckpointError::Publish)?;
    match written {
        crate::checkpoint::CheckpointWrite::Published { .. } => Ok(()),
        crate::checkpoint::CheckpointWrite::SkippedNoAppliedTip => {
            Err(ConvertedCheckpointError::Skipped)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin_rs_consensus::primitives::Network;
    use bitcoin_rs_storage::ColumnFamily::{self, BlockBodies, Coins, UndoData, UtxoMeta};
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::{
        BufferedWriteBatch, KvIter, KvSnapshot, KvStore, MemoryKvStore, PersistFault, PrefixScan,
        PrefixScanLimit, RocksDbStore, StorageError, WriteCondition,
    };

    use crate::test_fixtures::{TestError, TestResult, handles_with_store};

    #[derive(Default)]
    struct PointReadCount {
        inner: MemoryKvStore,
        reads: Arc<AtomicUsize>,
    }

    struct CountedSnapshot<'a> {
        inner: Box<dyn KvSnapshot + 'a>,
        reads: Arc<AtomicUsize>,
    }

    impl KvSnapshot for CountedSnapshot<'_> {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get(cf, key)
        }

        fn get_many_sorted(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<Vec<u8>>>, StorageError> {
            self.reads.fetch_add(keys.len(), Ordering::SeqCst);
            self.inner.get_many_sorted(cf, keys)
        }

        fn iter_prefix<'b>(
            &'b self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<KvIter<'b>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }
    }

    impl KvStore for PointReadCount {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get(cf, key)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<KvIter<'a>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write(batch)
        }

        fn write_durable(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write_durable(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[WriteCondition<'_>],
            batch: BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            self.inner.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.inner.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
            Ok(Box::new(CountedSnapshot {
                inner: self.inner.snapshot()?,
                reads: Arc::clone(&self.reads),
            }))
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<bytes::Bytes>>, StorageError> {
            self.reads.fetch_add(keys.len(), Ordering::SeqCst);
            self.inner.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &Path,
        ) -> Result<u64, StorageError> {
            self.inner.ingest_sorted(cf, rows, scratch)
        }

        fn delete_range(
            &self,
            cf: ColumnFamily,
            start: &[u8],
            end: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.delete_range(cf, start, end)
        }

        fn checkpoint(&self, dir: &Path) -> Result<(), StorageError> {
            self.inner.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.inner.engine_cache_bytes()
        }

        fn arm_persist_fault(&self, fault: PersistFault) {
            self.inner.arm_persist_fault(fault);
        }
    }

    type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

    fn height_key(prefix: u8, height: u32) -> Vec<u8> {
        let mut key = vec![prefix];
        key.extend_from_slice(&height.to_be_bytes());
        key.extend_from_slice(&[0xab; 32]);
        key
    }

    fn coin_key(index: u32) -> Vec<u8> {
        let mut key = vec![0x11; 28];
        key.extend_from_slice(&index.to_be_bytes());
        key
    }

    fn put_rows(store: &dyn KvStore, cf: ColumnFamily, rows: &Rows) -> TestResult {
        let mut batch = store.new_batch();
        for (key, value) in rows {
            batch.put(cf, key, value);
        }
        store.write_durable(batch)?;
        Ok(())
    }

    fn rows_of(store: &dyn KvStore, cf: ColumnFamily) -> TestResult<Rows> {
        Ok(store.iter_prefix(cf, &[])?.collect::<Result<Rows, _>>()?)
    }

    fn install<S: KvStore>(target: &Arc<S>, image: MemoryKvStore) -> TestResult {
        let chain = handles_with_store(
            Network::Regtest,
            Arc::new(UtxoSet::new()),
            Arc::clone(target),
        );
        let image: Arc<dyn KvStore> = Arc::new(image);
        super::install_engine_checkpoint(&chain, Some(&image))?;
        Ok(())
    }

    fn held_image_reads(rows: u32) -> TestResult<usize> {
        let target = Arc::new(PointReadCount::default());
        let image = MemoryKvStore::new();
        let live: &dyn KvStore = &*target;
        for store in [live, &image] {
            put_rows(
                store,
                UndoData,
                &(0..rows).map(|h| (height_key(b'u', h), vec![1])).collect(),
            )?;
            put_rows(
                store,
                BlockBodies,
                &(0..rows).map(|h| (height_key(b'b', h), vec![2])).collect(),
            )?;
            put_rows(
                store,
                Coins,
                &(0..rows).map(|i| (coin_key(i), vec![3])).collect(),
            )?;
        }
        target.reads.store(0, Ordering::SeqCst);
        install(&target, image)?;
        Ok(target.reads.load(Ordering::SeqCst))
    }

    #[test]
    fn installing_an_image_the_engine_already_holds_reads_no_row_by_point_lookup() -> TestResult {
        let one = held_image_reads(1)?;
        let many = held_image_reads(512)?;
        assert_eq!(
            many, one,
            "point reads must not grow with the image rows the engine already holds"
        );
        Ok(())
    }

    // RCV-22
    #[test]
    fn restored_stats_bind_identical_coin_values_to_each_engine_key() -> TestResult {
        use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, Script, TxOut, Txid};
        use bitcoin_rs_storage::utxo::record::{OwnedUtxoOut, UtxoRecord};
        use bitcoin_rs_storage::utxo::stats::CoinStats;

        let store = Arc::new(MemoryKvStore::new());
        let chain = handles_with_store(
            Network::Regtest,
            Arc::new(UtxoSet::new()),
            Arc::clone(&store),
        );
        crate::test_fixtures::seed_genesis(&chain)?;
        crate::test_fixtures::commit_genesis_head(&chain)?;
        let record = UtxoRecord::from_owned_outputs(
            Hash256::from_le_bytes(&[0; 32]),
            &[OwnedUtxoOut::new(3, 42, vec![0x51], false, 0)],
        )?;
        let txout = TxOut {
            value: Amount::from_sat(42),
            script_pubkey: Script::from_bytes(vec![0x51]),
        };
        let mut expected = CoinStats::new();
        let mut batch = store.new_batch();
        for index in [1, 2] {
            let key = coin_key(index);
            batch.put(Coins, &key, record.bytes());
            let txid = Txid(Hash256::from_le_bytes(key.as_slice().try_into()?));
            expected.insert_utxo(&OutPoint::new(txid, 3), &txout, 0, false);
        }
        store.write_durable(batch)?;
        super::settle_restored_coin_stats(&chain, None)?;
        let restored = chain.coin_stats.snapshot();
        assert_eq!(restored.utxo_count, 2);
        assert_eq!(
            restored.muhash.finalize_hash(),
            expected.muhash.finalize_hash()
        );

        put_rows(&*store, Coins, &Rows::from([(coin_key(3), vec![4])]))?;
        assert!(matches!(
            super::settle_restored_coin_stats(&chain, None),
            Err(super::RecoveryError::Utxo(_))
        ));
        assert_eq!(chain.coin_stats.snapshot(), restored);
        Ok(())
    }

    #[test]
    fn a_malformed_image_coin_key_fails_the_install_even_when_the_engine_holds_it() -> TestResult {
        for width in [31, 33] {
            let target = Arc::new(MemoryKvStore::new());
            let image = MemoryKvStore::new();
            let malformed = Rows::from([(vec![0x11; width], vec![4])]);
            put_rows(&*target, Coins, &malformed)?;
            put_rows(&image, Coins, &malformed)?;
            assert!(matches!(
                install(&target, image),
                Err(TestError::Storage(StorageError::InvalidOperation(_)))
            ));
        }
        Ok(())
    }

    fn keys(keys: &[&[u8]]) -> KvIter<'static> {
        Box::new(
            keys.iter()
                .map(|key| Ok((key.to_vec(), Vec::new())))
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    #[test]
    fn the_install_join_refuses_keys_that_do_not_ascend() {
        let unordered = |image: &[&[u8]], target: &[&[u8]]| {
            super::absent_rows(keys(image), keys(target))
                .any(|row| matches!(row, Err(StorageError::InvalidOperation(_))))
        };
        assert!(unordered(&[b"a", b"b", b"c"], &[b"b", b"a"]));
        assert!(unordered(&[b"a", b"c", b"b"], &[]));
        assert!(unordered(&[b"a", b"a"], &[]));
        assert!(!unordered(&[b"a", b"b", b"c"], &[b"a", b"c"]));
    }

    #[test]
    fn a_warm_install_copies_only_absent_rows_above_the_prune_line() -> TestResult {
        let rocks = tempfile::tempdir()?;
        warm_install_copies_only_absent_rows(&Arc::new(MemoryKvStore::new()))?;
        warm_install_copies_only_absent_rows(&Arc::new(RocksDbStore::open(rocks.path())?))
    }

    fn warm_install_copies_only_absent_rows<S: KvStore>(target: &Arc<S>) -> TestResult {
        target.put(UtxoMeta, b"node:pruneheight", &10_u32.to_be_bytes())?;
        let image = MemoryKvStore::new();
        for (cf, prefix) in [(UndoData, b'u'), (BlockBodies, b'b')] {
            put_rows(
                &**target,
                cf,
                &Rows::from([
                    (height_key(prefix, 20), b"live".to_vec()),
                    (height_key(prefix, 40), b"live-only".to_vec()),
                ]),
            )?;
            put_rows(
                &image,
                cf,
                &Rows::from([
                    (height_key(prefix, 5), b"pruned".to_vec()),
                    (height_key(prefix, 20), b"image".to_vec()),
                    (height_key(prefix, 30), b"absent".to_vec()),
                    (height_key(prefix, 50), b"tail".to_vec()),
                ]),
            )?;
        }
        put_rows(
            &**target,
            Coins,
            &Rows::from([(coin_key(2), b"live".to_vec())]),
        )?;
        put_rows(
            &image,
            Coins,
            &Rows::from([
                (coin_key(1), b"head".to_vec()),
                (coin_key(2), b"image".to_vec()),
                (coin_key(3), b"tail".to_vec()),
            ]),
        )?;

        install(target, image)?;

        for (cf, prefix) in [(UndoData, b'u'), (BlockBodies, b'b')] {
            assert_eq!(
                rows_of(&**target, cf)?,
                Rows::from([
                    (height_key(prefix, 20), b"live".to_vec()),
                    (height_key(prefix, 30), b"absent".to_vec()),
                    (height_key(prefix, 40), b"live-only".to_vec()),
                    (height_key(prefix, 50), b"tail".to_vec()),
                ])
            );
        }
        assert_eq!(
            rows_of(&**target, Coins)?,
            Rows::from([
                (coin_key(1), b"head".to_vec()),
                (coin_key(2), b"live".to_vec()),
                (coin_key(3), b"tail".to_vec()),
            ])
        );
        Ok(())
    }
}
