use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin_rs_chain::chain::{BlockTree, TransitionDomain};
use bitcoin_rs_chain::events::ChainEventPublisher;
use bitcoin_rs_chain::mutation::{ConnectFailure, ConnectObserver};
use bitcoin_rs_chain::quarantine::ConsensusQuarantine;
use bitcoin_rs_chain::{
    ApplyError, Chainstate, ChainstateParts, ConnectOutcome, ValidationMode, WindowLimits,
    window_len_within,
};
use bitcoin_rs_consensus::ValidationEngine;
use bitcoin_rs_consensus::primitives::{BlockImage, Network};
use bitcoin_rs_consensus::verify_block::RuleProfile;
use bitcoin_rs_storage::pruning::{HistoryAccess, RetentionBudget};
use bitcoin_rs_storage::utxo::UtxoSet;
use bitcoin_rs_storage::utxo::stats::{CoinStats, CoinStatsListener};
use bitcoin_rs_storage::{
    CoinStore, CommitAuthority, KvDurableHeadStore, KvUndoStore, MandatoryRetention, MemoryKvStore,
    RetentionRegistry,
};

use super::artifact::{Artifacts, Digest, MANIFEST_FILE};
use super::blocks::BlockFiles;
use super::{
    BootstrapError, ChainView, Salt, chain_view, check_work, supported, validate, verify_manifest,
};
use crate::snapshot;

#[derive(Debug, clap::Args)]
pub(crate) struct Request {
    #[arg(long)]
    network: String,
    #[arg(
        long,
        required = true,
        help = "Core-framed archive; repeat for additional files"
    )]
    blocks: Vec<PathBuf>,
    #[arg(long)]
    tip: String,
    #[arg(long, value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX)))]
    height: u32,
    #[arg(
        long,
        help = "Try manifest.bin and chunks in this directory. A successful fold skips full replay. To compare, run again without --hints or --trust-manifest-sha256"
    )]
    hints: Option<PathBuf>,
    #[arg(
        long,
        requires = "hints",
        help = "Operator pin for a manifest without a compiled trust root"
    )]
    trust_manifest_sha256: Option<String>,
}

impl Request {
    pub(crate) fn run(&self) -> Result<Report, Error> {
        let network = snapshot::parse_network(&self.network)?;
        supported(network)?;
        let tip = snapshot::parse_display_hash("--tip", &self.tip.to_ascii_lowercase())?;
        let trust = self
            .trust_manifest_sha256
            .as_deref()
            .map(snapshot::parse_trust_value)
            .transpose()?;
        let files = BlockFiles::read(&self.blocks, network)?;
        let images = files.images(tip, self.height + 1)?;
        replay(
            network,
            &images,
            self.hints.as_deref().map(|dir| (dir, trust)),
        )
    }
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Route {
    Hinted,
    Full,
    Fallback(&'static str),
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct Report {
    pub(super) route: Route,
    pub(super) height: u32,
    pub(super) tip: String,
    pub(super) coins: u64,
    pub(super) total_amount: u64,
    pub(super) muhash: String,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Input(Box<BootstrapError>),
    #[error("expected one contiguous chain from genesis")]
    Ancestry,
    #[error("cannot isolate the replay: {0}")]
    Scratch(#[from] std::io::Error),
    #[error("full validation failed at height {height}: {source}")]
    Apply {
        height: usize,
        #[source]
        source: Box<ConnectFailure<ReceiptMismatch>>,
    },
    #[error("the replay did not commit the selected tip")]
    Incomplete,
}

impl Error {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Input(error) => error.kind(),
            Self::Ancestry => "ibd_ancestry",
            Self::Scratch(_) => "ibd_scratch",
            Self::Apply { .. } => "ibd_apply",
            Self::Incomplete => "ibd_incomplete",
        }
    }
}

impl From<BootstrapError> for Error {
    fn from(source: BootstrapError) -> Self {
        Self::Input(Box::new(source))
    }
}

pub(super) fn replay(
    network: Network,
    images: &[BlockImage],
    hints: Option<(&Path, Option<Digest>)>,
) -> Result<Report, Error> {
    supported(network)?;
    let tip = images.last().ok_or(Error::Ancestry)?.block_hash().0;
    let height = u32::try_from(images.len() - 1).map_err(|_| Error::Ancestry)?;
    if images
        .first()
        .is_none_or(|image| image.block_hash().0 != network.genesis_block_hash())
        || images
            .array_windows()
            .any(|[parent, child]| child.header().prev_blockhash != parent.block_hash())
    {
        return Err(Error::Ancestry);
    }
    let bodies = images.iter().map(|image| image.bytes().as_ref()).collect();
    let (chain, work) = chain_view(bodies, network)?;
    let (route, stats) = match hints {
        Some(source) => match hinted(network, &chain, work, source) {
            Ok(stats) => (Route::Hinted, stats),
            Err(error) => (Route::Fallback(error.kind()), full(network, images)?),
        },
        None => (Route::Full, full(network, images)?),
    };
    Ok(Report {
        route,
        height,
        tip: tip.to_string_be(),
        coins: stats.utxo_count,
        total_amount: stats.total_amount,
        muhash: stats.muhash.finalize_hash().to_string_be(),
    })
}

fn hinted(
    network: Network,
    chain: &ChainView<'_>,
    work: Digest,
    (dir, trust): (&Path, Option<Digest>),
) -> Result<CoinStats, BootstrapError> {
    let (manifest, _, source) = verify_manifest(network, &dir.join(MANIFEST_FILE), trust)?;
    if usize::try_from(manifest.blocks).ok() != Some(chain.headers.len()) {
        return Err(BootstrapError::AnchorMismatch {
            field: "blocks",
            expected: chain.headers.len().to_string(),
            found: manifest.blocks.to_string(),
        });
    }
    let tip = chain
        .headers
        .last()
        .ok_or(BootstrapError::BlockMissing { height: 0 })?
        .1;
    if manifest.tip != tip {
        return Err(BootstrapError::AnchorMismatch {
            field: "tip",
            expected: tip.to_string_be(),
            found: manifest.tip.to_string_be(),
        });
    }
    check_work(network, work, source)?;
    let artifacts = Artifacts::load(dir, manifest)?;
    validate::fold_for_ibd(chain, &artifacts, Salt::from_os()?, network)
}

#[derive(Debug, thiserror::Error)]
#[error("committed block does not match the submitted image")]
pub(crate) struct ReceiptMismatch;

struct ReplayObserver;

impl ConnectObserver for ReplayObserver {
    type Change = ();
    type Error = ReceiptMismatch;

    fn begin(&self) -> Result<(), ApplyError> {
        Ok(())
    }

    fn connected(&self, block: &BlockImage, outcome: &ConnectOutcome) -> Result<(), Self::Error> {
        if block.block_hash().0 != outcome.hash {
            return Err(ReceiptMismatch);
        }
        Ok(())
    }

    fn finish(&self, (): ()) -> Result<(), ApplyError> {
        Ok(())
    }
}

fn memory_chain(network: Network, scratch: &Path) -> Chainstate {
    let store = Arc::new(MemoryKvStore::new());
    let coins = Arc::new(CoinStore::open(store.clone(), 64 << 20));
    let stats = CoinStatsListener::new(CoinStats::new());
    coins.track_coin_stats(stats.clone());
    let mut utxo = UtxoSet::new();
    utxo.track_coin_stats(stats.clone());
    let retention = Arc::new(RetentionRegistry::new());
    Chainstate::from_parts(ChainstateParts {
        network,
        block_tree: BlockTree::new(),
        restored_applied_tip: None,
        utxo: Arc::new(utxo),
        coin_stats: Arc::new(stats),
        chain_events: Arc::new(ChainEventPublisher::detached(0)),
        block_body_store: None,
        undo_store: Arc::new(KvUndoStore::new(Arc::clone(&store))),
        durable_head: Arc::new(KvDurableHeadStore::new(Arc::clone(&store))),
        commit_authority: Arc::new(CommitAuthority::new(store, Arc::clone(&coins))),
        coins,
        chain_transition: TransitionDomain::new().authority(),
        assume_valid_height: 0,
        validation_mode: ValidationMode::Full,
        validation_engine: ValidationEngine::Native,
        rule_profile: RuleProfile::BITCOIN,
        script_cache: None,
        capture_rawtx: false,
        capture_block_bytes: false,
        retention: MandatoryRetention::new(Arc::clone(&retention)),
        history: HistoryAccess::new(retention, RetentionBudget::Unlimited),
        consensus_quarantine: ConsensusQuarantine::open(scratch, network),
    })
}

fn full(network: Network, images: &[BlockImage]) -> Result<CoinStats, Error> {
    let scratch = tempfile::tempdir()?;
    let chain = memory_chain(network, scratch.path());
    let limits = WindowLimits::script_batch_defaults();
    let mut window = Vec::with_capacity(limits.max_blocks.min(images.len()));
    let mut start = 0;
    while start < images.len() {
        let pending = &images[start..];
        let count = window_len_within(pending.iter().map(|image| image.bytes().len()), limits);
        window.clear();
        window.extend(&pending[..count]);
        let committed = chain
            .connect_window(&window, &ReplayObserver)
            .map_err(|error| Error::Apply {
                height: start + error.applied,
                source: error.source,
            })?;
        if committed.len() != count {
            return Err(Error::Incomplete);
        }
        start += count;
    }
    let head = chain.applied_tip_snapshot().ok_or(Error::Incomplete)?;
    if head.hash != images.last().ok_or(Error::Ancestry)?.block_hash().0 {
        return Err(Error::Incomplete);
    }
    let stats = chain.coin_stats_handle().snapshot();
    if head.height != stats.height {
        return Err(Error::Incomplete);
    }
    Ok(stats)
}
