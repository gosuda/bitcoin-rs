use bitcoin_rs_chain::chain::regtest_fixture::{self, REGTEST_BITS};
use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockHash, BlockImage, CompactTarget, Hash256, Header, Network, Script, TxOut,
};
use bitcoin_rs_node::state::NodeState;
use bitcoin_rs_node::test_support::{TestError, TestResult};
use bitcoin_rs_node::{Network as NodeNetwork, NodeConfig, NodeOpenError};
use bitcoin_rs_storage::block_body::BlockBodyStore;
use bitcoin_rs_storage::{BoundedReadError, StorageError};
use bitcoin_rs_wire::context::PruneService;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const TARGET_MB: u64 = 1;
const TARGET_BYTES: u64 = 1024 * 1024;
const PAD_BYTES: usize = 3072;
const HEIGHTS: u32 = 400;

fn large_child(prev: BlockHash, height: u32, time: u32) -> Result<Block, TestError> {
    let mut coinbase = regtest_fixture::coinbase(height);
    coinbase.outputs.push(TxOut {
        value: Amount::from_sat(0),
        script_pubkey: Script::from_bytes(vec![0x51; PAD_BYTES]),
    });
    let mut block = Block {
        header: Header {
            version: 4,
            prev_blockhash: prev,
            merkle_root: Hash256::default(),
            time,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        },
        txs: vec![coinbase],
    };
    block.header.merkle_root =
        regtest_fixture::merkle_root(&block.txs).ok_or(TestError::Missing("merkle"))?;
    regtest_fixture::mine_block_to_declared_target(&mut block)?;
    Ok(block)
}

#[test]
fn automatic_prune_converges_to_target_after_checkpoint() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut config = NodeConfig::default_for_network(NodeNetwork::Regtest);
    config.data_dir = dir.path().join("node");
    config.p2p.listen.clear();
    config.storage.prune_target_mb = TARGET_MB;
    let state = NodeState::open(config, None)?;
    let genesis = Network::Regtest.genesis_block();
    let mut applied: Vec<(u32, Hash256, usize)> = Vec::new();
    let tip0 = state.apply_block(&BlockImage::from_local(genesis.clone()))?;
    let genesis_len = BlockImage::from_local(genesis.clone()).bytes().len();
    applied.push((tip0.height, tip0.hash, genesis_len));
    let mut previous = genesis.block_hash();
    let mut time = genesis.header.time;
    for height in 1..=HEIGHTS {
        time = time.saturating_add(1);
        let block = large_child(previous, height, time)?;
        let body_len = BlockImage::from_local(block.clone()).bytes().len();
        let tip = state.apply_block(&BlockImage::from_local(block.clone()))?;
        applied.push((tip.height, tip.hash, body_len));
        previous = block.block_hash();
    }
    let total: u64 = applied
        .iter()
        .map(|(_, _, len)| {
            u64::try_from(*len).map_err(|error| TestError::message(error.to_string()))
        })
        .collect::<Result<Vec<u64>, _>>()?
        .iter()
        .sum();
    if total <= TARGET_BYTES {
        return Err(TestError::message(format!(
            "fixture total {total} must exceed target {TARGET_BYTES}"
        )));
    }
    let Some(service) = state.prune_service() else {
        return Err(TestError::Missing("prune service with target"));
    };
    state.publish_checkpoint()?;
    wait_for_pruneheight(service.as_ref())?;
    let chainstate = state.chainstate();
    let Some(store) = chainstate.block_body_store() else {
        return Err(TestError::Missing("running node has no body store"));
    };
    let mut retained: u64 = 0;
    let mut retained_count: u64 = 0;
    for (height, hash, len) in &applied {
        if store.load_block_body(*height, *hash)?.is_some() {
            retained = retained.saturating_add(
                u64::try_from(*len).map_err(|error| TestError::message(error.to_string()))?,
            );
            retained_count = retained_count.saturating_add(1);
        }
    }
    if retained_count
        == u64::try_from(applied.len()).map_err(|error| TestError::message(error.to_string()))?
    {
        return Err(TestError::message(format!(
            "automatic prune deleted nothing; retained {retained} of {total}"
        )));
    }
    let oldest = applied.first().ok_or(TestError::Missing("applied"))?;
    if store.load_block_body(oldest.0, oldest.1)?.is_some() {
        return Err(TestError::message(
            "height 0 survives an over-target checkpoint",
        ));
    }
    let tip = applied.last().ok_or(TestError::Missing("tip"))?;
    if store.load_block_body(tip.0, tip.1)?.is_none() {
        return Err(TestError::message("tip body missing after automatic prune"));
    }
    if retained > TARGET_BYTES {
        return Err(TestError::message(format!(
            "retained {retained} exceeds target {TARGET_BYTES}"
        )));
    }
    Ok(())
}

fn wait_for_pruneheight(service: &dyn PruneService) -> TestResult {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if service.status().pruneheight.is_some() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(TestError::message(
                "automatic prune advanced no pruneheight after checkpoint publication",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

struct PruneGateBodies {
    inner: Arc<dyn BlockBodyStore>,
    probe_height: u32,
    probe_hash: Hash256,
    released: AtomicBool,
}

impl PruneGateBodies {
    fn release_when_pruned(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if matches!(
                self.inner
                    .load_block_body(self.probe_height, self.probe_hash),
                Ok(None)
            ) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl BlockBodyStore for PruneGateBodies {
    fn persist_block_body(
        &self,
        height: u32,
        hash: Hash256,
        body: &[u8],
    ) -> Result<(), StorageError> {
        self.inner.persist_block_body(height, hash, body)
    }

    fn load_block_body(&self, height: u32, hash: Hash256) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.load_block_body(height, hash)
    }

    fn sync(&self) -> Result<(), StorageError> {
        self.inner.sync()
    }

    fn load_block_body_for_verification_bounded(
        &self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, BoundedReadError> {
        self.release_when_pruned();
        self.inner
            .load_block_body_for_verification_bounded(height, hash, max_bytes)
    }
}

#[test]
fn failed_startup_verification_prunes_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut config = NodeConfig::default_for_network(NodeNetwork::Regtest);
    config.data_dir = dir.path().join("node");
    config.p2p.listen.clear();
    config.storage.prune_target_mb = 0;
    let state = NodeState::open(config.clone(), None)?;
    let genesis = Network::Regtest.genesis_block();
    let mut applied: Vec<(u32, Hash256, usize)> = Vec::new();
    let tip0 = state.apply_block(&BlockImage::from_local(genesis.clone()))?;
    let genesis_len = BlockImage::from_local(genesis.clone()).bytes().len();
    applied.push((tip0.height, tip0.hash, genesis_len));
    let mut previous = genesis.block_hash();
    let mut time = genesis.header.time;
    for height in 1..=HEIGHTS {
        time = time.saturating_add(1);
        let block = large_child(previous, height, time)?;
        let body_len = BlockImage::from_local(block.clone()).bytes().len();
        let tip = state.apply_block(&BlockImage::from_local(block.clone()))?;
        applied.push((tip.height, tip.hash, body_len));
        previous = block.block_hash();
    }
    let total: u64 = applied
        .iter()
        .map(|(_, _, len)| {
            u64::try_from(*len).map_err(|error| TestError::message(error.to_string()))
        })
        .collect::<Result<Vec<u64>, _>>()?
        .iter()
        .sum();
    if total <= TARGET_BYTES {
        return Err(TestError::message(format!(
            "fixture total {total} must exceed target {TARGET_BYTES}"
        )));
    }
    state.publish_checkpoint()?;
    drop(state);
    config.storage.prune_target_mb = TARGET_MB;
    let blk_path = config.data_dir.join("blocks/blk00000.dat");
    let pristine_bytes = std::fs::read(&blk_path)?;
    let mut corrupted_bytes = pristine_bytes.clone();
    if corrupted_bytes.is_empty() {
        return Err(TestError::message("blocks/blk00000.dat is empty"));
    }
    let last_byte = corrupted_bytes.len() - 1;
    corrupted_bytes[last_byte] ^= 0xff;
    std::fs::write(&blk_path, &corrupted_bytes)?;
    let (probe_height, probe_hash) = (applied[0].0, applied[0].1);
    let error = NodeState::open_with_body_store(config.clone(), None, move |inner| {
        let gated: Arc<dyn BlockBodyStore> = Arc::new(PruneGateBodies {
            inner,
            probe_height,
            probe_hash,
            released: AtomicBool::new(false),
        });
        gated
    })
    .err()
    .ok_or(TestError::UnexpectedSuccess(
        "reopening corrupted chain unexpectedly succeeded",
    ))?;
    std::fs::write(&blk_path, &pristine_bytes)?;
    if !matches!(error, NodeOpenError::StartupVerification { .. }) {
        return Err(TestError::message(format!(
            "expected startup verification failure, refused instead with: {error:#}"
        )));
    }
    config.storage.prune_target_mb = 0;
    let state = NodeState::open(config.clone(), None)?;
    let chainstate = state.chainstate();
    let Some(store) = chainstate.block_body_store() else {
        return Err(TestError::Missing("reopened node has no body store"));
    };
    for (height, hash, _len) in &applied {
        if store.load_block_body(*height, *hash)?.is_none() {
            return Err(TestError::message(format!(
                "body at height {height} was pruned despite failed startup verification"
            )));
        }
    }
    Ok(())
}
