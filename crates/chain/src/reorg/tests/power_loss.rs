use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network};
use bitcoin_rs_storage::block_body::{BlockBodyStore, IndexedBlockBodyStore};
use bitcoin_rs_storage::utxo::UtxoSet;
use bitcoin_rs_storage::{BodyExtent, FlatFileBlockStore, MemoryKvStore, StorageError};
use parking_lot::Mutex;

use super::NoopObserver;
use crate::chain::regtest_fixture::{
    genesis_time, mined_regtest_child_at, mined_regtest_child_at_time,
};
use crate::reorg::{ReorgError, switch_to_branch};
use crate::test_fixtures::{TestError, TestResult, handles_with_store};

struct AfterSync {
    synced: SyncSender<()>,
    pinned: Receiver<()>,
}

struct GatedBodies {
    inner: IndexedBlockBodyStore<MemoryKvStore>,
    after_sync: Mutex<Option<AfterSync>>,
}

impl BlockBodyStore for GatedBodies {
    fn persist_block_body(
        &self,
        height: u32,
        hash: Hash256,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        self.inner.persist_block_body(height, hash, bytes)
    }

    fn load_block_body(&self, height: u32, hash: Hash256) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.load_block_body(height, hash)
    }

    fn block_position(
        &self,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<bitcoin_rs_storage::BlockFilePosition>, StorageError> {
        self.inner.block_position(height, hash)
    }

    fn append_cursor(&self) -> Option<BodyExtent> {
        self.inner.append_cursor()
    }

    fn sync(&self) -> Result<(), StorageError> {
        self.sync_extent().map(drop)
    }

    fn sync_extent(&self) -> Result<Option<BodyExtent>, StorageError> {
        let extent = self.inner.sync_extent()?;
        let gate = self.after_sync.lock().take();
        if let Some(AfterSync { synced, pinned }) = gate {
            synced.send(()).map_err(StorageError::backend)?;
            pinned
                .recv_timeout(Duration::from_secs(10))
                .map_err(StorageError::backend)?;
        }
        Ok(extent)
    }
}

// CMT-02, RCV-03
#[test]
fn foreground_head_excludes_an_unsynced_reorg_preflight_pin() -> TestResult {
    let dir = tempfile::tempdir()?;
    let index = Arc::new(MemoryKvStore::new());
    let files = Arc::new(FlatFileBlockStore::open(dir.path())?);
    let mut chain = handles_with_store(Network::Regtest, Arc::new(UtxoSet::new()), index.clone());
    let bodies = Arc::new(GatedBodies {
        inner: IndexedBlockBodyStore::new(index.clone(), files.clone()),
        after_sync: Mutex::new(None),
    });
    chain.block_body_store = Some(bodies.clone());

    let genesis = BlockImage::from_local(Network::Regtest.genesis_block());
    let old_tip = BlockImage::from_local(mined_regtest_child_at(genesis.block_hash(), 1)?);
    let submitted = BlockImage::from_local(mined_regtest_child_at(old_tip.block_hash(), 2)?);
    chain.apply_block(&genesis)?;
    chain.apply_block(&old_tip)?;

    let fork = mined_regtest_child_at_time(genesis.block_hash(), genesis_time() + 7, 1)?;
    let missing = mined_regtest_child_at_time(fork.block_hash(), genesis_time() + 8, 2)?;
    let missing_hash = missing.block_hash().0;
    chain.admit_headers(&[fork.header, missing.header])?;
    let target = chain
        .block_tree_reader()
        .read()
        .lookup(missing_hash)
        .ok_or(TestError::Missing("reorg target"))?;
    let fork_hash = fork.block_hash().0;
    let fork = BlockImage::from_local(fork);

    let (synced, wait_for_sync) = sync_channel(1);
    let (pinned, wait_for_pin) = sync_channel(1);
    *bodies.after_sync.lock() = Some(AfterSync {
        synced,
        pinned: wait_for_pin,
    });
    std::thread::scope(|scope| -> TestResult {
        let chain_ref = &chain;
        let reorg = scope.spawn(move || -> TestResult {
            wait_for_sync.recv_timeout(Duration::from_secs(10))?;
            let result = switch_to_branch(
                chain_ref,
                target,
                |hash| (hash == fork_hash).then(|| fork.clone()),
                &mut NoopObserver,
                |_, outcome| outcome,
            );
            pinned.send(()).map_err(StorageError::backend)?;
            assert!(
                matches!(result, Err(ReorgError::MissingBody { hash, .. }) if hash == missing_hash)
            );
            Ok(())
        });
        let receipt = chain.apply_block(&submitted);
        reorg
            .join()
            .map_err(|_| TestError::Missing("completed reorg thread"))??;
        assert_eq!(receipt?.hash, submitted.block_hash().0);
        Ok(())
    })?;
    let pin = bodies
        .block_position(1, fork_hash)?
        .ok_or(TestError::Missing("preflight pin"))?;
    let head = chain
        .durable_head
        .load()?
        .ok_or(TestError::Missing("head"))?;
    assert_eq!(head.tip, submitted.block_hash().0);
    let extent = head.body_extent.ok_or(TestError::Missing("body extent"))?;
    assert_eq!(pin.file_no, extent.file_no);
    drop(chain);
    drop(bodies);
    Arc::try_unwrap(files)
        .map_err(|_| TestError::Missing("exclusive block files"))?
        .simulate_power_loss(dir.path())?;
    let durable_bytes = std::fs::metadata(
        dir.path()
            .join("blocks")
            .join(format!("blk{:05}.dat", extent.file_no)),
    )?
    .len();
    assert!(
        extent.offset <= durable_bytes,
        "foreground certified {} bytes, but only {durable_bytes} survived the unsynced reorg pin",
        extent.offset
    );
    FlatFileBlockStore::open_with_committed_extent(dir.path(), extent, index.as_ref())?;
    Ok(())
}
