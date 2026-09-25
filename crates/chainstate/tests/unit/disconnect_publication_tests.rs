//! Disconnect publication restores the parent's cumulative transaction
//! count into the block tree.
//!
//! A checkpoint restore counts only its tip and leaves every ancestor
//! unknown. When a reorg then disconnects that tip, the rewound count must
//! return to the parent's tree node — the one owner the next connect derives
//! from. Without that restore, the connect after the reorg derives an unknown
//! count, publishes and persists it, and the checkpoint written from that
//! state makes the next journal recovery reject its own base and reset the
//! journal.

use crate::test_fixtures::MemoryBodies;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use arc_swap::ArcSwapOption;
use bitcoin_rs_chain::{ChainTxCount, Network, NodeId, compact_is_met_by};
use bitcoin_rs_primitives::{Block, CompactTarget, Hash256, Header};
use bitcoin_rs_storage::chainstate_journal::JournalWriter;
use bitcoin_rs_storage::checkpoint::fs::open_data_dir;
use bitcoin_rs_storage::{
    ColumnFamily, KvIter, KvSnapshot, KvStore, PersistFault, StorageError, WriteBatch,
    WriteCondition,
};
use bitcoin_rs_utxo::UtxoSet;
use bitcoin_rs_utxo::stats::CoinStatsListener;
use parking_lot::RwLock;

use crate::Chainstate;
use crate::checkpoint::CheckpointLoad;
use crate::checkpoint::headers::HeaderCheckpointConfig;
use crate::checkpoint::load_checkpoint;

/// A no-op key-value backend: initializing an empty journal writes only
/// `head.json` and an empty segment into the directory, the same double the
/// storage crate's own journal-writer tests use.
struct JournalStore;

impl KvStore for JournalStore {
    type WriteBatch = JournalBatch;

    fn get(&self, _cf: ColumnFamily, _key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(None)
    }

    fn iter_prefix<'a>(
        &'a self,
        _cf: ColumnFamily,
        _prefix: &[u8],
    ) -> Result<KvIter<'a>, StorageError> {
        Ok(Box::new(std::iter::empty()))
    }

    fn new_batch(&self) -> Self::WriteBatch {
        JournalBatch
    }

    fn write(&self, _batch: Self::WriteBatch) -> Result<(), StorageError> {
        Ok(())
    }

    fn write_durable_if(
        &self,
        _conditions: &[WriteCondition<'_>],
        _batch: Self::WriteBatch,
    ) -> Result<bool, StorageError> {
        Ok(true)
    }

    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }

    fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
        unreachable!("unused by the journal initialization below")
    }

    fn arm_persist_fault(&self, _fault: PersistFault) {
        unreachable!("unused by the journal initialization below")
    }
}

struct JournalBatch;

impl WriteBatch for JournalBatch {
    fn put(&mut self, _cf: ColumnFamily, _key: &[u8], _value: &[u8]) {}
    fn delete(&mut self, _cf: ColumnFamily, _key: &[u8]) {}
    fn delete_range(&mut self, _cf: ColumnFamily, _start: &[u8], _end: &[u8]) {}
}

fn checkpoint_config(network: Network) -> HeaderCheckpointConfig {
    HeaderCheckpointConfig {
        network,
        genesis: network.genesis_block_hash(),
    }
}

/// Mines a height-`height` child of `parent` one second after the
/// `mined_child` timestamp, so a sibling of a same-height block carries a
/// distinct hash while its coinbase stays BIP34-correct for that height.
fn mined_sibling(parent: &Block, height: u32) -> Result<Block, Box<dyn std::error::Error>> {
    let tx = crate::persistence_tests::coinbase(height);
    let mut leaves = vec![*tx.txid().as_bytes()];
    let merkle = bitcoin_rs_consensus::verify_block::compute_merkle_root(&mut leaves)
        .ok_or("coinbase merkle root missing")?;
    let mut block = Block {
        header: Header {
            version: 1,
            prev_blockhash: parent.block_hash(),
            merkle_root: Hash256::from_le_bytes(&merkle),
            time: 1_296_688_602_u32.saturating_add(height).saturating_add(1),
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txs: vec![tx],
    };
    while !compact_is_met_by(block.header.bits, block.header.compute_hash().0) {
        block.header.nonce = block
            .header
            .nonce
            .checked_add(1)
            .ok_or("test nonce exhausted")?;
    }
    Ok(block)
}

/// Restores a checkpoint the way boot does and rebuilds a service from it.
/// It publishes a checkpoint of the live service into a fresh temporary
/// directory, loads that checkpoint back, drops the live service, and
/// composes a new `Chainstate` over the restored stores, keeping the live
/// service's undo records, `block_body_store`, and durable head across the
/// restore. It returns the checkpoint directory, the rebuilt service, and
/// the restored tree id of the block `parent_hash` names.
fn restore_from_checkpoint(
    mut handles: Chainstate,
    network: Network,
    parent_hash: Hash256,
    block_body_store: Arc<MemoryBodies>,
) -> Result<(tempfile::TempDir, Chainstate, NodeId), Box<dyn std::error::Error>> {
    let undo_store = Arc::clone(&handles.undo_store);
    let durable_head = Arc::clone(&handles.durable_head);
    let dir = tempfile::tempdir()?;
    handles.configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))?;
    handles
        .publish_checkpoint()?
        .ok_or("the checkpoint did not publish")?;
    let CheckpointLoad::Complete(restored) =
        load_checkpoint(dir.path(), checkpoint_config(network))?
    else {
        return Err("the published checkpoint did not load".into());
    };
    let parent_id = restored
        .tree
        .lookup(parent_hash)
        .ok_or("the restored tree lacks the reorg parent")?;
    drop(handles);
    let mut restored_handles = Chainstate::new(
        network,
        Arc::new(ArcSwapOption::empty()),
        Arc::new(ArcSwapOption::from(Some(Arc::new(restored.applied_tip)))),
        Arc::new(RwLock::new(restored.tree)),
        Arc::new(restored.utxo),
        Arc::new(CoinStatsListener::new(restored.coin_stats)),
        Arc::new(crate::events::ChainEventPublisher::detached(0)),
    );
    restored_handles.undo_store = undo_store;
    restored_handles.block_body_store = Some(block_body_store);
    restored_handles.durable_head = durable_head;
    Ok((dir, restored_handles, parent_id))
}

#[test]
fn disconnect_publication_restores_the_parent_count_after_a_checkpoint_restore()
-> Result<(), Box<dyn std::error::Error>> {
    let network = Network::Regtest;
    let genesis = network.genesis_block();

    // A live three-block chain: genesis, B, and C, one transaction each.
    let utxo = Arc::new(UtxoSet::new());
    let mut handles = crate::persistence_tests::handles(network, Arc::clone(&utxo));
    let bodies = Arc::new(MemoryBodies::default());
    handles.block_body_store = Some(bodies.clone());
    handles.apply_block(&genesis, None)?;
    let b = crate::persistence_tests::mined_child(genesis.block_hash(), 1)?;
    handles.apply_block(&b, None)?;
    let c = crate::persistence_tests::mined_child(b.block_hash(), 2)?;
    handles.apply_block(&c, None)?;

    // Checkpoint at C, then restore the way boot does: the tip keeps its
    // count and every ancestor — including B — comes back unknown.
    let (dir, mut restored_handles, b_id) =
        restore_from_checkpoint(handles, network, Hash256::from(b.block_hash()), bodies)?;
    assert_eq!(
        restored_handles
            .block_tree
            .read()
            .node(b_id)?
            .chain_tx_count,
        ChainTxCount::UNKNOWN,
        "a checkpoint restore counts only its tip"
    );

    // Reorg step one: disconnect C. Publication must hand the rewound count
    // back to B's tree node.
    restored_handles.disconnect_block(&c)?;
    let parent_count = {
        let tree = restored_handles.block_tree.read();
        tree.node(b_id)?.chain_tx_count
    };
    assert_eq!(
        parent_count,
        ChainTxCount::established(2),
        "disconnect publication restores the rewound count into the parent node"
    );

    // Reorg step two: connect the sibling D on the parent the restore left
    // unknown. The count must derive through the node publication restored.
    let d = mined_sibling(&b, 2)?;
    restored_handles.apply_block(&d, None)?;
    let published = restored_handles
        .applied_tip
        .load_full()
        .ok_or("the reorg connect published no tip")?;
    assert_eq!(
        published.chain_tx_count,
        ChainTxCount::established(3),
        "the connect after the reorg counts through the restored parent"
    );

    // The checkpoint this state publishes names the tip's count, and journal
    // recovery over that base must accept it instead of rejecting the
    // checkpoint and resetting the journal.
    restored_handles.configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))?;
    assert!(
        restored_handles.publish_checkpoint()?.is_some(),
        "the post-reorg checkpoint did not publish"
    );
    let CheckpointLoad::Complete(after) = load_checkpoint(dir.path(), checkpoint_config(network))?
    else {
        return Err("the post-reorg checkpoint did not load".into());
    };
    assert_eq!(
        after.chain_tx_count, 3,
        "the checkpoint names the counted tip"
    );

    let journal_path = dir.path().join("journal");
    std::fs::create_dir_all(&journal_path)?;
    let writer = JournalWriter::initialize(
        open_data_dir(&journal_path)?,
        Arc::new(JournalStore),
        after.generation,
        (0, 0),
        after.applied_tip.height,
        after.applied_tip.hash.to_le_bytes(),
        [0_u8; 32],
        after.chain_tx_count,
    )?;
    drop(writer);
    let journal_dir = open_data_dir(&journal_path)?;
    let replayed = crate::journal::replay_from_journal(
        &journal_dir,
        after.generation,
        after.tree,
        after.utxo,
        after.coin_stats,
        after.applied_tip,
        after.chain_tx_count,
    )?;
    assert_eq!(
        replayed.chain_tx_count, 3,
        "journal recovery replays from the checkpoint base instead of resetting the journal"
    );
    Ok(())
}
