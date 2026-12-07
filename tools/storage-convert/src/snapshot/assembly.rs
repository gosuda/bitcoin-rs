use std::path::Path;
use std::sync::Arc;

use bitcoin_rs_consensus::header_rules::BlockHeader;
use bitcoin_rs_consensus::primitives::{AssumeUtxoData, Hash256, Network};
use bitcoin_rs_storage::coins::CoinCommitment;
use bitcoin_rs_storage::durable_head::DurableHead;
use bitcoin_rs_storage::{
    AcceptedPrefix, BlockFilePosition, BufferedWriteBatch, CoinStore, ColumnFamily,
    CommitAuthority, FlatFileBlockStore, KvStore, RocksDbStore, ScriptAttestation, WindowDelta,
    block_undo_key,
};

use super::error::BootstrapError;

const UNDO_WRITE_BATCH: u32 = 1_024;
const COIN_CACHE_BYTES: u64 = 64 << 20;

/// The chainstate of a new datadir in a staging directory: engine coins,
/// block files, undo rows and, at commit, the durable head and checkpoint.
pub(crate) struct Assembly {
    store: Arc<RocksDbStore>,
    engine: Arc<dyn KvStore>,
    coins: Arc<CoinStore>,
    files: FlatFileBlockStore,
    undo: BufferedWriteBatch,
    body_rows: Vec<(u32, Hash256, BlockFilePosition)>,
}

impl Assembly {
    pub(crate) fn open(staging: &Path) -> Result<Self, BootstrapError> {
        let store = Arc::new(RocksDbStore::open(staging.join("chainstate"))?);
        let engine: Arc<dyn KvStore> = store.clone();
        let coins = Arc::new(CoinStore::open(Arc::clone(&engine), COIN_CACHE_BYTES));
        let files = FlatFileBlockStore::open(staging)?;
        let undo = store.new_batch();
        Ok(Self {
            store,
            engine,
            coins,
            files,
            undo,
            body_rows: Vec::new(),
        })
    }

    pub(crate) fn coins(&self) -> &CoinStore {
        &self.coins
    }

    /// Appends one block body in height order, with its stored `UndoData`
    /// value for every height above genesis.
    pub(crate) fn append_block(
        &mut self,
        height: u32,
        hash_le: [u8; 32],
        body: &[u8],
        undo: Option<&[u8]>,
    ) -> Result<(), BootstrapError> {
        let hash = Hash256::from_le_bytes(&hash_le);
        if let Some(undo) = undo {
            self.undo
                .put(ColumnFamily::UndoData, &block_undo_key(height, hash), undo);
            if height.is_multiple_of(UNDO_WRITE_BATCH) {
                let full = std::mem::replace(&mut self.undo, self.store.new_batch());
                self.store.write(full)?;
            }
        }
        let position = self.files.append(height, hash_le, body)?;
        self.body_rows.push((height, hash, position));
        Ok(())
    }

    pub(crate) fn coin_commitment(&self, height: u32) -> Result<CoinCommitment, BootstrapError> {
        let rows = self.engine.iter_prefix(ColumnFamily::Coins, &[])?;
        CoinCommitment::from_rows(rows, height, Some(height))
            .map_err(|error| BootstrapError::Coins(Box::new(error)))
    }

    /// Writes the durable head at the anchor with its attestation in one
    /// batch, then publishes the checkpoint of the assembled engine.
    pub(crate) fn commit(
        self,
        staging: &Path,
        network: Network,
        headers: &[BlockHeader],
        anchor: &AssumeUtxoData,
        attestation: ScriptAttestation,
    ) -> Result<(), BootstrapError> {
        let Self {
            store,
            engine,
            coins,
            files,
            undo,
            body_rows,
        } = self;
        store.write(undo)?;
        files.sync()?;
        let body_extent = files.append_cursor();
        drop(files);
        let authority = CommitAuthority::new(Arc::clone(&engine), Arc::clone(&coins));
        authority.commit_prefix(AcceptedPrefix {
            expected_head: None,
            next_head: DurableHead {
                commit_id: 1,
                height: anchor.height,
                tip: anchor.block_hash,
                chain_tx_count: anchor.chain_tx_count,
                body_extent: Some(body_extent),
                undo_extent: Some((anchor.height, anchor.block_hash)),
            },
            undo_rows: Vec::new(),
            body_rows,
            attestation: Some(attestation),
            coin_delta: WindowDelta::default(),
        })?;
        let staging_dir = cap_std::fs::Dir::open_ambient_dir(staging, cap_std::ambient_authority())
            .map_err(BootstrapError::io(staging))?;
        bitcoin_rs_chain::recovery::publish_snapshot_base_checkpoint(
            &staging_dir,
            staging,
            network,
            headers,
            anchor,
            store.as_ref(),
        )
        .map_err(BootstrapError::Checkpoint)
    }
}
