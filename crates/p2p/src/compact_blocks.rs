use crate::inv::{native_block_hash, wire_block_hash};
use crate::peer::DroppedBlock;

use hashbrown::HashMap;
use std::time::{Duration, Instant};

use bitcoin::bip152::{BlockTransactionsRequest, HeaderAndShortIds, ShortId};
use bitcoin::p2p::message_blockdata::Inventory;
use bitcoin::p2p::message_compact_blocks::{BlockTxn, CmpctBlock, GetBlockTxn};
use bitcoin_rs_consensus::primitives::deserialize;
use bitcoin_rs_consensus::primitives::{Block, BlockHash, BlockImage, Header, Tx, Txid, Wtxid};

pub use crate::wire::MAX_BLOCK_TX_COUNT;

pub use crate::peer::COMPACT_BLOCK_VERSION;

pub const MAX_PENDING_RECONSTRUCTIONS: usize = 4;
pub const MAX_PENDING_RETAINED_BYTES: usize = 8 * 1_024 * 1_024;
pub const PENDING_DEADLINE: Duration = Duration::from_mins(1);
pub const MAX_REQUESTED_MISSING: usize = 128;
pub const MAX_RECENT_COMPACT_BLOCKS: usize = 256;

/// Staged wire upper bound: retained-byte bound plus count and length prefix expansion.
const STAGED_WIRE_BYTES: usize =
    MAX_PENDING_RETAINED_BYTES.saturating_add(MAX_PENDING_RETAINED_BYTES / 4);

/// Peak bytes a reconstruction allocates for a message that carries `incoming_bytes` of transaction
/// wire bytes. The staged transactions and their `filled` slots stay inside
/// `MAX_PENDING_RETAINED_BYTES`, which the caller reserves separately. The fill scratch
/// below is dead before the completion twin below is collected, and the single-body
/// transient of the fill rides inside the twin allowance. The staged wire bound covers
/// the final image raw bytes for staged transactions (live together with the staged trees
/// during `from_raw`, so both reservations stay live at the peak), plus a quarter for
/// count and length prefix expansion (about 21 bytes per slot at `MAX_BLOCK_TX_COUNT`).
#[must_use]
pub const fn materialization_reservation(incoming_bytes: usize) -> usize {
    use bitcoin_rs_consensus::primitives::layout::{
        block_tx_reservation, image_body_reservation, transaction_tree_reservation,
    };

    let staged_wire = STAGED_WIRE_BYTES;
    let wire_bytes = 80_usize
        .saturating_add(9)
        .saturating_add(staged_wire)
        .saturating_add(incoming_bytes);
    transaction_tree_reservation(incoming_bytes)
        .saturating_add(core::mem::size_of::<Tx>().saturating_mul(MAX_BLOCK_TX_COUNT))
        .saturating_add(core::mem::size_of::<Txid>().saturating_mul(MAX_BLOCK_TX_COUNT) * 2)
        .saturating_add(slot_scratch_bytes())
        .saturating_add(image_body_reservation(wire_bytes))
        .saturating_add(block_tx_reservation(MAX_BLOCK_TX_COUNT))
}

/// Live-bucket bound per slot: two tables at 7/8 load stay below 8 entries per slot.
const WANTED_BUCKETS_PER_SLOT: usize = 8;

/// `fill_from_hints` scratch: a short id index, a claim and a retired mark for every slot.
/// Each slot count stays below `MAX_BLOCK_TX_COUNT`. The index holds two live tables
/// at 7/8 load while it grows, with control bytes beside each entry. Two tables at 7/8
/// load hold at most 16/7 entries per slot, so 8 entries per slot bounds buckets plus
/// control, group and allocator headroom.
const fn slot_scratch_bytes() -> usize {
    let per_slot = WANTED_BUCKETS_PER_SLOT * core::mem::size_of::<(ShortId, usize)>()
        + core::mem::size_of::<Option<(Txid, Wtxid)>>()
        + core::mem::size_of::<u64>();
    MAX_BLOCK_TX_COUNT
        .saturating_mul(per_slot)
        .saturating_add(1024)
}

pub trait CompactBlockHints: Send + Sync {
    fn for_each_identity(&self, f: &mut dyn FnMut(Txid, Wtxid));

    fn get_tx_by_txid(&self, txid: Txid) -> Option<Tx>;

    fn get_tx_by_wtxid(&self, wtxid: Wtxid) -> Option<Tx>;
}

#[derive(Debug)]
pub enum Outcome {
    Complete(BlockImage),
    RequestMissing(GetBlockTxn),
    Fallback(BlockHash),
    Idle,
}

#[derive(Debug, Default)]
pub struct Reconstruction {
    pending: HashMap<BlockHash, Pending>,
    recent: Vec<RecentCompact>,
    pub(crate) memory_credit: Option<crate::inbound::block_memory::BlockMemoryCredit>,
}

#[derive(Debug)]
struct RecentCompact {
    hash: BlockHash,
    received: Instant,
    awaiting_full_block: bool,
}

#[derive(Debug)]
struct Pending {
    header: Header,
    filled: Vec<Option<Tx>>,
    missing: Vec<u64>,
    retained_bytes: usize,
    deadline: Instant,
}

impl Reconstruction {
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
            recent: Vec::new(),
            memory_credit: None,
        }
    }

    pub fn receive_cmpctblock(
        &mut self,
        cmpct: &CmpctBlock,
        identity_version: u64,
        hints: &dyn CompactBlockHints,
        now: Instant,
    ) -> Outcome {
        self.prune(now);
        let compact = &cmpct.compact_block;
        let Some(header) = native_header(&compact.header) else {
            return Outcome::Fallback(native_block_hash(compact.header.block_hash()));
        };
        let hash = header.compute_hash();
        if self.recent.iter().any(|entry| entry.hash == hash) {
            return Outcome::Idle;
        }
        if self.recent.len() == MAX_RECENT_COMPACT_BLOCKS {
            self.recent.remove(0);
        }
        self.recent.push(RecentCompact {
            hash,
            received: now,
            awaiting_full_block: false,
        });
        let Some(total) = compact
            .short_ids
            .len()
            .checked_add(compact.prefilled_txs.len())
        else {
            return Outcome::Fallback(hash);
        };
        if total > MAX_BLOCK_TX_COUNT {
            return Outcome::Fallback(hash);
        }

        let pending_bytes = self.retained_bytes();
        let slot_bytes = total.saturating_mul(core::mem::size_of::<Option<Tx>>());
        let short_id_bytes = 6_usize.saturating_mul(compact.short_ids.len());
        if self.pending.len() >= MAX_PENDING_RECONSTRUCTIONS
            || pending_bytes
                .saturating_add(slot_bytes)
                .saturating_add(short_id_bytes)
                > MAX_PENDING_RETAINED_BYTES
        {
            return Outcome::Fallback(hash);
        }

        let Some(mut filled) = place_prefills(compact, total) else {
            return Outcome::Fallback(hash);
        };
        let mut retained_bytes = short_id_bytes
            .saturating_add(
                filled
                    .capacity()
                    .saturating_mul(core::mem::size_of::<Option<Tx>>()),
            )
            .saturating_add(
                filled
                    .iter()
                    .flatten()
                    .map(retained_tx_bytes)
                    .sum::<usize>(),
            );

        if pending_bytes.saturating_add(retained_bytes) > MAX_PENDING_RETAINED_BYTES {
            return Outcome::Fallback(hash);
        }

        let identity_is_wtxid = identity_version == 2;
        let keys = ShortId::calculate_siphash_keys(&compact.header, compact.nonce);
        match fill_from_hints(
            &mut filled,
            compact,
            identity_is_wtxid,
            keys,
            hints,
            &mut retained_bytes,
        ) {
            Ok(()) => {}
            Err(()) => return Outcome::Fallback(hash),
        }

        if pending_bytes.saturating_add(retained_bytes) > MAX_PENDING_RETAINED_BYTES {
            return Outcome::Fallback(hash);
        }
        let missing_count = filled.iter().filter(|slot| slot.is_none()).count();
        if missing_count == 0 {
            return match complete_block(header, filled) {
                Ok(block) => Outcome::Complete(block),
                Err(()) => Outcome::Fallback(hash),
            };
        }
        if missing_count > MAX_REQUESTED_MISSING {
            return Outcome::Fallback(hash);
        }
        let mut missing = Vec::with_capacity(missing_count);
        missing.extend(
            filled
                .iter()
                .enumerate()
                .filter(|(_, slot)| slot.is_none())
                .map(|(index, _)| u64::try_from(index).unwrap_or(u64::MAX)),
        );
        retained_bytes = retained_bytes.saturating_add(
            missing
                .capacity()
                .saturating_mul(core::mem::size_of::<u64>()),
        );
        if pending_bytes.saturating_add(retained_bytes) > MAX_PENDING_RETAINED_BYTES {
            return Outcome::Fallback(hash);
        }
        let indexes = missing.clone();
        self.pending.insert(
            hash,
            Pending {
                header,
                filled,
                missing,
                retained_bytes,
                deadline: now + PENDING_DEADLINE,
            },
        );
        Outcome::RequestMissing(GetBlockTxn {
            txs_request: BlockTransactionsRequest {
                block_hash: wire_block_hash(hash),
                indexes,
            },
        })
    }

    pub fn receive_blocktxn(&mut self, txn: &BlockTxn, now: Instant) -> Outcome {
        self.prune(now);
        let hash = native_block_hash(txn.transactions.block_hash);
        let Some(mut entry) = self.pending.remove(&hash) else {
            return Outcome::Idle;
        };
        if txn.transactions.transactions.len() != entry.missing.len() {
            return Outcome::Fallback(hash);
        }
        for (slot, tx) in entry.missing.iter().zip(&txn.transactions.transactions) {
            let Some(body) = native_tx(tx) else {
                return Outcome::Fallback(hash);
            };
            let Some(slot) = usize::try_from(*slot)
                .ok()
                .filter(|slot| *slot < entry.filled.len())
            else {
                return Outcome::Fallback(hash);
            };
            entry.filled[slot] = Some(body);
        }
        let filled = std::mem::take(&mut entry.filled);
        let Ok(block) = complete_block(entry.header, filled) else {
            return Outcome::Fallback(hash);
        };
        Outcome::Complete(block)
    }

    pub(crate) fn note_full_block_requested(&mut self, hash: BlockHash) {
        if !self.pending.contains_key(&hash)
            && let Some(entry) = self.recent.iter_mut().find(|entry| entry.hash == hash)
        {
            entry.awaiting_full_block = true;
        }
    }

    pub(crate) fn note_full_block_received(&mut self, hash: BlockHash) {
        if let Some(entry) = self.recent.iter_mut().find(|entry| entry.hash == hash) {
            entry.awaiting_full_block = false;
        }
    }

    pub(crate) fn discard_response(
        &mut self,
        block: DroppedBlock,
        now: Instant,
    ) -> Option<Inventory> {
        let hash = match block {
            DroppedBlock::Body(item @ Inventory::WitnessBlock(hash)) => {
                let hash = native_block_hash(hash);
                self.recent
                    .retain(|entry| entry.hash != hash || !entry.awaiting_full_block);
                return Some(item);
            }
            DroppedBlock::Body(item) => return Some(item),
            DroppedBlock::Transactions(hash) => hash,
        };
        let native_hash = native_block_hash(hash);
        let pending = self.pending.remove(&native_hash);
        if pending.is_some() {
            self.recent.retain(|entry| entry.hash != native_hash);
        }
        if self.pending.is_empty() {
            self.memory_credit = None;
        }
        pending
            .is_some_and(|pending| now < pending.deadline)
            .then_some(Inventory::WitnessBlock(hash))
    }

    pub fn prune(&mut self, now: Instant) {
        self.pending.retain(|_, entry| now < entry.deadline);
        self.recent
            .retain(|entry| now.saturating_duration_since(entry.received) < PENDING_DEADLINE);
    }

    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.pending
            .values()
            .map(|entry| entry.retained_bytes)
            .sum()
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

fn complete_block(header: Header, filled: Vec<Option<Tx>>) -> Result<BlockImage, ()> {
    if filled.iter().any(Option::is_none) {
        return Err(());
    }
    let txs: Vec<Tx> = filled.into_iter().flatten().collect();
    let block = Block { header, txs };
    let txids: Vec<Txid> = block.txs.iter().map(Tx::txid).collect();
    bitcoin_rs_consensus::verify_merkle_root_with_txids(&block, &txids).map_err(|_| ())?;
    if bitcoin_rs_consensus::is_sixty_four_byte_mutation(&block.txs) {
        return Err(());
    }

    let payload_len: usize = block.txs.iter().map(Tx::total_size).sum();
    let total_capacity = 80 + 9 + payload_len;
    let mut raw = Vec::with_capacity(total_capacity);
    bitcoin_rs_consensus::primitives::encode::ConsensusEncode::consensus_encode(
        &block.header,
        &mut raw,
    );
    let tx_count = u64::try_from(block.txs.len()).map_err(|_| ())?;
    raw.extend_from_slice(bitcoin_rs_consensus::primitives::varint::encode(tx_count).as_slice());
    for tx in &block.txs {
        bitcoin_rs_consensus::primitives::encode::ConsensusEncode::consensus_encode(tx, &mut raw);
    }
    BlockImage::from_raw(bytes::Bytes::from(raw)).map_err(|_| ())
}

fn fill_from_hints(
    filled: &mut [Option<Tx>],
    compact: &HeaderAndShortIds,
    identity_is_wtxid: bool,
    keys: (u64, u64),
    hints: &dyn CompactBlockHints,
    retained_bytes: &mut usize,
) -> Result<(), ()> {
    let mut wanted: HashMap<ShortId, usize> = HashMap::new();
    let mut short_id_cursor = 0_usize;
    for (slot, slot_tx) in filled.iter().enumerate() {
        if slot_tx.is_some() {
            continue;
        }
        match compact.short_ids.get(short_id_cursor) {
            Some(short_id) => {
                wanted.insert(*short_id, slot);
                short_id_cursor += 1;
            }
            None => return Err(()),
        }
    }
    if short_id_cursor != compact.short_ids.len() || wanted.len() != compact.short_ids.len() {
        return Err(());
    }
    let mut claims: Vec<Option<(Txid, Wtxid)>> = vec![None; filled.len()];
    let mut retired = vec![false; filled.len()];
    hints.for_each_identity(&mut |txid, wtxid| {
        let identity = if identity_is_wtxid {
            wtxid.as_bytes()
        } else {
            txid.as_bytes()
        };
        let Some(&slot) = wanted.get(&ShortId::with_siphash_keys(identity, keys)) else {
            return;
        };
        if retired[slot] {
            return;
        }
        let Some((claimed_txid, claimed_wtxid)) = claims[slot] else {
            claims[slot] = Some((txid, wtxid));
            return;
        };
        if claimed_txid != txid || claimed_wtxid != wtxid {
            claims[slot] = None;
            retired[slot] = true;
        }
    });
    for (slot, claim) in claims.into_iter().enumerate() {
        let Some((txid, wtxid)) = claim else {
            continue;
        };
        let body = if identity_is_wtxid {
            hints.get_tx_by_wtxid(wtxid)
        } else {
            hints.get_tx_by_txid(txid)
        };
        let Some(body) = body else {
            continue;
        };
        *retained_bytes = retained_bytes.saturating_add(retained_tx_bytes(&body));
        if *retained_bytes > MAX_PENDING_RETAINED_BYTES {
            return Err(());
        }
        filled[slot] = Some(body);
    }
    Ok(())
}

fn retained_tx_bytes(tx: &Tx) -> usize {
    core::mem::size_of::<Tx>().saturating_add(tx.retained_heap_bytes())
}

fn place_prefills(compact: &HeaderAndShortIds, total: usize) -> Option<Vec<Option<Tx>>> {
    let mut filled: Vec<Option<Tx>> = vec![None; total];
    let mut position: usize = 0;
    for prefill in &compact.prefilled_txs {
        let slot = position.checked_add(usize::from(prefill.idx))?;
        if slot >= total {
            return None;
        }
        filled[slot] = Some(native_tx(&prefill.tx)?);
        position = slot + 1;
    }
    Some(filled)
}

pub(crate) fn native_header(reg: &bitcoin::blockdata::block::Header) -> Option<Header> {
    deserialize(&bitcoin::consensus::encode::serialize(reg)).ok()
}
fn native_tx(reg: &bitcoin::Transaction) -> Option<Tx> {
    deserialize(&bitcoin::consensus::encode::serialize(reg)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::peer::COMPACT_BLOCK_VERSION;

    use bitcoin::bip152::{BlockTransactions, PrefilledTransaction};
    use bitcoin::blockdata::block::Block as RegistryBlock;
    use bitcoin::hashes::Hash as _;
    use bitcoin::p2p::message_compact_blocks::{BlockTxn, CmpctBlock};
    use bitcoin_rs_consensus::primitives::{
        Amount, Hash256, LockTime, OutPoint, Sequence, TxIn, TxOut, Witness, consensus_bytes,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    const COLLIDING_PAYLOADS: (u32, u32) = (0x0055_7269, 0x0093_c777);

    struct SetHints {
        txs: Vec<Tx>,
    }

    impl CompactBlockHints for SetHints {
        fn for_each_identity(&self, f: &mut dyn FnMut(Txid, Wtxid)) {
            for tx in &self.txs {
                f(tx.txid(), tx.wtxid());
            }
        }

        fn get_tx_by_txid(&self, txid: Txid) -> Option<Tx> {
            self.txs.iter().find(|tx| tx.txid() == txid).cloned()
        }

        fn get_tx_by_wtxid(&self, wtxid: Wtxid) -> Option<Tx> {
            self.txs.iter().find(|tx| tx.wtxid() == wtxid).cloned()
        }
    }

    struct CountingHints {
        inner: SetHints,
        scans: AtomicUsize,
    }

    impl CompactBlockHints for CountingHints {
        fn for_each_identity(&self, f: &mut dyn FnMut(Txid, Wtxid)) {
            self.scans.fetch_add(1, Ordering::Relaxed);
            self.inner.for_each_identity(f);
        }

        fn get_tx_by_txid(&self, txid: Txid) -> Option<Tx> {
            self.inner.get_tx_by_txid(txid)
        }

        fn get_tx_by_wtxid(&self, wtxid: Wtxid) -> Option<Tx> {
            self.inner.get_tx_by_wtxid(wtxid)
        }
    }

    #[test]
    fn repeated_compact_block_does_not_repeat_mempool_scan() {
        let (_, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 2, 0x51);
        let hints = CountingHints {
            inner: SetHints { txs: Vec::new() },
            scans: AtomicUsize::new(0),
        };
        let mut reconstruction = Reconstruction::new();
        let received_at = now();

        assert!(matches!(
            reconstruction.receive_cmpctblock(&cmpct, 2, &hints, received_at),
            Outcome::RequestMissing(_)
        ));
        assert!(matches!(
            reconstruction.receive_cmpctblock(&cmpct, 2, &hints, received_at),
            Outcome::Idle
        ));
        assert_eq!(hints.scans.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn saturated_pending_state_rejects_before_mempool_scan() {
        let hints = CountingHints {
            inner: SetHints { txs: Vec::new() },
            scans: AtomicUsize::new(0),
        };
        let mut reconstruction = Reconstruction::new();
        let received_at = now();

        for seed in 1_u8..=4 {
            let (_, cmpct) =
                sample_cmpct(vec![test_tx(seed), test_tx(seed + 10)], 2, u64::from(seed));
            assert!(matches!(
                reconstruction.receive_cmpctblock(&cmpct, 2, &hints, received_at),
                Outcome::RequestMissing(_)
            ));
        }
        let (_, extra) = sample_cmpct(vec![test_tx(5), test_tx(15)], 2, 5);
        assert!(matches!(
            reconstruction.receive_cmpctblock(&extra, 2, &hints, received_at),
            Outcome::Fallback(_)
        ));
        assert_eq!(
            hints.scans.load(Ordering::Relaxed),
            MAX_PENDING_RECONSTRUCTIONS,
            "no hint scan may run after the pending cap is reached"
        );
    }

    #[test]
    fn replay_dedup_spans_more_than_sixty_four_blocks_until_the_deadline() {
        let hints = CountingHints {
            inner: SetHints { txs: Vec::new() },
            scans: AtomicUsize::new(0),
        };
        let mut reconstruction = Reconstruction::new();
        let received_at = now();
        let (_, first) = sample_cmpct(vec![test_tx(0)], 2, 0);
        assert!(matches!(
            reconstruction.receive_cmpctblock(&first, 2, &hints, received_at),
            Outcome::Complete(_)
        ));
        for seed in 1_u8..=100 {
            let (_, cmpct) = sample_cmpct(vec![test_tx(seed)], 2, u64::from(seed));
            reconstruction.receive_cmpctblock(&cmpct, 2, &hints, received_at);
        }
        let scanned = hints.scans.load(Ordering::Relaxed);
        assert_eq!(scanned, 101);

        assert!(matches!(
            reconstruction.receive_cmpctblock(&first, 2, &hints, received_at),
            Outcome::Idle
        ));
        assert_eq!(hints.scans.load(Ordering::Relaxed), scanned);

        let expired = received_at + PENDING_DEADLINE + core::time::Duration::from_secs(1);
        reconstruction.receive_cmpctblock(&first, 2, &hints, expired);
        assert_eq!(hints.scans.load(Ordering::Relaxed), scanned + 1);
    }

    fn sixty_four_byte_tx(byte: u8) -> Tx {
        let mut tx = test_tx(byte);
        tx.outputs[0].script_pubkey = vec![byte; 3].into();
        assert_eq!(tx.base_size(), 64, "fixture must be a Merkle node's size");
        tx
    }

    fn test_coinbase(byte: u8) -> Tx {
        let mut tx = test_tx(byte);
        tx.inputs[0].previous_output = OutPoint::null();
        assert!(tx.is_coinbase(), "fixture must be a coinbase");
        tx
    }

    fn test_tx(byte: u8) -> Tx {
        Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from(Hash256::from_le_bytes(&[byte; 32])),
                    vout: 0,
                },
                script_sig: vec![byte].into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![byte].into(),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    fn registry_tx(tx: &Tx) -> bitcoin::Transaction {
        bitcoin::consensus::encode::deserialize(&consensus_bytes(tx))
            .unwrap_or_else(|error| panic!("test tx must bridge: {error}"))
    }

    fn registry_block(native: &Block) -> RegistryBlock {
        bitcoin::consensus::encode::deserialize(&consensus_bytes(native))
            .unwrap_or_else(|error| panic!("test block must bridge: {error}"))
    }

    fn conforming_block(txs: Vec<Tx>) -> Block {
        let mut native = Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::from(Hash256::from_le_bytes(&[0xab; 32])),
                merkle_root: Hash256::default(),
                time: 7,
                bits: bitcoin_rs_consensus::primitives::CompactTarget::from_consensus(0x207fffff),
                nonce: 9,
            },
            txs,
        };
        let root = registry_block(&native)
            .compute_merkle_root()
            .unwrap_or_else(|| panic!("a non-empty block has a merkle root"));
        native.header.merkle_root = Hash256::from_le_bytes(&root.to_byte_array());
        assert_eq!(
            registry_block(&native).header.merkle_root,
            root,
            "merkle bytes must bridge losslessly"
        );
        native
    }

    fn compact_of(native: &Block, version: u64, nonce: u64) -> CmpctBlock {
        let version =
            u32::try_from(version).unwrap_or_else(|error| panic!("version fits u32: {error}"));
        let compact = HeaderAndShortIds::from_block(&registry_block(native), nonce, version, &[])
            .unwrap_or_else(|error| panic!("sample compact block must build: {error}"));
        CmpctBlock {
            compact_block: compact,
        }
    }

    fn sample_cmpct(txs: Vec<Tx>, version: u64, nonce: u64) -> (Block, CmpctBlock) {
        let native = conforming_block(txs);
        let cmpct = compact_of(&native, version, nonce);
        (native, cmpct)
    }

    fn cmpct_with_slots(native: &Block, nonce: u64, short_ids: Vec<ShortId>) -> CmpctBlock {
        CmpctBlock {
            compact_block: HeaderAndShortIds {
                header: registry_block(native).header,
                nonce,
                short_ids,
                prefilled_txs: vec![PrefilledTransaction {
                    idx: 0,
                    tx: registry_tx(&native.txs[0]),
                }],
            },
        }
    }

    fn wtxid_short_id(native: &Block, nonce: u64, tx: &Tx) -> ShortId {
        let keys = ShortId::calculate_siphash_keys(&registry_block(native).header, nonce);
        ShortId::with_siphash_keys(tx.wtxid().as_bytes(), keys)
    }

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn v2_compact_block_with_all_txs_hinted_reconstructs_completely() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2), test_tx(3)], 2, 0x1234);
        let hints = SetHints {
            txs: native.txs.clone(),
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());

        let Outcome::Complete(image) = outcome else {
            panic!("expected complete reconstruction, got {outcome:?}");
        };
        let block = image.materialize();
        assert_eq!(block.block_hash(), native.block_hash());
        assert_eq!(block.txs, native.txs);
    }

    #[test]
    fn v1_compact_block_matches_by_txid() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 1, 0x4321);
        let hints = SetHints {
            txs: native.txs.clone(),
        };
        let mut reconstruction = Reconstruction::new();

        let outcome = reconstruction.receive_cmpctblock(&cmpct, 1, &hints, now());

        let Outcome::Complete(image) = outcome else {
            panic!("expected complete reconstruction, got {outcome:?}");
        };
        let block = image.materialize();
        assert_eq!(
            block.txs.iter().map(Tx::txid).collect::<Vec<_>>(),
            native.txs.iter().map(Tx::txid).collect::<Vec<_>>()
        );
    }

    #[test]
    fn missing_tx_requests_getblocktxn_and_completes_on_blocktxn() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2), test_tx(3)], 2, 0x99);
        let hints = SetHints {
            txs: vec![native.txs[0].clone(), native.txs[2].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected getblocktxn request, got {outcome:?}");
        };
        assert_eq!(request.txs_request.indexes, vec![1]);
        assert_eq!(
            request.txs_request.block_hash,
            wire_block_hash(native.block_hash())
        );

        let txn = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(2))],
            },
        };
        let outcome = reconstruction.receive_blocktxn(&txn, now());
        let Outcome::Complete(image) = outcome else {
            panic!("expected complete reconstruction, got {outcome:?}");
        };
        let block = image.materialize();
        assert_eq!(block.txs, native.txs);
    }

    #[test]
    fn missing_txs_request_ordered_getblocktxn_and_complete_on_blocktxn() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2), test_tx(3)], 2, 0x9a);
        let hints = SetHints {
            txs: vec![native.txs[0].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected getblocktxn request, got {outcome:?}");
        };
        assert_eq!(request.txs_request.indexes, vec![1, 2]);

        let txn = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(2)), registry_tx(&test_tx(3))],
            },
        };
        let outcome = reconstruction.receive_blocktxn(&txn, now());
        let Outcome::Complete(image) = outcome else {
            panic!("expected complete reconstruction, got {outcome:?}");
        };
        let block = image.materialize();
        assert_eq!(block.txs, native.txs);
    }

    // BUD-07, P2P-01
    #[test]
    fn discarded_blocktxn_releases_only_a_matching_live_reconstruction()
    -> Result<(), crate::test_support::TestError> {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 2, 0x77);
        let hints = SetHints { txs: Vec::new() };
        let hash = native.block_hash();
        let wire_hash = wire_block_hash(hash);
        let response = DroppedBlock::Transactions(wire_hash);
        let body = Inventory::WitnessBlock(wire_hash);
        let start = now();
        let memory = std::sync::Arc::new(crate::inbound::block_memory::BlockMemory::default());
        let capacity = memory.ledger().capacity();
        for (discarded_at, live) in [(start, true), (start + PENDING_DEADLINE, false)] {
            let mut reconstruction = Reconstruction::new();
            assert!(matches!(
                reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, start),
                Outcome::RequestMissing(_)
            ));
            assert!(matches!(
                reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, start),
                Outcome::Idle
            ));
            reconstruction.memory_credit = Some(memory.try_reserve(capacity)?);
            assert_eq!(
                reconstruction.discard_response(DroppedBlock::Body(body), start),
                Some(body)
            );
            assert!(matches!(
                reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, start),
                Outcome::Idle
            ));
            assert_eq!(
                reconstruction.discard_response(
                    DroppedBlock::Transactions(bitcoin::BlockHash::all_zeros()),
                    discarded_at,
                ),
                None
            );
            assert_eq!(reconstruction.pending_len(), 1);
            assert!(reconstruction.memory_credit.is_some());
            assert_eq!(
                reconstruction.discard_response(response, discarded_at),
                live.then_some(body)
            );
            assert_eq!(reconstruction.pending_len(), 0);
            drop(memory.try_reserve(capacity)?);
            assert_eq!(
                reconstruction.discard_response(response, discarded_at),
                None
            );

            let outcome = reconstruction.receive_cmpctblock(
                &cmpct,
                COMPACT_BLOCK_VERSION,
                &hints,
                discarded_at,
            );
            let Outcome::RequestMissing(request) = outcome else {
                panic!("expected retry to request missing transactions, got {outcome:?}");
            };
            assert_eq!(request.txs_request.indexes, vec![1]);

            let txn = BlockTxn {
                transactions: BlockTransactions {
                    block_hash: request.txs_request.block_hash,
                    transactions: vec![registry_tx(&native.txs[1])],
                },
            };
            let outcome = reconstruction.receive_blocktxn(&txn, discarded_at);
            let Outcome::Complete(image) = outcome else {
                panic!("expected retry blocktxn to complete, got {outcome:?}");
            };
            let block = image.materialize();
            assert_eq!(block.txs, native.txs);
            assert_eq!(block.block_hash(), hash);
            assert_eq!(
                reconstruction.discard_response(response, discarded_at),
                None
            );
            assert_eq!(
                reconstruction.discard_response(DroppedBlock::Body(body), discarded_at),
                Some(body)
            );
            assert!(matches!(
                reconstruction.receive_cmpctblock(
                    &cmpct,
                    COMPACT_BLOCK_VERSION,
                    &hints,
                    discarded_at
                ),
                Outcome::Idle
            ));
        }
        Ok(())
    }

    #[test]
    fn mismatched_blocktxn_falls_back() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 2, 0x77);
        let hints = SetHints {
            txs: vec![native.txs[0].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected getblocktxn request, got {outcome:?}");
        };

        let wrong_size = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![],
            },
        };
        let outcome = reconstruction.receive_blocktxn(&wrong_size, now());
        assert!(matches!(outcome, Outcome::Fallback(_)));

        let late = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&late, now()),
            Outcome::Idle
        ));
    }

    #[test]
    fn stale_or_expired_blocktxn_is_idle_and_state_is_released() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 2, 0x55);
        let hints = SetHints {
            txs: vec![native.txs[0].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let sent_at = now();
        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, sent_at);
        assert!(matches!(outcome, Outcome::RequestMissing(_)));

        let unknown = BlockTxn {
            transactions: BlockTransactions {
                block_hash: wire_block_hash(BlockHash::from(Hash256::from_le_bytes(&[9; 32]))),
                transactions: vec![registry_tx(&test_tx(2))],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&unknown, sent_at),
            Outcome::Idle
        ));

        let expired_at = sent_at + PENDING_DEADLINE;
        let delayed = BlockTxn {
            transactions: BlockTransactions {
                block_hash: wire_block_hash(native.block_hash()),
                transactions: vec![registry_tx(&test_tx(2))],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&delayed, expired_at),
            Outcome::Idle
        ));
    }

    #[test]
    fn cmpctblock_missing_above_the_request_bound_falls_back() {
        let hints = SetHints { txs: Vec::new() };
        let mut reconstruction = Reconstruction::new();

        let (_, cmpct) = sample_cmpct((0_u8..130).map(test_tx).collect(), 2, 0x1234);
        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        assert!(matches!(outcome, Outcome::Fallback(_)));

        let (_, cmpct) = sample_cmpct((0_u8..129).map(test_tx).collect(), 2, 0x1234);
        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected a missing-list request at the bound, got {outcome:?}");
        };
        assert_eq!(request.txs_request.indexes.len(), MAX_REQUESTED_MISSING);
    }

    #[test]
    fn dropped_duplicate_full_body_does_not_reopen_a_delivered_fallback() {
        let (native, compact) = sample_cmpct((0_u8..130).map(test_tx).collect(), 2, 0x1234);
        let hash = native.block_hash();
        let inventory = Inventory::WitnessBlock(wire_block_hash(hash));
        let hints = SetHints { txs: Vec::new() };
        let mut reconstruction = Reconstruction::new();
        let received = now();

        assert!(matches!(
            reconstruction.receive_cmpctblock(&compact, 2, &hints, received),
            Outcome::Fallback(fallback) if fallback == hash
        ));
        reconstruction.note_full_block_requested(hash);
        reconstruction.note_full_block_received(hash);
        assert_eq!(
            reconstruction.discard_response(DroppedBlock::Body(inventory), received),
            Some(inventory)
        );
        assert!(matches!(
            reconstruction.receive_cmpctblock(&compact, 2, &hints, received),
            Outcome::Idle
        ));
    }

    fn colliding_tx_bytes(branch: u8, payload: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.push(1);
        let mut previous = [branch; 32];
        previous[0] = 0;
        bytes.extend_from_slice(&previous);
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&1_000_u64.to_le_bytes());
        bytes.push(6);
        bytes.extend_from_slice(&[0x6a, 0x04]);
        bytes.extend_from_slice(&payload.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes
    }

    fn colliding_hint_pair(native: &Block, nonce: u64) -> (Tx, Tx, ShortId) {
        let keys = ShortId::calculate_siphash_keys(&registry_block(native).header, nonce);
        let (first_payload, second_payload) = COLLIDING_PAYLOADS;
        let first_bytes = colliding_tx_bytes(0x11, first_payload);
        let second_bytes = colliding_tx_bytes(0x22, second_payload);
        let short_id = |bytes: &[u8]| {
            ShortId::with_siphash_keys(
                &bitcoin::hashes::sha256d::Hash::hash(bytes).to_byte_array(),
                keys,
            )
        };
        let sid = short_id(&first_bytes);
        assert_eq!(
            sid,
            short_id(&second_bytes),
            "precomputed fixture must actually collide"
        );
        let first = deserialize::<Tx>(&first_bytes)
            .unwrap_or_else(|error| panic!("fixture decodes: {error}"));
        let second = deserialize::<Tx>(&second_bytes)
            .unwrap_or_else(|error| panic!("fixture decodes: {error}"));
        (first, second, sid)
    }

    #[test]
    fn colliding_hint_requests_only_its_slot() {
        let native = conforming_block(vec![test_tx(1), test_tx(2), test_tx(3)]);
        let (first, second, collided) = colliding_hint_pair(&native, 0x515);
        let unrelated = wtxid_short_id(&native, 0x515, &native.txs[2]);
        let hints = SetHints {
            txs: vec![first.clone(), second, native.txs[2].clone(), first],
        };
        let mut reconstruction = Reconstruction::new();
        let cmpct = cmpct_with_slots(&native, 0x515, vec![collided, unrelated]);

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());

        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected a getblocktxn request for the collided slot, got {outcome:?}");
        };
        assert_eq!(request.txs_request.indexes, vec![1]);
        assert_eq!(
            reconstruction.retained_bytes(),
            2 * 6
                + 3 * core::mem::size_of::<Option<Tx>>()
                + core::mem::size_of::<u64>()
                + [&native.txs[0], &native.txs[2]]
                    .into_iter()
                    .map(|tx| core::mem::size_of::<Tx>() + tx.retained_heap_bytes())
                    .sum::<usize>()
        );

        let txn = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&native.txs[1])],
            },
        };
        let outcome = reconstruction.receive_blocktxn(&txn, now());
        let Outcome::Complete(image) = outcome else {
            panic!("expected the collided slot's blocktxn to complete, got {outcome:?}");
        };
        let block = image.materialize();
        assert_eq!(block.txs, native.txs);
    }

    #[test]
    fn duplicate_declared_short_ids_fall_back() {
        let native = conforming_block(vec![test_tx(1), test_tx(2), test_tx(3)]);
        let duplicated = wtxid_short_id(&native, 0x71, &native.txs[1]);
        let hints = SetHints {
            txs: native.txs.clone(),
        };
        let mut reconstruction = Reconstruction::new();
        let cmpct = cmpct_with_slots(&native, 0x71, vec![duplicated, duplicated]);

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());

        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "duplicate declared short IDs must fall back, got {outcome:?}"
        );
    }

    struct WalkGuardedHints {
        inner: SetHints,
        walking: AtomicBool,
        nested: AtomicUsize,
    }

    impl WalkGuardedHints {
        fn note_lookup(&self) {
            if !self.walking.load(Ordering::SeqCst) {
                return;
            }
            self.nested.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl CompactBlockHints for WalkGuardedHints {
        fn for_each_identity(&self, f: &mut dyn FnMut(Txid, Wtxid)) {
            self.walking.store(true, Ordering::SeqCst);
            self.inner.for_each_identity(f);
            self.walking.store(false, Ordering::SeqCst);
        }

        fn get_tx_by_txid(&self, txid: Txid) -> Option<Tx> {
            self.note_lookup();
            self.inner.get_tx_by_txid(txid)
        }

        fn get_tx_by_wtxid(&self, wtxid: Wtxid) -> Option<Tx> {
            self.note_lookup();
            self.inner.get_tx_by_wtxid(wtxid)
        }
    }

    #[test]
    fn hint_bodies_are_fetched_outside_the_identity_walk() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2), test_tx(3)], 2, 0x77);
        let hints = WalkGuardedHints {
            inner: SetHints { txs: native.txs },
            walking: AtomicBool::new(false),
            nested: AtomicUsize::new(0),
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());

        assert!(
            matches!(outcome, Outcome::Complete(_)),
            "the reconstruction must still complete, got {outcome:?}"
        );
        assert_eq!(
            hints.nested.load(Ordering::SeqCst),
            0,
            "a body lookup inside the identity walk re-enters the pool read lock"
        );
    }

    #[test]
    fn compact_completion_merkle_mismatch_falls_back() {
        let txs = vec![test_tx(1), test_tx(2)];
        let header = Header {
            version: 1,
            prev_blockhash: BlockHash::from(Hash256::from_le_bytes(&[0xab; 32])),
            merkle_root: Hash256::from_le_bytes(&[0; 32]),
            time: 7,
            bits: bitcoin_rs_consensus::primitives::CompactTarget::from_consensus(0x207f_ffff),
            nonce: 9,
        };
        let bridged =
            bitcoin::consensus::encode::deserialize::<RegistryBlock>(&consensus_bytes(&Block {
                header,
                txs: txs.clone(),
            }))
            .unwrap_or_else(|error| panic!("sample block must decode: {error}"));
        let compact = HeaderAndShortIds::from_block(&bridged, 0x77, 2, &[])
            .unwrap_or_else(|error| panic!("sample compact block must build: {error}"));
        let hints = SetHints { txs };
        let mut reconstruction = Reconstruction::new();

        let outcome = reconstruction.receive_cmpctblock(
            &CmpctBlock {
                compact_block: compact,
            },
            COMPACT_BLOCK_VERSION,
            &hints,
            now(),
        );

        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "a merkle mismatch must never complete, got {outcome:?}"
        );
    }

    #[test]
    fn duplicate_final_transaction_completion_falls_back() {
        let native = conforming_block(vec![test_tx(1), test_tx(2), test_tx(3)]);
        let mut mutated = native.clone();
        mutated.txs.push(native.txs[2].clone());
        assert_eq!(
            registry_block(&mutated).compute_merkle_root(),
            registry_block(&native).compute_merkle_root(),
            "fixture must reproduce the duplicate-final-transaction collision"
        );

        let compact = HeaderAndShortIds {
            header: registry_block(&native).header,
            nonce: 0x77,
            short_ids: vec![
                wtxid_short_id(&native, 0x77, &native.txs[1]),
                wtxid_short_id(&native, 0x77, &native.txs[2]),
            ],
            prefilled_txs: vec![
                PrefilledTransaction {
                    idx: 0,
                    tx: registry_tx(&native.txs[0]),
                },
                PrefilledTransaction {
                    idx: 2,
                    tx: registry_tx(&native.txs[2]),
                },
            ],
        };
        let hints = SetHints {
            txs: vec![native.txs[1].clone(), native.txs[2].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome = reconstruction.receive_cmpctblock(
            &CmpctBlock {
                compact_block: compact,
            },
            COMPACT_BLOCK_VERSION,
            &hints,
            now(),
        );

        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "a mutated completion must fall back, got {outcome:?}"
        );
    }

    #[test]
    fn sixty_four_byte_transaction_without_coinbase_completion_falls_back() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), sixty_four_byte_tx(2)], 2, 0x7a);
        assert!(
            !native.txs[0].is_coinbase(),
            "fixture body must have no coinbase"
        );
        let hints = SetHints { txs: native.txs };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());

        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "a coinbase-less body with a 64-byte transaction must fall back, got {outcome:?}"
        );
    }

    #[test]
    fn sixty_four_byte_transaction_completed_by_blocktxn_falls_back() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), sixty_four_byte_tx(2)], 2, 0x7b);
        let hints = SetHints {
            txs: vec![native.txs[0].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected a getblocktxn request, got {outcome:?}");
        };
        assert_eq!(request.txs_request.indexes, vec![1]);

        let txn = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&native.txs[1])],
            },
        };
        let outcome = reconstruction.receive_blocktxn(&txn, now());
        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "the blocktxn completion must take the same fallback, got {outcome:?}"
        );
    }

    #[test]
    fn sixty_four_byte_transaction_beside_a_coinbase_completes() {
        let (native, cmpct) = sample_cmpct(vec![test_coinbase(1), sixty_four_byte_tx(2)], 2, 0x7c);
        let hints = SetHints {
            txs: native.txs.clone(),
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());

        let Outcome::Complete(image) = outcome else {
            panic!("a body with a coinbase is not a mutation, got {outcome:?}");
        };
        let block = image.materialize();
        assert_eq!(block.txs, native.txs);
    }

    #[test]
    fn blocktxn_merkle_mismatch_falls_back() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 2, 0x78);
        let hints = SetHints {
            txs: vec![native.txs[0].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected a getblocktxn request, got {outcome:?}");
        };

        let wrong_body = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(9))],
            },
        };
        let outcome = reconstruction.receive_blocktxn(&wrong_body, now());
        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "a wrong-body completion must fall back, got {outcome:?}"
        );

        let late = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(2))],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&late, now()),
            Outcome::Idle
        ));
    }

    #[test]
    fn failed_verification_releases_retained_bytes() {
        let (native, cmpct) = sample_cmpct(vec![test_tx(1), test_tx(2)], 2, 0x78);
        let hints = SetHints {
            txs: vec![native.txs[0].clone()],
        };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected a getblocktxn request, got {outcome:?}");
        };
        assert!(
            reconstruction.retained_bytes() > 0,
            "the pending entry must charge its bodies"
        );

        let wrong_body = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(9))],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&wrong_body, now()),
            Outcome::Fallback(_)
        ));
        assert_eq!(
            reconstruction.retained_bytes(),
            0,
            "a failed verification keeps no body behind"
        );

        let late = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(2))],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&late, now()),
            Outcome::Idle
        ));
    }

    #[test]
    fn failed_blocktxn_completion_releases_retained_byte_budget() {
        let mut first_prefill = test_tx(1);
        first_prefill.outputs[0].script_pubkey = vec![1; 4_300_000].into();
        let (first_block, first_cmpct) =
            sample_cmpct(vec![first_prefill, test_tx(2)], COMPACT_BLOCK_VERSION, 0x78);
        let hints = SetHints { txs: vec![] };
        let mut reconstruction = Reconstruction::new();

        let outcome =
            reconstruction.receive_cmpctblock(&first_cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        let Outcome::RequestMissing(request) = outcome else {
            panic!("expected a getblocktxn request, got {outcome:?}");
        };
        let wrong_body = BlockTxn {
            transactions: BlockTransactions {
                block_hash: request.txs_request.block_hash,
                transactions: vec![registry_tx(&test_tx(9))],
            },
        };
        assert!(matches!(
            reconstruction.receive_blocktxn(&wrong_body, now()),
            Outcome::Fallback(_)
        ));
        drop(first_block);
        drop(first_cmpct);

        let mut second_prefill = test_tx(3);
        second_prefill.outputs[0].script_pubkey = vec![3; 4_300_000].into();
        let (_second_block, second_cmpct) = sample_cmpct(
            vec![second_prefill, test_tx(4)],
            COMPACT_BLOCK_VERSION,
            0x79,
        );
        let outcome =
            reconstruction.receive_cmpctblock(&second_cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        assert!(
            matches!(outcome, Outcome::RequestMissing(_)),
            "a failed completion must release retained-byte capacity, got {outcome:?}"
        );
    }

    #[test]
    fn reconstruction_falls_back_on_oversized_block_tx_count_and_budget_overflow() {
        let mut reconstruction = Reconstruction::new();
        let hints = SetHints { txs: vec![] };
        let (first_block, first_cmpct) =
            sample_cmpct(vec![test_tx(1), test_tx(2)], COMPACT_BLOCK_VERSION, 0x11);
        let outcome =
            reconstruction.receive_cmpctblock(&first_cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        assert!(matches!(outcome, Outcome::RequestMissing(_)));
        drop(first_block);

        let (_second_block, mut second_cmpct) =
            sample_cmpct(vec![test_tx(3), test_tx(4)], COMPACT_BLOCK_VERSION, 0x22);
        second_cmpct.compact_block.short_ids =
            vec![bitcoin::bip152::ShortId::from([1u8; 6]); MAX_BLOCK_TX_COUNT + 1];
        let outcome =
            reconstruction.receive_cmpctblock(&second_cmpct, COMPACT_BLOCK_VERSION, &hints, now());
        assert!(
            matches!(outcome, Outcome::Fallback(_)),
            "oversized block tx count must fall back, got {outcome:?}"
        );
    }

    #[test]
    fn blocktxn_wrong_counts_and_failures_release_retained_budget() {
        for failure_case in 0..4 {
            let mut prefill = test_tx(1);
            prefill.outputs[0].script_pubkey = vec![1; 100_000].into();
            let (_block, cmpct) = sample_cmpct(
                vec![prefill, test_tx(2)],
                COMPACT_BLOCK_VERSION,
                0x30 + failure_case,
            );
            let hints = SetHints { txs: vec![] };
            let mut reconstruction = Reconstruction::new();

            let outcome =
                reconstruction.receive_cmpctblock(&cmpct, COMPACT_BLOCK_VERSION, &hints, now());
            let Outcome::RequestMissing(request) = outcome else {
                panic!("expected request missing, got {outcome:?}");
            };
            assert!(reconstruction.retained_bytes() > 0);

            let txn = match failure_case {
                0 => BlockTxn {
                    transactions: BlockTransactions {
                        block_hash: request.txs_request.block_hash,
                        transactions: vec![],
                    },
                },
                1 => BlockTxn {
                    transactions: BlockTransactions {
                        block_hash: request.txs_request.block_hash,
                        transactions: vec![registry_tx(&test_tx(2)), registry_tx(&test_tx(3))],
                    },
                },
                2 => BlockTxn {
                    transactions: BlockTransactions {
                        block_hash: request.txs_request.block_hash,
                        transactions: vec![registry_tx(&test_tx(99))],
                    },
                },
                _ => BlockTxn {
                    transactions: BlockTransactions {
                        block_hash: request.txs_request.block_hash,
                        transactions: vec![registry_tx(&sixty_four_byte_tx(2))],
                    },
                },
            };

            let outcome = reconstruction.receive_blocktxn(&txn, now());
            assert!(
                matches!(outcome, Outcome::Fallback(_)),
                "case {failure_case} must fall back, got {outcome:?}"
            );
            assert_eq!(
                reconstruction.retained_bytes(),
                0,
                "case {failure_case} must release retained bytes"
            );
        }
    }
}
