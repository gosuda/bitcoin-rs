#[cfg(test)]
type HistoryAnswer = Vec<(Vec<u8>, Vec<u8>)>;

use super::format;
use super::{Coverage, IndexGeneration, meta_gen_key};
use crate::types::{
    HashPrefixRow, SPENDING_RECORD_KEY_LEN, ScriptHash, ScriptHashRow, ScriptHistoryOccurrence,
    SpendingPrefixRow, TxPosition, TxPositionValue, TxidRow,
};
use crate::{
    BasicFilter, FundingTransaction, FundingTransactionScan, IndexCapability, IndexError,
    IndexWatermark, ScriptLiveRow, ScriptLiveScan, TxIndexPage, TxIndexScan, TxIndexScanRow,
    TxIndexSnapshot,
};
use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, Txid};
use bitcoin_rs_storage::{ColumnFamily, KvSnapshot, PrefixScan, PrefixScanLimit, StorageError};
use std::cmp::Reverse;
use std::collections::binary_heap::PeekMut;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::ops::ControlFlow;
use zerocopy::IntoBytes as _;

const HISTORY_POST_ROW_BYTES: usize =
    format::SCRIPT_POST_KEY_LEN + format::MAX_HISTORY_POST_VALUE_BYTES;
pub(crate) const HISTORY_POSTING_SCRATCH_BYTES: usize = HISTORY_POST_ROW_BYTES
    + format::HISTORY_POST_DECODE_BYTES
    + format::TX_ORDINAL_KEY_LEN
    + format::TX_ORDINAL_VALUE_LEN
    + format::SCRIPT_DICT_VALUE_LEN;

fn bounded_history_error(error: bitcoin_rs_storage::BoundedReadError) -> IndexError {
    match error {
        bitcoin_rs_storage::BoundedReadError::Limit { .. } => {
            malformed("script-history source width")
        }
        error => StorageError::backend(error).into(),
    }
}

const RECORD_ROW_LIMIT: usize = 4_000_000;

const TX_DIR_CHUNK_ROWS: usize = 1_024;
const TX_DIR_ROW_BYTES: usize = format::TX_DIR_KEY_LEN + format::TX_DIR_VALUE_LEN;
const TX_ORDINAL_ROW_BYTES: usize = format::TX_ORDINAL_KEY_LEN + format::TX_ORDINAL_VALUE_LEN;

struct TxidRowStream {
    scope: Scope,
    from: Vec<u8>,
    rows: VecDeque<(Vec<u8>, Vec<u8>)>,
    exhausted: bool,
}

impl TxidRowStream {
    fn new(scope: Scope, start: &[u8]) -> Self {
        let mut from = scope.txid_prefix().to_vec();
        from.extend_from_slice(start);
        Self {
            scope,
            from,
            rows: VecDeque::new(),
            exhausted: false,
        }
    }

    fn head_prefix(&self) -> Option<[u8; 8]> {
        let (key, _) = self.rows.front()?;
        format::decode_tx_dir_key(key).map(|(_, prefix, _)| prefix)
    }
}

fn refill_txid_rows(kv: &dyn KvSnapshot, stream: &mut TxidRowStream) -> Result<(), IndexError> {
    while stream.rows.is_empty() && !stream.exhausted {
        let scan = kv.scan_prefix_from_bounded(
            ColumnFamily::TxDir,
            &stream.scope.txid_prefix(),
            &stream.from,
            PrefixScanLimit {
                max_rows: TX_DIR_CHUNK_ROWS,
                max_bytes: usize::MAX,
            },
        )?;
        stream.exhausted = scan.complete;
        let Some((last, _)) = scan.rows.last() else {
            break;
        };
        stream.from = last.clone();
        stream.from.push(0);
        for (key, value) in scan.rows {
            format::decode_tx_dir_key(&key).ok_or_else(|| malformed("tx_dir key"))?;
            stream.rows.push_back((key, value));
        }
    }
    Ok(())
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct SpendHead {
    identity: [u8; SPENDING_RECORD_KEY_LEN],
    stream: usize,
    row: bitcoin_rs_storage::KvPair,
}

struct SpendRowStream {
    scope: Scope,
    from: Vec<u8>,
    rows: std::vec::IntoIter<bitcoin_rs_storage::KvPair>,
    prefetch: usize,
    exhausted: bool,
}

impl SpendRowStream {
    fn new(scope: Scope, after: Option<&[u8]>, prefetch: usize) -> Self {
        let mut from = scope.prefix().to_vec();
        if let Some(after) = after {
            from.extend_from_slice(after);
            from.extend_from_slice(&[u8::MAX; size_of::<u32>() + 1]);
        }
        Self {
            scope,
            from,
            rows: Default::default(),
            prefetch,
            exhausted: false,
        }
    }

    fn next(
        &mut self,
        kv: &dyn KvSnapshot,
        stream: usize,
    ) -> Result<Option<SpendHead>, IndexError> {
        if self.rows.len() == 0 && !self.exhausted {
            let scan = kv.scan_prefix_from_bounded(
                ColumnFamily::SpendDir,
                &self.scope.prefix(),
                &self.from,
                PrefixScanLimit {
                    max_rows: self.prefetch,
                    max_bytes: 64 * 1024,
                },
            )?;
            self.exhausted = scan.complete;
            if !scan.complete {
                let (last, _) = scan
                    .rows
                    .last()
                    .ok_or_else(|| malformed("spend_dir scan made no progress"))?;
                self.from.clone_from(last);
                self.from.push(0);
            }
            self.rows = scan.rows.into_iter();
        }
        let Some(row) = self.rows.next() else {
            return Ok(None);
        };
        Ok(Some(SpendHead {
            identity: spend_identity(&row.0)?,
            stream,
            row,
        }))
    }
}

/// The record identity of one spend row: the outpoint prefix, the output index, and
/// the spending height. Rows that differ only in the spending ordinal share it.
fn spend_identity(key: &[u8]) -> Result<[u8; SPENDING_RECORD_KEY_LEN], IndexError> {
    format::decode_spend_dir_key(key).ok_or_else(|| malformed("spend_dir key"))?;
    key.get(8..8 + SPENDING_RECORD_KEY_LEN)
        .and_then(|identity| identity.try_into().ok())
        .ok_or_else(|| malformed("spend_dir identity"))
}

/// Newest-ordinal-first walk of one script's postings inside one scope.
struct PostingsCursor {
    scope: Scope,
    script_id: u32,
    postings: VecDeque<(u32, u8)>,
    seek: Vec<u8>,
    entries_done: bool,
}

impl PostingsCursor {
    fn new(scope: Scope, script_id: u32, bound: Option<u32>) -> Self {
        let mut seek = scope.prefix().to_vec();
        seek.extend_from_slice(&script_id.to_be_bytes());
        if let Some(bound) = bound {
            seek =
                format::encode_script_post_chunk_key(scope.segment_id(), script_id, bound).to_vec();
        }
        Self {
            scope,
            script_id,
            postings: VecDeque::new(),
            seek,
            entries_done: false,
        }
    }

    fn step(&mut self, kv: &dyn KvSnapshot) -> Result<Option<(u32, u8)>, IndexError> {
        while self.postings.is_empty() {
            if self.entries_done {
                break;
            }
            match self.scope {
                Scope::Tail { .. } => self.step_tail(kv)?,
                Scope::Sealed { .. } => self.step_sealed(kv)?,
            }
        }
        Ok(self.postings.pop_front())
    }

    fn step_tail(&mut self, kv: &dyn KvSnapshot) -> Result<(), IndexError> {
        if self.entries_done {
            return Ok(());
        }
        let mut prefix = self.scope.prefix().to_vec();
        prefix.extend_from_slice(&self.script_id.to_be_bytes());
        let mut all = Vec::new();
        for entry in kv.iter_prefix(ColumnFamily::ScriptPost, &prefix)? {
            let (_key, value) = entry?;
            let items = format::decode_posting_items(&value)
                .ok_or_else(|| malformed("script_post value"))?;
            for item in items {
                all.push((item.delta_ordinal, item.flags));
            }
        }
        all.reverse();
        self.postings.extend(all);
        self.entries_done = true;
        Ok(())
    }

    fn step_sealed(&mut self, kv: &dyn KvSnapshot) -> Result<(), IndexError> {
        let scan = kv.scan_prefix_from_bounded(
            ColumnFamily::ScriptPost,
            &self.seek[..12],
            &self.seek,
            PrefixScanLimit {
                max_rows: 1,
                max_bytes: usize::MAX,
            },
        )?;
        let Some((key, value)) = scan.rows.into_iter().next() else {
            self.entries_done = true;
            return Ok(());
        };
        let (_gen, _script, base) = format::decode_script_post_chunk_key(&key)
            .ok_or_else(|| malformed("script_post key"))?;
        let postings = format::decode_chunk_postings(base, &value)
            .ok_or_else(|| malformed("script_post value"))?;
        self.postings.extend(postings.into_iter().rev());
        self.seek = key;
        self.seek.push(0);
        Ok(())
    }
}

/// One (script, scope) pair's occurrences, newest height first; a page holds at most one height group per stream.
struct OccurrenceStream<'a> {
    snapshot: &'a SegmentSnapshot<'a>,
    query: ScriptQuery,
    postings: PostingsCursor,
    peeked: Option<(u32, ScriptHistoryOccurrence)>,
}

impl<'a> OccurrenceStream<'a> {
    fn new(
        snapshot: &'a SegmentSnapshot<'a>,
        scripthash: ScriptHash,
        scope: Scope,
        script_id: u32,
        start: u32,
    ) -> Result<Option<Self>, IndexError> {
        if scope.first_height() > start {
            return Ok(None);
        }
        let bound = match scope {
            Scope::Sealed { .. } => {
                let Some(bound) = snapshot.posting_seek_bound(scope, start)? else {
                    return Ok(None);
                };
                Some(bound)
            }
            Scope::Tail { .. } => None,
        };
        Ok(Some(Self {
            snapshot,
            query: ScriptQuery {
                scope,
                scripthash,
                script_id,
                start,
            },
            postings: PostingsCursor::new(scope, script_id, bound),
            peeked: None,
        }))
    }

    fn peek(&mut self) -> Result<Option<(u32, ScriptHistoryOccurrence)>, IndexError> {
        if self.peeked.is_none() {
            self.peeked = self.next_occurrence()?;
        }
        Ok(self.peeked)
    }

    fn pop(&mut self) -> Result<Option<(u32, ScriptHistoryOccurrence)>, IndexError> {
        let next = self.peek()?;
        self.peeked = None;
        Ok(next)
    }

    fn next_occurrence(&mut self) -> Result<Option<(u32, ScriptHistoryOccurrence)>, IndexError> {
        while let Some((ordinal, flags)) = self.postings.step(self.snapshot.kv.as_ref())? {
            let Some(tx) = self.snapshot.resolve_ordinal(self.query.scope, ordinal)? else {
                return Err(malformed("script posting ordinal absent from tx directory"));
            };
            if !self.query.scope.covers(tx.height) || tx.height > self.query.start {
                continue;
            }
            return Ok(Some((
                tx.height,
                ScriptHistoryOccurrence {
                    scripthash: self.query.scripthash,
                    txid: tx.txid,
                    position: tx.position,
                    flags,
                },
            )));
        }
        Ok(None)
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct ScriptHead {
    hash: [u8; 32],
    scope_index: usize,
    script_id: Option<u32>,
    prefix_rows: usize,
}

/// Newest-first merge of one prefix's (script, scope) occurrence streams.
struct FundingPrefix<'a> {
    streams: Vec<OccurrenceStream<'a>>,
    heap: BinaryHeap<(u32, usize)>,
    next_error: Option<IndexError>,
}

impl<'a> FundingPrefix<'a> {
    fn new(
        snapshot: &'a SegmentSnapshot<'a>,
        heads: &mut BinaryHeap<Reverse<ScriptHead>>,
        prefix: [u8; 8],
        stream_start: u32,
    ) -> Result<Self, IndexError> {
        let scopes = snapshot.scopes(IndexCapability::ScriptHistory);
        let mut streams = Vec::new();
        let mut next_error = None;
        while let Some(&Reverse(head)) = heads.peek()
            && head.hash.starts_with(&prefix)
        {
            heads.pop();
            let scope = scopes[head.scope_index];
            if let Some(stream) = OccurrenceStream::new(
                snapshot,
                ScriptHash::from_byte_array(head.hash),
                scope,
                head.script_id
                    .ok_or_else(|| malformed("script_dict value"))?,
                stream_start,
            )? {
                streams.push(stream);
            }
            let mut start = head.hash;
            if !increment_be(&mut start) {
                continue;
            }
            let from = format::encode_script_dict_key(scope.segment_id(), &start);
            let mut next = match snapshot.script_head(head.scope_index, &scope.prefix(), &from) {
                Ok(Some(next)) => next,
                Ok(None) => continue,
                Err(error) => {
                    let current = &from[..scope.prefix().len() + prefix.len()];
                    if start.starts_with(&prefix)
                        && !matches!(
                            snapshot.script_head(head.scope_index, current, &from),
                            Ok(None)
                        )
                    {
                        return Err(error);
                    }
                    next_error.get_or_insert(error);
                    continue;
                }
            };
            if next.hash.starts_with(&prefix) {
                if head.prefix_rows == RECORD_ROW_LIMIT {
                    return Err(malformed(
                        "script dictionary prefix exceeds the reader bound",
                    ));
                }
                next.prefix_rows += head.prefix_rows;
            }
            heads.push(Reverse(next));
        }
        let mut heap = BinaryHeap::new();
        for (index, stream) in streams.iter_mut().enumerate() {
            if let Some((height, _)) = stream.peek()? {
                heap.push((height, index));
            }
        }
        Ok(Self {
            streams,
            heap,
            next_error,
        })
    }

    fn next_height(&mut self) -> Result<Option<(u32, Vec<ScriptHistoryOccurrence>)>, IndexError> {
        let Some((height, first)) = self.heap.pop() else {
            return self.next_error.take().map_or(Ok(None), Err);
        };
        let mut parked = vec![first];
        while self.heap.peek().is_some_and(|top| top.0 == height) {
            let Some((_, index)) = self.heap.pop() else {
                break;
            };
            parked.push(index);
        }
        let mut occurrences = Vec::with_capacity(parked.len());
        for index in parked {
            while self.streams[index]
                .peek()?
                .is_some_and(|(stream_height, _)| stream_height == height)
            {
                if let Some((_, occurrence)) = self.streams[index].pop()? {
                    occurrences.push(occurrence);
                }
            }
            if let Some((next_height, _)) = self.streams[index].peek()? {
                self.heap.push((next_height, index));
            }
        }
        normalize_history_occurrences(&mut occurrences);
        occurrences.sort_unstable_by(|left, right| {
            left.position
                .cmp(&right.position)
                .then_with(|| left.txid.cmp(&right.txid))
                .then_with(|| {
                    left.scripthash
                        .to_byte_array()
                        .cmp(&right.scripthash.to_byte_array())
                })
                .then_with(|| left.flags.cmp(&right.flags))
        });
        Ok(Some((height, occurrences)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Tail { lo: u32, hi: u32 },
    Sealed { segment_id: u64, coverage: Coverage },
}

impl Scope {
    const fn segment_id(self) -> u64 {
        match self {
            Self::Tail { .. } => 0,
            Self::Sealed { segment_id, .. } => segment_id,
        }
    }

    fn prefix(self) -> [u8; 8] {
        self.segment_id().to_be_bytes()
    }

    fn txid_prefix(self) -> [u8; 9] {
        format::tx_dir_kind_prefix(self.segment_id(), format::TX_KIND_TXID)
    }

    const fn covers(self, height: u32) -> bool {
        match self {
            Self::Tail { lo, hi } => lo <= height && height <= hi,
            Self::Sealed { coverage, .. } => {
                coverage.first_height <= height && height <= coverage.last_height
            }
        }
    }

    const fn first_height(self) -> u32 {
        match self {
            Self::Tail { lo, .. } => lo,
            Self::Sealed { coverage, .. } => coverage.first_height,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TxRef {
    txid: [u8; 32],
    height: u32,
    position: TxPosition,
}

fn read_tx_ordinal(
    kv: &dyn KvSnapshot,
    scope: Scope,
    ordinal: u32,
) -> Result<Option<format::TxOrdinalRow>, IndexError> {
    let key = format::encode_tx_ordinal_key(scope.segment_id(), ordinal);
    let Some(value) = kv
        .get_bounded(ColumnFamily::TxDir, &key, format::TX_ORDINAL_VALUE_LEN)
        .map_err(bounded_history_error)?
    else {
        return Ok(None);
    };
    format::decode_tx_ordinal_value(&value)
        .map(Some)
        .ok_or_else(|| malformed("tx ordinal value"))
}

type TxCandidatePositions = Vec<(u32, Vec<TxPosition>)>;

/// One txid row inside the coverage of its scope.
///
/// The row names a transaction by the first eight bytes of its id. Another transaction
/// can share those bytes, so the row is a candidate and not an identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TxCandidate {
    ordinal: u32,
    height: u32,
    position: TxPosition,
}

fn decode_tx_dir_row(
    scope: Scope,
    key: &[u8],
    value: &[u8],
) -> Result<Option<TxCandidate>, IndexError> {
    let Some((generation, _, ordinal)) = format::decode_tx_dir_key(key) else {
        return Err(malformed("tx_dir key"));
    };
    if generation != scope.segment_id() {
        return Err(malformed("tx_dir generation"));
    }
    let Some((height, offset, len)) = format::decode_tx_dir_value(value) else {
        return Err(malformed("tx_dir value"));
    };
    if !scope.covers(height) {
        return Ok(None);
    }
    let Some(position) = TxPosition::try_new(offset, len) else {
        return Err(malformed("tx_dir value"));
    };
    Ok(Some(TxCandidate {
        ordinal,
        height,
        position,
    }))
}

/// Reads the ordinal row of a candidate, which holds the full transaction id and the
/// block hash (`PRJ-06`).
fn funding_identity(
    kv: &dyn KvSnapshot,
    scope: Scope,
    candidate: TxCandidate,
) -> Result<FundingTransaction, IndexError> {
    let Some(row) = read_tx_ordinal(kv, scope, candidate.ordinal)? else {
        return Err(malformed("tx_dir ordinal absent from tx directory"));
    };
    let Some(row_position) = TxPosition::try_new(row.offset, row.len) else {
        return Err(malformed("tx_dir row disagrees with its ordinal row"));
    };
    if row.height != candidate.height || row_position != candidate.position {
        return Err(malformed("tx_dir row disagrees with its ordinal row"));
    }
    Ok(FundingTransaction {
        txid: Txid(Hash256::from_le_bytes(&row.txid)),
        block_hash: Hash256::from_le_bytes(&row.block_hash),
        height: row.height,
    })
}

fn collect_prefix_rows(
    kv: &dyn KvSnapshot,
    stream: &mut TxidRowStream,
    prefix: [u8; 8],
    by_height: &mut BTreeMap<u32, Vec<TxPosition>>,
) -> Result<(), IndexError> {
    loop {
        refill_txid_rows(kv, stream)?;
        if stream.head_prefix() != Some(prefix) {
            return Ok(());
        }
        let Some((key, value)) = stream.rows.pop_front() else {
            return Ok(());
        };
        let Some(candidate) = decode_tx_dir_row(stream.scope, &key, &value)? else {
            continue;
        };
        by_height
            .entry(candidate.height)
            .or_default()
            .push(candidate.position);
    }
}

/// Read view over one pinned engine snapshot (`PRJ-05`, `PRJ-06`, `PRJ-07`).
///
/// Each segment-backed capability reads its mutable tail first, then every
/// sealed generation listed under its descriptor, each limited to that
/// generation's declared coverage. Capabilities without a published
/// descriptor have no scopes and refuse reads.
pub(crate) struct SegmentSnapshot<'a> {
    kv: Box<dyn KvSnapshot + 'a>,
    published: [Option<Vec<Scope>>; 4],
}

impl<'a> SegmentSnapshot<'a> {
    pub(crate) fn open(kv: Box<dyn KvSnapshot + 'a>) -> Result<Self, IndexError> {
        let mut published: [Option<Vec<Scope>>; 4] = std::array::from_fn(|_| None);
        for capability in IndexCapability::ALL {
            published[capability.index()] = read_scopes(kv.as_ref(), capability)?;
        }
        Ok(Self { kv, published })
    }

    fn scopes(&self, capability: IndexCapability) -> &[Scope] {
        self.published[capability.index()].as_deref().unwrap_or(&[])
    }

    fn scan(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        limit: PrefixScanLimit,
    ) -> Result<PrefixScan, IndexError> {
        self.kv
            .scan_prefix_bounded(cf, prefix, limit)
            .map_err(IndexError::from)
    }

    fn resolve_ordinal(&self, scope: Scope, ordinal: u32) -> Result<Option<TxRef>, IndexError> {
        let Some(row) = read_tx_ordinal(self.kv.as_ref(), scope, ordinal)? else {
            return Ok(None);
        };
        let Some(position) = TxPosition::try_new(row.offset, row.len) else {
            return Err(malformed("tx ordinal value"));
        };
        Ok(Some(TxRef {
            txid: row.txid,
            height: row.height,
            position,
        }))
    }

    fn transaction_entries(
        &self,
        capability: IndexCapability,
        txid: &Txid,
        limit: PrefixScanLimit,
    ) -> Result<(TxCandidatePositions, bool), IndexError> {
        let mut rows: BTreeMap<u32, Vec<TxPosition>> = BTreeMap::new();
        let mut complete = true;
        for &scope in self.scopes(capability) {
            let prefix = format::tx_dir_scan_prefix(scope.segment_id(), txid.as_bytes());
            let scan = self.scan(ColumnFamily::TxDir, &prefix, limit)?;
            complete &= scan.complete;
            for (key, value) in scan.rows {
                let Some(candidate) = decode_tx_dir_row(scope, &key, &value)? else {
                    continue;
                };
                let positions = rows.entry(candidate.height).or_default();
                if !positions.contains(&candidate.position) {
                    positions.push(candidate.position);
                }
            }
        }
        Ok((rows.into_iter().collect(), complete))
    }

    fn transaction_rows_for(
        &self,
        capability: IndexCapability,
        txid: &Txid,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        let (entries, complete) = self.transaction_entries(capability, txid, limit)?;
        let mut rows = Vec::with_capacity(entries.len());
        let mut bytes = 0_usize;
        for (height, mut positions) in entries {
            positions.sort_unstable();
            let row = HashPrefixRow {
                prefix: TxidRow::scan_prefix(txid),
                height: crate::types::encode_height(height),
            };
            let value = TxPositionValue::encode(&positions);
            bytes = bytes
                .saturating_add(row.as_bytes().len())
                .saturating_add(value.len());
            rows.push(TxIndexScanRow { row, value });
        }
        Ok(TxIndexScan {
            rows,
            encoded_bytes: bytes,
            complete,
        })
    }

    fn stream_script_occurrences(
        &self,
        scope: Scope,
        scripthash: ScriptHash,
        start: u32,
        window: &mut HistoryWindow,
    ) -> Result<(), IndexError> {
        if scope.first_height() > start {
            return Ok(());
        }
        let dict_key =
            format::encode_script_dict_key(scope.segment_id(), &scripthash.to_byte_array());
        let Some(value) = self
            .kv
            .get_bounded(
                ColumnFamily::ScriptDict,
                &dict_key,
                format::SCRIPT_DICT_VALUE_LEN,
            )
            .map_err(bounded_history_error)?
        else {
            return Ok(());
        };
        let script_id = format::decode_script_dict_value(&value)
            .ok_or_else(|| malformed("script_dict value"))?;
        let query = ScriptQuery {
            scope,
            scripthash,
            script_id,
            start,
        };
        match scope {
            Scope::Tail { .. } => self.stream_tail_postings(query, window),
            Scope::Sealed { .. } => self.stream_sealed_postings(query, window),
        }
    }

    fn stream_tail_postings(
        &self,
        query: ScriptQuery,
        window: &mut HistoryWindow,
    ) -> Result<(), IndexError> {
        let segment = query.scope.segment_id();
        let mut seek = format::encode_script_post_key(segment, query.script_id, u32::MAX);
        let prefix: [u8; 12] = std::array::from_fn(|i| seek[i]);
        while let Some((key, value)) = self
            .kv
            .last_prefix_from_bounded(
                ColumnFamily::ScriptPost,
                &prefix,
                &seek,
                HISTORY_POST_ROW_BYTES,
            )
            .map_err(bounded_history_error)?
        {
            let (_, _, slot) =
                format::decode_script_post_key(&key).ok_or_else(|| malformed("script_post key"))?;
            if key.len() != format::SCRIPT_POST_KEY_LEN {
                return Err(malformed("script_post key"));
            }
            let items = format::decode_history_postings(None, &value)
                .ok_or_else(|| malformed("script_post value"))?;
            for item in items.into_iter().rev() {
                self.push_posting(query, item.delta_ordinal, item.flags, window)?;
                if window.is_closed() {
                    return Ok(());
                }
            }
            let Some(before) = slot.checked_sub(1) else {
                break;
            };
            seek = format::encode_script_post_key(segment, query.script_id, before);
        }
        Ok(())
    }

    fn stream_sealed_postings(
        &self,
        query: ScriptQuery,
        window: &mut HistoryWindow,
    ) -> Result<(), IndexError> {
        let segment = query.scope.segment_id();
        let Some(bound) = self.posting_seek_bound(query.scope, query.start)? else {
            return Ok(());
        };
        let first = format::encode_script_post_chunk_key(segment, query.script_id, bound);
        let prefix = &first[..12];
        let mut seek = [0; format::SCRIPT_POST_KEY_LEN + 1];
        seek[..first.len()].copy_from_slice(&first);
        let mut start = &seek[..first.len()];
        loop {
            let Some((key, value)) = self
                .kv
                .first_prefix_from_bounded(
                    ColumnFamily::ScriptPost,
                    prefix,
                    start,
                    HISTORY_POST_ROW_BYTES,
                )
                .map_err(bounded_history_error)?
            else {
                return Ok(());
            };
            let (_, _, base) = format::decode_script_post_chunk_key(&key)
                .ok_or_else(|| malformed("script_post key"))?;
            if key.len() != format::SCRIPT_POST_KEY_LEN {
                return Err(malformed("script_post key"));
            }
            let items = format::decode_history_postings(Some(base), &value)
                .ok_or_else(|| malformed("script_post value"))?;
            for item in items.into_iter().rev() {
                self.push_posting(query, item.delta_ordinal, item.flags, window)?;
                if window.is_closed() {
                    return Ok(());
                }
            }
            seek[..first.len()].copy_from_slice(&key);
            start = &seek;
        }
    }

    fn push_posting(
        &self,
        query: ScriptQuery,
        ordinal: u32,
        flags: u8,
        window: &mut HistoryWindow,
    ) -> Result<(), IndexError> {
        let tx = self
            .resolve_ordinal(query.scope, ordinal)?
            .ok_or_else(|| malformed("script posting ordinal absent from tx directory"))?;
        if !query.scope.covers(tx.height) || tx.height > query.start {
            return Ok(());
        }
        window.push(
            tx.height,
            ScriptHistoryOccurrence {
                scripthash: query.scripthash,
                txid: tx.txid,
                position: tx.position,
                flags,
            },
        )
    }

    fn posting_seek_bound(&self, scope: Scope, start: u32) -> Result<Option<u32>, IndexError> {
        if let Scope::Sealed { coverage, .. } = scope
            && start >= coverage.last_height
        {
            return Ok(Some(u32::MAX));
        }
        let within = |ordinal: u32| -> Result<bool, IndexError> {
            Ok(self
                .resolve_ordinal(scope, ordinal)?
                .is_some_and(|tx| tx.height <= start))
        };
        let Some((mut low, mut high)) = self.stored_ordinal_range(scope)? else {
            return Ok(None);
        };
        if !within(low)? {
            return Ok(None);
        }
        while low < high {
            let middle = low + (high - low).div_ceil(2);
            if within(middle)? {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        Ok(Some(low))
    }

    fn stored_ordinal_range(&self, scope: Scope) -> Result<Option<(u32, u32)>, IndexError> {
        let segment = scope.segment_id();
        let prefix = format::tx_dir_kind_prefix(segment, format::TX_KIND_ORDINAL);
        let Some((first, _)) = self
            .kv
            .first_prefix_from_bounded(ColumnFamily::TxDir, &prefix, &prefix, TX_ORDINAL_ROW_BYTES)
            .map_err(bounded_history_error)?
        else {
            return Ok(None);
        };
        let low =
            format::decode_tx_ordinal_key(&first).ok_or_else(|| malformed("tx ordinal key"))?;
        let end = format::encode_tx_ordinal_key(segment, u32::MAX);
        let high = match self.kv.last_prefix_from_bounded(
            ColumnFamily::TxDir,
            &prefix,
            &end,
            TX_ORDINAL_ROW_BYTES,
        ) {
            Ok(Some((last, _))) => format::decode_tx_ordinal_key(&last)
                .filter(|last| *last >= low)
                .ok_or_else(|| malformed("tx ordinal key"))?,
            Ok(None) => return Err(malformed("tx ordinal range")),
            Err(bitcoin_rs_storage::BoundedReadError::Unsupported) => u32::MAX,
            Err(error) => return Err(bounded_history_error(error)),
        };
        Ok(Some((low, high)))
    }

    fn history_rows(
        &self,
        scripthash: ScriptHash,
        start_height: Option<u32>,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        let start = start_height.unwrap_or(u32::MAX);
        if limit.max_rows == 0 {
            return Ok(TxIndexScan {
                rows: Vec::new(),
                encoded_bytes: 0,
                complete: false,
            });
        }
        let mut window = HistoryWindow::new(limit, scripthash);
        for &scope in self.scopes(IndexCapability::ScriptHistory).iter().rev() {
            if window.is_closed() {
                break;
            }
            self.stream_script_occurrences(scope, scripthash, start, &mut window)?;
        }
        Ok(window.finish())
    }

    fn spending_rows_for(
        &self,
        outpoint: &OutPoint,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        let mut spends: BTreeMap<u32, Vec<TxPosition>> = BTreeMap::new();
        let mut complete = true;
        for &scope in self.scopes(IndexCapability::ScriptHistory) {
            let prefix = format::spend_dir_outpoint_prefix(
                scope.segment_id(),
                outpoint.txid.as_bytes(),
                outpoint.vout,
            );
            let scan = self.scan(ColumnFamily::SpendDir, &prefix, limit)?;
            complete &= scan.complete;
            for (key, value) in scan.rows {
                let spend =
                    format::decode_spend_dir_key(&key).ok_or_else(|| malformed("spend_dir key"))?;
                if let Some(position) = self.spend_position(scope, &key, &value)? {
                    spends
                        .entry(spend.spending_height)
                        .or_default()
                        .push(position);
                }
            }
        }

        let mut rows: Vec<TxIndexScanRow> = Vec::new();
        let mut bytes = 0_usize;
        for (height, mut positions) in spends {
            positions.sort_unstable();
            positions.dedup();
            let row = HashPrefixRow {
                prefix: SpendingPrefixRow::scan_prefix(outpoint),
                height: crate::types::encode_height(height),
            };
            let value = TxPositionValue::encode(&positions);
            let row_bytes = row.as_bytes().len().saturating_add(value.len());
            if rows.len() >= limit.max_rows
                || (!rows.is_empty() && bytes.saturating_add(row_bytes) > limit.max_bytes)
            {
                complete = false;
                break;
            }
            bytes = bytes.saturating_add(row_bytes);
            rows.push(TxIndexScanRow { row, value });
        }
        Ok(TxIndexScan {
            rows,
            encoded_bytes: bytes,
            complete,
        })
    }
}

fn malformed(what: &'static str) -> IndexError {
    IndexError::Storage(StorageError::IncompatibleData(format!("malformed {what}")))
}

fn read_scopes(
    kv: &dyn KvSnapshot,
    capability: IndexCapability,
) -> Result<Option<Vec<Scope>>, IndexError> {
    let key = meta_gen_key(capability);
    let Some(bytes) = kv.get(ColumnFamily::IdxMeta, &key)? else {
        return Ok(None);
    };
    let head = IndexGeneration::decode_meta_value(&bytes).ok_or(IndexError::InvalidSealMarker)?;
    let mut scopes = Vec::new();
    let mut record_prefix = key;
    record_prefix.push(b'/');
    for item in kv.iter_prefix(ColumnFamily::IdxMeta, &record_prefix)? {
        let (record_key, value) = item?;
        let gen_bytes = record_key
            .strip_prefix(record_prefix.as_slice())
            .ok_or_else(|| malformed("generation record key"))?;
        let segment_id = u64::from_be_bytes(
            gen_bytes
                .try_into()
                .map_err(|_| malformed("generation record key"))?,
        );
        let coverage =
            Coverage::from_bytes(&value).ok_or_else(|| malformed("generation record"))?;
        scopes.push(Scope::Sealed {
            segment_id,
            coverage,
        });
    }
    let tail = head.tail;
    if tail.tail_lo <= tail.tail_hi {
        scopes.push(Scope::Tail {
            lo: tail.tail_lo,
            hi: tail.tail_hi,
        });
    }
    Ok(Some(scopes))
}

#[derive(Clone, Copy)]
struct ScriptQuery {
    scope: Scope,
    scripthash: ScriptHash,
    script_id: u32,
    start: u32,
}

fn compare_history_occurrences(
    left: &ScriptHistoryOccurrence,
    right: &ScriptHistoryOccurrence,
) -> std::cmp::Ordering {
    right
        .position
        .cmp(&left.position)
        .then_with(|| right.txid.cmp(&left.txid))
        .then_with(|| right.scripthash.cmp(&left.scripthash))
}

fn normalize_history_occurrences(occurrences: &mut Vec<ScriptHistoryOccurrence>) {
    occurrences.sort_by(compare_history_occurrences);
    occurrences.dedup_by(|duplicate, retained| {
        if duplicate.scripthash == retained.scripthash
            && duplicate.txid == retained.txid
            && duplicate.position == retained.position
        {
            retained.flags |= duplicate.flags;
            true
        } else {
            false
        }
    });
}

/// Keeps the newest height groups that fit the page limit. Occurrences arrive
/// newest first; the first group that does not fit closes the window, and every
/// older group is then outside the page (`complete` is false).
struct HistoryWindow {
    limit: PrefixScanLimit,
    prefix: [u8; 8],
    rows: Vec<TxIndexScanRow>,
    current: Option<(u32, Vec<ScriptHistoryOccurrence>)>,
    bytes: usize,
    dropped: bool,
}

impl HistoryWindow {
    fn new(limit: PrefixScanLimit, scripthash: ScriptHash) -> Self {
        Self {
            limit,
            prefix: ScriptHashRow::scan_prefix(scripthash),
            rows: Vec::new(),
            current: None,
            bytes: 0,
            dropped: false,
        }
    }

    const fn is_closed(&self) -> bool {
        self.dropped
    }

    fn push(&mut self, height: u32, occurrence: ScriptHistoryOccurrence) -> Result<(), IndexError> {
        if self
            .current
            .as_ref()
            .is_some_and(|(current, _)| *current != height)
        {
            self.close_current();
        }
        let remaining = self.limit.max_bytes.saturating_sub(self.bytes);
        let max_occurrences =
            remaining.saturating_sub(crate::HASH_PREFIX_ROW_SIZE) / ScriptHistoryOccurrence::SIZE;
        let (_, group) = self.current.get_or_insert_with(|| (height, Vec::new()));
        let compare =
            |existing: &ScriptHistoryOccurrence| compare_history_occurrences(existing, &occurrence);
        let slot = match group.last().map(compare) {
            None | Some(std::cmp::Ordering::Less) => Err(group.len()),
            Some(std::cmp::Ordering::Equal) => Ok(group.len() - 1),
            Some(std::cmp::Ordering::Greater) => group.binary_search_by(compare),
        };
        match slot {
            Ok(index) => group[index].flags |= occurrence.flags,
            Err(index) => {
                if self.rows.len() == self.limit.max_rows || group.len() == max_occurrences {
                    if self.rows.is_empty() {
                        return Err(IndexError::HistoryGroupExceedsLimit);
                    }
                    self.current = None;
                    self.dropped = true;
                    return Ok(());
                }
                if group.len() == group.capacity() {
                    let capacity = group
                        .capacity()
                        .saturating_mul(2)
                        .max(1)
                        .min(max_occurrences);
                    group.reserve_exact(capacity - group.len());
                }
                group.insert(index, occurrence);
            }
        }
        Ok(())
    }

    fn close_current(&mut self) {
        let Some((height, group)) = self.current.take() else {
            return;
        };
        let value = ScriptHistoryOccurrence::encode_all(&group);
        self.bytes += crate::HASH_PREFIX_ROW_SIZE + value.len();
        let row = HashPrefixRow {
            prefix: self.prefix,
            height: crate::types::encode_height(height),
        };
        self.rows.push(TxIndexScanRow { row, value });
    }

    fn finish(mut self) -> TxIndexScan {
        self.close_current();
        TxIndexScan {
            rows: self.rows,
            encoded_bytes: self.bytes,
            complete: !self.dropped,
        }
    }
}

impl TxIndexSnapshot for SegmentSnapshot<'_> {
    fn compact_filter(
        &self,
        height: u32,
        hash: &[u8; 32],
    ) -> Result<Option<BasicFilter>, IndexError> {
        for &scope in self.scopes(IndexCapability::CompactFilters) {
            if !scope.covers(height) {
                continue;
            }
            let key = format::encode_filter_key(scope.segment_id(), height);
            let Some(value) = self.kv.get(ColumnFamily::Filters, &key)? else {
                continue;
            };
            let (block_hash, filter_hash, header, gcs) =
                format::decode_filter_value(&value).ok_or_else(|| malformed("filters value"))?;
            if &block_hash == hash {
                return Ok(Some(BasicFilter {
                    filter: gcs.to_vec(),
                    hash: filter_hash,
                    header,
                }));
            }
        }
        Ok(None)
    }

    fn stale_compact_filter(&self, hash: &[u8; 32]) -> Result<Option<BasicFilter>, IndexError> {
        let key = format::encode_stale_filter_key(hash);
        let Some(mut value) = self
            .kv
            .get_bounded(ColumnFamily::IdxMeta, &key, format::FILTER_ROW_LIMIT)
            .map_err(StorageError::backend)?
        else {
            return Ok(None);
        };
        let (block_hash, filter_hash, header, gcs) =
            format::decode_filter_value(&value).ok_or_else(|| malformed("stale filters value"))?;
        if &block_hash != hash
            || gcs.is_empty()
            || bitcoin_rs_consensus::primitives::encode::double_sha256(gcs).to_le_bytes()
                != filter_hash
        {
            return Err(malformed("stale filters value"));
        }
        value.drain(..format::FILTER_HEADER_PREFIX_LEN);
        Ok(Some(BasicFilter {
            filter: value,
            hash: filter_hash,
            header,
        }))
    }

    fn capability_published(&self, capability: IndexCapability) -> Result<bool, IndexError> {
        Ok(capability == IndexCapability::ScriptLive
            || self.published[capability.index()].is_some())
    }

    fn capability_watermark(
        &self,
        capability: IndexCapability,
    ) -> Result<Option<IndexWatermark>, IndexError> {
        IndexWatermark::read_from_snapshot(self.kv.as_ref(), capability)
    }

    fn tx_lookup_page(
        &self,
        start_after: Option<&[u8]>,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexPage, IndexError> {
        let scopes = self.scopes(IndexCapability::TxLookup);
        let start: &[u8] = match start_after {
            Some(cursor) => cursor
                .get(..8)
                .ok_or_else(|| malformed("tx lookup cursor"))?,
            None => &[],
        };
        let mut streams: Vec<TxidRowStream> = scopes
            .iter()
            .map(|&scope| TxidRowStream::new(scope, start))
            .collect();
        let kv = self.kv.as_ref();
        let mut page = TxIndexPage {
            rows: Vec::new(),
            complete: false,
        };
        let mut bytes = 0_usize;
        loop {
            for stream in &mut streams {
                refill_txid_rows(kv, stream)?;
            }
            let Some(prefix) = streams.iter().filter_map(TxidRowStream::head_prefix).min() else {
                page.complete = true;
                return Ok(page);
            };
            let mut by_height: BTreeMap<u32, Vec<TxPosition>> = BTreeMap::new();
            for stream in &mut streams {
                collect_prefix_rows(kv, stream, prefix, &mut by_height)?;
            }
            for positions in by_height.values_mut() {
                positions.sort_unstable();
                positions.dedup();
            }
            for (height, positions) in by_height {
                let height = crate::types::encode_height(height);
                let mut key = prefix.to_vec();
                key.extend_from_slice(&height);
                if start_after.is_some_and(|cursor| key.as_slice() <= cursor) {
                    continue;
                }
                let value = TxPositionValue::encode(&positions);
                bytes = bytes.saturating_add(key.len().saturating_add(value.len()));
                page.rows.push(TxIndexScanRow {
                    row: HashPrefixRow { prefix, height },
                    value,
                });
            }
            if !page.rows.is_empty()
                && (page.rows.len() >= limit.max_rows || bytes >= limit.max_bytes)
            {
                return Ok(page);
            }
        }
    }

    fn capability_floor(&self, capability: IndexCapability) -> Result<u32, IndexError> {
        crate::index::read_coverage_floor(self.kv.as_ref(), capability)
    }

    fn transaction_rows(
        &self,
        txid: &Txid,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        self.transaction_rows_for(IndexCapability::TxLookup, txid, limit)
    }

    fn funding_transaction_rows(
        &self,
        txid: &Txid,
        limit: PrefixScanLimit,
    ) -> Result<FundingTransactionScan, IndexError> {
        let mut result = FundingTransactionScan {
            rows: Vec::new(),
            examined_rows: 0,
            encoded_bytes: 0,
            complete: true,
        };
        for &scope in self.scopes(IndexCapability::ScriptHistory) {
            let remaining_bytes = limit.max_bytes.saturating_sub(result.encoded_bytes);
            let max_rows = limit
                .max_rows
                .saturating_sub(result.examined_rows)
                .min(remaining_bytes / (TX_DIR_ROW_BYTES + TX_ORDINAL_ROW_BYTES));
            if max_rows == 0 {
                result.complete = false;
                break;
            }
            let prefix = format::tx_dir_scan_prefix(scope.segment_id(), txid.as_bytes());
            let scan = self.scan(
                ColumnFamily::TxDir,
                &prefix,
                PrefixScanLimit {
                    max_rows,
                    max_bytes: max_rows * TX_DIR_ROW_BYTES,
                },
            )?;
            result.complete &= scan.complete;
            for (key, value) in scan.rows {
                result.examined_rows = result.examined_rows.saturating_add(1);
                result.encoded_bytes = result
                    .encoded_bytes
                    .saturating_add(key.len())
                    .saturating_add(value.len());
                let Some(candidate) = decode_tx_dir_row(scope, &key, &value)? else {
                    continue;
                };
                result.encoded_bytes = result.encoded_bytes.saturating_add(TX_ORDINAL_ROW_BYTES);
                let transaction = funding_identity(self.kv.as_ref(), scope, candidate)?;
                if transaction.txid == *txid {
                    result.rows.push(transaction);
                }
            }
            if !result.complete {
                break;
            }
        }
        Ok(result)
    }

    fn funding_rows(
        &self,
        scripthash: ScriptHash,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        self.history_rows(scripthash, None, limit)
    }

    fn funding_rows_from(
        &self,
        scripthash: ScriptHash,
        start_height: u32,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        self.history_rows(scripthash, Some(start_height), limit)
    }

    fn spending_rows(
        &self,
        outpoint: &OutPoint,
        limit: PrefixScanLimit,
    ) -> Result<TxIndexScan, IndexError> {
        self.spending_rows_for(outpoint, limit)
    }

    fn live_rows(
        &self,
        scripthash: ScriptHash,
        limit: PrefixScanLimit,
    ) -> Result<ScriptLiveScan, IndexError> {
        let scan = self.kv.scan_prefix_bounded(
            ColumnFamily::ScriptLive,
            &ScriptHashRow::scan_prefix(scripthash),
            limit,
        )?;
        let encoded_bytes = encoded_bytes(&scan);
        let mut rows = Vec::with_capacity(scan.rows.len());
        let mut coins = Vec::with_capacity(scan.rows.len());
        for (key, value) in scan.rows {
            rows.push(
                ScriptLiveRow::from_db_row(&key)
                    .ok_or(IndexError::InvalidPrefixRowLength { len: key.len() })?,
            );
            coins.push(
                crate::ScriptLiveCoin::decode_value(&value)
                    .map_err(|_| IndexError::InvalidLiveRowValue { len: value.len() })?,
            );
        }
        Ok(ScriptLiveScan {
            rows,
            coins,
            encoded_bytes,
            complete: scan.complete,
        })
    }
}

fn encoded_bytes(scan: &PrefixScan) -> usize {
    scan.rows.iter().fold(0_usize, |total, (key, value)| {
        total.saturating_add(key.len()).saturating_add(value.len())
    })
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct RecordPage {
    pub(crate) rows: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) complete: bool,
}

fn increment_be(bytes: &mut [u8]) -> bool {
    for byte in bytes.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return true;
        }
    }
    false
}

impl SegmentSnapshot<'_> {
    // PRJ-07
    pub(crate) fn visit_funding_records<E: From<IndexError>>(
        &self,
        after: Option<&[u8]>,
        mut emit: impl FnMut(&[u8], Vec<u8>) -> Result<ControlFlow<()>, E>,
    ) -> Result<(), E> {
        let mut start = [0_u8; 32];
        let mut bound = u32::MAX;
        if let Some(cursor) = after {
            let (prefix, height) = cursor
                .split_at_checked(8)
                .ok_or_else(|| malformed("funding record cursor"))?;
            let height = crate::types::decode_history_height(
                height
                    .try_into()
                    .map_err(|_| malformed("funding record cursor"))?,
            );
            start[..8].copy_from_slice(prefix);
            if let Some(older) = height.checked_sub(1) {
                bound = older;
            } else if !increment_be(&mut start[..8]) {
                return Ok(());
            }
        }
        let scopes = self.scopes(IndexCapability::ScriptHistory);
        let mut heads = BinaryHeap::with_capacity(scopes.len());
        for (index, scope) in scopes.iter().enumerate() {
            let from = format::encode_script_dict_key(scope.segment_id(), &start);
            if let Some(head) = self.script_head(index, &scope.prefix(), &from)? {
                heads.push(Reverse(head));
            }
        }
        while let Some(Reverse(first)) = heads.peek() {
            let prefix: [u8; 8] = std::array::from_fn(|i| first.hash[i]);
            let stream_start = if prefix == start[..8] {
                bound
            } else {
                u32::MAX
            };
            let mut merger = FundingPrefix::new(self, &mut heads, prefix, stream_start)?;
            while let Some((height, occurrences)) = merger.next_height()? {
                let mut key = [0; crate::HASH_PREFIX_ROW_SIZE];
                key[..prefix.len()].copy_from_slice(&prefix);
                key[prefix.len()..].copy_from_slice(&crate::types::encode_history_height(height));
                if emit(&key, ScriptHistoryOccurrence::encode_all(&occurrences))?.is_break() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    // PRJ-07
    pub(crate) fn visit_spending_records<E: From<IndexError>>(
        &self,
        after: Option<&[u8]>,
        budget: PrefixScanLimit,
        mut emit: impl FnMut(&[u8], Vec<u8>) -> Result<ControlFlow<()>, E>,
    ) -> Result<(), E> {
        let scopes = self.scopes(IndexCapability::ScriptHistory);
        if after.is_some_and(|cursor| cursor.len() != SPENDING_RECORD_KEY_LEN) {
            return Err(malformed("spending record cursor").into());
        }
        let row_bytes = SPENDING_RECORD_KEY_LEN + size_of::<TxPosition>();
        let prefetch = budget
            .max_rows
            .min(budget.max_bytes.div_ceil(row_bytes))
            .div_ceil(scopes.len().max(1))
            .clamp(1, TX_DIR_CHUNK_ROWS);
        let mut streams: Vec<SpendRowStream> = scopes
            .iter()
            .map(|&scope| SpendRowStream::new(scope, after, prefetch))
            .collect();
        let mut heads = BinaryHeap::with_capacity(streams.len());
        for (index, stream) in streams.iter_mut().enumerate() {
            if let Some(head) = stream.next(self.kv.as_ref(), index)? {
                heads.push(Reverse(head));
            }
        }
        while let Some(Reverse(first)) = heads.peek() {
            let identity = first.identity;
            let mut positions = Vec::new();
            while let Some(mut top) = heads.peek_mut() {
                let Reverse(head) = &*top;
                if head.identity != identity {
                    break;
                }
                let stream = &mut streams[head.stream];
                let (key, value) = &head.row;
                if let Some(position) = self.spend_position(stream.scope, key, value)? {
                    positions.push(position);
                }
                if let Some(next) = stream.next(self.kv.as_ref(), head.stream)? {
                    *top = Reverse(next);
                } else {
                    PeekMut::pop(top);
                }
            }
            if positions.is_empty() || after.is_some_and(|cursor| identity.as_slice() <= cursor) {
                continue;
            }
            positions.sort_unstable();
            positions.dedup();
            if emit(&identity, TxPositionValue::encode(&positions))?.is_break() {
                break;
            }
        }
        Ok(())
    }

    fn script_head(
        &self,
        scope_index: usize,
        prefix: &[u8],
        from: &[u8],
    ) -> Result<Option<ScriptHead>, IndexError> {
        let Some((key, value)) = self
            .kv
            .first_prefix_from_bounded(
                ColumnFamily::ScriptDict,
                prefix,
                from,
                format::SCRIPT_DICT_KEY_LEN + format::SCRIPT_DICT_VALUE_LEN,
            )
            .map_err(bounded_history_error)?
        else {
            return Ok(None);
        };
        let (_, hash) =
            format::decode_script_dict_key(&key).ok_or_else(|| malformed("script_dict key"))?;
        Ok(Some(ScriptHead {
            hash,
            scope_index,
            script_id: format::decode_script_dict_value(&value),
            prefix_rows: 1,
        }))
    }

    fn spend_position(
        &self,
        scope: Scope,
        key: &[u8],
        value: &[u8],
    ) -> Result<Option<TxPosition>, IndexError> {
        let spend = format::decode_spend_dir_key(key).ok_or_else(|| malformed("spend_dir key"))?;
        if spend.gen_id != scope.segment_id() {
            return Err(malformed("spend_dir segment"));
        }
        if !value.is_empty() {
            return Err(malformed("spend_dir value"));
        }
        let height = spend.spending_height;
        let tx = self
            .resolve_ordinal(scope, spend.spending_ordinal)?
            .ok_or_else(|| malformed("spend names an ordinal absent from tx directory"))?;
        if tx.height != height {
            return Err(malformed(
                "spend_dir height disagrees with spending ordinal",
            ));
        }
        Ok(scope.covers(height).then_some(tx.position))
    }
}

#[cfg(test)]
impl SegmentSnapshot<'_> {
    pub(crate) fn funding_record_page(
        &self,
        after: Option<&[u8]>,
        limit: PrefixScanLimit,
    ) -> Result<RecordPage, IndexError> {
        let mut page = RecordPage {
            complete: true,
            ..Default::default()
        };
        let mut bytes = 0_usize;
        self.visit_funding_records::<IndexError>(after, |key, value| {
            let next = bytes.saturating_add(key.len()).saturating_add(value.len());
            if !page.rows.is_empty()
                && (page.rows.len() >= limit.max_rows || next > limit.max_bytes)
            {
                page.complete = false;
                return Ok(ControlFlow::Break(()));
            }
            bytes = next;
            page.rows.push((key.to_vec(), value));
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(page)
    }

    pub(crate) fn spending_record_page(
        &self,
        after: Option<&[u8]>,
        limit: PrefixScanLimit,
    ) -> Result<RecordPage, IndexError> {
        let mut page = RecordPage {
            complete: true,
            ..Default::default()
        };
        let mut bytes = 0_usize;
        self.visit_spending_records::<IndexError>(after, limit, |key, value| {
            bytes = bytes.saturating_add(key.len()).saturating_add(value.len());
            page.rows.push((key.to_vec(), value));
            if page.rows.len() >= limit.max_rows || bytes >= limit.max_bytes {
                page.complete = false;
                return Ok(ControlFlow::Break(()));
            }
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(page)
    }

    pub(crate) fn tx_answer_for_test(
        &self,
        txid: &Txid,
    ) -> Result<Vec<(u32, TxPosition)>, IndexError> {
        Ok(self
            .transaction_entries(IndexCapability::TxLookup, txid, unlimited_scan())?
            .0
            .into_iter()
            .flat_map(|(height, positions)| {
                positions
                    .into_iter()
                    .map(move |position| (height, position))
            })
            .collect())
    }

    pub(crate) fn history_answer_for_test(
        &self,
        scripthash: ScriptHash,
    ) -> Result<HistoryAnswer, IndexError> {
        let scan = self.history_rows(scripthash, None, unlimited_scan())?;
        Ok(scan
            .rows
            .into_iter()
            .map(|row| (row.row.to_db_row().to_vec(), row.value))
            .collect())
    }
}

#[cfg(test)]
fn unlimited_scan() -> PrefixScanLimit {
    PrefixScanLimit {
        max_rows: usize::MAX,
        max_bytes: usize::MAX,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use bitcoin_rs_storage::KvIter;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TXS: [u32; 2] = [3_000, 12_000];
    const SCOPES: u32 = 2;
    const PAGE_ROWS: usize = 64;
    const PAGE_READ_SLACK: usize = 1;
    type Row = (Vec<u8>, Vec<u8>);
    type FixtureRows = (BTreeMap<usize, BTreeMap<Vec<u8>, Vec<u8>>>, Vec<Row>);
    type CapturedReads = Arc<std::sync::Mutex<Vec<(usize, Vec<u8>)>>>;

    fn ordinal_value(txid: &[u8; 32], height: u32, offset: u32, len: u32) -> Vec<u8> {
        format::encode_tx_ordinal_value(&format::TxOrdinalRow {
            txid: *txid,
            block_hash: [0x11; 32],
            height,
            offset,
            len,
        })
        .to_vec()
    }

    struct CountingSnapshot {
        rows: BTreeMap<usize, BTreeMap<Vec<u8>, Vec<u8>>>,
        scans: Arc<AtomicUsize>,
        reads: CapturedReads,
    }

    impl KvSnapshot for CountingSnapshot {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.reads
                .lock()
                .expect("read log")
                .push((cf.index(), key.to_vec()));
            Ok(self
                .rows
                .get(&cf.index())
                .and_then(|rows| rows.get(key).cloned()))
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::BoundedReadError> {
            self.reads
                .lock()
                .expect("read log")
                .push((cf.index(), key.to_vec()));
            let value = self.rows.get(&cf.index()).and_then(|rows| rows.get(key));
            if let Some(value) = value.filter(|value| value.len() > max_bytes) {
                return Err(bitcoin_rs_storage::BoundedReadError::Limit {
                    size: value.len(),
                    limit: max_bytes,
                });
            }
            Ok(value.cloned())
        }

        fn first_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            max_bytes: usize,
        ) -> Result<Option<bitcoin_rs_storage::KvPair>, bitcoin_rs_storage::BoundedReadError>
        {
            if cf == ColumnFamily::ScriptDict {
                self.reads
                    .lock()
                    .expect("read log")
                    .push((cf.index(), prefix.to_vec()));
            }
            let row = self
                .rows
                .get(&cf.index())
                .and_then(|rows| rows.range(start.max(prefix).to_vec()..).next())
                .filter(|(key, _)| key.starts_with(prefix));
            bounded_fixture_row(row, max_bytes)
        }

        fn last_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            max_bytes: usize,
        ) -> Result<Option<bitcoin_rs_storage::KvPair>, bitcoin_rs_storage::BoundedReadError>
        {
            let row = self
                .rows
                .get(&cf.index())
                .and_then(|rows| rows.range(..=start.to_vec()).next_back())
                .filter(|(key, _)| key.starts_with(prefix));
            bounded_fixture_row(row, max_bytes)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<KvIter<'a>, StorageError> {
            let rows: Vec<_> = self
                .rows
                .get(&cf.index())
                .into_iter()
                .flat_map(|rows| rows.range(prefix.to_vec()..))
                .take_while(|(key, _)| key.starts_with(prefix))
                .map(|(key, value)| Ok((key.clone(), value.clone())))
                .collect();
            Ok(Box::new(rows.into_iter()))
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.scans.fetch_add(1, Ordering::Relaxed);
            self.reads
                .lock()
                .expect("read log")
                .push((cf.index(), prefix.to_vec()));
            let mut rows = Vec::new();
            for (key, value) in self
                .rows
                .get(&cf.index())
                .into_iter()
                .flat_map(|rows| rows.range(start.max(prefix).to_vec()..))
            {
                if !key.starts_with(prefix) {
                    return Ok(PrefixScan {
                        rows,
                        complete: true,
                    });
                }
                if rows.len() == limit.max_rows {
                    return Ok(PrefixScan {
                        rows,
                        complete: false,
                    });
                }
                if cf == ColumnFamily::SpendDir {
                    self.reads
                        .lock()
                        .expect("read log")
                        .push((cf.index(), key.clone()));
                }
                rows.push((key.clone(), value.clone()));
            }
            Ok(PrefixScan {
                rows,
                complete: true,
            })
        }
    }

    fn bounded_fixture_row(
        row: Option<(&Vec<u8>, &Vec<u8>)>,
        limit: usize,
    ) -> Result<Option<bitcoin_rs_storage::KvPair>, bitcoin_rs_storage::BoundedReadError> {
        let Some((key, value)) = row else {
            return Ok(None);
        };
        let actual = key.len() + value.len();
        if actual > limit {
            return Err(bitcoin_rs_storage::BoundedReadError::Limit {
                size: actual,
                limit,
            });
        }
        Ok(Some((key.clone(), value.clone())))
    }

    fn txid(index: u32) -> [u8; 32] {
        let mut txid = [0_u8; 32];
        let mixed = u64::from(index).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        txid[..8].copy_from_slice(&mixed.to_be_bytes());
        txid[8..12].copy_from_slice(&index.to_be_bytes());
        txid
    }

    fn scopes() -> Vec<Scope> {
        (0..SCOPES)
            .map(|segment| {
                if segment == 0 {
                    Scope::Tail {
                        lo: 0,
                        hi: u32::MAX,
                    }
                } else {
                    Scope::Sealed {
                        segment_id: u64::from(segment),
                        coverage: Coverage {
                            first_height: 0,
                            last_height: u32::MAX,
                            last_hash: [0; 32],
                        },
                    }
                }
            })
            .collect()
    }

    fn fixture(txs: u32) -> FixtureRows {
        let mut tx_dir: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut expected = Vec::new();
        for index in 0..txs {
            let txid = txid(index);
            let segment = index % SCOPES;
            let ordinal = index / SCOPES;
            let height = 1 + index / 100;
            let offset = index * 10;
            let len = 100;
            tx_dir.insert(
                format::encode_tx_dir_key(u64::from(segment), &txid, ordinal).to_vec(),
                format::encode_tx_dir_value(height, offset, len).to_vec(),
            );
            tx_dir.insert(
                format::encode_tx_ordinal_key(u64::from(segment), ordinal).to_vec(),
                ordinal_value(&txid, height, offset, len),
            );
            let mut key = txid[..8].to_vec();
            key.extend_from_slice(&crate::types::encode_height(height));
            expected.push((
                key,
                TxPositionValue::encode(&[TxPosition::new(offset, len)]),
            ));
        }
        expected.sort();
        let mut rows = BTreeMap::new();
        rows.insert(ColumnFamily::TxDir.index(), tx_dir);
        (rows, expected)
    }

    fn page_all(
        snapshot: &SegmentSnapshot<'_>,
        scans: &AtomicUsize,
        max_rows: usize,
    ) -> (Vec<Row>, Vec<usize>) {
        let mut rows = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        let mut reads_per_page = Vec::new();
        loop {
            let before = scans.load(Ordering::Relaxed);
            let page = snapshot
                .tx_lookup_page(
                    cursor.as_deref(),
                    PrefixScanLimit {
                        max_rows,
                        max_bytes: usize::MAX,
                    },
                )
                .expect("tx lookup page");
            reads_per_page.push(scans.load(Ordering::Relaxed) - before);
            rows.extend(
                page.rows
                    .iter()
                    .map(|row| (row.row.to_db_row().to_vec(), row.value.clone())),
            );
            if page.complete {
                return (rows, reads_per_page);
            }
            let last = page.rows.last().expect("an incomplete page carries rows");
            let mut next = last.row.to_db_row().to_vec();
            next.push(0);
            cursor = Some(next);
        }
    }

    // IDX-02, PRJ-07
    #[test]
    fn transactions_with_one_txid_prefix_at_one_height_keep_both_positions() {
        let requested = txid(7);
        let mut collision = requested;
        collision[31] ^= 1;
        let mut directory = BTreeMap::new();
        for (ordinal, txid, offset, len) in [(0, collision, 81, 100), (1, requested, 181, 250)] {
            let key = format::encode_tx_dir_key(0, &txid, ordinal);
            assert_eq!(key.len(), 8 + 1 + 8 + 4);
            let value = format::encode_tx_dir_value(3, offset, len);
            assert_eq!(value.len(), 4 + 4 + 4);
            directory.insert(key.to_vec(), value.to_vec());
            directory.insert(
                format::encode_tx_ordinal_key(0, ordinal).to_vec(),
                ordinal_value(&txid, 3, offset, len),
            );
        }
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::TxLookup.index()] = Some(vec![Scope::Tail { lo: 3, hi: 3 }]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows: BTreeMap::from([(ColumnFamily::TxDir.index(), directory)]),
                scans: Arc::new(AtomicUsize::new(0)),
                reads: Arc::new(std::sync::Mutex::new(Vec::new())),
            }),
            published,
        };
        let both = [TxPosition::new(81, 100), TxPosition::new(181, 250)];
        for txid in [requested, collision] {
            let scan = snapshot
                .transaction_rows(&Txid(Hash256::from_le_bytes(&txid)), unlimited_scan())
                .expect("transaction rows");
            assert!(scan.complete);
            assert_eq!(scan.rows.len(), 1);
            assert_eq!(scan.rows[0].row.height(), 3);
            assert_eq!(scan.rows[0].value, TxPositionValue::encode(&both));
        }
        let page = snapshot
            .tx_lookup_page(None, unlimited_scan())
            .expect("tx lookup page");
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].value, TxPositionValue::encode(&both));
    }

    // IDX-02
    #[test]
    fn spends_with_one_outpoint_prefix_at_one_height_keep_a_row_for_each_spender() {
        let funding = txid(7);
        let mut collision = funding;
        collision[31] ^= 1;
        let spenders = [TxPosition::new(81, 100), TxPosition::new(181, 120)];
        let mut tx_dir = BTreeMap::new();
        let mut spend_dir = BTreeMap::new();
        for (ordinal, spent, position) in [(0, funding, spenders[0]), (1, collision, spenders[1])] {
            tx_dir.insert(
                format::encode_tx_ordinal_key(0, ordinal).to_vec(),
                ordinal_value(
                    &txid(100 + ordinal),
                    5,
                    position.offset(),
                    position.byte_len(),
                ),
            );
            let key = format::encode_spend_dir_key(&format::SpendDirKey {
                gen_id: 0,
                txid_prefix: format::spend_txid_prefix(&spent),
                vout: 2,
                spending_height: 5,
                spending_ordinal: ordinal,
            });
            assert_eq!(key.len(), 8 + 8 + 4 + 4 + 4);
            spend_dir.insert(key.to_vec(), Vec::new());
        }
        assert_eq!(spend_dir.len(), 2);
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] =
            Some(vec![Scope::Tail { lo: 5, hi: 5 }]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows: BTreeMap::from([
                    (ColumnFamily::TxDir.index(), tx_dir),
                    (ColumnFamily::SpendDir.index(), spend_dir),
                ]),
                scans: Arc::new(AtomicUsize::new(0)),
                reads: Arc::new(std::sync::Mutex::new(Vec::new())),
            }),
            published,
        };
        let both = TxPositionValue::encode(&spenders);
        for spent in [funding, collision] {
            let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&spent)), 2);
            let scan = snapshot
                .spending_rows_for(&outpoint, unlimited_scan())
                .expect("spending rows");
            assert!(scan.complete);
            assert_eq!(scan.rows.len(), 1);
            assert_eq!(scan.rows[0].row.height(), 5);
            assert_eq!(scan.rows[0].value, both);
        }
        let other_vout = OutPoint::new(Txid(Hash256::from_le_bytes(&funding)), 3);
        assert!(
            snapshot
                .spending_rows_for(&other_vout, unlimited_scan())
                .expect("spending rows of another output")
                .rows
                .is_empty()
        );
        let page = snapshot
            .spending_record_page(None, unlimited_scan())
            .expect("spending record page");
        assert!(page.complete);
        let mut identity = funding[..8].to_vec();
        identity.extend_from_slice(&2_u32.to_be_bytes());
        identity.extend_from_slice(&5_u32.to_be_bytes());
        assert_eq!(page.rows, vec![(identity.clone(), both)]);
        let rest = snapshot
            .spending_record_page(Some(&identity), unlimited_scan())
            .expect("spending record page after the cursor");
        assert!(rest.complete);
        assert!(rest.rows.is_empty());
    }

    // PRJ-07
    #[test]
    fn spending_page_bounds_prefetch_without_splitting_one_identity() {
        let mut scopes = Vec::new();
        let mut directory = BTreeMap::new();
        let mut spends = BTreeMap::new();
        let mut expected = Vec::new();
        for height in 0..8_u32 {
            let segment_id = u64::from(height) + 1;
            scopes.push(Scope::Sealed {
                segment_id,
                coverage: Coverage {
                    first_height: height,
                    last_height: height,
                    last_hash: [0; 32],
                },
            });
            let prefix = u64::from(height).to_be_bytes();
            let mut positions = Vec::new();
            for ordinal in 0..4 {
                let offset = 80 + ordinal * 120;
                directory.insert(
                    format::encode_tx_ordinal_key(segment_id, ordinal).to_vec(),
                    ordinal_value(&txid(height * 4 + ordinal), height, offset, 120),
                );
                positions.push(TxPosition::new(offset, 120));
            }
            for vout in 0..4_u32 {
                let count: u8 = if vout == 0 { 4 } else { 1 };
                for ordinal in 0..count {
                    spends.insert(
                        format::encode_spend_dir_key(&format::SpendDirKey {
                            gen_id: segment_id,
                            txid_prefix: prefix,
                            vout,
                            spending_height: height,
                            spending_ordinal: u32::from(ordinal),
                        })
                        .to_vec(),
                        Vec::new(),
                    );
                }
                let mut key = prefix.to_vec();
                key.extend_from_slice(&vout.to_be_bytes());
                key.extend_from_slice(&height.to_be_bytes());
                expected.push((
                    key,
                    TxPositionValue::encode(&positions[..usize::from(count)]),
                ));
            }
        }
        let reads = CapturedReads::default();
        let kv = Box::new(CountingSnapshot {
            rows: BTreeMap::from([
                (ColumnFamily::TxDir.index(), directory),
                (ColumnFamily::SpendDir.index(), spends),
            ]),
            scans: Arc::default(),
            reads: Arc::clone(&reads),
        });
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(scopes);
        let snapshot = SegmentSnapshot { kv, published };
        let limit = PrefixScanLimit {
            max_rows: 1,
            max_bytes: usize::MAX,
        };
        let mut cursor = None;
        for row in expected {
            let page = snapshot
                .spending_record_page(cursor.as_deref(), limit)
                .expect("one spend group");
            assert_eq!(page.rows, std::slice::from_ref(&row));
            if cursor.is_none() {
                let fetched = reads
                    .lock()
                    .expect("read log")
                    .iter()
                    .filter(|(cf, key)| {
                        *cf == ColumnFamily::SpendDir.index()
                            && key.len() == format::SPEND_DIR_KEY_LEN
                    })
                    .count();
                assert!(fetched <= 16, "{fetched} spend rows for one group");
            }
            cursor = Some(row.0);
        }
        let end = snapshot
            .spending_record_page(cursor.as_deref(), limit)
            .expect("exhausted");
        assert!(end.complete && end.rows.is_empty());
    }

    // IDX-02, IDX-12
    #[test]
    fn funding_transaction_rows_preserve_full_identity_and_bound_all_scopes() {
        let requested = txid(7);
        let mut collision = requested;
        collision[31] ^= 1;
        let mut directory = BTreeMap::new();
        for (generation, ordinal, txid, height, hash) in [
            (0, 0, requested, 3, [3; 32]),
            (0, 1, requested, 4, [4; 32]),
            (1, 0, requested, 1, [1; 32]),
            (0, 2, collision, 3, [5; 32]),
        ] {
            directory.insert(
                format::encode_tx_dir_key(generation, &txid, ordinal).to_vec(),
                format::encode_tx_dir_value(height, 81, 100).to_vec(),
            );
            directory.insert(
                format::encode_tx_ordinal_key(generation, ordinal).to_vec(),
                format::encode_tx_ordinal_value(&format::TxOrdinalRow {
                    txid,
                    block_hash: hash,
                    height,
                    offset: 81,
                    len: 100,
                })
                .to_vec(),
            );
        }
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(vec![
            Scope::Tail { lo: 3, hi: 3 },
            Scope::Sealed {
                segment_id: 1,
                coverage: Coverage {
                    first_height: 1,
                    last_height: 1,
                    last_hash: [1; 32],
                },
            },
        ]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows: BTreeMap::from([(ColumnFamily::TxDir.index(), directory)]),
                scans: Arc::new(AtomicUsize::new(0)),
                reads: Arc::new(std::sync::Mutex::new(Vec::new())),
            }),
            published,
        };
        let txid = Txid(Hash256::from_le_bytes(&requested));
        let scan = snapshot
            .funding_transaction_rows(&txid, unlimited_scan())
            .expect("funding identities");
        assert!(scan.complete);
        assert_eq!(
            requested[..format::TX_DIR_TXID_PREFIX_LEN],
            collision[..format::TX_DIR_TXID_PREFIX_LEN],
        );
        assert_eq!(scan.examined_rows, 4);
        assert_eq!(
            scan.encoded_bytes,
            4 * (format::TX_DIR_KEY_LEN + format::TX_DIR_VALUE_LEN)
                + 3 * (format::TX_ORDINAL_KEY_LEN + format::TX_ORDINAL_VALUE_LEN),
        );
        assert_eq!(
            scan.rows,
            [
                FundingTransaction {
                    txid,
                    block_hash: Hash256::from_le_bytes(&[3; 32]),
                    height: 3,
                },
                FundingTransaction {
                    txid,
                    block_hash: Hash256::from_le_bytes(&[1; 32]),
                    height: 1,
                },
            ],
        );
        let limited = snapshot
            .funding_transaction_rows(
                &txid,
                PrefixScanLimit {
                    max_rows: 2,
                    max_bytes: usize::MAX,
                },
            )
            .expect("bounded funding identities");
        assert!(!limited.complete);
        assert_eq!(limited.examined_rows, 2);
        assert_eq!(limited.rows.len(), 1);
        let max_bytes = format::TX_DIR_KEY_LEN
            + format::TX_DIR_VALUE_LEN
            + format::TX_ORDINAL_KEY_LEN
            + format::TX_ORDINAL_VALUE_LEN;
        let byte_limited = snapshot
            .funding_transaction_rows(
                &txid,
                PrefixScanLimit {
                    max_rows: usize::MAX,
                    max_bytes,
                },
            )
            .expect("bounded funding identities");
        assert_eq!(byte_limited.rows, scan.rows[..1]);
        assert_eq!(byte_limited.examined_rows, 1);
        assert_eq!(byte_limited.encoded_bytes, max_bytes);
        assert!(!byte_limited.complete);
    }

    // PRJ-08
    #[test]
    fn history_rows_merge_same_transaction_inputs_and_outputs() {
        let scripthash = ScriptHash::from_byte_array([0x51; 32]);
        let position = TxPosition::new(80, 120);
        let transaction = txid(7);
        let mut script_dict = BTreeMap::new();
        script_dict.insert(
            format::encode_script_dict_key(0, &scripthash.to_byte_array()).to_vec(),
            format::encode_script_dict_value(0).to_vec(),
        );
        let mut tx_dir = BTreeMap::new();
        tx_dir.insert(
            format::encode_tx_ordinal_key(0, 7).to_vec(),
            ordinal_value(&transaction, 42, 80, 120),
        );
        let items = [
            ScriptHistoryOccurrence::FUNDING,
            ScriptHistoryOccurrence::FUNDING,
            ScriptHistoryOccurrence::SPENDING,
            ScriptHistoryOccurrence::SPENDING,
        ]
        .map(|flags| format::PostingItem {
            delta_ordinal: 7,
            flags,
        });
        let mut script_post = BTreeMap::new();
        script_post.insert(
            format::encode_script_post_key(0, 0, 0).to_vec(),
            format::encode_posting_items(&items),
        );
        let mut rows = BTreeMap::new();
        rows.insert(ColumnFamily::ScriptDict.index(), script_dict);
        rows.insert(ColumnFamily::TxDir.index(), tx_dir);
        rows.insert(ColumnFamily::ScriptPost.index(), script_post);
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] =
            Some(vec![Scope::Tail { lo: 42, hi: 42 }]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows,
                scans: Arc::new(AtomicUsize::new(0)),
                reads: Arc::default(),
            }),
            published,
        };
        let scan = snapshot
            .funding_rows(scripthash, unlimited_scan())
            .expect("history rows");
        assert!(scan.complete);
        assert_eq!(scan.rows.len(), 1);
        assert_eq!(
            ScriptHistoryOccurrence::decode_all(&scan.rows[0].value),
            Some(vec![ScriptHistoryOccurrence {
                scripthash,
                txid: transaction,
                position,
                flags: ScriptHistoryOccurrence::FUNDING | ScriptHistoryOccurrence::SPENDING,
            }])
        );
        assert_eq!(
            scan.encoded_bytes,
            crate::HASH_PREFIX_ROW_SIZE + ScriptHistoryOccurrence::SIZE
        );
    }

    #[test]
    fn tx_lookup_pages_match_the_full_listing_and_bound_engine_reads() {
        let scope_count = usize::try_from(SCOPES).expect("scope count fits usize");
        let bound = scope_count + PAGE_READ_SLACK;
        for txs in TXS {
            let (rows, expected) = fixture(txs);
            let scans = Arc::new(AtomicUsize::new(0));
            let mut published: [Option<Vec<Scope>>; 4] = std::array::from_fn(|_| None);
            published[IndexCapability::TxLookup.index()] = Some(scopes());
            let snapshot = SegmentSnapshot {
                kv: Box::new(CountingSnapshot {
                    rows,
                    scans: Arc::clone(&scans),
                    reads: Arc::default(),
                }),
                published,
            };

            let (paged, reads_per_page) = page_all(&snapshot, &scans, PAGE_ROWS);
            assert_eq!(
                paged, expected,
                "paged listing differs from the full listing at {txs} txs"
            );
            assert!(reads_per_page.len() > 1, "fixture must span several pages");
            for (page, &reads) in reads_per_page.iter().enumerate() {
                assert!(
                    reads <= bound,
                    "{txs} txs: page {page} made {reads} engine reads, bound {bound}"
                );
            }
        }
    }

    // PRJ-07
    #[test]
    fn funding_record_page_respects_small_bound_and_merges_colliding_prefixes() {
        let prefix = [0x07u8; 8];
        let script_a = ScriptHash::from_byte_array([0x07u8; 32]);
        let mut b_bytes = [0x08u8; 32];
        b_bytes[..8].copy_from_slice(&prefix);
        let script_b = ScriptHash::from_byte_array(b_bytes);
        assert_eq!(
            script_a.prefix(),
            script_b.prefix(),
            "the fixture must collide on the history prefix"
        );
        let mut script_dict = BTreeMap::new();
        script_dict.insert(
            format::encode_script_dict_key(0, &script_a.to_byte_array()).to_vec(),
            format::encode_script_dict_value(0).to_vec(),
        );
        script_dict.insert(
            format::encode_script_dict_key(0, &script_b.to_byte_array()).to_vec(),
            format::encode_script_dict_value(1).to_vec(),
        );
        let mut tx_dir = BTreeMap::new();
        let mut ordinal = 0u32;
        let mut postings_a = Vec::new();
        let mut postings_b = Vec::new();
        let mut groups = Vec::new();
        for height in 1u32..=6 {
            let mut occurrences = Vec::new();
            let tx_a = txid(ordinal);
            tx_dir.insert(
                format::encode_tx_ordinal_key(0, ordinal).to_vec(),
                ordinal_value(&tx_a, height, 10 * height, 90),
            );
            postings_a.push(format::PostingItem {
                delta_ordinal: ordinal,
                flags: ScriptHistoryOccurrence::FUNDING,
            });
            occurrences.push(ScriptHistoryOccurrence {
                scripthash: script_a,
                txid: tx_a,
                position: TxPosition::new(10 * height, 90),
                flags: ScriptHistoryOccurrence::FUNDING,
            });
            ordinal += 1;
            if height >= 5 {
                let tx_b = txid(50 + ordinal);
                tx_dir.insert(
                    format::encode_tx_ordinal_key(0, ordinal).to_vec(),
                    ordinal_value(&tx_b, height, 500 + 10 * height, 90),
                );
                postings_b.push(format::PostingItem {
                    delta_ordinal: ordinal,
                    flags: ScriptHistoryOccurrence::FUNDING,
                });
                occurrences.push(ScriptHistoryOccurrence {
                    scripthash: script_b,
                    txid: tx_b,
                    position: TxPosition::new(500 + 10 * height, 90),
                    flags: ScriptHistoryOccurrence::FUNDING,
                });
                ordinal += 1;
            }
            groups.push((height, occurrences));
        }
        let mut expected = Vec::new();
        for (height, occurrences) in groups.iter().rev() {
            let mut key = prefix.to_vec();
            key.extend_from_slice(&crate::types::encode_history_height(*height));
            expected.push((key, ScriptHistoryOccurrence::encode_all(occurrences)));
        }
        let mut script_post = BTreeMap::new();
        script_post.insert(
            format::encode_script_post_key(0, 0, 0).to_vec(),
            format::encode_posting_items(&postings_a),
        );
        script_post.insert(
            format::encode_script_post_key(0, 1, 0).to_vec(),
            format::encode_posting_items(&postings_b),
        );
        let mut rows = BTreeMap::new();
        rows.insert(ColumnFamily::ScriptDict.index(), script_dict);
        rows.insert(ColumnFamily::TxDir.index(), tx_dir);
        rows.insert(ColumnFamily::ScriptPost.index(), script_post);
        let mut published: [Option<Vec<Scope>>; 4] = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] =
            Some(vec![Scope::Tail { lo: 1, hi: 6 }]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows,
                scans: Arc::new(AtomicUsize::new(0)),
                reads: Arc::default(),
            }),
            published,
        };
        let whole = snapshot
            .funding_record_page(None, unlimited_scan())
            .expect("whole funding page")
            .rows;
        assert_eq!(
            whole, expected,
            "unbounded read must carry every height once"
        );
        let collect = |limit: PrefixScanLimit, check: &dyn Fn(&[Row])| -> Vec<Row> {
            let mut out = Vec::new();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = snapshot
                    .funding_record_page(cursor.as_deref(), limit)
                    .expect("funding page");
                assert!(
                    !page.rows.is_empty() || page.complete,
                    "an incomplete page must carry rows"
                );
                check(&page.rows);
                cursor = page.rows.last().map(|(key, _)| key.clone());
                out.extend(page.rows);
                if page.complete {
                    return out;
                }
            }
        };
        let paged = collect(
            PrefixScanLimit {
                max_rows: 2,
                max_bytes: usize::MAX,
            },
            &|rows| {
                assert!(
                    rows.len() <= 2,
                    "a page carries {} rows past the bound",
                    rows.len()
                );
            },
        );
        assert_eq!(
            paged, expected,
            "resumed pages must rebuild the full sequence"
        );
        let row_len = |row: &Row| row.0.len() + row.1.len();
        let byte_limit = row_len(&expected[0]) + row_len(&expected[1]);
        let byte_paged = collect(
            PrefixScanLimit {
                max_rows: usize::MAX,
                max_bytes: byte_limit,
            },
            &|rows| {
                let bytes: usize = rows.iter().map(|row| row.0.len() + row.1.len()).sum();
                assert!(
                    bytes <= byte_limit || rows.len() == 1,
                    "a page carries {bytes} bytes past the bound"
                );
            },
        );
        assert_eq!(
            byte_paged, expected,
            "byte-budget pages must rebuild the full sequence"
        );
    }

    // PRJ-08
    #[test]
    fn funding_page_visits_each_script_dictionary_row_once() {
        let mut scopes = Vec::new();
        let mut dict = BTreeMap::new();
        let mut directory = BTreeMap::new();
        let mut postings = BTreeMap::new();
        let mut expected = BTreeMap::new();
        for height in 0..8u32 {
            let segment = u64::from(height) + 1;
            scopes.push(Scope::Sealed {
                segment_id: segment,
                coverage: Coverage {
                    first_height: height,
                    last_height: height,
                    last_hash: [0; 32],
                },
            });
            directory.insert(
                format::encode_tx_ordinal_key(segment, 0).to_vec(),
                ordinal_value(&txid(height), height, 80, 120),
            );
            for id in 0..4u32 {
                let rank = u8::try_from(id * 8 + height).expect("32 scripts");
                let hash = [if rank == 31 { u8::MAX } else { rank }; 32];
                dict.insert(
                    format::encode_script_dict_key(segment, &hash).to_vec(),
                    format::encode_script_dict_value(id).to_vec(),
                );
                postings.insert(
                    format::encode_script_post_chunk_key(segment, id, 0).to_vec(),
                    format::encode_posting_items(&[format::PostingItem {
                        delta_ordinal: 0,
                        flags: ScriptHistoryOccurrence::FUNDING,
                    }]),
                );
                let mut key = hash[..8].to_vec();
                key.extend_from_slice(&(!height).to_be_bytes());
                let value = ScriptHistoryOccurrence::encode_all(&[ScriptHistoryOccurrence {
                    scripthash: ScriptHash::from_byte_array(hash),
                    txid: txid(height),
                    position: TxPosition::new(80, 120),
                    flags: ScriptHistoryOccurrence::FUNDING,
                }]);
                expected.insert(key, value);
            }
        }
        let max_reads = dict.len() + scopes.len();
        let reads = CapturedReads::default();
        let kv = Box::new(CountingSnapshot {
            rows: BTreeMap::from([
                (ColumnFamily::ScriptDict.index(), dict),
                (ColumnFamily::TxDir.index(), directory),
                (ColumnFamily::ScriptPost.index(), postings),
            ]),
            scans: Arc::default(),
            reads: Arc::clone(&reads),
        });
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(scopes);
        let snapshot = SegmentSnapshot { kv, published };
        let page = snapshot
            .funding_record_page(None, unlimited_scan())
            .expect("all scripts");
        assert!(page.complete);
        assert_eq!(page.rows, expected.into_iter().collect::<Vec<_>>());
        let lookups = reads
            .lock()
            .expect("read log")
            .iter()
            .filter(|(cf, _)| *cf == ColumnFamily::ScriptDict.index())
            .count();
        assert!(
            lookups <= max_reads,
            "{lookups} dictionary reads, expected at most {max_reads}"
        );
        for (i, (key, _)) in page.rows.iter().enumerate() {
            let rest = snapshot
                .funding_record_page(Some(key), unlimited_scan())
                .expect("resume");
            assert!(rest.complete);
            assert_eq!(rest.rows, page.rows[i + 1..]);
        }
    }

    fn sealed_script(last_ordinal: u32) -> (SegmentSnapshot<'static>, ScriptHash, CapturedReads) {
        let script = ScriptHash::from_byte_array([0x51; 32]);
        let dict = BTreeMap::from([(
            format::encode_script_dict_key(1, &script.to_byte_array()).to_vec(),
            format::encode_script_dict_value(5).to_vec(),
        )]);
        let directory = (7..=last_ordinal)
            .map(|ordinal| {
                (
                    format::encode_tx_ordinal_key(1, ordinal).to_vec(),
                    ordinal_value(&txid(ordinal), 34 + ordinal, 80, 120),
                )
            })
            .collect();
        let postings = [7, 9].map(|base| {
            (
                format::encode_script_post_chunk_key(1, 5, base).to_vec(),
                format::encode_posting_items(&[format::PostingItem {
                    delta_ordinal: 0,
                    flags: ScriptHistoryOccurrence::FUNDING,
                }]),
            )
        });
        let reads = CapturedReads::default();
        let kv = Box::new(CountingSnapshot {
            rows: BTreeMap::from([
                (ColumnFamily::ScriptDict.index(), dict),
                (ColumnFamily::TxDir.index(), directory),
                (ColumnFamily::ScriptPost.index(), BTreeMap::from(postings)),
            ]),
            scans: Arc::default(),
            reads: Arc::clone(&reads),
        });
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(vec![Scope::Sealed {
            segment_id: 1,
            coverage: Coverage {
                first_height: 41,
                last_height: 43,
                last_hash: [0; 32],
            },
        }]);
        (SegmentSnapshot { kv, published }, script, reads)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ReverseSeek {
        Supported,
        Unsupported,
        BackendError,
    }

    struct ReverseSeekSnapshot {
        inner: CountingSnapshot,
        reverse_seek: ReverseSeek,
    }

    impl KvSnapshot for ReverseSeekSnapshot {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(cf, key)
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::BoundedReadError> {
            self.inner.get_bounded(cf, key, max_bytes)
        }

        fn first_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            max_bytes: usize,
        ) -> Result<Option<bitcoin_rs_storage::KvPair>, bitcoin_rs_storage::BoundedReadError>
        {
            self.inner
                .first_prefix_from_bounded(cf, prefix, start, max_bytes)
        }

        fn last_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            max_bytes: usize,
        ) -> Result<Option<bitcoin_rs_storage::KvPair>, bitcoin_rs_storage::BoundedReadError>
        {
            match self.reverse_seek {
                ReverseSeek::Supported => self
                    .inner
                    .last_prefix_from_bounded(cf, prefix, start, max_bytes),
                ReverseSeek::Unsupported => Err(bitcoin_rs_storage::BoundedReadError::Unsupported),
                ReverseSeek::BackendError => Err(bitcoin_rs_storage::BoundedReadError::Storage(
                    "injected reverse-seek failure".to_string(),
                )),
            }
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
    }

    fn partial_history_snapshot(
        reverse_seek: ReverseSeek,
    ) -> (
        SegmentSnapshot<'static>,
        ScriptHash,
        CapturedReads,
        Vec<Row>,
        usize,
    ) {
        const BASE_ORDINAL: u32 = 1000;
        const COUNT: u32 = 4500;
        const FIRST_HEIGHT: u32 = 5000;
        let script = ScriptHash::from_byte_array([0x24; 32]);
        let mut dict = BTreeMap::new();
        dict.insert(
            format::encode_script_dict_key(1, &script.to_byte_array()).to_vec(),
            format::encode_script_dict_value(5).to_vec(),
        );
        let mut directory = BTreeMap::new();
        let mut items = Vec::new();
        let mut by_height: BTreeMap<u32, Vec<ScriptHistoryOccurrence>> = BTreeMap::new();
        for index in 0..COUNT {
            let ordinal = BASE_ORDINAL + index;
            let height = FIRST_HEIGHT + index / 3;
            let transaction = txid(ordinal);
            let offset = ordinal * 10;
            directory.insert(
                format::encode_tx_ordinal_key(1, ordinal).to_vec(),
                ordinal_value(&transaction, height, offset, 90),
            );
            let flags = if index % 2 == 0 {
                ScriptHistoryOccurrence::FUNDING
            } else {
                ScriptHistoryOccurrence::SPENDING
            };
            items.push(format::PostingItem {
                delta_ordinal: if index == 0 { ordinal } else { 1 },
                flags,
            });
            by_height
                .entry(height)
                .or_default()
                .push(ScriptHistoryOccurrence {
                    scripthash: script,
                    txid: transaction,
                    position: TxPosition::new(offset, 90),
                    flags,
                });
        }
        let chunks = format::chunk_postings(1, 5, items);
        let chunk_count = chunks.len();
        let mut postings = BTreeMap::new();
        for (key, value) in chunks {
            postings.insert(key, value);
        }
        let mut expected = Vec::new();
        for (height, mut occurrences) in by_height.into_iter().rev() {
            occurrences.sort_by(|left, right| {
                left.position
                    .cmp(&right.position)
                    .then_with(|| left.txid.cmp(&right.txid))
            });
            let mut key = script.prefix().to_vec();
            key.extend_from_slice(&crate::types::encode_history_height(height));
            let value = ScriptHistoryOccurrence::encode_all(&occurrences);
            expected.push((key, value));
        }
        let reads = CapturedReads::default();
        let rows = BTreeMap::from([
            (ColumnFamily::ScriptDict.index(), dict),
            (ColumnFamily::TxDir.index(), directory),
            (ColumnFamily::ScriptPost.index(), postings),
        ]);
        let kv = Box::new(ReverseSeekSnapshot {
            inner: CountingSnapshot {
                rows,
                scans: Arc::default(),
                reads: Arc::clone(&reads),
            },
            reverse_seek,
        });
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(vec![Scope::Sealed {
            segment_id: 1,
            coverage: Coverage {
                first_height: FIRST_HEIGHT,
                last_height: FIRST_HEIGHT + (COUNT - 1) / 3,
                last_hash: [0; 32],
            },
        }]);
        (
            SegmentSnapshot { kv, published },
            script,
            reads,
            expected,
            chunk_count,
        )
    }

    // PRJ-07
    #[test]
    fn full_script_history_reads_only_referenced_ordinals() {
        let (snapshot, script, reads) = sealed_script(9);
        let ordinal_reads = || {
            std::mem::take(&mut *reads.lock().expect("read log"))
                .into_iter()
                .filter_map(|(cf, key)| (cf == ColumnFamily::TxDir.index()).then_some(key))
                .collect::<Vec<_>>()
        };
        let expected = [9, 7].map(|ordinal| format::encode_tx_ordinal_key(1, ordinal).to_vec());
        let full = snapshot
            .funding_rows_from(script, 43, unlimited_scan())
            .expect("full history");
        assert!(full.complete);
        assert_eq!(
            full.rows
                .iter()
                .map(|row| crate::types::decode_height(row.row.height))
                .collect::<Vec<_>>(),
            [43, 41]
        );
        assert_eq!(ordinal_reads(), expected);
        let page = snapshot
            .funding_record_page(None, unlimited_scan())
            .expect("first page");
        assert!(page.complete);
        assert_eq!(page.rows.len(), 2);
        assert_eq!(ordinal_reads(), expected);
        let older = snapshot
            .funding_rows_from(script, 42, unlimited_scan())
            .expect("partial history");
        assert!(older.complete);
        assert_eq!(older.rows.len(), 1);
        assert_eq!(older.rows[0].value, full.rows[1].value);
        let probes = ordinal_reads();
        assert!(
            probes.len() <= 4,
            "{} ordinal reads for three rows",
            probes.len()
        );
        assert!(probes.iter().all(|key| {
            format::decode_tx_ordinal_key(key).is_some_and(|ordinal| (7..=9).contains(&ordinal))
        }));
    }

    // PRJ-07
    #[test]
    fn full_script_history_rejects_a_posting_above_the_last_stored_ordinal() {
        let (snapshot, script, _) = sealed_script(8);
        assert!(matches!(
            snapshot.funding_rows(script, unlimited_scan()),
            Err(IndexError::Storage(StorageError::IncompatibleData(_)))
        ));
        assert!(matches!(
            snapshot.funding_record_page(None, unlimited_scan()),
            Err(IndexError::Storage(StorageError::IncompatibleData(_)))
        ));
    }

    // PRJ-07
    #[test]
    fn funding_record_page_bounds_sealed_reads_by_chunk() {
        const HEIGHTS: u32 = 12_300;
        let script = ScriptHash::from_byte_array([0x09u8; 32]);
        let mut script_dict = BTreeMap::new();
        script_dict.insert(
            format::encode_script_dict_key(1, &script.to_byte_array()).to_vec(),
            format::encode_script_dict_value(5).to_vec(),
        );
        let mut tx_dir = BTreeMap::new();
        let mut items = Vec::new();
        let mut previous = 0u32;
        let mut expected = Vec::new();
        for height in 1u32..=HEIGHTS {
            let ordinal = height - 1;
            let transaction = txid(ordinal);
            tx_dir.insert(
                format::encode_tx_ordinal_key(1, ordinal).to_vec(),
                ordinal_value(&transaction, height, ordinal, 90),
            );
            items.push(format::PostingItem {
                delta_ordinal: ordinal - previous,
                flags: ScriptHistoryOccurrence::FUNDING,
            });
            previous = ordinal;
            let mut key = script.prefix().to_vec();
            key.extend_from_slice(&crate::types::encode_history_height(height));
            expected.push((
                key,
                ScriptHistoryOccurrence::encode_all(&[ScriptHistoryOccurrence {
                    scripthash: script,
                    txid: transaction,
                    position: TxPosition::new(ordinal, 90),
                    flags: ScriptHistoryOccurrence::FUNDING,
                }]),
            ));
        }
        expected.reverse();
        let chunks = format::chunk_postings(1, 5, items);
        assert!(
            chunks.len() >= 6,
            "the history must span several posting chunks"
        );
        let mut script_post = BTreeMap::new();
        for (key, value) in chunks {
            script_post.insert(key, value);
        }
        let mut rows = BTreeMap::new();
        rows.insert(ColumnFamily::ScriptDict.index(), script_dict);
        rows.insert(ColumnFamily::TxDir.index(), tx_dir);
        rows.insert(ColumnFamily::ScriptPost.index(), script_post);
        let scans = Arc::new(AtomicUsize::new(0));
        let mut published: [Option<Vec<Scope>>; 4] = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(vec![Scope::Sealed {
            segment_id: 1,
            coverage: Coverage {
                first_height: 0,
                last_height: u32::MAX,
                last_hash: [0; 32],
            },
        }]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows,
                scans: Arc::clone(&scans),
                reads: Arc::default(),
            }),
            published,
        };
        let before = scans.load(Ordering::Relaxed);
        let first = snapshot
            .funding_record_page(
                None,
                PrefixScanLimit {
                    max_rows: 1,
                    max_bytes: usize::MAX,
                },
            )
            .expect("first funding page");
        assert_eq!(first.rows.len(), 1);
        assert_eq!(first.rows[0], expected[0]);
        assert!(
            scans.load(Ordering::Relaxed) - before <= 3,
            "one height group must close within a posting chunk, not the full history"
        );
        let quarter = expected.len() * 3 / 4;
        let resume_before = scans.load(Ordering::Relaxed);
        let resumed = snapshot
            .funding_record_page(
                Some(expected[quarter].0.as_slice()),
                PrefixScanLimit {
                    max_rows: 1,
                    max_bytes: usize::MAX,
                },
            )
            .expect("resumed funding page");
        assert_eq!(resumed.rows.len(), 1);
        assert_eq!(resumed.rows[0], expected[quarter + 1]);
        assert!(
            scans.load(Ordering::Relaxed) - resume_before <= 3,
            "a resumed page must seek its chunk, not rescan newer history"
        );
        let walk_before = scans.load(Ordering::Relaxed);
        let mut pages = 0usize;
        let mut paged = first.rows;
        let mut cursor = paged.last().map(|(key, _)| key.clone());
        loop {
            let page = snapshot
                .funding_record_page(
                    cursor.as_deref(),
                    PrefixScanLimit {
                        max_rows: 128,
                        max_bytes: usize::MAX,
                    },
                )
                .expect("funding page");
            assert!(page.rows.len() <= 128);
            pages += 1;
            cursor = page.rows.last().map(|(key, _)| key.clone());
            paged.extend(page.rows);
            if page.complete {
                break;
            }
        }
        assert_eq!(paged, expected);
        assert!(
            scans.load(Ordering::Relaxed) - walk_before <= 4 * pages,
            "the full walk must stay linear in pages, not quadratic in history"
        );
    }

    // PRJ-07
    #[test]
    fn funding_record_page_skips_sealed_generations_newer_than_the_cursor() {
        let script = ScriptHash::from_byte_array([0x09u8; 32]);
        let mut script_dict = BTreeMap::new();
        script_dict.insert(
            format::encode_script_dict_key(1, &script.to_byte_array()).to_vec(),
            format::encode_script_dict_value(5).to_vec(),
        );
        script_dict.insert(
            format::encode_script_dict_key(2, &script.to_byte_array()).to_vec(),
            format::encode_script_dict_value(9).to_vec(),
        );
        let mut tx_dir = BTreeMap::new();
        let mut script_post = BTreeMap::new();
        for (segment, script_id, base_height) in [(1_u64, 5_u32, 1_u32), (2_u64, 9_u32, 11_u32)] {
            let mut items = Vec::new();
            let mut previous = 0_u32;
            for ordinal in 0_u32..4 {
                let height = base_height + ordinal;
                let transaction =
                    txid(u32::try_from(segment).expect("segment id fits u32") * 100 + ordinal);
                tx_dir.insert(
                    format::encode_tx_ordinal_key(segment, ordinal).to_vec(),
                    ordinal_value(&transaction, height, ordinal, 90),
                );
                items.push(format::PostingItem {
                    delta_ordinal: ordinal - previous,
                    flags: ScriptHistoryOccurrence::FUNDING,
                });
                previous = ordinal;
            }
            for (key, value) in format::chunk_postings(segment, script_id, items) {
                script_post.insert(key, value);
            }
        }
        let mut rows = BTreeMap::new();
        rows.insert(ColumnFamily::ScriptDict.index(), script_dict);
        rows.insert(ColumnFamily::TxDir.index(), tx_dir);
        rows.insert(ColumnFamily::ScriptPost.index(), script_post);
        let scans = Arc::new(AtomicUsize::new(0));
        let reads: CapturedReads = Arc::default();
        let mut published: [Option<Vec<Scope>>; 4] = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(vec![
            Scope::Sealed {
                segment_id: 1,
                coverage: Coverage {
                    first_height: 0,
                    last_height: u32::MAX,
                    last_hash: [0; 32],
                },
            },
            Scope::Sealed {
                segment_id: 2,
                coverage: Coverage {
                    first_height: 0,
                    last_height: u32::MAX,
                    last_hash: [0; 32],
                },
            },
        ]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows,
                scans: Arc::clone(&scans),
                reads: Arc::clone(&reads),
            }),
            published,
        };
        let first = snapshot
            .funding_record_page(
                None,
                PrefixScanLimit {
                    max_rows: 5,
                    max_bytes: usize::MAX,
                },
            )
            .expect("first funding page");
        assert_eq!(
            first.rows.len(),
            5,
            "the first page covers the newer generation"
        );
        let after = first.rows.last().expect("a full first page").0.clone();
        reads.lock().expect("read log").clear();
        let second = snapshot
            .funding_record_page(
                Some(&after),
                PrefixScanLimit {
                    max_rows: 64,
                    max_bytes: usize::MAX,
                },
            )
            .expect("second funding page");
        assert!(second.complete, "the remaining history fits in one page");
        let heights: Vec<u32> = second
            .rows
            .iter()
            .map(|(key, _)| {
                crate::types::decode_history_height(key[8..].try_into().expect("height"))
            })
            .collect();
        assert_eq!(
            heights,
            vec![3, 2, 1],
            "older pages keep reading the sealed history"
        );
        let newer = Scope::Sealed {
            segment_id: 2,
            coverage: Coverage {
                first_height: 0,
                last_height: u32::MAX,
                last_hash: [0; 32],
            },
        }
        .prefix();
        assert!(
            !reads
                .lock()
                .expect("read log")
                .iter()
                .any(|(cf, prefix)| *cf == ColumnFamily::ScriptPost.index()
                    && prefix.starts_with(&newer)),
            "the newer sealed generation must not be rescanned below the cursor"
        );
    }

    // PRJ-07
    #[test]
    fn oversized_tx_dir_offset_returns_malformed_storage_error() {
        let tx = txid(11);
        let cap = u32::try_from(crate::types::MAX_POSITION_END_BYTES).unwrap_or(0);
        let cases = [(crate::types::U24_MAX + 1, 100), (cap - 100, 200)];
        for (offset, len) in cases {
            let mut directory = BTreeMap::new();
            directory.insert(
                format::encode_tx_dir_key(0, &tx, 0).to_vec(),
                format::encode_tx_dir_value(3, offset, len).to_vec(),
            );
            let mut published = std::array::from_fn(|_| None);
            published[IndexCapability::TxLookup.index()] = Some(vec![Scope::Tail { lo: 3, hi: 3 }]);
            let snapshot = SegmentSnapshot {
                kv: Box::new(CountingSnapshot {
                    rows: BTreeMap::from([(ColumnFamily::TxDir.index(), directory)]),
                    scans: Arc::new(AtomicUsize::new(0)),
                    reads: Arc::new(std::sync::Mutex::new(Vec::new())),
                }),
                published,
            };
            let err = snapshot
                .transaction_rows(&Txid(Hash256::from_le_bytes(&tx)), unlimited_scan())
                .expect_err("an unaddressable tx_dir position must not decode");
            assert!(
                matches!(err, IndexError::Storage(StorageError::IncompatibleData(_))),
                "an unaddressable tx_dir position is a malformed row (offset={offset}, len={len}), got {err:?}"
            );
        }
    }

    // PRJ-06, PRJ-07
    #[test]
    fn oversized_ordinal_offset_returns_malformed_storage_error() {
        let tx = txid(12);
        let cap = u32::try_from(crate::types::MAX_POSITION_END_BYTES).unwrap_or(0);
        let cases = [(crate::types::U24_MAX + 1, 100), (cap - 100, 200)];
        for (offset, len) in cases {
            let mut directory = BTreeMap::new();
            directory.insert(
                format::encode_tx_dir_key(0, &tx, 0).to_vec(),
                format::encode_tx_dir_value(3, 81, 100).to_vec(),
            );
            directory.insert(
                format::encode_tx_ordinal_key(0, 0).to_vec(),
                ordinal_value(&tx, 3, offset, len),
            );
            let mut published = std::array::from_fn(|_| None);
            published[IndexCapability::ScriptHistory.index()] =
                Some(vec![Scope::Tail { lo: 3, hi: 3 }]);
            let snapshot = SegmentSnapshot {
                kv: Box::new(CountingSnapshot {
                    rows: BTreeMap::from([(ColumnFamily::TxDir.index(), directory)]),
                    scans: Arc::new(AtomicUsize::new(0)),
                    reads: Arc::new(std::sync::Mutex::new(Vec::new())),
                }),
                published,
            };
            let err = snapshot
                .resolve_ordinal(Scope::Tail { lo: 3, hi: 3 }, 0)
                .expect_err("an unaddressable ordinal must not decode");
            assert!(
                matches!(err, IndexError::Storage(StorageError::IncompatibleData(_))),
                "an unaddressable ordinal is a malformed row (offset={offset}, len={len}), got {err:?}"
            );
            let err = snapshot
                .funding_transaction_rows(&Txid(Hash256::from_le_bytes(&tx)), unlimited_scan())
                .expect_err("funding identity over an unaddressable ordinal must not decode");
            assert!(
                matches!(err, IndexError::Storage(StorageError::IncompatibleData(_))),
                "funding identity over an unaddressable ordinal is malformed (offset={offset}, len={len}), got {err:?}"
            );
        }
    }

    // PRJ-07
    #[test]
    fn partial_history_backend_error_propagates_instead_of_the_unsupported_fallback() {
        let (snapshot, script, _reads, expected, _chunk_count) =
            partial_history_snapshot(ReverseSeek::BackendError);
        let cursor = expected
            .iter()
            .find(|row| {
                crate::types::decode_history_height(row.0[8..].try_into().expect("height")) == 5800
            })
            .expect("expected row at height 5800")
            .0
            .clone();
        assert!(matches!(
            snapshot.funding_record_page(Some(&cursor), unlimited_scan()),
            Err(IndexError::Storage(StorageError::Backend(message)))
                if message.contains("injected reverse-seek failure")
        ));
        assert!(matches!(
            snapshot.funding_rows_from(script, 5500, unlimited_scan()),
            Err(IndexError::Storage(StorageError::Backend(message)))
                if message.contains("injected reverse-seek failure")
        ));
    }

    // PRJ-07
    #[test]
    fn partial_history_matches_filtered_full_history_with_and_without_reverse_seek() {
        for mode in [ReverseSeek::Supported, ReverseSeek::Unsupported] {
            let (snapshot, script, _reads, expected, chunk_count) = partial_history_snapshot(mode);
            assert!(chunk_count >= 3, "chunk_count={chunk_count}");
            assert!(
                expected.iter().any(|row| {
                    ScriptHistoryOccurrence::decode_all(&row.1)
                        .is_some_and(|occurrences| occurrences.len() > 1)
                }),
                "expected at least one multi-occurrence height"
            );
            let page = snapshot
                .funding_record_page(None, unlimited_scan())
                .expect("full funding record page");
            assert!(page.complete);
            assert_eq!(page.rows, expected);

            let full = snapshot
                .funding_rows(script, unlimited_scan())
                .expect("full history");
            assert!(full.complete);
            for start in [4999, 5000, 5500, 5800, 6498, 6499] {
                let partial = snapshot
                    .funding_rows_from(script, start, unlimited_scan())
                    .expect("partial history");
                assert!(partial.complete);
                let listed = full.rows.iter().map(|row| {
                    (
                        crate::types::decode_height(row.row.height),
                        row.value.as_slice(),
                    )
                });
                let actual = partial.rows.iter().map(|row| {
                    (
                        crate::types::decode_height(row.row.height),
                        row.value.as_slice(),
                    )
                });
                assert!(
                    actual.eq(listed.filter(|(h, _)| *h <= start)),
                    "mode={mode:?}, start={start}"
                );
            }
        }
    }

    // PRJ-07
    #[test]
    fn partial_history_cursor_walk_bounds_bisection_probes() {
        for mode in [ReverseSeek::Supported, ReverseSeek::Unsupported] {
            let (snapshot, _script, reads, expected, _chunks) = partial_history_snapshot(mode);
            let height_of = |row: &Row| {
                crate::types::decode_history_height(row.0[8..].try_into().expect("height"))
            };
            let mut cursor = Some(
                expected
                    .iter()
                    .find(|row| height_of(row) == 5800)
                    .expect("row at 5800")
                    .0
                    .clone(),
            );
            let suffix = &expected[expected.partition_point(|row| height_of(row) >= 5800)..];
            assert!(!suffix.is_empty() && suffix.len() < expected.len());
            let mut consumed = 0;
            loop {
                reads.lock().expect("read log").clear();
                let page = snapshot
                    .funding_record_page(
                        cursor.as_deref(),
                        PrefixScanLimit {
                            max_rows: 64,
                            max_bytes: usize::MAX,
                        },
                    )
                    .expect("resumed page");
                let probes = {
                    let log = reads.lock().expect("read log");
                    let end = log
                        .iter()
                        .position(|(cf, _)| *cf == ColumnFamily::ScriptPost.index())
                        .unwrap_or(log.len());
                    log[..end]
                        .iter()
                        .filter(|(cf, key)| {
                            *cf == ColumnFamily::TxDir.index()
                                && format::decode_tx_ordinal_key(key).is_some()
                        })
                        .count()
                };
                assert!((2..=33).contains(&probes), "{probes} probes mode={mode:?}");
                let complete = page.complete;
                assert!(!page.rows.is_empty() || complete);
                cursor = page.rows.last().map(|row| row.0.clone());
                assert!(page.rows.len() <= 64);
                let end = consumed + page.rows.len();
                assert_eq!(page.rows, suffix[consumed..end]);
                consumed = end;
                if complete {
                    break;
                }
            }
            assert_eq!(consumed, suffix.len());
        }
    }

    // PRJ-07, PRJ-08
    #[test]
    fn two_consecutive_oversized_posting_runs_survive_sealed_history_reads() {
        let runs: [(u32, u32, &[u8]); 4] = [
            (100, 2, &[ScriptHistoryOccurrence::FUNDING]),
            (
                101,
                2049,
                &[
                    ScriptHistoryOccurrence::FUNDING,
                    ScriptHistoryOccurrence::SPENDING,
                    ScriptHistoryOccurrence::FUNDING | ScriptHistoryOccurrence::SPENDING,
                ],
            ),
            (102, 2050, &[ScriptHistoryOccurrence::SPENDING]),
            (103, 2, &[ScriptHistoryOccurrence::SPENDING]),
        ];
        let mut events: Vec<(u32, u8)> = Vec::new();
        for &(ordinal, count, pattern) in &runs {
            for index in 0..count {
                let pattern_index =
                    usize::try_from(index).expect("event index fits usize") % pattern.len();
                events.push((ordinal, pattern[pattern_index]));
            }
        }
        let mut folded_flags: BTreeMap<u32, u8> = BTreeMap::new();
        for &(ordinal, flags) in &events {
            *folded_flags.entry(ordinal).or_default() |= flags;
        }
        let mut previous = 0_u32;
        let mut items = Vec::with_capacity(events.len());
        for &(ordinal, flags) in &events {
            items.push(format::PostingItem {
                delta_ordinal: ordinal - previous,
                flags,
            });
            previous = ordinal;
        }
        let chunks = format::chunk_postings(1, 5, items);
        let bases: Vec<u32> = chunks
            .iter()
            .map(|(key, _)| {
                format::decode_script_post_chunk_key(key)
                    .expect("chunk key")
                    .2
            })
            .collect();
        assert_eq!(bases, [100, 101, 102, 103]);
        let lengths: Vec<usize> = chunks.iter().map(|(_, value)| value.len()).collect();
        assert_eq!(
            lengths,
            [
                4,
                format::SCRIPT_POST_CHUNK_MAX_BYTES + 2,
                format::SCRIPT_POST_CHUNK_MAX_BYTES + 4,
                4,
            ]
        );

        let script = ScriptHash::from_byte_array([0x51; 32]);
        let script_dict = BTreeMap::from([(
            format::encode_script_dict_key(1, &script.to_byte_array()).to_vec(),
            format::encode_script_dict_value(5).to_vec(),
        )]);
        let directory: BTreeMap<Vec<u8>, Vec<u8>> = (100..=103)
            .map(|ordinal| {
                (
                    format::encode_tx_ordinal_key(1, ordinal).to_vec(),
                    ordinal_value(&txid(ordinal), 10 + ordinal - 100, ordinal * 10, 90),
                )
            })
            .collect();
        let script_post: BTreeMap<Vec<u8>, Vec<u8>> = chunks.into_iter().collect();
        let rows = BTreeMap::from([
            (ColumnFamily::ScriptDict.index(), script_dict),
            (ColumnFamily::TxDir.index(), directory),
            (ColumnFamily::ScriptPost.index(), script_post),
        ]);
        let mut published = std::array::from_fn(|_| None);
        published[IndexCapability::ScriptHistory.index()] = Some(vec![Scope::Sealed {
            segment_id: 1,
            coverage: Coverage {
                first_height: 10,
                last_height: 13,
                last_hash: [0; 32],
            },
        }]);
        let snapshot = SegmentSnapshot {
            kv: Box::new(CountingSnapshot {
                rows,
                scans: Arc::default(),
                reads: Arc::default(),
            }),
            published,
        };

        let mut expected: Vec<Row> = Vec::new();
        for ordinal in (100..=103).rev() {
            let height = 10 + ordinal - 100;
            let mut key = script.prefix().to_vec();
            key.extend_from_slice(&crate::types::encode_history_height(height));
            let value = ScriptHistoryOccurrence::encode_all(&[ScriptHistoryOccurrence {
                scripthash: script,
                txid: txid(ordinal),
                position: TxPosition::new(ordinal * 10, 90),
                flags: folded_flags[&ordinal],
            }]);
            expected.push((key, value));
        }

        let page = snapshot
            .funding_record_page(None, unlimited_scan())
            .expect("oversized posting runs record page");
        assert!(page.complete);
        assert_eq!(page.rows, expected);

        let history = snapshot
            .funding_rows(script, unlimited_scan())
            .expect("oversized posting runs history");
        let history_pairs: Vec<(u32, Vec<u8>)> = history
            .rows
            .iter()
            .map(|row| {
                (
                    crate::types::decode_height(row.row.height),
                    row.value.clone(),
                )
            })
            .collect();
        let expected_pairs: Vec<(u32, Vec<u8>)> = expected
            .iter()
            .map(|(key, value)| {
                (
                    crate::types::decode_history_height(
                        key[8..].try_into().expect("history height"),
                    ),
                    value.clone(),
                )
            })
            .collect();
        assert_eq!(history_pairs, expected_pairs);
    }
}
