pub const REORG_WINDOW_BLOCKS: u32 = 144;
pub const TAIL_MAX_BLOCKS: u32 = 2_016;
pub const TAIL_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const TAIL_RETAIN_MAX_BYTES: u64 = 16 * 1024 * 1024;

pub const TX_KIND_TXID: u8 = 1;
pub const TX_KIND_ORDINAL: u8 = 2;

pub const TX_DIR_TXID_PREFIX_LEN: usize = 8;
pub const TX_DIR_SCAN_PREFIX_LEN: usize = 17;
pub const TX_DIR_KEY_LEN: usize = 21;
pub const TX_DIR_VALUE_LEN: usize = 12;

pub const SCRIPT_DICT_KEY_LEN: usize = 40;
pub const SCRIPT_DICT_VALUE_LEN: usize = 4;

pub const SCRIPT_POST_KEY_LEN: usize = 16;
pub const SCRIPT_POST_CHUNK_MAX_BYTES: usize = 4096;
const MAX_HISTORY_POSTING_ORDINALS: usize = SCRIPT_POST_CHUNK_MAX_BYTES / 2 + 1;
const MIN_OUTPUT_WEIGHT: usize = 4 * (8 + 1);
const _: () = assert!(usize::BITS <= u64::BITS);
#[expect(
    clippy::as_conversions,
    reason = "usize::MAX widens exactly to u64 because usize has at most 64 bits"
)]
const _: () = assert!(bitcoin_rs_consensus::MAX_BLOCK_WEIGHT <= usize::MAX as u64);
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "MAX_BLOCK_WEIGHT fits usize"
)]
pub(crate) const MAX_HISTORY_POST_VALUE_BYTES: usize = SCRIPT_POST_CHUNK_MAX_BYTES
    + 2 * (bitcoin_rs_consensus::MAX_BLOCK_WEIGHT as usize / MIN_OUTPUT_WEIGHT);
pub(crate) const HISTORY_POST_DECODE_BYTES: usize =
    MAX_HISTORY_POSTING_ORDINALS * std::mem::size_of::<PostingItem>();

pub const SPEND_DIR_TXID_PREFIX_LEN: usize = 8;
pub const SPEND_DIR_OUTPOINT_PREFIX_LEN: usize = 20;
pub const SPEND_DIR_KEY_LEN: usize = 28;

pub const SCRIPT_STATS_KEY_LEN: usize = 12;
pub const SCRIPT_STATS_VALUE_LEN: usize = 32;

pub const FILTER_KEY_LEN: usize = 12;
pub const FILTER_HEADER_PREFIX_LEN: usize = 96;
pub(crate) const STALE_FILTER_PREFIX: &[u8] = b"filter/stale/";
pub(crate) const MAX_COMPACT_FILTER_BYTES: usize = 1_200_000;
pub(crate) const FILTER_ROW_LIMIT: usize = FILTER_HEADER_PREFIX_LEN + MAX_COMPACT_FILTER_BYTES;

pub const POSTING_FLAG_FUNDING: u8 = 0b01;
pub const POSTING_FLAG_SPENDING: u8 = 0b10;

#[must_use]
pub fn gen_prefix_start(gen_id: u64) -> [u8; 8] {
    gen_id.to_be_bytes()
}

#[must_use]
pub fn gen_prefix_end(gen_id: u64) -> [u8; 8] {
    gen_id.saturating_add(1).to_be_bytes()
}

#[must_use]
pub fn tx_dir_kind_prefix(gen_id: u64, kind: u8) -> [u8; 9] {
    let mut prefix = [0u8; 9];
    prefix[0..8].copy_from_slice(&gen_id.to_be_bytes());
    prefix[8] = kind;
    prefix
}

/// The scan prefix of the txid rows of one transaction id: `gen_id`, the row kind, and
/// the first eight bytes of the transaction id.
///
/// Two transaction ids can share these eight bytes. A reader must compare the full
/// transaction id, from the ordinal row or from the transaction bytes at the position.
#[must_use]
pub fn tx_dir_scan_prefix(gen_id: u64, txid: &[u8; 32]) -> [u8; TX_DIR_SCAN_PREFIX_LEN] {
    let mut prefix = [0u8; TX_DIR_SCAN_PREFIX_LEN];
    prefix[0..9].copy_from_slice(&tx_dir_kind_prefix(gen_id, TX_KIND_TXID));
    prefix[9..17].copy_from_slice(&txid[..TX_DIR_TXID_PREFIX_LEN]);
    prefix
}

// PRJ-07
#[must_use]
pub fn encode_tx_dir_key(gen_id: u64, txid: &[u8; 32], ordinal: u32) -> [u8; TX_DIR_KEY_LEN] {
    let mut key = [0u8; TX_DIR_KEY_LEN];
    key[0..17].copy_from_slice(&tx_dir_scan_prefix(gen_id, txid));
    key[17..21].copy_from_slice(&ordinal.to_be_bytes());
    key
}

// PRJ-07
#[must_use]
pub fn decode_tx_dir_key(key: &[u8]) -> Option<(u64, [u8; TX_DIR_TXID_PREFIX_LEN], u32)> {
    if key.len() != TX_DIR_KEY_LEN || key[8] != TX_KIND_TXID {
        return None;
    }
    let gen_id = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let prefix = key[9..17].try_into().ok()?;
    let ordinal = u32::from_be_bytes(key[17..21].try_into().ok()?);
    Some((gen_id, prefix, ordinal))
}

// PRJ-07
#[must_use]
pub fn encode_tx_dir_value(height: u32, offset: u32, len: u32) -> [u8; TX_DIR_VALUE_LEN] {
    let mut val = [0u8; TX_DIR_VALUE_LEN];
    val[0..4].copy_from_slice(&height.to_be_bytes());
    val[4..8].copy_from_slice(&offset.to_le_bytes());
    val[8..12].copy_from_slice(&len.to_le_bytes());
    val
}

// PRJ-07
#[must_use]
pub fn decode_tx_dir_value(val: &[u8]) -> Option<(u32, u32, u32)> {
    if val.len() != TX_DIR_VALUE_LEN {
        return None;
    }
    let height = u32::from_be_bytes(val[0..4].try_into().ok()?);
    let offset = u32::from_le_bytes(val[4..8].try_into().ok()?);
    let len = u32::from_le_bytes(val[8..12].try_into().ok()?);
    Some((height, offset, len))
}

pub const TX_ORDINAL_KEY_LEN: usize = 13;
pub const TX_ORDINAL_VALUE_LEN: usize = 76;

#[must_use]
pub fn encode_tx_ordinal_key(gen_id: u64, ordinal: u32) -> [u8; TX_ORDINAL_KEY_LEN] {
    let mut key = [0u8; TX_ORDINAL_KEY_LEN];
    key[0..9].copy_from_slice(&tx_dir_kind_prefix(gen_id, TX_KIND_ORDINAL));
    key[9..13].copy_from_slice(&ordinal.to_be_bytes());
    key
}

#[must_use]
pub fn decode_tx_ordinal_key(key: &[u8]) -> Option<u32> {
    if key.len() != TX_ORDINAL_KEY_LEN || key[8] != TX_KIND_ORDINAL {
        return None;
    }
    Some(u32::from_be_bytes(key[9..13].try_into().ok()?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOrdinalRow {
    pub txid: [u8; 32],
    pub block_hash: [u8; 32],
    pub height: u32,
    pub offset: u32,
    pub len: u32,
}

// PRJ-06, PRJ-07
#[must_use]
pub fn encode_tx_ordinal_value(row: &TxOrdinalRow) -> [u8; TX_ORDINAL_VALUE_LEN] {
    let mut val = [0u8; TX_ORDINAL_VALUE_LEN];
    val[0..32].copy_from_slice(&row.txid);
    val[32..36].copy_from_slice(&row.height.to_be_bytes());
    val[36..40].copy_from_slice(&row.offset.to_le_bytes());
    val[40..44].copy_from_slice(&row.len.to_le_bytes());
    val[44..76].copy_from_slice(&row.block_hash);
    val
}

// PRJ-06, PRJ-07
#[must_use]
pub fn decode_tx_ordinal_value(val: &[u8]) -> Option<TxOrdinalRow> {
    if val.len() != TX_ORDINAL_VALUE_LEN {
        return None;
    }
    Some(TxOrdinalRow {
        txid: val[0..32].try_into().ok()?,
        height: u32::from_be_bytes(val[32..36].try_into().ok()?),
        offset: u32::from_le_bytes(val[36..40].try_into().ok()?),
        len: u32::from_le_bytes(val[40..44].try_into().ok()?),
        block_hash: val[44..76].try_into().ok()?,
    })
}

// PRJ-08
#[must_use]
pub fn encode_script_dict_key(gen_id: u64, script_hash: &[u8; 32]) -> [u8; SCRIPT_DICT_KEY_LEN] {
    let mut key = [0u8; SCRIPT_DICT_KEY_LEN];
    key[0..8].copy_from_slice(&gen_id.to_be_bytes());
    key[8..40].copy_from_slice(script_hash);
    key
}

// PRJ-08
#[must_use]
pub fn decode_script_dict_key(key: &[u8]) -> Option<(u64, [u8; 32])> {
    if key.len() < SCRIPT_DICT_KEY_LEN {
        return None;
    }
    let gen_id = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let mut script_hash = [0u8; 32];
    script_hash.copy_from_slice(&key[8..40]);
    Some((gen_id, script_hash))
}

// PRJ-08
#[must_use]
pub fn encode_script_dict_value(script_id: u32) -> [u8; SCRIPT_DICT_VALUE_LEN] {
    script_id.to_be_bytes()
}

// PRJ-08
#[must_use]
pub fn decode_script_dict_value(val: &[u8]) -> Option<u32> {
    if val.len() < SCRIPT_DICT_VALUE_LEN {
        return None;
    }
    Some(u32::from_be_bytes(val[0..4].try_into().ok()?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostingItem {
    pub delta_ordinal: u32,
    pub flags: u8,
}

pub fn encode_uvarint(mut val: u32, buf: &mut Vec<u8>) {
    while val >= 0x80 {
        let b = (val.to_le_bytes()[0] & 0x7f) | 0x80;
        buf.push(b);
        val >>= 7;
    }
    buf.push(val.to_le_bytes()[0]);
}

#[must_use]
pub fn decode_uvarint(bytes: &[u8]) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut shift = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if i >= 5 {
            return None;
        }
        result |= u32::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((result, i + 1));
        }
        shift += 7;
    }
    None
}

// PRJ-08
#[must_use]
pub fn encode_script_post_key(
    gen_id: u64,
    script_id: u32,
    chunk: u32,
) -> [u8; SCRIPT_POST_KEY_LEN] {
    let mut key = [0u8; SCRIPT_POST_KEY_LEN];
    key[0..8].copy_from_slice(&gen_id.to_be_bytes());
    key[8..12].copy_from_slice(&script_id.to_be_bytes());
    key[12..16].copy_from_slice(&chunk.to_be_bytes());
    key
}

// PRJ-08
#[must_use]
pub fn decode_script_post_key(key: &[u8]) -> Option<(u64, u32, u32)> {
    if key.len() < SCRIPT_POST_KEY_LEN {
        return None;
    }
    let gen_id = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let script_id = u32::from_be_bytes(key[8..12].try_into().ok()?);
    let chunk = u32::from_be_bytes(key[12..16].try_into().ok()?);
    Some((gen_id, script_id, chunk))
}

// PRJ-08
#[must_use]
pub fn encode_posting_items(items: &[PostingItem]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(items.len() * 3);
    for item in items {
        encode_uvarint(item.delta_ordinal, &mut buf);
        buf.push(item.flags);
    }
    buf
}

fn uvarint_len(mut val: u32) -> usize {
    let mut len = 1;
    while val >= 0x80 {
        len += 1;
        val >>= 7;
    }
    len
}

// PRJ-08
#[must_use]
pub fn encode_script_post_chunk_key(
    gen_id: u64,
    script_id: u32,
    base_ordinal: u32,
) -> [u8; SCRIPT_POST_KEY_LEN] {
    encode_script_post_key(gen_id, script_id, !base_ordinal)
}

// PRJ-08
#[must_use]
pub fn decode_script_post_chunk_key(key: &[u8]) -> Option<(u64, u32, u32)> {
    let (gen_id, script_id, inverted) = decode_script_post_key(key)?;
    Some((gen_id, script_id, !inverted))
}

// PRJ-08
#[must_use]
pub fn decode_chunk_postings(base_ordinal: u32, bytes: &[u8]) -> Option<Vec<(u32, u8)>> {
    let items = decode_posting_items(bytes)?;
    let mut ordinal = base_ordinal;
    let mut postings = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if index == 0 {
            if item.delta_ordinal != 0 {
                return None;
            }
        } else {
            ordinal = ordinal.checked_add(item.delta_ordinal)?;
        }
        postings.push((ordinal, item.flags));
    }
    Some(postings)
}

pub struct PostingChunker {
    gen_id: u64,
    script_id: u32,
    chunk: Vec<u8>,
    last_delta: std::ops::Range<usize>,
    base: u32,
    ordinal: u32,
}

impl PostingChunker {
    pub fn new(gen_id: u64, script_id: u32) -> Self {
        Self {
            gen_id,
            script_id,
            chunk: Vec::new(),
            last_delta: 0..0,
            base: 0,
            ordinal: 0,
        }
    }

    fn take_chunk(&mut self) -> (Vec<u8>, Vec<u8>) {
        let key = encode_script_post_chunk_key(self.gen_id, self.script_id, self.base);
        self.last_delta = 0..0;
        (key.to_vec(), std::mem::take(&mut self.chunk))
    }

    pub fn push(&mut self, delta_ordinal: u32, flags: u8) -> Option<(Vec<u8>, Vec<u8>)> {
        self.ordinal = self.ordinal.saturating_add(delta_ordinal);
        let item_bytes = uvarint_len(delta_ordinal) + 1;
        let full = self.chunk.len().saturating_add(item_bytes) > SCRIPT_POST_CHUNK_MAX_BYTES;
        let emitted = if full && delta_ordinal != 0 {
            Some(self.take_chunk())
        } else if full && self.last_delta.start != 0 {
            let events = &self.chunk[self.last_delta.end..];
            let mut run = Vec::with_capacity(1 + events.len() + item_bytes);
            run.push(0);
            run.extend_from_slice(events);
            self.chunk.truncate(self.last_delta.start);
            let row = self.take_chunk();
            self.base = self.ordinal;
            self.chunk = run;
            Some(row)
        } else {
            None
        };

        if self.chunk.is_empty() {
            self.base = self.ordinal;
            self.chunk.push(0);
        } else if delta_ordinal == 0 {
            self.chunk.push(0);
        } else {
            let start = self.chunk.len();
            encode_uvarint(delta_ordinal, &mut self.chunk);
            self.last_delta = start..self.chunk.len();
        }
        self.chunk.push(flags);
        emitted
    }

    pub fn finish(mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        (!self.chunk.is_empty()).then(|| self.take_chunk())
    }
}

pub fn chunk_postings(
    gen_id: u64,
    script_id: u32,
    items: Vec<PostingItem>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut rows = Vec::new();
    let mut chunker = PostingChunker::new(gen_id, script_id);
    for item in items {
        if let Some(row) = chunker.push(item.delta_ordinal, item.flags) {
            rows.push(row);
        }
    }
    if let Some(row) = chunker.finish() {
        rows.push(row);
    }
    rows
}

// PRJ-08
#[must_use]
pub fn decode_posting_items(bytes: &[u8]) -> Option<Vec<PostingItem>> {
    let mut items = Vec::new();
    visit_posting_items(bytes, |item| {
        items.push(item);
        Some(())
    })?;
    Some(items)
}

pub(crate) fn decode_history_postings(base: Option<u32>, bytes: &[u8]) -> Option<Vec<PostingItem>> {
    let max_items = MAX_HISTORY_POSTING_ORDINALS.min(bytes.len() / 2);
    let mut items = Vec::<PostingItem>::with_capacity(max_items);
    let mut ordinal = base.unwrap_or_default();
    visit_posting_items(bytes, |item| {
        if base.is_some() {
            if items.is_empty() && item.delta_ordinal != 0 {
                return None;
            }
            ordinal = ordinal.checked_add(item.delta_ordinal)?;
        } else {
            ordinal = item.delta_ordinal;
        }
        if let Some(last) = items
            .last_mut()
            .filter(|last| last.delta_ordinal == ordinal)
        {
            last.flags |= item.flags;
        } else {
            if items.len() == max_items {
                return None;
            }
            items.push(PostingItem {
                delta_ordinal: ordinal,
                flags: item.flags,
            });
        }
        Some(())
    })?;
    Some(items)
}

pub(super) fn append_tail_postings(
    bytes: &[u8],
    items: &mut smallvec::SmallVec<[PostingItem; 2]>,
) -> Option<()> {
    let start = items.len();
    if visit_posting_items(bytes, |item| {
        items.push(item);
        Some(())
    })
    .is_none()
    {
        items.truncate(start);
        return None;
    }
    Some(())
}

fn visit_posting_items(
    mut bytes: &[u8],
    mut visit: impl FnMut(PostingItem) -> Option<()>,
) -> Option<()> {
    while !bytes.is_empty() {
        let (delta, read_len) = decode_uvarint(bytes)?;
        bytes = &bytes[read_len..];
        if bytes.is_empty() {
            return None;
        }
        let flags = bytes[0];
        bytes = &bytes[1..];
        visit(PostingItem {
            delta_ordinal: delta,
            flags,
        })?;
    }
    Some(())
}

/// One spend event: the spent outpoint, by the first eight bytes of its transaction id,
/// and the height and the ordinal of the spending transaction.
///
/// Two outpoints can share the prefix and the output index. A reader must compare the
/// full outpoint with the inputs of the spending transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendDirKey {
    pub gen_id: u64,
    pub txid_prefix: [u8; SPEND_DIR_TXID_PREFIX_LEN],
    pub vout: u32,
    pub spending_height: u32,
    pub spending_ordinal: u32,
}

/// The spend keys that one transaction wrote.
///
/// Two inputs of one transaction can spend outpoints that share the transaction id prefix
/// and the output index. Those inputs have one key, and the transaction has one row for it.
/// The row names the spending transaction, whose inputs hold both full outpoints.
pub struct SpendKeysOfTransaction {
    seen: hashbrown::HashSet<[u8; SPEND_DIR_KEY_LEN]>,
    one_input: bool,
}

impl SpendKeysOfTransaction {
    #[must_use]
    pub fn new(inputs: usize) -> Self {
        let one_input = inputs <= 1;
        Self {
            seen: hashbrown::HashSet::with_capacity(if one_input { 0 } else { inputs }),
            one_input,
        }
    }

    /// Records `key` and tells if the transaction has no row for it.
    pub fn insert(&mut self, key: &[u8; SPEND_DIR_KEY_LEN]) -> bool {
        self.one_input || self.seen.insert(*key)
    }
}

#[must_use]
pub fn spend_txid_prefix(txid: &[u8; 32]) -> [u8; SPEND_DIR_TXID_PREFIX_LEN] {
    let mut prefix = [0u8; SPEND_DIR_TXID_PREFIX_LEN];
    prefix.copy_from_slice(&txid[..SPEND_DIR_TXID_PREFIX_LEN]);
    prefix
}

#[must_use]
pub fn spend_dir_outpoint_prefix(
    gen_id: u64,
    txid: &[u8; 32],
    vout: u32,
) -> [u8; SPEND_DIR_OUTPOINT_PREFIX_LEN] {
    let mut prefix = [0u8; SPEND_DIR_OUTPOINT_PREFIX_LEN];
    prefix[..8].copy_from_slice(&gen_id.to_be_bytes());
    prefix[8..16].copy_from_slice(&spend_txid_prefix(txid));
    prefix[16..20].copy_from_slice(&vout.to_be_bytes());
    prefix
}

#[must_use]
pub fn encode_spend_dir_key(key: &SpendDirKey) -> [u8; SPEND_DIR_KEY_LEN] {
    let mut bytes = [0u8; SPEND_DIR_KEY_LEN];
    bytes[..8].copy_from_slice(&key.gen_id.to_be_bytes());
    bytes[8..16].copy_from_slice(&key.txid_prefix);
    bytes[16..20].copy_from_slice(&key.vout.to_be_bytes());
    bytes[20..24].copy_from_slice(&key.spending_height.to_be_bytes());
    bytes[24..28].copy_from_slice(&key.spending_ordinal.to_be_bytes());
    bytes
}

#[must_use]
pub fn decode_spend_dir_key(key: &[u8]) -> Option<SpendDirKey> {
    if key.len() != SPEND_DIR_KEY_LEN {
        return None;
    }
    Some(SpendDirKey {
        gen_id: u64::from_be_bytes(key[..8].try_into().ok()?),
        txid_prefix: key[8..16].try_into().ok()?,
        vout: u32::from_be_bytes(key[16..20].try_into().ok()?),
        spending_height: u32::from_be_bytes(key[20..24].try_into().ok()?),
        spending_ordinal: u32::from_be_bytes(key[24..28].try_into().ok()?),
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScriptStats {
    pub funded_count: u64,
    pub spent_count: u64,
    pub funded_sats: u64,
    pub spent_sats: u64,
}

#[must_use]
pub fn encode_script_stats_key(gen_id: u64, script_id: u32) -> [u8; SCRIPT_STATS_KEY_LEN] {
    let mut key = [0u8; SCRIPT_STATS_KEY_LEN];
    key[0..8].copy_from_slice(&gen_id.to_be_bytes());
    key[8..12].copy_from_slice(&script_id.to_be_bytes());
    key
}

#[must_use]
pub fn decode_script_stats_key(key: &[u8]) -> Option<(u64, u32)> {
    if key.len() < SCRIPT_STATS_KEY_LEN {
        return None;
    }
    let gen_id = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let script_id = u32::from_be_bytes(key[8..12].try_into().ok()?);
    Some((gen_id, script_id))
}

#[must_use]
pub fn encode_script_stats_value(stats: &ScriptStats) -> [u8; SCRIPT_STATS_VALUE_LEN] {
    let mut val = [0u8; SCRIPT_STATS_VALUE_LEN];
    val[0..8].copy_from_slice(&stats.funded_count.to_le_bytes());
    val[8..16].copy_from_slice(&stats.spent_count.to_le_bytes());
    val[16..24].copy_from_slice(&stats.funded_sats.to_le_bytes());
    val[24..32].copy_from_slice(&stats.spent_sats.to_le_bytes());
    val
}

#[must_use]
pub fn decode_script_stats_value(val: &[u8]) -> Option<ScriptStats> {
    if val.len() < SCRIPT_STATS_VALUE_LEN {
        return None;
    }
    Some(ScriptStats {
        funded_count: u64::from_le_bytes(val[0..8].try_into().ok()?),
        spent_count: u64::from_le_bytes(val[8..16].try_into().ok()?),
        funded_sats: u64::from_le_bytes(val[16..24].try_into().ok()?),
        spent_sats: u64::from_le_bytes(val[24..32].try_into().ok()?),
    })
}

#[must_use]
pub fn encode_filter_key(gen_id: u64, height: u32) -> [u8; FILTER_KEY_LEN] {
    let mut key = [0u8; FILTER_KEY_LEN];
    key[0..8].copy_from_slice(&gen_id.to_be_bytes());
    key[8..12].copy_from_slice(&height.to_be_bytes());
    key
}

#[must_use]
pub fn decode_filter_key(key: &[u8]) -> Option<(u64, u32)> {
    if key.len() != FILTER_KEY_LEN {
        return None;
    }
    let gen_id = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let height = u32::from_be_bytes(key[8..12].try_into().ok()?);
    Some((gen_id, height))
}

#[must_use]
pub(crate) fn encode_stale_filter_key(
    block_hash: &[u8; 32],
) -> [u8; STALE_FILTER_PREFIX.len() + 32] {
    let mut key = [0; STALE_FILTER_PREFIX.len() + 32];
    key[..STALE_FILTER_PREFIX.len()].copy_from_slice(STALE_FILTER_PREFIX);
    key[STALE_FILTER_PREFIX.len()..].copy_from_slice(block_hash);
    key
}

pub(crate) fn filter_header(filter_hash: &[u8; 32], previous: &[u8; 32]) -> [u8; 32] {
    let mut input = [0_u8; 64];
    input[..32].copy_from_slice(filter_hash);
    input[32..].copy_from_slice(previous);
    bitcoin_rs_consensus::primitives::encode::double_sha256(&input).to_le_bytes()
}

#[must_use]
pub fn encode_filter_value(
    block_hash: &[u8; 32],
    filter_hash: &[u8; 32],
    header: &[u8; 32],
    gcs: &[u8],
) -> Vec<u8> {
    let mut val = Vec::with_capacity(FILTER_HEADER_PREFIX_LEN + gcs.len());
    val.extend_from_slice(block_hash);
    val.extend_from_slice(filter_hash);
    val.extend_from_slice(header);
    val.extend_from_slice(gcs);
    val
}

pub type DecodedFilter<'a> = ([u8; 32], [u8; 32], [u8; 32], &'a [u8]);

#[must_use]
pub fn decode_filter_value(val: &[u8]) -> Option<DecodedFilter<'_>> {
    if val.len() < FILTER_HEADER_PREFIX_LEN {
        return None;
    }
    let mut block_hash = [0u8; 32];
    block_hash.copy_from_slice(&val[0..32]);
    let mut filter_hash = [0u8; 32];
    filter_hash.copy_from_slice(&val[32..64]);
    let mut header = [0u8; 32];
    header.copy_from_slice(&val[64..96]);
    let gcs = &val[96..];
    Some((block_hash, filter_hash, header, gcs))
}

#[cfg(test)]
mod tests {
    use super::*;

    // PRJ-08
    #[test]
    fn posting_chunk_keeps_the_last_ordinal_together_when_it_outgrows_the_chunk() {
        let funding = POSTING_FLAG_FUNDING;
        let spending = POSTING_FLAG_SPENDING;
        let mut items = vec![
            PostingItem {
                delta_ordinal: 1,
                flags: funding
            };
            2046
        ];
        items.push(PostingItem {
            delta_ordinal: 128,
            flags: spending,
        });
        items.push(PostingItem {
            delta_ordinal: 0,
            flags: funding,
        });

        let rows = chunk_postings(7, 9, items);
        assert_eq!(rows[0].1.len(), 4092);
        assert_eq!(rows.len(), 2);
        assert_eq!(decode_script_post_chunk_key(&rows[0].0), Some((7, 9, 1)));
        assert_eq!(decode_script_post_chunk_key(&rows[1].0), Some((7, 9, 2174)));
        assert_eq!(rows[1].1, [0, spending, 0, funding]);
    }

    // PRJ-08
    #[test]
    fn an_oversized_ordinal_occupies_its_own_posting_chunk() {
        let item = PostingItem {
            delta_ordinal: 0,
            flags: POSTING_FLAG_FUNDING,
        };
        let mut items = vec![item; 2051];
        items[1].delta_ordinal = 1;
        items[2050].delta_ordinal = 1;

        let rows = chunk_postings(7, 9, items);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].1, [0, item.flags]);
        assert_eq!(rows[1].1, [0, item.flags].repeat(2049));
        assert_eq!(rows[2].1, [0, item.flags]);
        assert_eq!(decode_script_post_chunk_key(&rows[2].0), Some((7, 9, 2)));
    }

    // PRJ-08
    #[test]
    fn two_consecutive_oversized_runs_keep_exact_order_flags_and_keys() {
        let flag_cycle = [
            POSTING_FLAG_FUNDING,
            POSTING_FLAG_SPENDING,
            POSTING_FLAG_FUNDING | POSTING_FLAG_SPENDING,
        ];
        let mut events: Vec<(u32, u8)> = Vec::new();
        for (ordinal, count) in [(100, 2), (101, 2048), (102, 2049), (103, 2049), (104, 2)] {
            for _ in 0..count {
                let index = events.len();
                events.push((ordinal, flag_cycle[index % flag_cycle.len()]));
            }
        }

        let mut items = Vec::with_capacity(events.len());
        let mut previous_ordinal = 0;
        for &(ordinal, flags) in &events {
            items.push(PostingItem {
                delta_ordinal: ordinal - previous_ordinal,
                flags,
            });
            previous_ordinal = ordinal;
        }

        let rows = chunk_postings(7, 9, items);

        let mut bases = Vec::with_capacity(rows.len());
        let mut decoded_events = Vec::with_capacity(events.len());
        let mut decoded_rows = Vec::with_capacity(rows.len());
        for (key, value) in &rows {
            let Some((gen_id, script_id, base)) = decode_script_post_chunk_key(key) else {
                panic!("chunk key must decode: {key:?}");
            };
            assert_eq!((gen_id, script_id), (7, 9));
            let Some(postings) = decode_chunk_postings(base, value) else {
                panic!("chunk at base {base} must decode");
            };
            bases.push(base);
            decoded_events.extend_from_slice(&postings);
            decoded_rows.push((base, postings));
        }

        assert_eq!(bases, [100, 101, 102, 103, 104]);
        assert!(bases.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            rows.iter()
                .map(|(_, value)| value.len())
                .collect::<Vec<_>>(),
            [
                4,
                SCRIPT_POST_CHUNK_MAX_BYTES,
                SCRIPT_POST_CHUNK_MAX_BYTES + 2,
                SCRIPT_POST_CHUNK_MAX_BYTES + 2,
                4,
            ]
        );
        assert_eq!(decoded_events, events);
        for ((_, value), (base, postings)) in rows.iter().zip(&decoded_rows) {
            if value.len() > SCRIPT_POST_CHUNK_MAX_BYTES {
                assert!(!postings.is_empty());
                assert!(postings.iter().all(|&(ordinal, _)| ordinal == *base));
            }
        }
    }
}
