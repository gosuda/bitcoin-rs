use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, Txid};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub(crate) const HASH_PREFIX_LEN: usize = 8;
pub(crate) const HEIGHT_SIZE: usize = 4;
pub const HASH_PREFIX_ROW_SIZE: usize = HASH_PREFIX_LEN + HEIGHT_SIZE;
// PRJ-07
pub(crate) const SPENDING_RECORD_KEY_LEN: usize = HASH_PREFIX_LEN + 4 + 4;
pub const HEADER_ROW_SIZE: usize = bitcoin_rs_consensus::primitives::Header::LEN;
pub const U24_MAX: u32 = 0x00FF_FFFF;

#[must_use]
pub(crate) const fn encode_height(height: u32) -> [u8; HEIGHT_SIZE] {
    height.to_be_bytes()
}

#[must_use]
pub(crate) const fn decode_height(bytes: [u8; HEIGHT_SIZE]) -> u32 {
    u32::from_be_bytes(bytes)
}

const fn encode_u24_le(value: u32) -> [u8; 3] {
    let bytes = value.to_le_bytes();
    [bytes[0], bytes[1], bytes[2]]
}

const fn decode_u24_le(bytes: [u8; 3]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0])
}

#[must_use]
pub(crate) const fn encode_history_height(height: u32) -> [u8; HEIGHT_SIZE] {
    (!height).to_be_bytes()
}

#[must_use]
pub(crate) const fn decode_history_height(bytes: [u8; HEIGHT_SIZE]) -> u32 {
    !u32::from_be_bytes(bytes)
}

pub type HashPrefix = [u8; HASH_PREFIX_LEN];

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
)]
#[repr(C)]
pub struct HashPrefixRow {
    pub prefix: HashPrefix,
    pub height: [u8; HEIGHT_SIZE],
}

impl HashPrefixRow {
    pub const fn new(prefix: HashPrefix, height: u32) -> Self {
        Self {
            prefix,
            height: encode_height(height),
        }
    }

    pub const fn height(self) -> u32 {
        decode_height(self.height)
    }

    pub fn to_db_row(self) -> [u8; HASH_PREFIX_ROW_SIZE] {
        let mut row = [0_u8; HASH_PREFIX_ROW_SIZE];
        row.copy_from_slice(self.as_bytes());
        row
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
)]
#[repr(C)]
pub struct ScriptHash {
    bytes: [u8; 32],
}

impl ScriptHash {
    pub fn new(script: &[u8]) -> Self {
        Self::from_script_bytes(script)
    }

    pub fn from_script_bytes(script: &[u8]) -> Self {
        #[cfg(test)]
        SCRIPT_HASH_BUILDS.with(|builds| builds.set(builds.get() + 1));
        Self {
            bytes: Sha256::digest(script).into(),
        }
    }

    pub const fn from_byte_array(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub const fn to_byte_array(self) -> [u8; 32] {
        self.bytes
    }

    pub const fn prefix(self) -> HashPrefix {
        let bytes = self.bytes;
        [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static SCRIPT_HASH_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub struct ScriptHashRow;

impl ScriptHashRow {
    pub const fn scan_prefix(scripthash: ScriptHash) -> HashPrefix {
        scripthash.prefix()
    }

    pub const fn row(scripthash: ScriptHash, height: u32) -> HashPrefixRow {
        HashPrefixRow::new(scripthash.prefix(), height)
    }
}

pub struct SpendingPrefixRow;

impl SpendingPrefixRow {
    pub(crate) fn scan_prefix(outpoint: &OutPoint) -> HashPrefix {
        spending_prefix(outpoint.txid.as_bytes(), outpoint.vout)
    }

    pub fn row(outpoint: &OutPoint, height: u32) -> HashPrefixRow {
        HashPrefixRow::new(Self::scan_prefix(outpoint), height)
    }
}

pub(crate) struct TxidRow;

impl TxidRow {
    pub(crate) fn scan_prefix(txid: &Txid) -> HashPrefix {
        txid_prefix(txid.as_bytes())
    }

    #[cfg(test)]
    pub(crate) fn row(txid: &Txid, height: u32) -> HashPrefixRow {
        HashPrefixRow::new(Self::scan_prefix(txid), height)
    }
}

pub(crate) const SCRIPT_LIVE_ROW_SIZE: usize = HASH_PREFIX_LEN + 32 + 3;

/// `UtxoMeta` marker naming the derived-index on-disk format. The `0x00`
/// prefix is reserved for index metadata; data row keys begin with ASCII
/// letters and never collide.
pub const INDEX_FORMAT_VERSION_KEY: &[u8] = &[0x00, b'V'];

pub const INDEX_FORMAT_VERSION_VALUE: [u8; 4] = [0x0b, 0x00, 0x00, 0x00];

#[cfg(feature = "silent-payments")]
#[derive(Debug, thiserror::Error)]
pub enum TweakIndexError {
    #[error(transparent)]
    Index(#[from] crate::IndexError),
    #[error(transparent)]
    Read(#[from] bitcoin_rs_storage::BoundedReadError),
    #[error(transparent)]
    Projection(#[from] bitcoin_rs_storage::utxo::contract::BlockSpendsError),
    #[error("silent payment index is not at {expected:?}, found {actual:?}")]
    NotReady {
        expected: crate::IndexWatermark,
        actual: Option<crate::IndexWatermark>,
    },
    #[error("silent payment query budget exhausted")]
    BudgetExhausted,
    #[error("missing or invalid silent payment row at height {height}")]
    Corrupt { height: u32 },
}

#[cfg(feature = "silent-payments")]
pub const TWEAK_ROW_BYTES: usize = tweak_row::FIXED_BYTES
    + tweak_row::MAX_TRANSACTIONS * tweak_row::TRANSACTION_BYTES
    + tweak_row::MAX_OUTPUTS * tweak_row::OUTPUT_BYTES;

#[cfg(feature = "silent-payments")]
pub const TWEAK_DECODE_BYTES: usize = TWEAK_ROW_BYTES
    + tweak_row::MAX_TRANSACTIONS * size_of::<crate::silent_payments::TransactionTweak>()
    + tweak_row::MAX_OUTPUTS * size_of::<crate::silent_payments::TaprootCandidate>()
    + tweak_row::PUBLICATION_BYTES;

#[cfg(feature = "silent-payments")]
pub(crate) mod tweak_row {
    use super::{TWEAK_ROW_BYTES, TweakIndexError};
    use crate::silent_payments::{BlockTweaks, MAX_BODY_BYTES, TaprootCandidate, TransactionTweak};
    use bitcoin_rs_consensus::primitives::{BlockHash, Hash256, Txid};
    use secp256k1::{PublicKey, Scalar};
    use sha2::{Digest as _, Sha256};

    pub(crate) const VERSION: u8 = 1;
    pub(crate) const PUBLICATION_BYTES: usize = 1 + 8 + 1 + 4 + 32;
    const MIN_TRANSACTION_BASE_BYTES: usize = 4 + 1 + 41 + 1 + 43 + 4;
    const TAPROOT_OUTPUT_BASE_BYTES: usize = 8 + 1 + 34;
    const MAX_BASE_BYTES: usize = MAX_BODY_BYTES / 4;
    pub(super) const MAX_TRANSACTIONS: usize = MAX_BASE_BYTES / MIN_TRANSACTION_BASE_BYTES;
    pub(super) const MAX_OUTPUTS: usize = MAX_BASE_BYTES / TAPROOT_OUTPUT_BASE_BYTES;
    pub(super) const FIXED_BYTES: usize = 1 + 1 + 4 + 32 + 32 + 4 + 32;
    pub(super) const TRANSACTION_BYTES: usize = 32 + 33 + 32 + 33 + 4;
    pub(super) const OUTPUT_BYTES: usize = 4 + 32;

    pub(crate) fn encode(
        height: u32,
        parent: [u8; 32],
        active: bool,
        block: &BlockTweaks,
    ) -> Result<Vec<u8>, TweakIndexError> {
        let count = block.transactions.len();
        if count > MAX_TRANSACTIONS || (!active && count != 0) {
            return Err(TweakIndexError::Corrupt { height });
        }
        let mut outputs = 0;
        for tx in &block.transactions {
            if tx.outputs.is_empty() || tx.outputs.len() > MAX_OUTPUTS - outputs {
                return Err(TweakIndexError::Corrupt { height });
            }
            outputs += tx.outputs.len();
        }
        let mut bytes =
            Vec::with_capacity(FIXED_BYTES + count * TRANSACTION_BYTES + outputs * OUTPUT_BYTES);
        let count_bytes = |n| {
            u32::try_from(n)
                .map(u32::to_le_bytes)
                .map_err(|_| TweakIndexError::Corrupt { height })
        };
        bytes.push(VERSION);
        bytes.push(u8::from(active));
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(block.hash.as_bytes());
        bytes.extend_from_slice(&parent);
        bytes.extend_from_slice(&count_bytes(count)?);
        for tx in &block.transactions {
            bytes.extend_from_slice(tx.txid.as_bytes());
            bytes.extend_from_slice(&tx.input_public_key_sum);
            bytes.extend_from_slice(&tx.input_hash);
            bytes.extend_from_slice(&tx.tweak);
            bytes.extend_from_slice(&count_bytes(tx.outputs.len())?);
            for output in &tx.outputs {
                bytes.extend_from_slice(&output.vout.to_le_bytes());
                bytes.extend_from_slice(&output.output_key);
            }
        }
        bytes.extend_from_slice(&Sha256::digest(&bytes));
        Ok(bytes)
    }

    fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
        let (field, rest) = input.split_first_chunk::<N>()?;
        *input = rest;
        Some(*field)
    }

    fn count(input: &mut &[u8]) -> Option<usize> {
        usize::try_from(u32::from_le_bytes(take(input)?)).ok()
    }

    pub(crate) struct Row<'a> {
        pub(crate) hash: [u8; 32],
        pub(crate) parent: [u8; 32],
        pub(crate) active: bool,
        transactions: usize,
        payload: &'a [u8],
    }

    pub(crate) fn parse(height: u32, bytes: &[u8]) -> Option<Row<'_>> {
        if !(FIXED_BYTES..=TWEAK_ROW_BYTES).contains(&bytes.len()) {
            return None;
        }
        let (mut input, checksum) = bytes.split_last_chunk::<32>()?;
        if Sha256::digest(input).as_slice() != checksum {
            return None;
        }
        let [version, active] = take(&mut input)?;
        if version != VERSION || active > 1 || u32::from_be_bytes(take(&mut input)?) != height {
            return None;
        }
        let hash = take(&mut input)?;
        let parent = take(&mut input)?;
        let transactions = count(&mut input)?;
        if transactions > MAX_TRANSACTIONS
            || transactions > input.len() / (TRANSACTION_BYTES + OUTPUT_BYTES)
            || (transactions == 0) != input.is_empty()
            || (active == 0 && transactions != 0)
        {
            return None;
        }
        Some(Row {
            hash,
            parent,
            active: active != 0,
            transactions,
            payload: input,
        })
    }

    impl Row<'_> {
        pub(crate) fn decode(self) -> Option<BlockTweaks> {
            let mut input = self.payload;
            let mut transactions = Vec::with_capacity(self.transactions);
            let mut remaining = MAX_OUTPUTS;
            for _ in 0..self.transactions {
                let txid = Txid(Hash256::from_le_bytes(&take(&mut input)?));
                let input_public_key_sum = take(&mut input)?;
                let input_hash = take(&mut input)?;
                let tweak = take(&mut input)?;
                PublicKey::from_slice(&input_public_key_sum).ok()?;
                PublicKey::from_slice(&tweak).ok()?;
                let scalar = Scalar::from_be_bytes(input_hash).ok()?;
                if scalar == Scalar::ZERO {
                    return None;
                }
                let n = count(&mut input)?;
                if n == 0 || n > remaining || n > input.len() / OUTPUT_BYTES {
                    return None;
                }
                remaining -= n;
                let mut outputs = Vec::with_capacity(n);
                let mut previous = None;
                for _ in 0..n {
                    let vout = u32::from_le_bytes(take(&mut input)?);
                    if previous.is_some_and(|prev| prev >= vout)
                        || usize::try_from(vout).ok()? >= MAX_BASE_BYTES / 9
                    {
                        return None;
                    }
                    previous = Some(vout);
                    outputs.push(TaprootCandidate {
                        vout,
                        output_key: take(&mut input)?,
                    });
                }
                transactions.push(TransactionTweak {
                    txid,
                    input_public_key_sum,
                    input_hash,
                    tweak,
                    outputs,
                });
            }
            input.is_empty().then_some(BlockTweaks {
                hash: BlockHash(Hash256::from_le_bytes(&self.hash)),
                transactions,
            })
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(C)]
pub struct ScriptLiveRow {
    key: [u8; SCRIPT_LIVE_ROW_SIZE],
}

impl ScriptLiveRow {
    pub fn new(scripthash: ScriptHash, outpoint: &OutPoint) -> Self {
        assert!(outpoint.vout <= U24_MAX, "vout does not fit in u24");
        let mut key = [0_u8; SCRIPT_LIVE_ROW_SIZE];
        key[..HASH_PREFIX_LEN].copy_from_slice(&ScriptHashRow::scan_prefix(scripthash));
        key[HASH_PREFIX_LEN..HASH_PREFIX_LEN + 32].copy_from_slice(outpoint.txid.as_bytes());
        key[HASH_PREFIX_LEN + 32..].copy_from_slice(&encode_u24_le(outpoint.vout));
        Self { key }
    }

    pub fn from_db_row(bytes: &[u8]) -> Option<Self> {
        let key: [u8; SCRIPT_LIVE_ROW_SIZE] = bytes.try_into().ok()?;
        Some(Self { key })
    }

    pub const fn as_bytes(&self) -> &[u8; SCRIPT_LIVE_ROW_SIZE] {
        &self.key
    }

    pub fn outpoint(&self) -> OutPoint {
        let mut txid = [0_u8; 32];
        txid.copy_from_slice(&self.key[HASH_PREFIX_LEN..HASH_PREFIX_LEN + 32]);
        let mut vout = [0_u8; 3];
        vout.copy_from_slice(&self.key[HASH_PREFIX_LEN + 32..]);
        OutPoint::new(Txid(Hash256::from_le_bytes(&txid)), decode_u24_le(vout))
    }
}

/// PRJ-11: the column value that makes a `ScriptLive` row self-contained. The
/// full script hash rides in the value because the key carries only its
/// 8-byte scan prefix, so the exact-script check stays answerable from the
/// row itself (`PRJ-11`). The coin payload is the compact encoding
/// `scripthash || varint(compress_amount(value)) || varint((height << 1) | coinbase)`
/// with Core's `CompressAmount` and minimal varints; decoding refuses
/// truncated input, malformed varints, amount overflow, height overflow, and
/// trailing bytes.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum ScriptLiveValueError {
    #[error("ScriptLive coin value {value} exceeds the encodable money range")]
    AmountOutOfRange { value: u64 },
    #[error("ScriptLive row value is truncated")]
    Truncated,
    #[error("ScriptLive row value carries a malformed varint")]
    MalformedVarint,
    #[error("ScriptLive row value amount overflows the money range")]
    AmountOverflow,
    #[error("ScriptLive row value height overflows 32 bits")]
    HeightOverflow,
    #[error("ScriptLive row value carries trailing bytes")]
    TrailingBytes,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ScriptLiveCoin {
    pub scripthash: ScriptHash,
    pub value: u64,
    pub height: u32,
    pub coinbase: bool,
}

fn refused_varint(bytes: &[u8], offset: usize) -> ScriptLiveValueError {
    let mut cursor = offset;
    while bytes.get(cursor).is_some_and(|byte| byte & 0x80 != 0) {
        cursor += 1;
    }
    if cursor >= bytes.len() {
        ScriptLiveValueError::Truncated
    } else {
        ScriptLiveValueError::MalformedVarint
    }
}

fn read_varint_step(bytes: &[u8], offset: usize) -> Result<(u64, usize), ScriptLiveValueError> {
    bitcoin_rs_storage::utxo::read_varint(bytes, offset).map_err(|_| refused_varint(bytes, offset))
}

impl ScriptLiveCoin {
    #[must_use]
    pub const fn new(scripthash: ScriptHash, value: u64, height: u32, coinbase: bool) -> Self {
        Self {
            scripthash,
            value,
            height,
            coinbase,
        }
    }

    fn packed_height(&self) -> u64 {
        (u64::from(self.height) << 1) | u64::from(self.coinbase)
    }

    #[must_use]
    pub fn encoded_value_len(&self) -> Option<usize> {
        let compressed = bitcoin_rs_storage::utxo::compress_amount(self.value).ok()?;
        Some(
            32 + bitcoin_rs_storage::utxo::varint_len(compressed)
                + bitcoin_rs_storage::utxo::varint_len(self.packed_height()),
        )
    }

    pub fn encode_value(&self) -> Result<Vec<u8>, ScriptLiveValueError> {
        let compressed = bitcoin_rs_storage::utxo::compress_amount(self.value)
            .map_err(|_| ScriptLiveValueError::AmountOutOfRange { value: self.value })?;
        let mut out = Vec::with_capacity(
            32 + bitcoin_rs_storage::utxo::varint_len(compressed)
                + bitcoin_rs_storage::utxo::varint_len(self.packed_height()),
        );
        out.extend_from_slice(&self.scripthash.to_byte_array());
        bitcoin_rs_storage::utxo::write_varint_into(&mut out, compressed);
        bitcoin_rs_storage::utxo::write_varint_into(&mut out, self.packed_height());
        Ok(out)
    }

    pub fn decode_value(bytes: &[u8]) -> Result<Self, ScriptLiveValueError> {
        if bytes.len() < 32 {
            return Err(ScriptLiveValueError::Truncated);
        }
        let mut scripthash = [0_u8; 32];
        scripthash.copy_from_slice(&bytes[..32]);
        let (compressed, cursor) = read_varint_step(bytes, 32)?;
        let value = bitcoin_rs_storage::utxo::decompress_amount(compressed)
            .ok_or(ScriptLiveValueError::AmountOverflow)?;
        let (packed, end) = read_varint_step(bytes, cursor)?;
        if end != bytes.len() {
            return Err(ScriptLiveValueError::TrailingBytes);
        }
        let height =
            u32::try_from(packed >> 1).map_err(|_| ScriptLiveValueError::HeightOverflow)?;
        Ok(Self {
            scripthash: ScriptHash::from_byte_array(scripthash),
            value,
            height,
            coinbase: packed & 1 == 1,
        })
    }
}

pub const TX_POSITION_SIZE: usize = 6;

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    Hash,
    Serialize,
    Deserialize,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
)]
#[repr(C)]
pub struct TxPosition {
    offset: [u8; 3],
    len: [u8; 3],
}

impl Ord for TxPosition {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.offset()
            .cmp(&other.offset())
            .then_with(|| self.byte_len().cmp(&other.byte_len()))
    }
}

impl PartialOrd for TxPosition {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl TxPosition {
    #[must_use]
    pub const fn new(offset: u32, byte_len: u32) -> Self {
        assert!(
            offset <= U24_MAX && byte_len <= U24_MAX,
            "position does not fit in u24"
        );
        Self {
            offset: encode_u24_le(offset),
            len: encode_u24_le(byte_len),
        }
    }

    #[must_use]
    pub fn try_new(offset: u32, byte_len: u32) -> Option<Self> {
        if byte_len == 0 || offset > U24_MAX || byte_len > U24_MAX {
            return None;
        }
        let end = offset.checked_add(byte_len)?;
        if usize::try_from(end).map_or(true, |end| end > MAX_POSITION_END_BYTES) {
            return None;
        }
        Some(Self {
            offset: encode_u24_le(offset),
            len: encode_u24_le(byte_len),
        })
    }

    #[must_use]
    pub const fn offset(self) -> u32 {
        decode_u24_le(self.offset)
    }

    #[must_use]
    pub const fn byte_len(self) -> u32 {
        decode_u24_le(self.len)
    }

    #[must_use]
    pub const fn end(self) -> Option<u32> {
        self.offset().checked_add(self.byte_len())
    }
}

pub(crate) const MAX_POSITION_END_BYTES: usize = 4_000_000;

pub fn positions_are_valid(positions: &[TxPosition]) -> bool {
    let mut previous: Option<TxPosition> = None;
    for &position in positions {
        let Some(end) = position.end() else {
            return false;
        };
        if position.byte_len() == 0
            || usize::try_from(end).map_or(true, |end| end > MAX_POSITION_END_BYTES)
            || previous.is_some_and(|prior| {
                position.offset() <= prior.offset()
                    || position.offset() < prior.end().unwrap_or(u32::MAX)
            })
        {
            return false;
        }
        previous = Some(position);
    }
    true
}

pub struct TxPositionValue;

impl TxPositionValue {
    #[must_use]
    pub fn encode(positions: &[TxPosition]) -> Vec<u8> {
        positions.as_bytes().to_vec()
    }

    #[must_use]
    pub fn decode(value: &[u8]) -> Option<&[TxPosition]> {
        if value.is_empty() {
            return None;
        }
        <[TxPosition]>::ref_from_bytes(value).ok()
    }
}

fn txid_prefix(txid_bytes: &[u8]) -> HashPrefix {
    let mut prefix = [0_u8; HASH_PREFIX_LEN];
    prefix.copy_from_slice(&txid_bytes[..HASH_PREFIX_LEN]);
    prefix
}

fn spending_prefix(txid_bytes: &[u8], vout: u32) -> HashPrefix {
    let mut prefix = [0_u8; HASH_PREFIX_LEN];
    prefix.copy_from_slice(&txid_bytes[..HASH_PREFIX_LEN]);
    let value = u64::from_be_bytes(prefix).wrapping_add(u64::from(vout));
    value.to_be_bytes()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptHistoryOccurrence {
    pub scripthash: ScriptHash,
    pub txid: [u8; 32],
    pub position: TxPosition,
    pub flags: u8,
}

impl ScriptHistoryOccurrence {
    pub const FUNDING: u8 = 0b01;
    pub const SPENDING: u8 = 0b10;
    pub const SIZE: usize = 32 + 32 + TX_POSITION_SIZE + 1;

    #[must_use]
    pub fn txid(&self) -> Txid {
        Txid(Hash256::from_le_bytes(&self.txid))
    }

    #[must_use]
    pub fn encode_all(entries: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(entries.len().saturating_mul(Self::SIZE));
        for entry in entries {
            out.extend_from_slice(&entry.scripthash.to_byte_array());
            out.extend_from_slice(&entry.txid);
            out.extend_from_slice(entry.position.as_bytes());
            out.push(entry.flags);
        }
        out
    }

    #[must_use]
    pub fn decode_all(value: &[u8]) -> Option<Vec<Self>> {
        let (chunks, remainder) = value.as_chunks::<{ Self::SIZE }>();
        if chunks.is_empty() || !remainder.is_empty() {
            return None;
        }
        chunks
            .iter()
            .map(|chunk| {
                let scripthash = ScriptHash::from_byte_array(chunk[..32].try_into().ok()?);
                let txid = chunk[32..64].try_into().ok()?;
                let position = TxPosition::read_from_bytes(&chunk[64..70]).ok()?;
                let flags = chunk[70];
                let is_valid_flag = flags != 0 && (flags & !(Self::FUNDING | Self::SPENDING) == 0);
                let is_valid_pos = position.byte_len() > 0
                    && position.end().is_some_and(|end| {
                        usize::try_from(end).is_ok_and(|e| e <= MAX_POSITION_END_BYTES)
                    });
                (is_valid_flag && is_valid_pos).then_some(Self {
                    scripthash,
                    txid,
                    position,
                    flags,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, Txid};

    use super::{HASH_PREFIX_LEN, HashPrefixRow, ScriptHash, ScriptLiveRow, SpendingPrefixRow};

    #[cfg(feature = "silent-payments")]
    #[test]
    fn bounded_tweak_decoder_refuses_count_bombs_and_noncanonical_rows()
    -> Result<(), super::TweakIndexError> {
        use crate::silent_payments::BlockTweaks;
        use bitcoin_rs_consensus::primitives::BlockHash;
        use sha2::{Digest as _, Sha256};

        let empty = BlockTweaks {
            hash: BlockHash::from(Hash256::from_le_bytes(&[9; 32])),
            transactions: Vec::new(),
        };
        let bytes = super::tweak_row::encode(0, [0; 32], true, &empty)?;
        for (len, _) in bytes.iter().enumerate() {
            assert!(super::tweak_row::parse(0, &bytes[..len]).is_none());
        }
        let mut corrupted = bytes.clone();
        corrupted[6] ^= 1;
        assert!(super::tweak_row::parse(0, &corrupted).is_none());
        assert!(super::tweak_row::parse(1, &bytes).is_none());
        let payload = &bytes[..bytes.len() - 32];
        for (active, count, extra) in [(1, u32::MAX, 0), (1, 0, 1), (2, 0, 0), (0, 1, 170)] {
            let mut damaged = payload.to_vec();
            damaged[1] = active;
            damaged[payload.len() - 4..].copy_from_slice(&count.to_le_bytes());
            damaged.resize(payload.len() + extra, 0);
            damaged.extend_from_slice(&Sha256::digest(&damaged));
            assert!(super::tweak_row::parse(0, &damaged).is_none());
        }
        Ok(())
    }

    // IDX-05
    #[cfg(feature = "silent-payments")]
    #[test]
    fn tweak_decoder_refuses_noncurve_keys_and_nonscalar_input_hashes()
    -> Result<(), super::TweakIndexError> {
        use crate::silent_payments::{BlockTweaks, TaprootCandidate, TransactionTweak};
        use bitcoin_rs_consensus::primitives::BlockHash;
        use secp256k1::{PublicKey, Scalar};

        const GENERATOR: [u8; 33] = [
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];
        const ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        assert!(PublicKey::from_slice(&GENERATOR).is_ok());
        assert!(Scalar::from_be_bytes(ORDER).is_err());
        let Some(noncurve) = (0_u8..=255)
            .map(|fill| {
                let mut key = [fill; 33];
                key[0] = 2;
                key
            })
            .find(|key| PublicKey::from_slice(key).is_err())
        else {
            panic!("a non-curve compressed key fixture");
        };
        let block = |input_public_key_sum, input_hash, tweak| BlockTweaks {
            hash: BlockHash::from(Hash256::from_le_bytes(&[9; 32])),
            transactions: vec![TransactionTweak {
                txid: Txid::from(Hash256::from_le_bytes(&[3; 32])),
                input_public_key_sum,
                input_hash,
                tweak,
                outputs: vec![TaprootCandidate {
                    vout: 0,
                    output_key: [4; 32],
                }],
            }],
        };
        let decodes = |block: &BlockTweaks| -> Result<bool, super::TweakIndexError> {
            let bytes = super::tweak_row::encode(7, [0; 32], true, block)?;
            Ok(super::tweak_row::parse(7, &bytes)
                .and_then(super::tweak_row::Row::decode)
                .is_some())
        };
        assert!(decodes(&block(GENERATOR, [1; 32], GENERATOR))?);
        assert!(!decodes(&block(noncurve, [1; 32], GENERATOR))?);
        assert!(!decodes(&block(GENERATOR, ORDER, GENERATOR))?);
        assert!(!decodes(&block(GENERATOR, [1; 32], noncurve))?);
        Ok(())
    }

    #[test]
    fn hash_prefix_row_uses_big_endian_height() {
        let row = HashPrefixRow::new([0xa3, 0x84, 0x49, 0x1d, 0x38, 0x92, 0x9f, 0xcc], 123_456);
        assert_eq!(
            row.to_db_row(),
            [
                0xa3, 0x84, 0x49, 0x1d, 0x38, 0x92, 0x9f, 0xcc, 0x00, 0x01, 0xe2, 0x40
            ]
        );
        assert_eq!(row.height(), 123_456);
    }

    #[test]
    fn spending_prefix_matches_electrs_wrapping_prefix() {
        let bytes = [
            31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10,
            9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        ];
        let txid = Txid::from(Hash256::from_le_bytes(&bytes));
        let outpoint = OutPoint::new(txid, 255);
        assert_eq!(
            SpendingPrefixRow::scan_prefix(&outpoint),
            [31, 30, 29, 28, 27, 26, 26, 23]
        );
    }
    #[test]
    fn script_live_row_roundtrips_outpoint() {
        let scripthash = ScriptHash::from_byte_array([7_u8; 32]);
        let txid_le = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];
        let txid = Txid::from(Hash256::from_le_bytes(&txid_le));
        let outpoint = OutPoint::new(txid, 0x000a_0b0c);
        let row = ScriptLiveRow::new(scripthash, &outpoint);

        assert_eq!(&row.as_bytes()[..HASH_PREFIX_LEN], &[7_u8; 8]);
        assert_eq!(
            &row.as_bytes()[HASH_PREFIX_LEN..HASH_PREFIX_LEN + 32],
            &txid_le
        );
        assert_eq!(&row.as_bytes()[HASH_PREFIX_LEN + 32..], &[0x0c, 0x0b, 0x0a]);
        assert_eq!(row.outpoint(), outpoint);
        assert_eq!(
            ScriptLiveRow::from_db_row(row.as_bytes().as_slice()),
            Some(row)
        );
    }

    #[test]
    fn tx_position_orders_by_offset_before_length() {
        let first = super::TxPosition::new(81, 10);
        let second = super::TxPosition::new(256, 20);
        let third = super::TxPosition::new(256, 30);
        assert!(first < second);
        assert!(second < third);
    }

    #[test]
    fn try_new_bounds_the_position_end_to_the_body_cap() {
        use super::{MAX_POSITION_END_BYTES, TxPosition};
        let cap = u32::try_from(MAX_POSITION_END_BYTES).unwrap_or(0);
        assert!(TxPosition::try_new(cap - 100, 100).is_some());
        assert!(TxPosition::try_new(cap - 99, 100).is_none());
        assert!(TxPosition::try_new(0, 0).is_none());
        assert!(TxPosition::try_new(81, 0).is_none());
    }

    #[test]
    fn occurrence_decode_rejects_corrupted_and_truncated_values() {
        use super::{MAX_POSITION_END_BYTES, ScriptHistoryOccurrence, TxPosition};
        use zerocopy::IntoBytes;
        let mut bytes = vec![0u8; ScriptHistoryOccurrence::SIZE];
        bytes[70] = ScriptHistoryOccurrence::FUNDING;
        assert_eq!(ScriptHistoryOccurrence::decode_all(&bytes), None);

        let mut overflowing = vec![0u8; ScriptHistoryOccurrence::SIZE];
        let pos = TxPosition::new(u32::try_from(MAX_POSITION_END_BYTES).unwrap_or(0), 1);
        overflowing[64..70].copy_from_slice(pos.as_bytes());
        overflowing[70] = ScriptHistoryOccurrence::FUNDING;
        assert_eq!(ScriptHistoryOccurrence::decode_all(&overflowing), None);

        let truncated = vec![0u8; ScriptHistoryOccurrence::SIZE - 1];
        assert_eq!(ScriptHistoryOccurrence::decode_all(&truncated), None);

        let trailing = vec![0u8; ScriptHistoryOccurrence::SIZE + 1];
        assert_eq!(ScriptHistoryOccurrence::decode_all(&trailing), None);

        let mut zero_flags = vec![0u8; ScriptHistoryOccurrence::SIZE];
        let valid_pos = TxPosition::new(10, 100);
        zero_flags[64..70].copy_from_slice(valid_pos.as_bytes());
        zero_flags[70] = 0;
        assert_eq!(ScriptHistoryOccurrence::decode_all(&zero_flags), None);

        let mut bad_flags = zero_flags.clone();
        bad_flags[70] = 0b100;
        assert_eq!(ScriptHistoryOccurrence::decode_all(&bad_flags), None);

        let mut valid = zero_flags;
        valid[70] = ScriptHistoryOccurrence::FUNDING | ScriptHistoryOccurrence::SPENDING;
        assert!(ScriptHistoryOccurrence::decode_all(&valid).is_some());
    }
}
