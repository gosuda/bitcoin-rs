use bitcoin_rs_consensus::primitives::{Hash256, Txid};
use smallvec::SmallVec;
use std::sync::{Arc, OnceLock};

use crate::CoinKey;
use crate::utxo::{UtxoError, UtxoKey};

const INLINE_LEN_OFFSET: usize = core::mem::size_of::<u32>();
const RECORD_HEADER_LEN: usize = INLINE_LEN_OFFSET + core::mem::size_of::<u8>();
const PAYLOAD_PROLOGUE_MAX_LEN: usize =
    crate::utxo::compress::VARINT_MAX_LEN + 8 + 5 + crate::utxo::compress::VARINT_MAX_LEN;

const WIDTHS_OFFSET: usize = RECORD_HEADER_LEN;
const V5_BODY_OFFSET: usize = WIDTHS_OFFSET + 1;
const MAX_DIR_WIDTH: usize = 4;

const fn width_for(value: u64) -> usize {
    if value <= 0xff {
        1
    } else if value <= 0xffff {
        2
    } else if value <= 0x00ff_ffff {
        3
    } else {
        MAX_DIR_WIDTH
    }
}

fn read_width(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    let end = offset.checked_add(width)?;
    let slice = bytes.get(offset..end)?;
    let mut value = 0_u64;
    for (index, byte) in slice.iter().enumerate() {
        value |= u64::from(*byte) << (index * 8);
    }
    Some(value)
}

#[derive(Copy, Clone)]
struct V5Layout {
    count: usize,
    vout_width: usize,
    len_width: usize,
    vout_dir: usize,
    len_dir: usize,
    payloads: usize,
}

impl V5Layout {
    fn new(count: usize, vout_width: usize, len_width: usize) -> Result<Self, UtxoError> {
        let vout_dir = V5_BODY_OFFSET;
        let len_dir = count
            .checked_mul(vout_width)
            .and_then(|span| vout_dir.checked_add(span))
            .ok_or_else(UtxoError::corrupt)?;
        let payloads = count
            .checked_mul(len_width)
            .and_then(|span| len_dir.checked_add(span))
            .ok_or_else(UtxoError::corrupt)?;
        Ok(Self {
            count,
            vout_width,
            len_width,
            vout_dir,
            len_dir,
            payloads,
        })
    }

    fn read(bytes: &[u8], count: usize) -> Result<Self, UtxoError> {
        let widths = *bytes.get(WIDTHS_OFFSET).ok_or_else(UtxoError::corrupt)?;
        let vout_width = usize::from(widths & 0x0f);
        let len_width = usize::from(widths >> 4);
        if !(1..=MAX_DIR_WIDTH).contains(&vout_width) || !(1..=MAX_DIR_WIDTH).contains(&len_width) {
            return Err(UtxoError::CorruptRecord);
        }
        let layout = Self::new(count, vout_width, len_width)?;
        if layout.payloads > bytes.len() {
            return Err(UtxoError::CorruptRecord);
        }
        Ok(layout)
    }

    fn vout_at(&self, bytes: &[u8], index: usize) -> Result<u32, UtxoError> {
        let offset = index
            .checked_mul(self.vout_width)
            .and_then(|span| self.vout_dir.checked_add(span))
            .ok_or_else(UtxoError::corrupt)?;
        let raw = read_width(bytes, offset, self.vout_width).ok_or_else(UtxoError::corrupt)?;
        u32::try_from(raw).map_err(|_| UtxoError::CorruptRecord)
    }

    fn locate(&self, bytes: &[u8], vout: u32) -> Result<Option<(usize, usize)>, UtxoError> {
        let mut offset = self.payloads;
        for index in 0..self.count {
            if self.vout_at(bytes, index)? == vout {
                return Ok(Some((index, offset)));
            }
            offset = offset
                .checked_add(self.payload_len_at(bytes, index)?)
                .ok_or_else(UtxoError::corrupt)?;
        }
        Ok(None)
    }

    fn payload_len_at(&self, bytes: &[u8], index: usize) -> Result<usize, UtxoError> {
        let offset = index
            .checked_mul(self.len_width)
            .and_then(|span| self.len_dir.checked_add(span))
            .ok_or_else(UtxoError::corrupt)?;
        let raw = read_width(bytes, offset, self.len_width).ok_or_else(UtxoError::corrupt)?;
        usize::try_from(raw).map_err(|_| UtxoError::CorruptRecord)
    }
}

fn pack_widths(vout_width: usize, len_width: usize) -> Result<u8, UtxoError> {
    let vout = u8::try_from(vout_width).map_err(|_| UtxoError::CorruptRecord)?;
    let len = u8::try_from(len_width).map_err(|_| UtxoError::CorruptRecord)?;
    Ok((len << 4) | vout)
}

const INLINE_CAPACITY: usize = 8;

/// Bit 7 of the inline count (value byte 4) selects Core-compressed scripts.
/// The other bits must not exceed either the output count or the inline capacity.
pub const B_FRAMING_FLAG: u8 = 0x80;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecordFraming {
    V5Plain,
    B,
}

#[derive(Clone, Debug)]
pub(crate) struct DecompressedScripts {
    pub(crate) spans: Box<[(u32, u32)]>,
    pub(crate) data: Box<[u8]>,
}

#[derive(Clone, Debug)]
enum ScriptCache {
    Plain,
    Compressed {
        decompressed_bytes: u32,
        cache: OnceLock<Arc<DecompressedScripts>>,
    },
}

impl ScriptCache {
    fn from_decompressed_bytes(decompressed_bytes: u32) -> Self {
        if decompressed_bytes == 0 {
            Self::Plain
        } else {
            Self::Compressed {
                decompressed_bytes,
                cache: OnceLock::new(),
            }
        }
    }

    fn get_or_init(&self, bytes: &[u8]) -> Option<&DecompressedScripts> {
        match self {
            Self::Plain => None,
            Self::Compressed {
                decompressed_bytes,
                cache,
            } => Some(
                cache
                    .get_or_init(|| {
                        match materialize_decompressed_scripts(bytes, *decompressed_bytes) {
                            Ok(scripts) => Arc::new(scripts),
                            Err(error) => {
                                panic!(
                                    "validated UTXO record scripts must remain decodable: {error:?}"
                                )
                            }
                        }
                    })
                    .as_ref(),
            ),
        }
    }
}

const AMOUNT_ESCAPE: u64 = u64::MAX;

fn pack_height(height: u32, coinbase: bool) -> u64 {
    (u64::from(height) << 1) | u64::from(coinbase)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct OneUtxoOut<'a> {
    pub vout: u32,
    pub value: u64,
    pub script_pubkey: &'a [u8],
    pub coinbase: bool,
    pub height: u32,
}

#[derive(Clone, Debug)]
pub struct UtxoRecord {
    txid: Hash256,
    buf: Box<[u8]>,
    scripts: ScriptCache,
}

impl PartialEq for UtxoRecord {
    fn eq(&self, other: &Self) -> bool {
        self.txid() == other.txid()
            && self.output_count() == other.output_count()
            && self.outputs().eq(other.outputs())
    }
}

impl Eq for UtxoRecord {}

#[derive(Copy, Clone)]
struct RecordHeader {
    output_count: usize,
    #[cfg(test)]
    inline_len: usize,
    framing: RecordFraming,
}

pub struct UtxoOutputIter<'a> {
    bytes: &'a [u8],
    layout: V5Layout,
    index: usize,
    payload: usize,
    framing: RecordFraming,
    scripts: &'a ScriptCache,
}

impl<'a> Iterator for UtxoOutputIter<'a> {
    type Item = OneUtxoOut<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.layout.count {
            return None;
        }
        let (output, next) = match decode_output_at(
            self.bytes,
            &self.layout,
            self.index,
            self.payload,
            self.framing,
            self.scripts,
        ) {
            Ok(decoded) => decoded,
            Err(error) => {
                panic!("validated UTXO record output must remain decodable: {error:?}")
            }
        };
        self.payload = next;
        self.index += 1;
        Some(output)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.layout.count.saturating_sub(self.index);
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for UtxoOutputIter<'_> {}

impl UtxoRecord {
    pub fn from_encoded(key: &CoinKey, buf: Box<[u8]>) -> Result<Self, UtxoError> {
        decode_record(Hash256::from_le_bytes(key.as_bytes()), buf)
    }

    pub fn validate_encoded(bytes: &[u8]) -> Result<(), UtxoError> {
        CoinRow::decode(bytes).map(|_| ())
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    #[must_use]
    pub fn framing(&self) -> RecordFraming {
        self.header().framing
    }

    pub fn from_owned_outputs_with_framing(
        txid: Hash256,
        outputs: &[OwnedUtxoOut],
        framing: RecordFraming,
    ) -> Result<Self, UtxoError> {
        let parts = owned_parts(outputs);
        let (buf, _) = encode_record(outputs.len().min(INLINE_CAPACITY), &parts, framing)?;
        decode_record(txid, buf)
    }

    pub fn from_owned_outputs(txid: Hash256, outputs: &[OwnedUtxoOut]) -> Result<Self, UtxoError> {
        Self::from_owned_outputs_with_framing(txid, outputs, RecordFraming::B)
    }

    pub fn from_validated_owned_outputs(
        txid: Hash256,
        outputs: &[OwnedUtxoOut],
    ) -> Result<Self, UtxoError> {
        if !outputs.windows(2).all(|pair| pair[0].vout < pair[1].vout) {
            return Err(UtxoError::CorruptRecord);
        }
        let parts = owned_parts(outputs);
        let (buf, decompressed_bytes) =
            encode_record(outputs.len().min(INLINE_CAPACITY), &parts, RecordFraming::B)?;
        Ok(Self {
            txid,
            buf,
            scripts: ScriptCache::from_decompressed_bytes(decompressed_bytes),
        })
    }

    pub(crate) fn key(&self) -> UtxoKey {
        UtxoKey::from_txid(&Txid(self.txid))
    }

    pub const fn txid(&self) -> Hash256 {
        self.txid
    }

    pub fn is_empty(&self) -> bool {
        self.output_count() == 0
    }

    pub fn output_count(&self) -> usize {
        self.header().output_count
    }

    pub fn outputs(&self) -> UtxoOutputIter<'_> {
        let bytes = self.bytes();
        let layout = match self.layout() {
            Ok(layout) => layout,
            Err(error) => panic!("UtxoRecord is validated at construction: {error:?}"),
        };
        let framing = self.header().framing;
        UtxoOutputIter {
            bytes,
            layout,
            index: 0,
            payload: layout.payloads,
            framing,
            scripts: &self.scripts,
        }
    }

    pub fn find_output(&self, vout: u32) -> Option<OneUtxoOut<'_>> {
        let bytes = self.bytes();
        let layout = self.layout().ok()?;
        let framing = self.header().framing;
        let (index, payload) = layout.locate(bytes, vout).ok()??;
        let len = layout.payload_len_at(bytes, index).ok()?;
        let next = payload.checked_add(len)?;
        let body = bytes.get(payload..next)?;
        let parsed = match parse_output_payload(body, framing) {
            Ok(parsed) => parsed,
            Err(error) => panic!("validated UTXO record output must remain decodable: {error:?}"),
        };
        let script_pubkey = match parsed.script {
            EncodedScript::Plain(script) => script,
            EncodedScript::Core { .. } => {
                let dec = self
                    .scripts
                    .get_or_init(bytes)
                    .unwrap_or_else(|| panic!("compressed UTXO record must populate script cache"));
                let &(offset, script_len) = dec
                    .spans
                    .get(index)
                    .unwrap_or_else(|| panic!("compressed UTXO record span must exist"));
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let len = usize::try_from(script_len).unwrap_or(usize::MAX);
                let end = start.saturating_add(len);
                dec.data
                    .get(start..end)
                    .unwrap_or_else(|| panic!("compressed UTXO record script slice must exist"))
            }
        };
        Some(OneUtxoOut {
            vout,
            value: parsed.value,
            script_pubkey,
            coinbase: parsed.coinbase,
            height: parsed.height,
        })
    }

    pub fn max_vout(&self) -> Option<u32> {
        let bytes = self.bytes();
        let layout = self.layout().ok()?;
        (0..layout.count)
            .filter_map(|index| layout.vout_at(bytes, index).ok())
            .max()
    }

    #[cfg(test)]
    pub(crate) fn add_run_replacement<'p>(
        existing: Option<&Self>,
        txid: Hash256,
        additions: &'p [OutputParts<'p>],
        overwritten: Option<&mut Vec<Option<OwnedUtxoOut>>>,
    ) -> Result<Self, UtxoError> {
        if vouts_are_strictly_increasing(
            existing.and_then(Self::max_vout),
            additions.iter().map(|part| part.vout),
        ) {
            Self::append_run(existing, txid, additions, overwritten)
        } else {
            Self::overwrite_run(existing, txid, additions, overwritten)
        }
    }

    #[cfg(test)]
    fn append_run<'p>(
        existing: Option<&Self>,
        txid: Hash256,
        additions: &'p [OutputParts<'p>],
        overwritten: Option<&mut Vec<Option<OwnedUtxoOut>>>,
    ) -> Result<Self, UtxoError> {
        let framing = existing.map_or(RecordFraming::B, |r| r.framing());
        let appended = match existing {
            Some(record) => record.append_unique_run(additions)?,
            None => Some(Self::from_output_parts(
                txid,
                additions.len().min(INLINE_CAPACITY),
                additions,
                framing,
            )?),
        };
        if let Some(record) = appended {
            if let Some(sink) = overwritten {
                sink.resize(sink.len().saturating_add(additions.len()), None);
            }
            return Ok(record);
        }
        let (mut parts, mut inline_len) = match existing {
            Some(record) => (record.output_parts(), record.header().inline_len),
            None => (Vec::with_capacity(additions.len()), 0),
        };
        let mut staged = overwritten
            .is_some()
            .then(|| Vec::with_capacity(additions.len()));
        append_parts(&mut parts, &mut inline_len, additions, staged.as_mut());
        let record = Self::from_output_parts(txid, inline_len, &parts, framing)?;
        if let (Some(sink), Some(events)) = (overwritten, staged) {
            sink.extend(events);
        }
        Ok(record)
    }

    #[cfg(test)]
    fn overwrite_run<'p>(
        existing: Option<&Self>,
        txid: Hash256,
        additions: &'p [OutputParts<'p>],
        overwritten: Option<&mut Vec<Option<OwnedUtxoOut>>>,
    ) -> Result<Self, UtxoError> {
        let framing = existing.map_or(RecordFraming::B, |r| r.framing());
        let (mut parts, mut inline_len) = match existing {
            Some(record) => (record.output_parts(), record.header().inline_len),
            None => (Vec::with_capacity(additions.len()), 0),
        };
        let mut staged = overwritten
            .is_some()
            .then(|| Vec::with_capacity(additions.len()));
        overwrite_parts(&mut parts, &mut inline_len, additions, staged.as_mut());
        let record = Self::from_output_parts(txid, inline_len, &parts, framing)?;
        if let (Some(sink), Some(events)) = (overwritten, staged) {
            sink.extend(events);
        }
        Ok(record)
    }

    #[cfg(test)]
    fn append_unique_run(&self, additions: &[OutputParts<'_>]) -> Result<Option<Self>, UtxoError> {
        let header = self.header();
        let appends_at_end =
            header.output_count == header.inline_len || header.inline_len == INLINE_CAPACITY;
        if !appends_at_end {
            return Ok(None);
        }
        let old = self.layout()?;
        let bytes = self.bytes();
        let framing = header.framing;

        let new_count =
            header
                .output_count
                .checked_add(additions.len())
                .ok_or(UtxoError::RecordTooLarge {
                    len: header.output_count,
                })?;
        let output_count =
            u32::try_from(new_count).map_err(|_| UtxoError::RecordTooLarge { len: new_count })?;
        let inline_len = (header.inline_len + additions.len()).min(INLINE_CAPACITY);
        let inline_len_u8 = u8::try_from(inline_len).map_err(|_| UtxoError::CorruptRecord)?;
        let inline_byte = match framing {
            RecordFraming::V5Plain => inline_len_u8,
            RecordFraming::B => inline_len_u8 | B_FRAMING_FLAG,
        };

        let mut additions_len = 0_usize;
        for addition in additions {
            let payload_len = addition.payload_len(framing)?;
            if width_for(u64::from(addition.vout)) > old.vout_width
                || width_for(u64::try_from(payload_len).unwrap_or(u64::MAX)) > old.len_width
            {
                return Ok(None);
            }
            additions_len = additions_len
                .checked_add(payload_len)
                .ok_or(UtxoError::RecordTooLarge { len: additions_len })?;
        }

        let dir_growth = additions
            .len()
            .checked_mul(old.vout_width + old.len_width)
            .ok_or(UtxoError::RecordTooLarge {
                len: additions.len(),
            })?;
        let payload_len = bytes
            .len()
            .checked_add(additions_len)
            .and_then(|len| len.checked_add(dir_growth))
            .ok_or(UtxoError::RecordTooLarge { len: additions_len })?;
        if payload_len > usize::try_from(isize::MAX).unwrap_or(usize::MAX) {
            return Err(UtxoError::RecordTooLarge { len: payload_len });
        }

        let region = |from: usize, to: usize| bytes.get(from..to).ok_or(UtxoError::CorruptRecord);
        let mut buf = Vec::with_capacity(payload_len);
        buf.extend_from_slice(&output_count.to_le_bytes());
        buf.push(inline_byte);
        buf.push(pack_widths(old.vout_width, old.len_width)?);

        buf.extend_from_slice(region(old.vout_dir, old.len_dir)?);
        for addition in additions {
            push_dir_entry(&mut buf, u64::from(addition.vout), old.vout_width)?;
        }
        buf.extend_from_slice(region(old.len_dir, old.payloads)?);
        for addition in additions {
            let len = u64::try_from(addition.payload_len(framing)?).unwrap_or(u64::MAX);
            push_dir_entry(&mut buf, len, old.len_width)?;
        }
        buf.extend_from_slice(region(old.payloads, bytes.len())?);
        for addition in additions {
            write_payload(&mut buf, addition, framing)?;
        }
        if buf.len() != payload_len {
            return Err(UtxoError::CorruptRecord);
        }
        decode_record(self.txid, buf.into_boxed_slice()).map(Some)
    }

    #[cfg(test)]
    pub(crate) fn remove_run_replacement(
        &self,
        vouts: &[u32],
        mut removed: Option<&mut Vec<Option<OwnedUtxoOut>>>,
    ) -> Result<RemovedRecord, UtxoError> {
        let framing = self.framing();
        if let Some(outputs) = self.full_removal_outputs(vouts) {
            if let Some(sink) = removed.as_deref_mut() {
                for output in &outputs {
                    sink.push(Some(OutputParts::from_view(output).into_owned()));
                }
            }
            return Ok(RemovedRecord::Emptied);
        }
        let mut parts = self.output_parts();
        let mut inline_len = self.header().inline_len;
        let mut any_removed = false;
        for &vout in vouts {
            let output = parts
                .iter()
                .position(|part| part.vout == vout)
                .map(|index| remove_part_at(&mut parts, &mut inline_len, index));
            any_removed |= output.is_some();
            if let Some(sink) = removed.as_deref_mut() {
                sink.push(output.map(OutputParts::into_owned));
            }
        }
        if !any_removed {
            return Ok(RemovedRecord::Unchanged);
        }
        if parts.is_empty() {
            return Ok(RemovedRecord::Emptied);
        }
        Ok(RemovedRecord::Replaced(Self::from_output_parts(
            self.txid(),
            inline_len,
            &parts,
            framing,
        )?))
    }

    #[cfg(test)]
    pub(crate) fn edit_replacement<'a>(
        &'a self,
        vouts: &[u32],
        additions: &'a [OutputParts<'a>],
    ) -> Result<RemovedRecord, UtxoError> {
        let framing = self.framing();
        if self.is_full_removal(vouts) {
            if additions.is_empty() {
                return Ok(RemovedRecord::Emptied);
            }
            let record = Self::from_output_parts(
                self.txid(),
                additions.len().min(INLINE_CAPACITY),
                additions,
                framing,
            )?;
            return Ok(RemovedRecord::Replaced(record));
        }
        let mut parts = self.output_parts();
        let mut inline_len = self.header().inline_len;
        let appends = vouts_are_strictly_increasing(
            parts.iter().map(|part| part.vout).max(),
            additions.iter().map(|part| part.vout),
        );
        for &vout in vouts {
            if let Some(index) = parts.iter().position(|part| part.vout == vout) {
                remove_part_at(&mut parts, &mut inline_len, index);
            }
        }
        if appends {
            append_parts(&mut parts, &mut inline_len, additions, None);
        } else {
            overwrite_parts(&mut parts, &mut inline_len, additions, None);
        }
        if parts.is_empty() {
            return Ok(RemovedRecord::Emptied);
        }
        let replacement = Self::from_output_parts(self.txid(), inline_len, &parts, framing)?;
        Ok(RemovedRecord::Replaced(replacement))
    }

    #[cfg(test)]
    fn is_full_removal(&self, vouts: &[u32]) -> bool {
        if self.output_count() != vouts.len() {
            return false;
        }
        for (index, &vout) in vouts.iter().enumerate() {
            if vouts[..index].contains(&vout) || self.find_output(vout).is_none() {
                return false;
            }
        }
        true
    }

    #[cfg(test)]
    fn full_removal_outputs(&self, vouts: &[u32]) -> Option<Vec<OneUtxoOut<'_>>> {
        if self.output_count() != vouts.len() {
            return None;
        }
        let mut outputs = Vec::with_capacity(vouts.len());
        for (index, &vout) in vouts.iter().enumerate() {
            if vouts[..index].contains(&vout) {
                return None;
            }
            outputs.push(self.find_output(vout)?);
        }
        Some(outputs)
    }

    pub(crate) fn payload_bytes(&self) -> usize {
        self.buf.len()
    }

    fn layout(&self) -> Result<V5Layout, UtxoError> {
        V5Layout::read(self.bytes(), self.header().output_count)
    }

    fn header(&self) -> RecordHeader {
        match decode_header(self.bytes()) {
            Ok(header) => header,
            Err(error) => panic!("UtxoRecord is validated at construction: {error:?}"),
        }
    }

    #[cfg(test)]
    fn output_parts(&self) -> Vec<OutputParts<'_>> {
        let mut parts = Vec::with_capacity(self.header().output_count);
        parts.extend(self.outputs().map(|output| OutputParts::from_view(&output)));
        parts
    }

    #[cfg(test)]
    fn from_output_parts(
        txid: Hash256,
        inline_len: usize,
        outputs: &[OutputParts<'_>],
        framing: RecordFraming,
    ) -> Result<Self, UtxoError> {
        let (buf, _) = encode_record(inline_len, outputs, framing)?;
        decode_record(txid, buf)
    }
}

#[derive(Copy, Clone)]
pub(crate) struct OutputParts<'a> {
    pub(crate) vout: u32,
    pub(crate) value: u64,
    pub(crate) script: &'a [u8],
    pub(crate) coinbase: bool,
    pub(crate) height: u32,
}

impl<'a> OutputParts<'a> {
    pub(crate) const fn new(
        vout: u32,
        value: u64,
        script: &'a [u8],
        coinbase: bool,
        height: u32,
    ) -> Self {
        Self {
            vout,
            value,
            script,
            coinbase,
            height,
        }
    }

    fn from_owned(output: &'a OwnedUtxoOut) -> Self {
        Self::new(
            output.vout,
            output.value,
            &output.script_pubkey,
            output.coinbase,
            output.height,
        )
    }

    #[cfg(test)]
    fn from_view(output: &OneUtxoOut<'a>) -> Self {
        Self::new(
            output.vout,
            output.value,
            output.script_pubkey,
            output.coinbase,
            output.height,
        )
    }

    #[cfg(test)]
    fn into_owned(self) -> OwnedUtxoOut {
        OwnedUtxoOut::new(
            self.vout,
            self.value,
            self.script.to_vec(),
            self.coinbase,
            self.height,
        )
    }

    fn payload_len(&self, framing: RecordFraming) -> Result<usize, UtxoError> {
        use crate::utxo::compress::varint_len;

        let script_len = self.script.len();
        u16::try_from(script_len).map_err(|_| UtxoError::ScriptTooLarge { len: script_len })?;
        let (amount, escaped) = amount_parts(self.value);
        let prologue = varint_len(amount)
            + usize::from(escaped) * core::mem::size_of::<u64>()
            + varint_len(pack_height(self.height, self.coinbase));

        match framing {
            RecordFraming::V5Plain => prologue
                .checked_add(script_len)
                .ok_or_else(|| UtxoError::too_large(script_len)),
            RecordFraming::B => {
                let script_encoded_len = match crate::utxo::compress::compress_script(self.script) {
                    Some((tag, special_data)) => varint_len(tag) + special_data.len(),
                    None => {
                        let tag = u64::try_from(script_len)
                            .map_err(|_| UtxoError::CorruptRecord)?
                            .checked_add(crate::utxo::compress::SCRIPT_SPECIAL_SCRIPTS_COUNT)
                            .ok_or_else(UtxoError::corrupt)?;
                        varint_len(tag) + script_len
                    }
                };
                prologue
                    .checked_add(script_encoded_len)
                    .ok_or_else(|| UtxoError::too_large(script_encoded_len))
            }
        }
    }
}

#[cfg(test)]
pub(crate) enum RemovedRecord {
    Unchanged,
    Emptied,
    Replaced(UtxoRecord),
}

fn owned_parts(outputs: &[OwnedUtxoOut]) -> SmallVec<[OutputParts<'_>; INLINE_CAPACITY]> {
    outputs.iter().map(OutputParts::from_owned).collect()
}

#[cfg(test)]
fn append_parts<'a>(
    parts: &mut Vec<OutputParts<'a>>,
    inline_len: &mut usize,
    additions: &[OutputParts<'a>],
    overwritten: Option<&mut Vec<Option<OwnedUtxoOut>>>,
) {
    for &addition in additions {
        debug_assert!(parts.iter().all(|part| part.vout != addition.vout));
        push_part(parts, inline_len, addition);
    }
    if let Some(sink) = overwritten {
        sink.extend(additions.iter().map(|_| None));
    }
}

#[cfg(test)]
fn overwrite_parts<'a>(
    parts: &mut Vec<OutputParts<'a>>,
    inline_len: &mut usize,
    additions: &[OutputParts<'a>],
    overwritten: Option<&mut Vec<Option<OwnedUtxoOut>>>,
) {
    let mut displaced = Vec::with_capacity(additions.len());
    for &addition in additions {
        let previous = parts
            .iter()
            .position(|part| part.vout == addition.vout)
            .map(|index| remove_part_at(parts, inline_len, index));
        push_part(parts, inline_len, addition);
        displaced.push(previous.map(OutputParts::into_owned));
    }
    if let Some(sink) = overwritten {
        sink.extend(displaced);
    }
}

#[cfg(test)]
fn push_part<'a>(parts: &mut Vec<OutputParts<'a>>, inline_len: &mut usize, part: OutputParts<'a>) {
    if *inline_len < INLINE_CAPACITY {
        parts.insert(*inline_len, part);
        *inline_len += 1;
    } else {
        parts.push(part);
    }
}

#[cfg(test)]
fn remove_part_at<'a>(
    parts: &mut Vec<OutputParts<'a>>,
    inline_len: &mut usize,
    index: usize,
) -> OutputParts<'a> {
    if index < *inline_len {
        let last_inline = *inline_len - 1;
        parts.swap(index, last_inline);
        *inline_len -= 1;
        parts.remove(last_inline)
    } else {
        parts.swap_remove(index)
    }
}

#[cfg(test)]
fn vouts_are_strictly_increasing(
    previous: Option<u32>,
    vouts: impl IntoIterator<Item = u32>,
) -> bool {
    let mut previous = previous;
    for vout in vouts {
        if previous.is_some_and(|max| vout <= max) {
            return false;
        }
        previous = Some(vout);
    }
    true
}

fn push_dir_entry(buf: &mut Vec<u8>, value: u64, width: usize) -> Result<(), UtxoError> {
    let bytes = value.to_le_bytes();
    buf.extend_from_slice(bytes.get(..width).ok_or_else(UtxoError::corrupt)?);
    Ok(())
}

fn encode_record(
    inline_len: usize,
    outputs: &[OutputParts<'_>],
    framing: RecordFraming,
) -> Result<(Box<[u8]>, u32), UtxoError> {
    let output_count = u32::try_from(outputs.len())
        .map_err(|_| UtxoError::RecordTooLarge { len: outputs.len() })?;
    if inline_len > INLINE_CAPACITY || inline_len > outputs.len() {
        return Err(UtxoError::CorruptRecord);
    }

    let mut payload_lens: SmallVec<[u32; 16]> = SmallVec::with_capacity(outputs.len());
    let mut payload_total = 0_usize;
    let mut max_vout = 0_u64;
    let mut max_len = 0_u64;
    for output in outputs {
        let len = output.payload_len(framing)?;
        payload_total = payload_total
            .checked_add(len)
            .ok_or_else(|| UtxoError::too_large(payload_total))?;
        payload_lens.push(u32::try_from(len).map_err(|_| UtxoError::RecordTooLarge { len })?);
        max_vout = max_vout.max(u64::from(output.vout));
        max_len = max_len.max(u64::try_from(len).unwrap_or(u64::MAX));
    }
    let vout_width = width_for(max_vout);
    let len_width = width_for(max_len);
    let layout = V5Layout::new(outputs.len(), vout_width, len_width)?;

    let payload_len = layout
        .payloads
        .checked_add(payload_total)
        .ok_or_else(|| UtxoError::too_large(payload_total))?;
    if payload_len > usize::try_from(isize::MAX).unwrap_or(usize::MAX) {
        return Err(UtxoError::RecordTooLarge { len: payload_len });
    }

    let inline_len_u8 = u8::try_from(inline_len).map_err(|_| UtxoError::CorruptRecord)?;
    let inline_byte = match framing {
        RecordFraming::V5Plain => inline_len_u8,
        RecordFraming::B => inline_len_u8 | B_FRAMING_FLAG,
    };

    let mut buf = Vec::with_capacity(payload_len);
    buf.extend_from_slice(&output_count.to_le_bytes());
    buf.push(inline_byte);
    buf.push(pack_widths(vout_width, len_width)?);
    for output in outputs {
        push_dir_entry(&mut buf, u64::from(output.vout), vout_width)?;
    }
    for len in &payload_lens {
        push_dir_entry(&mut buf, u64::from(*len), len_width)?;
    }
    let mut decompressed_bytes = 0_u32;
    for output in outputs {
        if write_payload(&mut buf, output, framing)? {
            let script_len =
                u32::try_from(output.script.len()).map_err(|_| UtxoError::CorruptRecord)?;
            decompressed_bytes = decompressed_bytes
                .checked_add(script_len)
                .ok_or_else(|| UtxoError::too_large(output.script.len()))?;
        }
    }
    if buf.len() != payload_len {
        return Err(UtxoError::CorruptRecord);
    }
    Ok((buf.into_boxed_slice(), decompressed_bytes))
}

fn amount_parts(value: u64) -> (u64, bool) {
    match crate::utxo::compress::compress_amount(value) {
        Ok(compressed) => (compressed, false),
        Err(_) => (AMOUNT_ESCAPE, true),
    }
}

fn write_payload(
    buf: &mut Vec<u8>,
    output: &OutputParts<'_>,
    framing: RecordFraming,
) -> Result<bool, UtxoError> {
    use crate::utxo::compress::write_varint_at;

    let script_len = output.script.len();
    u16::try_from(script_len).map_err(|_| UtxoError::ScriptTooLarge { len: script_len })?;
    let (amount, escaped) = amount_parts(output.value);

    let mut prologue = [0_u8; PAYLOAD_PROLOGUE_MAX_LEN];
    let mut at = write_varint_at(amount, &mut prologue, 0).ok_or_else(UtxoError::corrupt)?;
    if escaped {
        let end = at
            .checked_add(core::mem::size_of::<u64>())
            .ok_or_else(UtxoError::corrupt)?;
        prologue
            .get_mut(at..end)
            .ok_or_else(UtxoError::corrupt)?
            .copy_from_slice(&output.value.to_le_bytes());
        at = end;
    }
    let at = write_varint_at(
        pack_height(output.height, output.coinbase),
        &mut prologue,
        at,
    )
    .ok_or_else(UtxoError::corrupt)?;

    buf.extend_from_slice(prologue.get(..at).ok_or_else(UtxoError::corrupt)?);

    let special = match framing {
        RecordFraming::V5Plain => {
            buf.extend_from_slice(output.script);
            false
        }
        RecordFraming::B => {
            let mut script_varint = [0_u8; crate::utxo::compress::VARINT_MAX_LEN];
            match crate::utxo::compress::compress_script(output.script) {
                Some((tag, special_data)) => {
                    let len = write_varint_at(tag, &mut script_varint, 0)
                        .ok_or_else(UtxoError::corrupt)?;
                    buf.extend_from_slice(&script_varint[..len]);
                    buf.extend_from_slice(special_data);
                    tag < crate::utxo::compress::SCRIPT_SPECIAL_SCRIPTS_COUNT
                }
                None => {
                    let tag = u64::try_from(script_len)
                        .map_err(|_| UtxoError::CorruptRecord)?
                        .checked_add(crate::utxo::compress::SCRIPT_SPECIAL_SCRIPTS_COUNT)
                        .ok_or_else(UtxoError::corrupt)?;
                    let len = write_varint_at(tag, &mut script_varint, 0)
                        .ok_or_else(UtxoError::corrupt)?;
                    buf.extend_from_slice(&script_varint[..len]);
                    buf.extend_from_slice(output.script);
                    false
                }
            }
        }
    };
    Ok(special)
}

pub(super) struct CoinRow<B> {
    bytes: B,
    first: Option<(u32, u32)>,
}

impl<B: AsRef<[u8]>> CoinRow<B> {
    pub(super) fn decode(bytes: B) -> Result<Self, UtxoError> {
        let mut first = None;
        visit_encoded(bytes.as_ref(), |_, vout, _, output| {
            if let EncodedScript::Core { tag, data } = output.script {
                crate::utxo::compress::validate_script(tag, data)?;
            }
            if first.is_none_or(|(lowest, _)| vout < lowest) {
                first = Some((vout, output.height));
            }
            Ok(())
        })?;
        Ok(Self { bytes, first })
    }

    pub(super) fn first_output(&self) -> Option<(u32, u32)> {
        self.first
    }

    pub(super) fn coin(
        &self,
        outpoint: bitcoin_rs_consensus::primitives::OutPoint,
    ) -> Result<Option<crate::utxo::UtxoCoin>, UtxoError> {
        use bitcoin_rs_consensus::primitives::{Amount, TxOut};

        let bytes = self.bytes.as_ref();
        let header = decode_header(bytes)?;
        let layout = V5Layout::read(bytes, header.output_count)?;
        let Some((index, start)) = layout.locate(bytes, outpoint.vout)? else {
            return Ok(None);
        };
        let end = start
            .checked_add(layout.payload_len_at(bytes, index)?)
            .ok_or_else(UtxoError::corrupt)?;
        let payload = bytes.get(start..end).ok_or_else(UtxoError::corrupt)?;
        let output = parse_output_payload(payload, header.framing)?;
        let script = match output.script {
            EncodedScript::Plain(script) => script.to_vec(),
            EncodedScript::Core { tag, data } => {
                crate::utxo::compress::decompress_script(tag, data)?
            }
        };
        Ok(Some(crate::utxo::UtxoCoin {
            outpoint,
            txout: TxOut {
                value: Amount::from_sat(output.value),
                script_pubkey: script.into(),
            },
            coinbase: output.coinbase,
            height: output.height,
        }))
    }
}

fn materialize_decompressed_scripts(
    bytes: &[u8],
    decompressed_bytes: u32,
) -> Result<DecompressedScripts, UtxoError> {
    let header = decode_header(bytes)?;
    let layout = V5Layout::read(bytes, header.output_count)?;
    let cap = usize::try_from(decompressed_bytes).map_err(|_| UtxoError::CorruptRecord)?;
    let mut data = Vec::with_capacity(cap);
    let mut spans = Vec::with_capacity(layout.count);
    let mut cursor = layout.payloads;
    for index in 0..layout.count {
        let len = layout.payload_len_at(bytes, index)?;
        let next = cursor.checked_add(len).ok_or_else(UtxoError::corrupt)?;
        let body = bytes.get(cursor..next).ok_or_else(UtxoError::corrupt)?;
        let parsed = parse_output_payload(body, header.framing)?;
        if let EncodedScript::Core { tag, data: script } = parsed.script {
            let offset = data.len();
            crate::utxo::compress::decompress_script_into(tag, script, &mut data)?;
            spans.resize(index, (0, 0));
            spans.push((
                u32::try_from(offset).map_err(|_| UtxoError::CorruptRecord)?,
                u32::try_from(data.len() - offset).map_err(|_| UtxoError::CorruptRecord)?,
            ));
        }
        cursor = next;
    }
    Ok(DecompressedScripts {
        spans: spans.into_boxed_slice(),
        data: data.into_boxed_slice(),
    })
}

#[derive(Copy, Clone)]
struct EncodedScriptSpan {
    core_tag: Option<u64>,
    start: usize,
    end: usize,
}

#[derive(Copy, Clone)]
struct EncodedOutSpan {
    vout: u32,
    body_start: usize,
    body_end: usize,
    value: u64,
    height: u32,
    coinbase: bool,
    script: EncodedScriptSpan,
}

#[derive(Default)]
pub(crate) struct EncodedStatsScratch {
    before: Vec<EncodedOutSpan>,
    after: Vec<EncodedOutSpan>,
    script_before: Vec<u8>,
    script_after: Vec<u8>,
}

impl EncodedStatsScratch {
    pub(crate) fn diff_records(
        &mut self,
        txid: Hash256,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
        stats: &mut crate::utxo::stats::StatsDelta,
    ) -> Result<(), UtxoError> {
        use crate::utxo::snapshot::SnapshotCoin;
        use core::cmp::Ordering;

        if before.is_none() && after.is_none() {
            return Ok(());
        }
        if let (Some(b), Some(a)) = (before, after)
            && b == a
        {
            collect_encoded_spans(b, &mut self.before)?;
            return Ok(());
        }

        let before_framing = match before {
            Some(bytes) => Some(collect_encoded_spans(bytes, &mut self.before)?),
            None => {
                self.before.clear();
                None
            }
        };
        let after_framing = match after {
            Some(bytes) => Some(collect_encoded_spans(bytes, &mut self.after)?),
            None => {
                self.after.clear();
                None
            }
        };

        let before_bytes = before.unwrap_or_default();
        let after_bytes = after.unwrap_or_default();
        let mut i = 0;
        let mut j = 0;
        while i < self.before.len() || j < self.after.len() {
            let order = match (self.before.get(i), self.after.get(j)) {
                (Some(b), Some(a)) => b.vout.cmp(&a.vout),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match order {
                Ordering::Less => {
                    let b = self.before[i];
                    let script =
                        resolve_encoded_script(before_bytes, b.script, &mut self.script_before)?;
                    stats.remove(SnapshotCoin {
                        txid,
                        vout: b.vout,
                        value: b.value,
                        script_pubkey: script,
                        height: b.height,
                        coinbase: b.coinbase,
                    });
                    i += 1;
                }
                Ordering::Greater => {
                    let a = self.after[j];
                    let script =
                        resolve_encoded_script(after_bytes, a.script, &mut self.script_after)?;
                    stats.insert(SnapshotCoin {
                        txid,
                        vout: a.vout,
                        value: a.value,
                        script_pubkey: script,
                        height: a.height,
                        coinbase: a.coinbase,
                    });
                    j += 1;
                }
                Ordering::Equal => {
                    let b = self.before[i];
                    let a = self.after[j];
                    if before_framing == after_framing
                        && before_bytes[b.body_start..b.body_end]
                            == after_bytes[a.body_start..a.body_end]
                    {
                        i += 1;
                        j += 1;
                        continue;
                    }
                    let same_meta =
                        b.value == a.value && b.height == a.height && b.coinbase == a.coinbase;
                    let b_script =
                        resolve_encoded_script(before_bytes, b.script, &mut self.script_before)?;
                    let a_script =
                        resolve_encoded_script(after_bytes, a.script, &mut self.script_after)?;
                    if !same_meta || b_script != a_script {
                        stats.remove(SnapshotCoin {
                            txid,
                            vout: b.vout,
                            value: b.value,
                            script_pubkey: b_script,
                            height: b.height,
                            coinbase: b.coinbase,
                        });
                        stats.insert(SnapshotCoin {
                            txid,
                            vout: a.vout,
                            value: a.value,
                            script_pubkey: a_script,
                            height: a.height,
                            coinbase: a.coinbase,
                        });
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        Ok(())
    }
}

fn collect_encoded_spans(
    bytes: &[u8],
    out: &mut Vec<EncodedOutSpan>,
) -> Result<RecordFraming, UtxoError> {
    out.clear();
    let mut decompressed_bytes = 0_u32;
    let (framing, strictly_ascending) =
        visit_encoded(bytes, |_, vout, (body_start, body_end), parsed| {
            let script = match parsed.script {
                EncodedScript::Plain(slice) => {
                    let start = body_end
                        .checked_sub(slice.len())
                        .ok_or_else(UtxoError::corrupt)?;
                    debug_assert_eq!(&bytes[start..body_end], slice);
                    EncodedScriptSpan {
                        core_tag: None,
                        start,
                        end: body_end,
                    }
                }
                EncodedScript::Core { tag, data } => {
                    add_validated_core_script_len(&mut decompressed_bytes, tag, data)?;
                    let start = body_end
                        .checked_sub(data.len())
                        .ok_or_else(UtxoError::corrupt)?;
                    debug_assert_eq!(&bytes[start..body_end], data);
                    EncodedScriptSpan {
                        core_tag: Some(tag),
                        start,
                        end: body_end,
                    }
                }
            };
            out.push(EncodedOutSpan {
                vout,
                body_start,
                body_end,
                value: parsed.value,
                height: parsed.height,
                coinbase: parsed.coinbase,
                script,
            });
            Ok(())
        })?;
    if !strictly_ascending {
        out.sort_unstable_by_key(|span| span.vout);
    }
    Ok(framing)
}

fn resolve_encoded_script<'a>(
    bytes: &'a [u8],
    span: EncodedScriptSpan,
    scratch: &'a mut Vec<u8>,
) -> Result<&'a [u8], UtxoError> {
    let slice = bytes
        .get(span.start..span.end)
        .ok_or_else(UtxoError::corrupt)?;
    match span.core_tag {
        None => Ok(slice),
        Some(tag) => {
            scratch.clear();
            crate::utxo::compress::decompress_script_into(tag, slice, scratch)?;
            Ok(scratch.as_slice())
        }
    }
}

fn add_validated_core_script_len(
    total: &mut u32,
    tag: u64,
    script: &[u8],
) -> Result<(), UtxoError> {
    let len = crate::utxo::compress::validate_script(tag, script)?;
    let len = u32::try_from(len).map_err(|_| UtxoError::CorruptRecord)?;
    *total = total
        .checked_add(len)
        .ok_or_else(|| UtxoError::too_large(usize::try_from(len).unwrap_or(usize::MAX)))?;
    Ok(())
}

fn decode_record(txid: Hash256, buf: Box<[u8]>) -> Result<UtxoRecord, UtxoError> {
    let mut decompressed_bytes = 0_u32;
    visit_encoded(&buf, |_, _, _, parsed| {
        if let EncodedScript::Core { tag, data: script } = parsed.script {
            add_validated_core_script_len(&mut decompressed_bytes, tag, script)?;
        }
        Ok(())
    })?;
    Ok(UtxoRecord {
        txid,
        buf,
        scripts: ScriptCache::from_decompressed_bytes(decompressed_bytes),
    })
}

fn visit_encoded<'a>(
    bytes: &'a [u8],
    mut visit: impl FnMut(usize, u32, (usize, usize), OutputPayload<'a>) -> Result<(), UtxoError>,
) -> Result<(RecordFraming, bool), UtxoError> {
    let header = decode_header(bytes)?;
    let layout = V5Layout::read(bytes, header.output_count)?;
    let mut max_vout = 0_u64;
    let mut max_len = 0_u64;
    let mut cursor = layout.payloads;
    let mut prev_vout = 0_u32;
    let mut strictly_ascending = true;
    let mut inline_vouts = [0_u32; 16];
    let mut seen: Option<hashbrown::HashSet<u32>> = None;
    for index in 0..layout.count {
        let vout = layout.vout_at(bytes, index)?;
        if index == 0 {
            prev_vout = vout;
        } else if strictly_ascending {
            if vout > prev_vout {
                prev_vout = vout;
            } else if vout == prev_vout {
                return Err(UtxoError::CorruptRecord);
            } else {
                strictly_ascending = false;
                if layout.count > inline_vouts.len() {
                    let mut set = hashbrown::HashSet::with_capacity(layout.count.min(1024));
                    for prior in 0..index {
                        set.insert(layout.vout_at(bytes, prior)?);
                    }
                    if !set.insert(vout) {
                        return Err(UtxoError::CorruptRecord);
                    }
                    seen = Some(set);
                } else {
                    for (slot, prior) in inline_vouts[..index].iter_mut().zip(0..index) {
                        *slot = layout.vout_at(bytes, prior)?;
                    }
                    if inline_vouts[..index].contains(&vout) {
                        return Err(UtxoError::CorruptRecord);
                    }
                    inline_vouts[index] = vout;
                }
            }
        } else {
            let duplicate = match &mut seen {
                Some(set) => !set.insert(vout),
                None => {
                    let dup = inline_vouts[..index].contains(&vout);
                    inline_vouts[index] = vout;
                    dup
                }
            };
            if duplicate {
                return Err(UtxoError::CorruptRecord);
            }
        }
        max_vout = max_vout.max(u64::from(vout));
        let len = layout.payload_len_at(bytes, index)?;
        max_len = max_len.max(u64::try_from(len).unwrap_or(u64::MAX));

        let next = cursor.checked_add(len).ok_or_else(UtxoError::corrupt)?;
        let body = bytes.get(cursor..next).ok_or_else(UtxoError::corrupt)?;
        visit(
            index,
            vout,
            (cursor, next),
            parse_output_payload(body, header.framing)?,
        )?;
        cursor = next;
    }
    if width_for(max_vout) != layout.vout_width || width_for(max_len) != layout.len_width {
        return Err(UtxoError::CorruptRecord);
    }
    if cursor != bytes.len() {
        return Err(UtxoError::CorruptRecord);
    }
    Ok((header.framing, strictly_ascending))
}

fn decode_header(bytes: &[u8]) -> Result<RecordHeader, UtxoError> {
    let count = bytes.first_chunk().ok_or_else(UtxoError::corrupt)?;
    let output_count = usize::try_from(u32::from_le_bytes(*count))
        .map_err(|_| UtxoError::RecordTooLarge { len: usize::MAX })?;
    let raw_inline = *bytes
        .get(INLINE_LEN_OFFSET)
        .ok_or_else(UtxoError::corrupt)?;
    let framing = if raw_inline & B_FRAMING_FLAG != 0 {
        RecordFraming::B
    } else {
        RecordFraming::V5Plain
    };
    let inline_len = usize::from(raw_inline & 0x7f);
    if inline_len > INLINE_CAPACITY || inline_len > output_count {
        return Err(UtxoError::CorruptRecord);
    }
    Ok(RecordHeader {
        output_count,
        #[cfg(test)]
        inline_len,
        framing,
    })
}

fn decode_output_at<'a>(
    bytes: &'a [u8],
    layout: &V5Layout,
    index: usize,
    payload: usize,
    framing: RecordFraming,
    scripts: &'a ScriptCache,
) -> Result<(OneUtxoOut<'a>, usize), UtxoError> {
    let vout = layout.vout_at(bytes, index)?;
    let len = layout.payload_len_at(bytes, index)?;
    let next = payload.checked_add(len).ok_or_else(UtxoError::corrupt)?;
    let body = bytes.get(payload..next).ok_or_else(UtxoError::corrupt)?;

    let parsed = parse_output_payload(body, framing)?;

    let script_pubkey = match parsed.script {
        EncodedScript::Plain(script) => script,
        EncodedScript::Core { .. } => {
            let dec = scripts.get_or_init(bytes).ok_or_else(UtxoError::corrupt)?;
            let &(offset, script_len) = dec.spans.get(index).ok_or_else(UtxoError::corrupt)?;
            let start = usize::try_from(offset).map_err(|_| UtxoError::CorruptRecord)?;
            let len = usize::try_from(script_len).map_err(|_| UtxoError::CorruptRecord)?;
            let end = start.checked_add(len).ok_or_else(UtxoError::corrupt)?;
            dec.data.get(start..end).ok_or_else(UtxoError::corrupt)?
        }
    };

    Ok((
        OneUtxoOut {
            vout,
            value: parsed.value,
            script_pubkey,
            coinbase: parsed.coinbase,
            height: parsed.height,
        },
        next,
    ))
}

enum EncodedScript<'a> {
    Plain(&'a [u8]),
    Core { tag: u64, data: &'a [u8] },
}

struct OutputPayload<'a> {
    value: u64,
    height: u32,
    coinbase: bool,
    script: EncodedScript<'a>,
}

fn parse_output_payload(
    body: &[u8],
    framing: RecordFraming,
) -> Result<OutputPayload<'_>, UtxoError> {
    let (amount, cursor) = crate::utxo::compress::read_varint(body, 0)?;
    let (value, cursor) = if amount == AMOUNT_ESCAPE {
        let end = cursor
            .checked_add(core::mem::size_of::<u64>())
            .ok_or_else(UtxoError::corrupt)?;
        let raw: [u8; 8] = body
            .get(cursor..end)
            .ok_or_else(UtxoError::corrupt)?
            .try_into()
            .map_err(|_| UtxoError::CorruptRecord)?;
        let value = u64::from_le_bytes(raw);
        if value <= crate::utxo::compress::MAX_COMPRESSIBLE_AMOUNT {
            return Err(UtxoError::CorruptRecord);
        }
        (value, end)
    } else {
        (
            crate::utxo::compress::decompress_amount(amount).ok_or_else(UtxoError::corrupt)?,
            cursor,
        )
    };
    let (packed, cursor) = crate::utxo::compress::read_varint(body, cursor)?;
    let height = u32::try_from(packed >> 1).map_err(|_| UtxoError::CorruptRecord)?;
    let script = match framing {
        RecordFraming::V5Plain => {
            let script = body.get(cursor..).ok_or_else(UtxoError::corrupt)?;
            u16::try_from(script.len()).map_err(|_| UtxoError::CorruptRecord)?;
            EncodedScript::Plain(script)
        }
        RecordFraming::B => {
            let (tag, cursor) = crate::utxo::compress::read_varint(body, cursor)?;
            let data = body.get(cursor..).ok_or_else(UtxoError::corrupt)?;
            if tag >= crate::utxo::compress::SCRIPT_SPECIAL_SCRIPTS_COUNT {
                let raw_len =
                    usize::try_from(tag - crate::utxo::compress::SCRIPT_SPECIAL_SCRIPTS_COUNT)
                        .map_err(|_| UtxoError::CorruptRecord)?;
                u16::try_from(raw_len).map_err(|_| UtxoError::CorruptRecord)?;
                if raw_len != data.len() {
                    return Err(UtxoError::CorruptRecord);
                }
                EncodedScript::Plain(data)
            } else {
                EncodedScript::Core { tag, data }
            }
        }
    };
    Ok(OutputPayload {
        value,
        height,
        coinbase: packed & 1 == 1,
        script,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedUtxoOut {
    pub vout: u32,
    pub value: u64,
    pub script_pubkey: Vec<u8>,
    pub coinbase: bool,
    pub height: u32,
}

impl OwnedUtxoOut {
    #[must_use]
    pub const fn new(
        vout: u32,
        value: u64,
        script_pubkey: Vec<u8>,
        coinbase: bool,
        height: u32,
    ) -> Self {
        Self {
            vout,
            value,
            script_pubkey,
            coinbase,
            height,
        }
    }
}

/// Allocation-free tracker for the exact encoded length of a record's output
/// set under one framing. Mirrors `encode_record`'s directory-width and
/// payload accounting: width histograms for max-vout and max-payload-width
/// plus count/payload totals make insert, remove, and `encoded_len` O(1)
/// without iterating or re-encoding outputs.
#[derive(Clone, Debug)]
pub struct OutputSizeTracker {
    framing: RecordFraming,
    count: usize,
    payload_total: usize,
    vout_widths: [u32; MAX_DIR_WIDTH + 1],
    len_widths: [u32; MAX_DIR_WIDTH + 1],
}

impl OutputSizeTracker {
    pub fn empty(framing: RecordFraming) -> Self {
        Self {
            framing,
            count: 0,
            payload_total: 0,
            vout_widths: [0; MAX_DIR_WIDTH + 1],
            len_widths: [0; MAX_DIR_WIDTH + 1],
        }
    }

    pub fn insert(&mut self, owned: &OwnedUtxoOut) -> Result<(), UtxoError> {
        let output = OutputParts::from_owned(owned);
        let len = output.payload_len(self.framing)?;
        let payload_total = self
            .payload_total
            .checked_add(len)
            .ok_or_else(|| UtxoError::too_large(self.payload_total))?;
        u32::try_from(len).map_err(|_| UtxoError::RecordTooLarge { len })?;
        let count = self
            .count
            .checked_add(1)
            .ok_or_else(|| UtxoError::too_large(self.count))?;
        u32::try_from(count).map_err(|_| UtxoError::RecordTooLarge { len: count })?;
        add_width(&mut self.vout_widths, width_for(u64::from(output.vout)))?;
        add_width(
            &mut self.len_widths,
            width_for(u64::try_from(len).unwrap_or(u64::MAX)),
        )?;
        self.count = count;
        self.payload_total = payload_total;
        Ok(())
    }

    /// Removes a previously inserted output; the argument must be the same
    /// output value that was inserted, or the tracked totals corrupt.
    pub fn remove(&mut self, owned: &OwnedUtxoOut) -> Result<(), UtxoError> {
        let output = OutputParts::from_owned(owned);
        let len = output.payload_len(self.framing)?;
        if self.count == 0 {
            return Err(UtxoError::CorruptRecord);
        }
        let payload_total = self
            .payload_total
            .checked_sub(len)
            .ok_or_else(UtxoError::corrupt)?;
        sub_width(&mut self.vout_widths, width_for(u64::from(output.vout)))?;
        sub_width(
            &mut self.len_widths,
            width_for(u64::try_from(len).unwrap_or(u64::MAX)),
        )?;
        self.count -= 1;
        self.payload_total = payload_total;
        Ok(())
    }

    pub fn clear(&mut self) {
        *self = Self::empty(self.framing);
    }

    /// Exact `encode_record` output length for the tracked output set,
    /// including the same `RecordTooLarge` bound the encoder enforces.
    pub fn encoded_len(&self) -> Result<usize, UtxoError> {
        let vout_width = self
            .vout_widths
            .iter()
            .rposition(|count| *count != 0)
            .unwrap_or(1);
        let len_width = self
            .len_widths
            .iter()
            .rposition(|count| *count != 0)
            .unwrap_or(1);
        let layout = V5Layout::new(self.count, vout_width, len_width)?;
        let payload_len = layout
            .payloads
            .checked_add(self.payload_total)
            .ok_or_else(|| UtxoError::too_large(self.payload_total))?;
        if payload_len > usize::try_from(isize::MAX).unwrap_or(usize::MAX) {
            return Err(UtxoError::RecordTooLarge { len: payload_len });
        }
        Ok(payload_len)
    }
}

fn add_width(histogram: &mut [u32; MAX_DIR_WIDTH + 1], width: usize) -> Result<(), UtxoError> {
    let slot = histogram.get_mut(width).ok_or_else(UtxoError::corrupt)?;
    *slot = slot
        .checked_add(1)
        .ok_or_else(|| UtxoError::too_large(usize::try_from(*slot).unwrap_or(usize::MAX)))?;
    Ok(())
}

fn sub_width(histogram: &mut [u32; MAX_DIR_WIDTH + 1], width: usize) -> Result<(), UtxoError> {
    let slot = histogram.get_mut(width).ok_or_else(UtxoError::corrupt)?;
    *slot = slot.checked_sub(1).ok_or_else(UtxoError::corrupt)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(clippy::expect_used, reason = "test assertions")]

    use super::*;

    const ZERO_KEY: CoinKey = CoinKey([0; 32]);

    fn output(vout: u32, script: &[u8], value: u64) -> OwnedUtxoOut {
        OwnedUtxoOut::new(vout, value, script.to_vec(), false, 1)
    }

    #[test]
    fn coin_value_omits_txid_and_uses_the_entire_key_on_decode() -> Result<(), UtxoError> {
        let outputs = [output(0, &[0x51], 1)];
        let record = UtxoRecord::from_owned_outputs(Hash256::default(), &outputs)?;
        let mut sizes = OutputSizeTracker::empty(RecordFraming::B);
        sizes.insert(&outputs[0])?;
        assert_eq!(record.bytes().len(), 12);
        assert_eq!(sizes.encoded_len()?, record.bytes().len());
        UtxoRecord::validate_encoded(record.bytes())?;
        let legacy = [ZERO_KEY.as_bytes().as_slice(), record.bytes()].concat();
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, legacy.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
        for index in 0..32 {
            let mut key = ZERO_KEY;
            key.0[index] = 1;
            let txid = Hash256::from_le_bytes(key.as_bytes());
            let other = UtxoRecord::from_validated_owned_outputs(txid, &outputs)?;
            assert_eq!(other.bytes(), record.bytes());
            let decoded = UtxoRecord::from_encoded(&key, record.bytes().into())?;
            assert_eq!(decoded, other);
            assert_ne!(decoded, record);
        }
        Ok(())
    }

    #[test]
    fn mixed_records_borrow_raw_scripts() -> Result<(), UtxoError> {
        let p2sh = p2sh_script(&[0x42; 20]);
        let raw = vec![0x51; usize::from(u16::MAX)];
        let outputs = [
            output(0, &raw, 1),
            output(2, &p2sh, 2),
            output(3, &[0x51], 3),
            output(4, &p2sh, 4),
            output(7, &raw, 5),
        ];
        let encoded = UtxoRecord::from_validated_owned_outputs(Hash256::default(), &outputs)?;
        let decoded = UtxoRecord::from_encoded(&ZERO_KEY, encoded.buf.clone())?;
        for record in [&encoded, &decoded] {
            let bytes = record.bytes().as_ptr_range();
            for (actual, expected) in record.outputs().zip(&outputs) {
                assert_eq!(record.find_output(expected.vout), Some(actual));
                assert_eq!(actual.script_pubkey, expected.script_pubkey);
                if expected.script_pubkey != p2sh {
                    assert!(bytes.contains(&actual.script_pubkey.as_ptr()));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn codec_accepts_exact_script_length_limit() -> Result<(), UtxoError> {
        let script = vec![0xA5; usize::from(u16::MAX)];
        let record = UtxoRecord::from_owned_outputs(
            Hash256::default(),
            &[OwnedUtxoOut::new(64, 42, script.clone(), false, u32::MAX)],
        )?;
        let output = record.outputs().next().ok_or(UtxoError::CorruptRecord)?;
        assert_eq!(output.script_pubkey, script.as_slice());
        assert_eq!(record.output_count(), 1);
        Ok(())
    }

    #[test]
    fn codec_keeps_canonical_metadata_and_zero_copy_script() -> Result<(), UtxoError> {
        let out = OwnedUtxoOut::new(u32::MAX, 42, vec![0x51, 0xAC], true, u32::MAX);
        let record_v5 = UtxoRecord::from_owned_outputs_with_framing(
            Hash256::default(),
            std::slice::from_ref(&out),
            RecordFraming::V5Plain,
        )?;
        assert_eq!(
            record_v5.payload_bytes(),
            RECORD_HEADER_LEN + 15,
            "v5 output layout changed"
        );
        let record_b =
            UtxoRecord::from_owned_outputs(Hash256::default(), std::slice::from_ref(&out))?;
        assert_eq!(
            record_b.payload_bytes(),
            RECORD_HEADER_LEN + 16,
            "b output layout changed"
        );
        let output = record_b.outputs().next().ok_or(UtxoError::CorruptRecord)?;
        assert_eq!(output.vout, u32::MAX);
        assert_eq!(output.value, 42);
        assert_eq!(output.height, u32::MAX);
        assert!(output.coinbase);
        assert_eq!(output.script_pubkey, &[0x51, 0xAC]);
        Ok(())
    }

    #[test]
    fn encoded_len_matches_the_bytes_written() -> Result<(), UtxoError> {
        let script = vec![0x51; 300];
        let cases = [
            OwnedUtxoOut::new(0, 0, Vec::new(), false, 0),
            OwnedUtxoOut::new(1, 1, vec![0x51], false, 1),
            OwnedUtxoOut::new(127, 100_000_000, vec![0x00; 22], true, 840_000),
            OwnedUtxoOut::new(128, 2_099_999_999_999_999, script.clone(), false, 1_048_576),
            OwnedUtxoOut::new(u32::MAX, u64::MAX, script, true, u32::MAX),
        ];
        for case in cases {
            let payload = OutputParts::from_owned(&case).payload_len(RecordFraming::B)?;
            let vout_width = width_for(u64::from(case.vout));
            let len_width = width_for(u64::try_from(payload).unwrap_or(u64::MAX));
            let expected = RECORD_HEADER_LEN + 1 + vout_width + len_width + payload;
            let record = UtxoRecord::from_owned_outputs(Hash256::default(), &[case])?;
            assert_eq!(
                record.payload_bytes(),
                expected,
                "payload_len disagreed with write_payload"
            );
        }
        Ok(())
    }

    #[test]
    fn an_amount_above_the_money_supply_survives_the_escape() -> Result<(), UtxoError> {
        for value in [
            crate::utxo::compress::MAX_COMPRESSIBLE_AMOUNT + 1,
            u64::MAX / 2,
            u64::MAX,
        ] {
            let record = UtxoRecord::from_owned_outputs(
                Hash256::default(),
                &[OwnedUtxoOut::new(3, value, vec![0x51], false, 7)],
            )?;
            let output = record.outputs().next().ok_or(UtxoError::CorruptRecord)?;
            assert_eq!(output.value, value, "escaped amount did not round trip");
            assert_eq!(output.vout, 3);
            assert_eq!(output.height, 7);
        }
        Ok(())
    }

    #[test]
    fn a_corrupt_encoded_record_is_refused() -> Result<(), UtxoError> {
        type Corrupt = fn(&mut Vec<u8>, usize);
        let record = UtxoRecord::from_owned_outputs(
            Hash256::default(),
            &[output(0, &[0x51], 1), output(1, &[0x52, 0xac], 2)],
        )?;
        let len_dir = record.layout()?.len_dir;
        let encoded = record.bytes().to_vec();

        let cases: [(&str, Corrupt); 10] = [
            ("metadata truncated", |bytes, _| {
                bytes.truncate(RECORD_HEADER_LEN + 2);
            }),
            ("script truncated", |bytes, _| {
                bytes.pop();
            }),
            ("trailing byte", |bytes, _| bytes.push(0)),
            ("output count above the outputs present", |bytes, _| {
                bytes[..INLINE_LEN_OFFSET].copy_from_slice(&3_u32.to_le_bytes());
            }),
            ("zero width nibble", |bytes, _| bytes[WIDTHS_OFFSET] = 0x00),
            ("over-wide vout nibble", |bytes, _| {
                bytes[WIDTHS_OFFSET] = 0x05;
            }),
            ("over-wide length nibble", |bytes, _| {
                bytes[WIDTHS_OFFSET] = 0x50;
            }),
            ("both nibbles over-wide", |bytes, _| {
                bytes[WIDTHS_OFFSET] = 0xff;
            }),
            ("inline_len above the output count", |bytes, _| {
                bytes[INLINE_LEN_OFFSET] = 3;
            }),
            ("inline_len above INLINE_CAPACITY", |bytes, _| {
                bytes[INLINE_LEN_OFFSET] = 9;
            }),
        ];

        for (label, corrupt) in cases {
            let mut mutant = encoded.clone();
            corrupt(&mut mutant, len_dir);
            assert!(matches!(
                UtxoRecord::validate_encoded(&mutant),
                Err(UtxoError::CorruptRecord)
            ));
            assert!(
                matches!(
                    UtxoRecord::from_encoded(&ZERO_KEY, mutant.into_boxed_slice()),
                    Err(UtxoError::CorruptRecord)
                ),
                "{label} was accepted"
            );
        }

        let mut lying_length = encoded;
        lying_length[len_dir] = 0xf0;
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, lying_length.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
        Ok(())
    }

    #[test]
    fn record_rejects_duplicate_vouts() -> Result<(), UtxoError> {
        let record = UtxoRecord::from_owned_outputs(
            Hash256::default(),
            &[output(0, &[0x51], 1), output(1, &[0x52], 2)],
        )?;
        let mut bytes = record.bytes().to_vec();
        bytes[V5_BODY_OFFSET + 1] = bytes[V5_BODY_OFFSET];
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, bytes.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
        Ok(())
    }

    #[test]
    fn an_absurd_compressed_amount_is_rejected_rather_than_overflowing() {
        let mut payload = vec![0xFE_u8];
        payload.extend_from_slice(&[0xFF; 8]);
        payload.push(0x01);
        payload.extend_from_slice(&[0x02, 0x51, 0xAC]);

        let mut bytes = 1_u32.to_le_bytes().to_vec();
        bytes.push(1);
        bytes.push(0x11);
        bytes.push(0x00);
        bytes.push(u8::try_from(payload.len()).unwrap_or(0));
        bytes.extend_from_slice(&payload);

        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, bytes.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
    }

    #[test]
    fn non_canonical_v5_spellings_are_rejected() {
        fn record(vout_width: usize, len_width: usize, vout: u64, payload: &[u8]) -> Vec<u8> {
            let mut bytes = 1_u32.to_le_bytes().to_vec();
            bytes.push(1);
            let widths =
                (u8::try_from(len_width).unwrap_or(1) << 4) | u8::try_from(vout_width).unwrap_or(1);
            bytes.push(widths);
            bytes.extend_from_slice(&vout.to_le_bytes()[..vout_width]);
            let len = u64::try_from(payload.len()).unwrap_or(0);
            bytes.extend_from_slice(&len.to_le_bytes()[..len_width]);
            bytes.extend_from_slice(payload);
            bytes
        }

        let canonical = record(1, 1, 0, &[0x01, 0x02, 0x51, 0xAC]);
        assert!(
            UtxoRecord::from_encoded(&ZERO_KEY, canonical.into_boxed_slice()).is_ok(),
            "the canonical spelling must decode"
        );

        let non_minimal = record(1, 1, 0, &[0x81, 0x00, 0x02, 0x51, 0xAC]);
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, non_minimal.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));

        let mut escaped = [0xFF_u8; 9].to_vec();
        escaped.push(0x01);
        escaped.extend_from_slice(&1_u64.to_le_bytes());
        escaped.extend_from_slice(&[0x02, 0x51, 0xAC]);
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, record(1, 1, 0, &escaped).into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));

        for (vout_width, len_width) in [(2, 1), (1, 2), (4, 4)] {
            let wide = record(vout_width, len_width, 0, &[0x01, 0x02, 0x51, 0xAC]);
            assert!(
                matches!(
                    UtxoRecord::from_encoded(&ZERO_KEY, wide.into_boxed_slice()),
                    Err(UtxoError::CorruptRecord)
                ),
                "an over-wide {vout_width}/{len_width} directory was accepted"
            );
        }

        let mut oversize = vec![0x01, 0x02];
        oversize.extend_from_slice(&vec![0x51; 65_536]);
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, record(1, 4, 0, &oversize).into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
    }

    #[test]
    fn rejected_staged_add_leaves_source_record_unchanged() -> Result<(), UtxoError> {
        let record = UtxoRecord::from_owned_outputs(Hash256::default(), &[output(0, &[0x51], 1)])?;
        let original = record.clone();
        let too_large = OwnedUtxoOut::new(1, 2, vec![0_u8; usize::from(u16::MAX) + 1], false, 1);
        let additions = [OutputParts::from_owned(&too_large)];
        for mut overwritten in [None, Some(Vec::new())] {
            assert!(matches!(
                UtxoRecord::add_run_replacement(
                    Some(&record),
                    record.txid(),
                    &additions,
                    overwritten.as_mut(),
                ),
                Err(UtxoError::ScriptTooLarge { .. })
            ));
        }
        assert_eq!(record, original);
        Ok(())
    }

    #[test]
    fn deep_clone_is_independent_and_byte_equal() -> Result<(), UtxoError> {
        let record = UtxoRecord::from_owned_outputs(
            Hash256::from_le_bytes(&[0x11; 32]),
            &[output(0, &[0x51], 1), output(1, &[0x6A, 0xAC], 2)],
        )?;
        let clone = record.clone();
        assert_eq!(clone, record);
        assert_eq!(clone.payload_bytes(), record.payload_bytes());
        drop(record);
        assert_eq!(clone.output_count(), 2);
        assert!(clone.find_output(1).is_some());
        Ok(())
    }

    #[test]
    fn an_outputless_record_decodes_and_reports_empty() -> Result<(), UtxoError> {
        let record = UtxoRecord::from_owned_outputs(Hash256::default(), &[])?;
        assert!(record.is_empty());
        assert_eq!(record.output_count(), 0);
        assert_eq!(record.max_vout(), None);
        assert!(record.find_output(0).is_none());
        assert_eq!(record.outputs().len(), 0);
        let decoded = UtxoRecord::from_encoded(&ZERO_KEY, record.buf.clone())?;
        assert_eq!(decoded, record);
        let mut removed = Vec::new();
        assert!(matches!(
            record.remove_run_replacement(&[], Some(&mut removed))?,
            RemovedRecord::Emptied
        ));
        assert_eq!(removed, []);
        Ok(())
    }

    #[test]
    fn removal_outcome_and_materialization_follow_the_request() -> Result<(), UtxoError> {
        type Case = (&'static [u32], Outcome, &'static [Option<u32>]);
        #[derive(Debug, PartialEq, Eq)]
        enum Outcome {
            Unchanged,
            Replaced(Vec<u32>),
            Emptied,
        }
        let record = UtxoRecord::from_owned_outputs(
            Hash256::default(),
            &[
                output(0, &[0x50], 10),
                output(1, &[0x51], 11),
                output(2, &[0x52], 12),
            ],
        )?;
        let cases: [Case; 8] = [
            (&[], Outcome::Unchanged, &[]),
            (&[9], Outcome::Unchanged, &[None]),
            (&[9, 8], Outcome::Unchanged, &[None, None]),
            (&[0, 9], Outcome::Replaced(vec![1, 2]), &[Some(0), None]),
            (
                &[0, 1, 9],
                Outcome::Replaced(vec![2]),
                &[Some(0), Some(1), None],
            ),
            (
                &[0, 0, 1],
                Outcome::Replaced(vec![2]),
                &[Some(0), None, Some(1)],
            ),
            (&[2, 0, 1], Outcome::Emptied, &[Some(2), Some(0), Some(1)]),
            (
                &[0, 1, 2, 9],
                Outcome::Emptied,
                &[Some(0), Some(1), Some(2), None],
            ),
        ];
        for (request, expected, materialized) in cases {
            let mut removed = Vec::new();
            let outcome = match record.remove_run_replacement(request, Some(&mut removed))? {
                RemovedRecord::Unchanged => Outcome::Unchanged,
                RemovedRecord::Replaced(replacement) => {
                    let mut survivors: Vec<u32> =
                        replacement.outputs().map(|out| out.vout).collect();
                    survivors.sort_unstable();
                    Outcome::Replaced(survivors)
                }
                RemovedRecord::Emptied => Outcome::Emptied,
            };
            assert_eq!(outcome, expected, "outcome for {request:?}");
            assert_eq!(
                removed
                    .iter()
                    .map(|out| out.as_ref().map(|kept| kept.vout))
                    .collect::<Vec<_>>(),
                materialized,
                "materialized vouts for {request:?}"
            );
            for kept in removed.iter().flatten() {
                assert_eq!(
                    kept.value,
                    10 + u64::from(kept.vout),
                    "materialized payload for {request:?}"
                );
            }
            let without_sink = record.remove_run_replacement(request, None)?;
            assert_eq!(
                matches!(without_sink, RemovedRecord::Emptied),
                matches!(expected, Outcome::Emptied),
                "sinkless outcome for {request:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn edit_replacement_fuses_removals_and_additions() -> Result<(), UtxoError> {
        type Addition = (u32, u64, &'static [u8], bool);
        type Case = (
            &'static str,
            &'static [u32],
            &'static [u32],
            Addition,
            &'static [(u32, u64)],
        );
        let cases: [Case; 4] = [
            (
                "an addition below the pre-removal max",
                &[0, 5],
                &[5],
                (3, 33, &[0x33], false),
                &[(0, 0), (3, 33)],
            ),
            (
                "an edit past full removal",
                &[0, 1],
                &[0, 1],
                (4, 44, &[0x44], true),
                &[(4, 44)],
            ),
            (
                "a duplicated remove request is not a full removal",
                &[0, 1, 2],
                &[0, 0, 1],
                (5, 55, &[0x55], false),
                &[(2, 2), (5, 55)],
            ),
            (
                "a re-add of a removed vout",
                &[0, 1],
                &[1],
                (1, 66, &[0x66, 0xac], false),
                &[(0, 0), (1, 66)],
            ),
        ];
        for (name, initial, removes, (vout, value, script, coinbase), survivors) in cases {
            let outputs: Vec<OwnedUtxoOut> = initial
                .iter()
                .map(|live| output(*live, &[0x50], u64::from(*live)))
                .collect();
            let record = UtxoRecord::from_owned_outputs(Hash256::default(), &outputs)?;
            let additions = [OutputParts::new(vout, value, script, coinbase, 1)];
            let RemovedRecord::Replaced(replacement) =
                record.edit_replacement(removes, &additions)?
            else {
                panic!("{name}: an edit with additions must be Replaced");
            };
            assert_eq!(
                replacement
                    .outputs()
                    .map(|out| (out.vout, out.value))
                    .collect::<Vec<_>>(),
                survivors,
                "{name}: survivors"
            );
            let added = replacement
                .find_output(vout)
                .ok_or(UtxoError::CorruptRecord)?;
            assert_eq!(added.script_pubkey, script, "{name}: script");
            assert_eq!(added.coinbase, coinbase, "{name}: coinbase");
        }

        let record = UtxoRecord::from_owned_outputs(
            Hash256::default(),
            &[output(0, &[0x50], 5), output(1, &[0x51], 6)],
        )?;
        let additions = [OutputParts::new(7, 77, &[0x77], false, 3)];
        let RemovedRecord::Replaced(edited) = record.edit_replacement(&[], &additions)? else {
            panic!("an add-only edit must produce a replacement");
        };
        assert_eq!(
            edited,
            UtxoRecord::add_run_replacement(Some(&record), record.txid(), &additions, None)?
        );
        Ok(())
    }

    #[test]
    fn add_with_an_unsaturated_inline_partition_falls_back_to_rebuild() -> Result<(), UtxoError> {
        let nine: Vec<OwnedUtxoOut> = (0..9)
            .map(|vout| output(vout, &[0x51], u64::from(vout)))
            .collect();
        let record = UtxoRecord::from_owned_outputs(Hash256::default(), &nine)?;
        let shrunk = match record.remove_run_replacement(&[0], None)? {
            RemovedRecord::Replaced(record) => record,
            _ => panic!("a partial removal must produce a replacement"),
        };
        assert_eq!(shrunk.output_count(), 8);
        assert_eq!(shrunk.header().inline_len, 7);
        let grown = UtxoRecord::add_run_replacement(
            Some(&shrunk),
            shrunk.txid(),
            &[OutputParts::new(9, 99, &[0x59], false, 2)],
            None,
        )?;
        assert_eq!(grown.output_count(), 9);
        for vout in 1..=9 {
            assert!(grown.find_output(vout).is_some(), "vout {vout} was lost");
        }
        assert!(grown.find_output(0).is_none());
        Ok(())
    }

    #[test]
    fn the_unique_add_guard_rejects_equal_and_decreasing_vouts() {
        assert!(vouts_are_strictly_increasing(None, [0]));
        assert!(vouts_are_strictly_increasing(Some(0), [1, 2]));
        assert!(vouts_are_strictly_increasing(Some(9), []));
        assert!(!vouts_are_strictly_increasing(Some(2), [2]));
        assert!(!vouts_are_strictly_increasing(None, [3, 3]));
        assert!(!vouts_are_strictly_increasing(None, [3, 1]));
    }

    #[test]
    fn records_at_the_inline_partition_boundary_iterate_exactly() -> Result<(), UtxoError> {
        for count in [7_u32, 8, 9] {
            let outputs: Vec<OwnedUtxoOut> = (0..count)
                .map(|vout| {
                    output(
                        vout,
                        &[0x51, u8::try_from(vout).unwrap_or(0)],
                        u64::from(vout) * 10,
                    )
                })
                .collect();
            let record = UtxoRecord::from_owned_outputs(Hash256::default(), &outputs)?;
            assert_eq!(record.output_count(), usize::try_from(count).unwrap_or(0));
            let mut iter = record.outputs();
            assert_eq!(iter.len(), usize::try_from(count).unwrap_or(0));
            let decoded: Vec<u32> = iter.by_ref().map(|out| out.vout).collect();
            assert_eq!(decoded, (0..count).collect::<Vec<u32>>());
            assert_eq!(iter.len(), 0);
            assert!(iter.next().is_none());
            for vout in [0, count - 1, count] {
                assert_eq!(
                    record.find_output(vout).is_some(),
                    vout < count,
                    "boundary vout {vout} on a {count}-output record"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn failed_non_unique_add_leaves_the_overwrite_sink_untouched() -> Result<(), UtxoError> {
        let existing = output(0, &[0x51], 10);
        let record =
            UtxoRecord::from_owned_outputs(Hash256::default(), std::slice::from_ref(&existing))?;
        let oversized = vec![0x51; usize::from(u16::MAX) + 1];
        let addition = OutputParts::new(0, 20, &oversized, false, 0);
        let mut overwritten = Vec::new();
        let result = UtxoRecord::add_run_replacement(
            Some(&record),
            Hash256::default(),
            &[addition],
            Some(&mut overwritten),
        );
        assert!(
            matches!(result, Err(UtxoError::ScriptTooLarge { .. })),
            "the oversized script must fail the encode"
        );
        assert!(
            overwritten.is_empty(),
            "a failed add must leave the overwrite sink untouched"
        );
        Ok(())
    }
    use proptest::prop_assert_eq;

    const GX: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];
    const GY_EVEN: [u8; 32] = [
        0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
        0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10,
        0xd4, 0xb8,
    ];
    const GY_ODD: [u8; 32] = [
        0xb7, 0xc5, 0x25, 0x88, 0xd9, 0x5c, 0x3b, 0x9a, 0xa2, 0x5b, 0x04, 0x03, 0xf1, 0xee, 0xf7,
        0x57, 0x02, 0xe8, 0x4b, 0xb7, 0x59, 0x7a, 0xab, 0xe6, 0x63, 0xb8, 0x2f, 0x6f, 0x04, 0xef,
        0x27, 0x77,
    ];

    fn p2pkh_script(hash: &[u8; 20]) -> Vec<u8> {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(hash);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    fn p2sh_script(hash: &[u8; 20]) -> Vec<u8> {
        let mut script = vec![0xa9, 0x14];
        script.extend_from_slice(hash);
        script.push(0x87);
        script
    }

    fn p2pk_comp_script(prefix: u8, x: &[u8; 32]) -> Vec<u8> {
        let mut script = vec![0x21, prefix];
        script.extend_from_slice(x);
        script.push(0xac);
        script
    }

    fn p2pk_uncomp_script(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
        let mut script = vec![0x41, 0x04];
        script.extend_from_slice(x);
        script.extend_from_slice(y);
        script.push(0xac);
        script
    }

    #[test]
    fn plain_v5_and_b_records_decode_to_equal_logical_records() -> Result<(), UtxoError> {
        let outputs = vec![
            OwnedUtxoOut::new(0, 0, p2pkh_script(&[0x11; 20]), false, 100),
            OwnedUtxoOut::new(1, 1, p2sh_script(&[0x22; 20]), true, 200),
            OwnedUtxoOut::new(2, 1_000_000, p2pk_comp_script(0x02, &GX), false, 300),
            OwnedUtxoOut::new(3, 100_000_000, p2pk_comp_script(0x03, &GX), true, 400),
            OwnedUtxoOut::new(
                4,
                5_000_000_000,
                p2pk_uncomp_script(&GX, &GY_EVEN),
                false,
                500,
            ),
            OwnedUtxoOut::new(
                5,
                2_100_000_000_000_000,
                p2pk_uncomp_script(&GX, &GY_ODD),
                true,
                600,
            ),
            OwnedUtxoOut::new(
                6,
                2_100_000_000_000_001,
                vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
                false,
                700,
            ),
        ];
        let txid = Hash256::from_le_bytes(&[0x55; 32]);

        let rec_v5 =
            UtxoRecord::from_owned_outputs_with_framing(txid, &outputs, RecordFraming::V5Plain)?;
        let rec_b = UtxoRecord::from_owned_outputs(txid, &outputs)?;

        assert_eq!(rec_v5.framing(), RecordFraming::V5Plain);
        assert_eq!(rec_b.framing(), RecordFraming::B);

        assert_eq!(rec_v5.bytes()[INLINE_LEN_OFFSET] & B_FRAMING_FLAG, 0);
        assert_eq!(
            rec_b.bytes()[INLINE_LEN_OFFSET] & B_FRAMING_FLAG,
            B_FRAMING_FLAG
        );

        assert_ne!(rec_v5.bytes(), rec_b.bytes());
        assert_eq!(rec_v5, rec_b);

        let key = CoinKey(txid.to_le_bytes());
        let decoded_v5 = UtxoRecord::from_encoded(&key, rec_v5.bytes().into())?;
        let decoded_b = UtxoRecord::from_encoded(&key, rec_b.bytes().into())?;

        assert_eq!(decoded_v5, decoded_b);
        assert_eq!(decoded_v5.framing(), RecordFraming::V5Plain);
        assert_eq!(decoded_b.framing(), RecordFraming::B);

        for (out_v5, out_b) in decoded_v5.outputs().zip(decoded_b.outputs()) {
            assert_eq!(out_v5, out_b);
        }

        let mut forged_b = rec_v5.bytes().to_vec();
        forged_b[INLINE_LEN_OFFSET] |= B_FRAMING_FLAG;
        assert!(matches!(
            UtxoRecord::from_encoded(&key, forged_b.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));

        let truncated = rec_b.bytes()[..INLINE_LEN_OFFSET].to_vec();
        assert!(matches!(
            UtxoRecord::from_encoded(&key, truncated.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));

        let mut invalid_inline = rec_b.bytes().to_vec();
        invalid_inline[INLINE_LEN_OFFSET] = 9 | B_FRAMING_FLAG;
        assert!(matches!(
            UtxoRecord::from_encoded(&key, invalid_inline.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));

        Ok(())
    }

    fn arbitrary_script_strategy() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        use proptest::prelude::*;
        prop_oneof![
            Just(p2pkh_script(&[0x11; 20])),
            Just(p2sh_script(&[0x22; 20])),
            Just(p2pk_comp_script(0x02, &GX)),
            Just(p2pk_comp_script(0x03, &GX)),
            Just(p2pk_uncomp_script(&GX, &GY_EVEN)),
            Just(p2pk_uncomp_script(&GX, &GY_ODD)),
            Just(vec![0x6a, 0x05, 0x74, 0x65, 0x73, 0x74, 0x31]),
            Just(Vec::new()),
            Just(vec![0x51]),
            proptest::collection::vec(any::<u8>(), 0..64),
        ]
    }

    fn arbitrary_amount_strategy() -> impl proptest::strategy::Strategy<Value = u64> {
        use proptest::prelude::*;
        prop_oneof![
            Just(0),
            Just(1),
            Just(1_000_000),
            Just(100_000_000),
            Just(5_000_000_000),
            Just(crate::utxo::compress::MAX_COMPRESSIBLE_AMOUNT),
            Just(crate::utxo::compress::MAX_COMPRESSIBLE_AMOUNT + 1),
            Just(u64::MAX / 2),
            Just(u64::MAX),
            any::<u64>(),
        ]
    }

    fn arbitrary_output_strategy()
    -> impl proptest::strategy::Strategy<Value = (u64, Vec<u8>, bool, u32)> {
        use proptest::prelude::*;
        (
            arbitrary_amount_strategy(),
            arbitrary_script_strategy(),
            any::<bool>(),
            prop_oneof![
                Just(0),
                Just(1),
                Just(840_000),
                Just(u32::MAX),
                any::<u32>()
            ],
        )
    }

    proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config {
        failure_persistence: Some(std::boxed::Box::new(
            proptest::test_runner::FileFailurePersistence::Direct(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/storage/regressions/utxo/record.txt"
            )),
        )),
        ..proptest::test_runner::Config::default()
    })]

        #[test]
        fn arbitrary_utxo_records_b_framing_round_trip(
            txid_bytes in proptest::prelude::any::<[u8; 32]>(),
            raw_outputs in proptest::collection::vec(arbitrary_output_strategy(), 0..8),
        ) {
            let txid = Hash256::from_le_bytes(&txid_bytes);
            let outputs: Vec<OwnedUtxoOut> = raw_outputs
                .into_iter()
                .enumerate()
                .map(|(vout, (val, script, coinbase, height))| {
                    OwnedUtxoOut::new(u32::try_from(vout).expect("vout"), val, script, coinbase, height)
                })
                .collect();

            let record = UtxoRecord::from_owned_outputs(txid, &outputs).expect("encode b");
            prop_assert_eq!(record.framing(), RecordFraming::B);

            let decoded = UtxoRecord::from_encoded(&CoinKey(txid_bytes), record.bytes().into())
                .expect("decode b");
            prop_assert_eq!(&decoded, &record);
            prop_assert_eq!(decoded.txid(), txid);
            prop_assert_eq!(decoded.output_count(), outputs.len());
            prop_assert_eq!(decoded.framing(), RecordFraming::B);

            for (dec_out, exp_out) in decoded.outputs().zip(outputs.iter()) {
                prop_assert_eq!(dec_out.vout, exp_out.vout);
                prop_assert_eq!(dec_out.value, exp_out.value);
                prop_assert_eq!(dec_out.script_pubkey, exp_out.script_pubkey.as_slice());
                prop_assert_eq!(dec_out.coinbase, exp_out.coinbase);
                prop_assert_eq!(dec_out.height, exp_out.height);
            }
        }
    }

    #[test]
    fn output_count_whose_directory_overruns_the_buffer_is_rejected() -> Result<(), UtxoError> {
        let mut bytes = u32::MAX.to_le_bytes().to_vec();
        bytes.push(0);
        bytes.push(0x11);
        bytes.extend_from_slice(&[0; 19]);
        let header = decode_header(&bytes)?;
        assert!(matches!(
            V5Layout::read(&bytes, header.output_count),
            Err(UtxoError::CorruptRecord)
        ));
        assert!(matches!(
            UtxoRecord::from_encoded(&ZERO_KEY, bytes.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));

        for vout_width in 1..=MAX_DIR_WIDTH {
            for len_width in 1..=MAX_DIR_WIDTH {
                for count in 0..4 {
                    let mut exact = vec![0_u8; V5_BODY_OFFSET + count * (vout_width + len_width)];
                    exact[WIDTHS_OFFSET] = pack_widths(vout_width, len_width)?;
                    let layout = V5Layout::read(&exact, count)?;
                    assert_eq!(layout.payloads, exact.len());
                    assert!(matches!(
                        V5Layout::read(&exact, count + 1),
                        Err(UtxoError::CorruptRecord)
                    ));
                }
            }
        }
        Ok(())
    }

    proptest::proptest! {
        #[test]
        fn validated_outputs_encode_like_the_validating_builder(
            txid_bytes in proptest::prelude::any::<[u8; 32]>(),
            raw_outputs in proptest::collection::vec(arbitrary_output_strategy(), 0..8),
            stride in 1_u32..=3,
        ) {
            let txid = Hash256::from_le_bytes(&txid_bytes);
            let outputs: Vec<OwnedUtxoOut> = raw_outputs
                .into_iter()
                .enumerate()
                .map(|(index, (val, script, coinbase, height))| {
                    let vout = u32::try_from(index).expect("index") * stride;
                    OwnedUtxoOut::new(vout, val, script, coinbase, height)
                })
                .collect();

            let validating = UtxoRecord::from_owned_outputs(txid, &outputs).expect("validating builder");
            let trusted = UtxoRecord::from_validated_owned_outputs(txid, &outputs).expect("trusted builder");
            prop_assert_eq!(trusted.bytes(), validating.bytes());
            prop_assert_eq!(trusted.framing(), RecordFraming::B);
            prop_assert_eq!(trusted.outputs().collect::<Vec<_>>(), validating.outputs().collect::<Vec<_>>());

            let revalidated = UtxoRecord::from_encoded(&CoinKey(txid_bytes), trusted.bytes().into())
                .expect("trusted bytes must pass validate_encoded");
            prop_assert_eq!(&revalidated, &trusted);
        }
    }

    #[test]
    fn validated_builder_rejects_unsorted_or_duplicate_vouts() {
        let out = |vout| OwnedUtxoOut::new(vout, 42, vec![0x51], false, 1);
        for outputs in [vec![out(1), out(0)], vec![out(0), out(0)]] {
            assert!(matches!(
                UtxoRecord::from_validated_owned_outputs(Hash256::default(), &outputs),
                Err(UtxoError::CorruptRecord)
            ));
        }
    }

    const PACKED_HEIGHT_JUST_ABOVE_U32: [u8; 5] = [0x80, 0x80, 0x80, 0x80, 0x20];

    #[test]
    fn validate_encoded_rejects_packed_height_above_u32() -> Result<(), UtxoError> {
        let out = OwnedUtxoOut::new(0, 42, vec![0x51], false, u32::MAX);
        let record =
            UtxoRecord::from_owned_outputs(Hash256::default(), core::slice::from_ref(&out))?;
        let mut bytes = record.bytes().to_vec();
        let layout = V5Layout::read(&bytes, 1)?;
        let payload = layout.payloads;
        let body = bytes.get(payload..).ok_or(UtxoError::CorruptRecord)?;
        let (_, amount_end) = crate::utxo::compress::read_varint(body, 0)?;
        let (packed, packed_end) = crate::utxo::compress::read_varint(body, amount_end)?;
        assert_eq!(packed, u64::from(u32::MAX) << 1);
        assert_eq!(packed_end - amount_end, PACKED_HEIGHT_JUST_ABOVE_U32.len());
        let start = payload + amount_end;
        let end = start + PACKED_HEIGHT_JUST_ABOVE_U32.len();
        let slot = bytes.get_mut(start..end).ok_or(UtxoError::CorruptRecord)?;
        slot.copy_from_slice(&PACKED_HEIGHT_JUST_ABOVE_U32);
        assert!(matches!(
            UtxoRecord::validate_encoded(&bytes),
            Err(UtxoError::CorruptRecord)
        ));
        let decoded = UtxoRecord::from_encoded(&ZERO_KEY, bytes.into_boxed_slice());
        assert!(matches!(decoded, Err(UtxoError::CorruptRecord)));
        Ok(())
    }

    #[test]
    fn lazy_script_cache_skips_decompression_until_a_compressed_output_is_borrowed()
    -> Result<(), UtxoError> {
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend_from_slice(&[0x11; 20]);
        p2pkh.extend_from_slice(&[0x88, 0xac]);
        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend_from_slice(&[0x22; 32]);

        let outputs = vec![
            OwnedUtxoOut::new(0, 20_000, p2tr.clone(), false, 100),
            OwnedUtxoOut::new(1, 10_000, p2pkh.clone(), false, 100),
        ];
        let built = UtxoRecord::from_validated_owned_outputs(Hash256::default(), &outputs)?;
        let decoded = UtxoRecord::from_encoded(&ZERO_KEY, built.bytes().into())?;

        for record in [&built, &decoded] {
            match &record.scripts {
                ScriptCache::Compressed {
                    decompressed_bytes,
                    cache,
                } => {
                    assert_eq!(*decompressed_bytes, 25);
                    assert!(cache.get().is_none());
                }
                ScriptCache::Plain => panic!("expected compressed script cache"),
            }
            assert_eq!(record.output_count(), 2);
            let taproot = record.find_output(0).ok_or(UtxoError::CorruptRecord)?;
            assert_eq!(taproot.script_pubkey, p2tr.as_slice());
            if let ScriptCache::Compressed { cache, .. } = &record.scripts {
                assert!(cache.get().is_none());
            }

            let mut iter = record.outputs();
            if let ScriptCache::Compressed { cache, .. } = &record.scripts {
                assert!(cache.get().is_none());
            }
            let first = iter.next().ok_or(UtxoError::CorruptRecord)?;
            assert_eq!(first.script_pubkey, p2tr.as_slice());
            if let ScriptCache::Compressed { cache, .. } = &record.scripts {
                assert!(cache.get().is_none());
            }
            let second = iter.next().ok_or(UtxoError::CorruptRecord)?;
            assert_eq!(second.script_pubkey, p2pkh.as_slice());
            if let ScriptCache::Compressed { cache, .. } = &record.scripts {
                assert!(cache.get().is_some());
            }
            assert!(iter.next().is_none());
        }
        Ok(())
    }

    fn oracle_record_delta(
        txid: Hash256,
        before: Option<&UtxoRecord>,
        after: Option<&UtxoRecord>,
    ) -> crate::utxo::stats::StatsDelta {
        use crate::utxo::snapshot::SnapshotCoin;
        let mut before_outs: Vec<OneUtxoOut<'_>> =
            before.into_iter().flat_map(UtxoRecord::outputs).collect();
        let mut after_outs: Vec<OneUtxoOut<'_>> =
            after.into_iter().flat_map(UtxoRecord::outputs).collect();
        before_outs.sort_unstable_by_key(|out| out.vout);
        after_outs.sort_unstable_by_key(|out| out.vout);
        let kept = |outputs: &[OneUtxoOut<'_>], out: &OneUtxoOut<'_>| {
            outputs
                .binary_search_by_key(&out.vout, |other| other.vout)
                .is_ok_and(|index| outputs[index] == *out)
        };
        let mut delta = crate::utxo::stats::StatsDelta::default();
        for out in &before_outs {
            if !kept(&after_outs, out) {
                delta.remove(SnapshotCoin {
                    txid,
                    vout: out.vout,
                    value: out.value,
                    script_pubkey: out.script_pubkey,
                    height: out.height,
                    coinbase: out.coinbase,
                });
            }
        }
        for out in &after_outs {
            if !kept(&before_outs, out) {
                delta.insert(SnapshotCoin {
                    txid,
                    vout: out.vout,
                    value: out.value,
                    script_pubkey: out.script_pubkey,
                    height: out.height,
                    coinbase: out.coinbase,
                });
            }
        }
        delta
    }

    #[test]
    fn encoded_stats_scratch_matches_decoded_outputs_and_rejects_corrupt_rows()
    -> Result<(), UtxoError> {
        use crate::utxo::stats::{CoinStats, StatsDelta};

        let sk_even = secp256k1::SecretKey::from_secret_bytes([0x11; 32])
            .map_err(|_| UtxoError::CorruptRecord)?;
        let pk = secp256k1::PublicKey::from_secret_key(&sk_even);
        let pk33 = pk.serialize();
        let pk65 = pk.serialize_uncompressed();

        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend_from_slice(&[0x21; 20]);
        p2pkh.extend_from_slice(&[0x88, 0xac]);

        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend_from_slice(&[0x32; 20]);
        p2sh.push(0x87);

        let mut p2pk_comp = vec![0x21];
        p2pk_comp.extend_from_slice(&pk33);
        p2pk_comp.push(0xac);

        let mut p2pk_uncomp = vec![0x41];
        p2pk_uncomp.extend_from_slice(&pk65);
        p2pk_uncomp.push(0xac);

        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x43; 20]);

        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend_from_slice(&[0x54; 32]);

        let long_raw = vec![0x6a; 200];
        let scripts = [p2pkh, p2sh, p2pk_comp, p2pk_uncomp, p2wpkh, p2tr, long_raw];

        let txid = Hash256::from_le_bytes(&[0x9c; 32]);
        let key = CoinKey(txid.to_le_bytes());
        let before_outs: Vec<OwnedUtxoOut> = (0..24_u32)
            .map(|idx| {
                OwnedUtxoOut::new(
                    idx * 2,
                    10_000 + u64::from(idx) * 777,
                    scripts[usize::try_from(idx).unwrap_or(0) % scripts.len()].clone(),
                    idx % 5 == 0,
                    840_000 + idx,
                )
            })
            .collect();
        let mut after_outs = Vec::new();
        for (pos, out) in before_outs.iter().enumerate() {
            if pos % 4 == 0 {
                continue;
            }
            let mut next = out.clone();
            if pos % 6 == 1 {
                next.value += 500;
            } else if pos % 6 == 3 {
                next.script_pubkey = scripts[(pos + 3) % scripts.len()].clone();
            }
            after_outs.push(next);
        }
        after_outs.push(OwnedUtxoOut::new(
            99,
            42_000,
            scripts[0].clone(),
            false,
            840_100,
        ));

        let before_rec = UtxoRecord::from_validated_owned_outputs(txid, &before_outs)?;
        let after_rec = UtxoRecord::from_validated_owned_outputs(txid, &after_outs)?;
        let before_plain = UtxoRecord::from_owned_outputs_with_framing(
            txid,
            &before_outs,
            RecordFraming::V5Plain,
        )?;

        let mut scratch = EncodedStatsScratch::default();
        for (b_opt, a_opt) in [
            (None, Some(&before_rec)),
            (Some(&before_rec), Some(&after_rec)),
            (Some(&after_rec), None),
            (Some(&before_rec), Some(&before_plain)),
            (Some(&before_plain), Some(&before_rec)),
            (Some(&before_rec), Some(&before_rec)),
        ] {
            let mut got = StatsDelta::default();
            scratch.diff_records(
                txid,
                b_opt.map(UtxoRecord::bytes),
                a_opt.map(UtxoRecord::bytes),
                &mut got,
            )?;
            let expected = oracle_record_delta(txid, b_opt, a_opt);
            assert_eq!(got, expected);
            assert_eq!(
                CoinStats::new().with_delta(&got).to_bytes(),
                CoinStats::new().with_delta(&expected).to_bytes()
            );
        }

        let mut corrupt = before_rec.bytes().to_vec();
        corrupt.push(0x00);
        let mut delta = StatsDelta::default();
        assert!(matches!(
            scratch.diff_records(txid, Some(&corrupt), Some(&corrupt), &mut delta),
            Err(UtxoError::CorruptRecord)
        ));
        assert!(matches!(
            UtxoRecord::from_encoded(&key, corrupt.into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
        Ok(())
    }

    #[test]
    fn visit_encoded_accepts_out_of_order_and_rejects_duplicate_vouts_above_inline_cap()
    -> Result<(), UtxoError> {
        use crate::utxo::stats::StatsDelta;

        let txid = Hash256::from_le_bytes(&[0x4b; 32]);
        let key = CoinKey(txid.to_le_bytes());
        let equal_outs: Vec<OwnedUtxoOut> = (0..20_u32)
            .map(|vout| OwnedUtxoOut::new(vout, 1_000, vec![0x51], false, 50))
            .collect();
        let equal_canonical = UtxoRecord::from_validated_owned_outputs(txid, &equal_outs)?;
        let equal_layout = V5Layout::read(equal_canonical.bytes(), 20)?;
        assert_eq!(equal_layout.vout_width, 1);

        let mut equal_swapped = equal_canonical.bytes().to_vec();
        equal_swapped.swap(equal_layout.vout_dir + 2, equal_layout.vout_dir + 18);
        let decoded_equal_swapped =
            UtxoRecord::from_encoded(&key, equal_swapped.clone().into_boxed_slice())?;
        let mut scratch = EncodedStatsScratch::default();
        let mut zero_delta = StatsDelta::default();
        scratch.diff_records(
            txid,
            Some(&equal_swapped),
            Some(equal_canonical.bytes()),
            &mut zero_delta,
        )?;
        assert_eq!(
            zero_delta,
            oracle_record_delta(txid, Some(&decoded_equal_swapped), Some(&equal_canonical))
        );
        assert_eq!(zero_delta, StatsDelta::default());

        let varied_outs: Vec<OwnedUtxoOut> = (0..20_u32)
            .map(|vout| OwnedUtxoOut::new(vout, 1_000 + u64::from(vout), vec![0x51], false, 50))
            .collect();
        let canonical = UtxoRecord::from_validated_owned_outputs(txid, &varied_outs)?;
        let layout = V5Layout::read(canonical.bytes(), 20)?;
        let mut swapped = canonical.bytes().to_vec();
        swapped.swap(layout.vout_dir + 2, layout.vout_dir + 18);
        let decoded_swapped = UtxoRecord::from_encoded(&key, swapped.clone().into_boxed_slice())?;
        let mut delta = StatsDelta::default();
        scratch.diff_records(txid, Some(&swapped), Some(canonical.bytes()), &mut delta)?;
        assert_ne!(delta, StatsDelta::default());
        assert_eq!(
            delta,
            oracle_record_delta(txid, Some(&decoded_swapped), Some(&canonical))
        );

        let mut dup_large = swapped;
        dup_large[layout.vout_dir + 19] = dup_large[layout.vout_dir + 2];
        assert!(matches!(
            UtxoRecord::from_encoded(&key, dup_large.clone().into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
        assert!(matches!(
            scratch.diff_records(txid, Some(&dup_large), None, &mut delta),
            Err(UtxoError::CorruptRecord)
        ));

        let small_outs: Vec<OwnedUtxoOut> = (0..6_u32)
            .map(|vout| OwnedUtxoOut::new(vout, 500, vec![0x51], false, 10))
            .collect();
        let small = UtxoRecord::from_validated_owned_outputs(txid, &small_outs)?;
        let small_layout = V5Layout::read(small.bytes(), 6)?;
        let mut dup_small = small.bytes().to_vec();
        dup_small.swap(small_layout.vout_dir + 1, small_layout.vout_dir + 4);
        dup_small[small_layout.vout_dir + 5] = dup_small[small_layout.vout_dir + 1];
        assert!(matches!(
            UtxoRecord::from_encoded(&key, dup_small.clone().into_boxed_slice()),
            Err(UtxoError::CorruptRecord)
        ));
        assert!(matches!(
            scratch.diff_records(txid, None, Some(&dup_small), &mut delta),
            Err(UtxoError::CorruptRecord)
        ));
        Ok(())
    }
}
