use alloc::vec::Vec;

use bitcoin_rs_consensus::primitives::Txid;
use hashbrown::HashMap;

const BUCKET_GROWTH_NUM: u64 = 105;
const BUCKET_GROWTH_DEN: u64 = 100;
const MIN_FEE_RATE_SAT_PER_KVB: u64 = 100;
const V1_MIN_FEE_RATE: u64 = 1_000;
const MAX_FEE_RATE_SAT_PER_KVB: u64 = 1_000_000;
const ECONOMICAL_SUCCESS: f64 = 0.85;
const CONSERVATIVE_SUCCESS: f64 = 0.95;
const MIN_OBSERVATIONS: f64 = 1.0;
const MAX_PENDING_ENTRIES: usize = 10_000;
const MAX_CONFIRMED_RECORDS: usize = 1_000_000;
const RECONNECT_WINDOW: u32 = 25;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FeeRate(u64);

impl FeeRate {
    #[must_use]
    pub const fn as_sat_per_kvb(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoryReject {
    BadMagic,
    UnknownVersion(u32),
    Corrupt,
}

#[derive(Clone, Copy, Debug, Default)]
struct Sample {
    confirmed: f64,
    resolved: f64,
}

#[derive(Debug)]
struct Bucket {
    fee_rate_sat_per_kvb: u64,
    windows: [Vec<Sample>; 3],
}

fn decay_weight(decay: f64, blocks: u32) -> f64 {
    decay.powi(i32::try_from(blocks).unwrap_or(i32::MAX))
}

impl Bucket {
    fn window_mut(&mut self, index: usize) -> &mut [Sample] {
        let window = &mut self.windows[index];
        if window.is_empty() {
            let blocks = FeeEstimator::HORIZONS[index].1;
            window.resize(usize::try_from(blocks).unwrap_or(0), Sample::default());
        }
        window
    }

    fn record_misses(&mut self, resolved: u32, missed: u32, waited: u32) {
        for (index, (_, limit, decay, _)) in FeeEstimator::HORIZONS.into_iter().enumerate() {
            let last = missed.min(limit);
            if last <= resolved {
                continue;
            }
            let mut weight = decay_weight(decay, waited - last + 1);
            if weight <= 0.0 {
                continue;
            }
            let start = usize::try_from(resolved).unwrap_or(0);
            let end = usize::try_from(last).unwrap_or(0);
            for sample in self.window_mut(index)[start..end].iter_mut().rev() {
                sample.resolved += weight;
                weight *= decay;
            }
        }
    }

    fn record_confirmation(&mut self, resolved: u32, waited: u32) {
        self.record_misses(resolved, waited - 1, waited);
        for (index, (_, limit, decay, _)) in FeeEstimator::HORIZONS.into_iter().enumerate() {
            if waited > limit {
                continue;
            }
            let first = usize::try_from(waited - 1).unwrap_or(0);
            let through = usize::try_from(resolved.min(limit)).unwrap_or(0);
            let samples = self.window_mut(index);
            if first < through {
                let mut weight = decay_weight(decay, resolved.saturating_sub(limit) + 1);
                for sample in samples[first..through].iter_mut().rev() {
                    sample.confirmed += weight;
                    weight *= decay;
                }
            }
            for sample in &mut samples[first.max(through)..] {
                sample.confirmed += decay;
                sample.resolved += decay;
            }
        }
    }
}

#[derive(Debug)]
struct PendingEntry {
    bucket_index: usize,
    entry_height: u32,
    resolved_through: u32,
}

#[derive(Debug)]
pub struct FeeEstimator {
    buckets: Vec<Bucket>,
    last_decayed_height: Option<u32>,
    pending: HashMap<Txid, PendingEntry>,
    confirmed_at: HashMap<Txid, u32>,
}

impl FeeEstimator {
    /// Each row gives the horizon name, maximum block target, per-block decay
    /// and period in blocks for raw fee estimates.
    pub const HORIZONS: [(&str, u32, f64, u32); 3] = [
        ("short", 12, 0.962, 1),
        ("medium", 48, 0.9952, 2),
        ("long", 1008, 0.99931, 24),
    ];
    pub const MAX_TARGET: u32 = Self::HORIZONS[2].1;

    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: build_buckets(),
            pending: HashMap::new(),
            last_decayed_height: None,
            confirmed_at: HashMap::new(),
        }
    }

    pub fn tx_entered(&mut self, txid: Txid, fee_rate_sat_per_kvb: u64, height: u32) {
        if self.pending.contains_key(&txid) {
            return;
        }
        if self.pending.len() >= MAX_PENDING_ENTRIES {
            return;
        }
        if self.confirmed_at.len() + self.pending.len() >= MAX_CONFIRMED_RECORDS
            && !self.confirmed_at.contains_key(&txid)
        {
            return;
        }
        let bucket_index = self.bucket_index_for_rate(fee_rate_sat_per_kvb);
        self.pending.insert(
            txid,
            PendingEntry {
                bucket_index,
                entry_height: height,
                resolved_through: 0,
            },
        );
    }

    pub fn tx_left(&mut self, txid: &Txid) {
        self.pending.remove(txid);
    }

    pub fn block_connected(&mut self, confirmed_txids: &[Txid], block_height: u32) {
        let elapsed = self
            .last_decayed_height
            .map_or(1, |last| block_height.saturating_sub(last));
        if elapsed != 0 {
            self.apply_decay(elapsed);
            self.confirmed_at
                .retain(|_, height| block_height.saturating_sub(*height) <= RECONNECT_WINDOW);
            self.last_decayed_height = Some(block_height);
        }

        self.record_confirmations(confirmed_txids, block_height, MAX_CONFIRMED_RECORDS);

        if elapsed != 0 {
            self.expire_targets(block_height);
        }
    }

    fn record_confirmations(
        &mut self,
        confirmed_txids: &[Txid],
        block_height: u32,
        record_limit: usize,
    ) {
        for txid in confirmed_txids {
            let Some(entry) = self.pending.remove(txid) else {
                continue;
            };
            let previous = self.confirmed_at.get(txid);
            if previous == Some(&block_height) {
                continue;
            }
            let waited = block_height.saturating_sub(entry.entry_height).max(1);
            if waited <= Self::MAX_TARGET {
                if previous.is_none() && self.confirmed_at.len() >= record_limit {
                    continue;
                }
                self.confirmed_at.insert(*txid, block_height);
            }
            self.buckets[entry.bucket_index].record_confirmation(entry.resolved_through, waited);
        }
    }

    fn expire_targets(&mut self, block_height: u32) {
        self.pending.retain(|_, entry| {
            let waited = block_height.saturating_sub(entry.entry_height);
            if waited > entry.resolved_through {
                self.buckets[entry.bucket_index].record_misses(
                    entry.resolved_through,
                    waited,
                    waited,
                );
                entry.resolved_through = waited;
            }
            waited < Self::MAX_TARGET
        });
    }

    #[must_use]
    pub fn estimate(&self, conf_target_blocks: u32) -> Option<FeeRate> {
        self.estimate_smart_fee(conf_target_blocks, false)
    }

    #[must_use]
    pub fn estimate_smart_fee(&self, blocks: u32, conservative: bool) -> Option<FeeRate> {
        let horizon = Self::HORIZONS
            .iter()
            .position(|&(_, limit, _, _)| blocks <= limit)?;
        let threshold = if conservative {
            CONSERVATIVE_SUCCESS
        } else {
            ECONOMICAL_SUCCESS
        };
        self.estimate_window(horizon, blocks, threshold)
    }

    #[must_use]
    pub fn estimate_raw_fee(&self, blocks: u32, threshold: f64) -> [Option<FeeRate>; 3] {
        if !(0.0..=1.0).contains(&threshold) {
            return [None; 3];
        }
        core::array::from_fn(|index| {
            let (_, limit, _, scale) = Self::HORIZONS[index];
            if blocks > limit {
                return None;
            }
            self.estimate_window(index, blocks.div_ceil(scale) * scale, threshold)
        })
    }

    fn estimate_window(&self, index: usize, blocks: u32, threshold: f64) -> Option<FeeRate> {
        let target = usize::try_from(blocks.checked_sub(1)?).ok()?;
        let mut cumulative = Sample::default();
        let mut result = None;
        for bucket in self.buckets.iter().rev() {
            let Some(sample) = bucket.windows[index].get(target) else {
                continue;
            };
            cumulative.confirmed += sample.confirmed;
            cumulative.resolved += sample.resolved;
            if sample.resolved > 0.0
                && cumulative.resolved >= MIN_OBSERVATIONS
                && cumulative.confirmed >= threshold * cumulative.resolved
            {
                result = Some(FeeRate(bucket.fee_rate_sat_per_kvb));
            }
        }
        result
    }

    #[must_use]
    #[cfg(any(test, feature = "test-seam"))]
    pub(crate) fn last_decayed_height(&self) -> Option<u32> {
        self.last_decayed_height
    }

    fn bucket_index_for_rate(&self, fee_rate_sat_per_kvb: u64) -> usize {
        let idx = self
            .buckets
            .partition_point(|b| b.fee_rate_sat_per_kvb <= fee_rate_sat_per_kvb);
        idx.saturating_sub(1)
    }

    fn apply_decay(&mut self, elapsed: u32) {
        let weights = Self::HORIZONS.map(|(_, _, decay, _)| decay_weight(decay, elapsed));
        for bucket in &mut self.buckets {
            for (window, weight) in bucket.windows.iter_mut().zip(weights) {
                for sample in window {
                    sample.confirmed *= weight;
                    sample.resolved *= weight;
                }
            }
        }
    }

    #[must_use]
    pub fn to_history_bytes(&self) -> Vec<u8> {
        history_codec::encode(self)
    }

    pub(crate) fn from_history_bytes(bytes: &[u8]) -> Result<Self, HistoryReject> {
        history_codec::decode(bytes)
    }
}
impl Default for FeeEstimator {
    fn default() -> Self {
        Self::new()
    }
}

mod history_codec {
    use super::{
        Bucket, FeeEstimator, HistoryReject, MAX_CONFIRMED_RECORDS, MAX_PENDING_ENTRIES,
        PendingEntry, V1_MIN_FEE_RATE, build_buckets,
    };
    use alloc::vec::Vec;
    use bitcoin_rs_consensus::primitives::Txid;
    use hashbrown::HashMap;

    pub(super) const HISTORY_MAGIC: [u8; 8] = *b"BRSEFEES";
    const HISTORY_VERSION: u32 = 2;
    const V1_TARGETS: usize = 25;

    struct Reader<'a> {
        bytes: &'a [u8],
    }

    impl<'a> Reader<'a> {
        fn take(&mut self, len: usize) -> Result<&'a [u8], HistoryReject> {
            if self.bytes.len() < len {
                return Err(HistoryReject::Corrupt);
            }
            let (head, tail) = self.bytes.split_at(len);
            self.bytes = tail;
            Ok(head)
        }

        fn u8(&mut self) -> Result<u8, HistoryReject> {
            Ok(self.take(1)?[0])
        }

        fn u32_le(&mut self) -> Result<u32, HistoryReject> {
            let raw: [u8; 4] = self
                .take(4)?
                .try_into()
                .map_err(|_| HistoryReject::Corrupt)?;
            Ok(u32::from_le_bytes(raw))
        }

        fn u64_le(&mut self) -> Result<u64, HistoryReject> {
            let raw: [u8; 8] = self
                .take(8)?
                .try_into()
                .map_err(|_| HistoryReject::Corrupt)?;
            Ok(u64::from_le_bytes(raw))
        }

        fn count(&mut self) -> Result<f64, HistoryReject> {
            let value = f64::from_bits(self.u64_le()?);
            if !value.is_finite() || value < 0.0 {
                return Err(HistoryReject::Corrupt);
            }
            Ok(value)
        }

        fn read_v1_bucket(&mut self, bucket: &mut Bucket) -> Result<(), HistoryReject> {
            let mut confirmed = [0.0; V1_TARGETS];
            for count in &mut confirmed {
                *count = self.count()?;
            }
            let mut resolved = [0.0; V1_TARGETS];
            for count in &mut resolved {
                *count = self.count()?;
            }
            if !confirmed.iter().chain(&resolved).any(|value| *value > 0.0) {
                return Ok(());
            }
            for index in 0..FeeEstimator::HORIZONS.len() {
                for (sample, (confirmed, resolved)) in bucket
                    .window_mut(index)
                    .iter_mut()
                    .zip(confirmed.iter().zip(&resolved))
                {
                    sample.confirmed = *confirmed;
                    sample.resolved = *resolved;
                }
            }
            Ok(())
        }

        fn read_bucket(&mut self, bucket: &mut Bucket) -> Result<(), HistoryReject> {
            for index in 0..FeeEstimator::HORIZONS.len() {
                match self.u8()? {
                    0 => continue,
                    1 => {}
                    _ => return Err(HistoryReject::Corrupt),
                }
                for sample in bucket.window_mut(index) {
                    sample.confirmed = self.count()?;
                    sample.resolved = self.count()?;
                }
            }
            Ok(())
        }

        fn txid(&mut self) -> Result<Txid, HistoryReject> {
            let raw: [u8; 32] = self
                .take(32)?
                .try_into()
                .map_err(|_| HistoryReject::Corrupt)?;
            Ok(Txid(
                bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&raw),
            ))
        }
    }

    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    pub(super) fn encode(est: &FeeEstimator) -> Vec<u8> {
        let samples: usize = est
            .buckets
            .iter()
            .flat_map(|bucket| &bucket.windows)
            .map(Vec::len)
            .sum();
        let mut out = Vec::with_capacity(
            29 + est.buckets.len() * 11
                + samples * 16
                + est.pending.len() * 44
                + est.confirmed_at.len() * 36,
        );
        out.extend_from_slice(&HISTORY_MAGIC);
        push_u32(&mut out, HISTORY_VERSION);
        match est.last_decayed_height {
            Some(height) => {
                out.push(1);
                out.extend_from_slice(&height.to_le_bytes());
            }
            None => out.push(0),
        }
        push_u32(
            &mut out,
            u32::try_from(est.buckets.len()).unwrap_or(u32::MAX),
        );
        for bucket in &est.buckets {
            out.extend_from_slice(&bucket.fee_rate_sat_per_kvb.to_le_bytes());
            for window in &bucket.windows {
                out.push(u8::from(!window.is_empty()));
                for sample in window {
                    out.extend_from_slice(&sample.confirmed.to_le_bytes());
                    out.extend_from_slice(&sample.resolved.to_le_bytes());
                }
            }
        }
        let mut pending: Vec<_> = est.pending.iter().collect();
        pending.sort_unstable_by_key(|(txid, _)| **txid);
        push_u32(&mut out, u32::try_from(pending.len()).unwrap_or(u32::MAX));
        for (txid, entry) in pending {
            out.extend_from_slice(txid.as_bytes());
            push_u32(
                &mut out,
                u32::try_from(entry.bucket_index).unwrap_or(u32::MAX),
            );
            out.extend_from_slice(&entry.entry_height.to_le_bytes());
            push_u32(&mut out, entry.resolved_through);
        }
        let mut confirmed: Vec<_> = est.confirmed_at.iter().collect();
        confirmed.sort_unstable_by_key(|(txid, _)| **txid);
        push_u32(&mut out, u32::try_from(confirmed.len()).unwrap_or(u32::MAX));
        for (txid, height) in confirmed {
            out.extend_from_slice(txid.as_bytes());
            out.extend_from_slice(&height.to_le_bytes());
        }
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<FeeEstimator, HistoryReject> {
        let mut reader = Reader { bytes };
        if reader.take(HISTORY_MAGIC.len())? != HISTORY_MAGIC {
            return Err(HistoryReject::BadMagic);
        }
        let version = reader.u32_le()?;
        if !matches!(version, 1 | HISTORY_VERSION) {
            return Err(HistoryReject::UnknownVersion(version));
        }
        let last_decayed_height = match reader.u8()? {
            0 => None,
            1 => Some(reader.u32_le()?),
            _ => return Err(HistoryReject::Corrupt),
        };
        let mut buckets = build_buckets();
        let (offset, max_target) = if version == 1 {
            let offset =
                buckets.partition_point(|bucket| bucket.fee_rate_sat_per_kvb < V1_MIN_FEE_RATE);
            (offset, u32::try_from(V1_TARGETS).unwrap_or(0))
        } else {
            (0, FeeEstimator::MAX_TARGET)
        };
        let bucket_count = usize::try_from(reader.u32_le()?).map_err(|_| HistoryReject::Corrupt)?;
        if bucket_count != buckets.len() - offset {
            return Err(HistoryReject::Corrupt);
        }
        for bucket in &mut buckets[offset..] {
            if reader.u64_le()? != bucket.fee_rate_sat_per_kvb {
                return Err(HistoryReject::Corrupt);
            }
            if version == 1 {
                reader.read_v1_bucket(bucket)?;
            } else {
                reader.read_bucket(bucket)?;
            }
        }
        let pending_count =
            usize::try_from(reader.u32_le()?).map_err(|_| HistoryReject::Corrupt)?;
        if pending_count > MAX_PENDING_ENTRIES {
            return Err(HistoryReject::Corrupt);
        }
        let mut pending = HashMap::with_capacity(pending_count);
        for _ in 0..pending_count {
            let txid = reader.txid()?;
            let index = usize::try_from(reader.u32_le()?).map_err(|_| HistoryReject::Corrupt)?;
            let entry_height = reader.u32_le()?;
            let resolved_through = reader.u32_le()?;
            let elapsed = last_decayed_height
                .unwrap_or(0)
                .saturating_sub(entry_height);
            if index >= bucket_count || resolved_through > max_target.min(elapsed) {
                return Err(HistoryReject::Corrupt);
            }
            let entry = PendingEntry {
                bucket_index: offset + index,
                entry_height,
                resolved_through,
            };
            if pending.insert(txid, entry).is_some() {
                return Err(HistoryReject::Corrupt);
            }
        }
        let confirmed_count =
            usize::try_from(reader.u32_le()?).map_err(|_| HistoryReject::Corrupt)?;
        if confirmed_count > MAX_CONFIRMED_RECORDS || reader.bytes.len() != confirmed_count * 36 {
            return Err(HistoryReject::Corrupt);
        }
        let mut confirmed_at = HashMap::with_capacity(confirmed_count);
        for _ in 0..confirmed_count {
            let txid = reader.txid()?;
            let height = reader.u32_le()?;
            if last_decayed_height.is_none_or(|last| height > last)
                || confirmed_at.insert(txid, height).is_some()
            {
                return Err(HistoryReject::Corrupt);
            }
        }
        Ok(FeeEstimator {
            buckets,
            last_decayed_height,
            pending,
            confirmed_at,
        })
    }
}

fn build_buckets() -> Vec<Bucket> {
    let mut buckets = Vec::new();
    let mut lower = MIN_FEE_RATE_SAT_PER_KVB;
    while lower <= MAX_FEE_RATE_SAT_PER_KVB {
        buckets.push(Bucket {
            fee_rate_sat_per_kvb: lower,
            windows: Default::default(),
        });
        let next = lower * BUCKET_GROWTH_NUM / BUCKET_GROWTH_DEN;
        lower = if lower < V1_MIN_FEE_RATE {
            next.min(V1_MIN_FEE_RATE)
        } else {
            next
        };
    }
    buckets
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::{history_codec::HISTORY_MAGIC, *};
    use bitcoin_rs_consensus::primitives::Hash256;

    fn test_txid(n: u8) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        Txid(Hash256::from_le_bytes(&bytes))
    }

    fn wide_txid(n: u32) -> Txid {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&n.to_le_bytes());
        Txid(Hash256::from_le_bytes(&bytes))
    }

    fn assert_estimator_state_eq(left: &FeeEstimator, right: &FeeEstimator) {
        assert_eq!(left.last_decayed_height, right.last_decayed_height);
        assert_eq!(left.buckets.len(), right.buckets.len());
        for (left_bucket, right_bucket) in left.buckets.iter().zip(&right.buckets) {
            assert_eq!(
                left_bucket.fee_rate_sat_per_kvb,
                right_bucket.fee_rate_sat_per_kvb
            );
            for (actual, expected) in left_bucket.windows.iter().zip(&right_bucket.windows) {
                assert_eq!(actual.len(), expected.len());
                for (actual, expected) in actual.iter().zip(expected) {
                    assert!((actual.confirmed - expected.confirmed).abs() < 1e-9);
                    assert!((actual.resolved - expected.resolved).abs() < 1e-9);
                }
            }
        }

        assert_eq!(left.pending.len(), right.pending.len());
        for (txid, left_entry) in &left.pending {
            let Some(right_entry) = right.pending.get(txid) else {
                panic!("pending transaction {txid} is missing from the comparison state");
            };
            assert_eq!(left_entry.bucket_index, right_entry.bucket_index);
            assert_eq!(left_entry.entry_height, right_entry.entry_height);
            assert_eq!(left_entry.resolved_through, right_entry.resolved_through);
        }
    }

    fn estimator_at_height_105_with_pending(pending_txid: Txid) -> FeeEstimator {
        let mut estimator = FeeEstimator::new();
        for n in 0..10_u8 {
            estimator.tx_entered(test_txid(n), 2_000, 100);
        }
        let confirmed: Vec<Txid> = (0..10_u8).map(test_txid).collect();
        estimator.block_connected(&confirmed, 101);
        estimator.block_connected(&[], 102);
        estimator.block_connected(&[], 103);
        estimator.tx_entered(pending_txid, 500_000, 103);
        estimator.block_connected(&[], 104);
        estimator.block_connected(&[], 105);
        estimator
    }

    #[test]
    fn skipped_height_jump_matches_sequential_empty_notifications() {
        let mut sequential = FeeEstimator::new();
        let mut jumped = FeeEstimator::new();
        let final_txid = test_txid(200);
        let pending_txid = test_txid(201);

        for estimator in [&mut sequential, &mut jumped] {
            for n in 0..10_u8 {
                estimator.tx_entered(test_txid(n), 2_000, 100);
            }
            let confirmed: Vec<Txid> = (0..10_u8).map(test_txid).collect();
            estimator.block_connected(&confirmed, 101);
            estimator.tx_entered(final_txid, 500_000, 101);
            estimator.tx_entered(pending_txid, 100_000, 101);
        }

        sequential.block_connected(&[], 102);
        sequential.block_connected(&[], 103);
        sequential.block_connected(&[], 104);
        sequential.block_connected(&[final_txid], 105);
        jumped.block_connected(&[final_txid], 105);

        assert_estimator_state_eq(&jumped, &sequential);
        assert!(!jumped.pending.contains_key(&final_txid));
        let Some(pending) = jumped.pending.get(&pending_txid) else {
            panic!("the unconfirmed transaction must remain pending");
        };
        assert_eq!(pending.resolved_through, 4);

        let bucket_index = jumped.bucket_index_for_rate(500_000);
        assert_eq!(
            jumped.buckets[bucket_index].windows[0][3]
                .confirmed
                .to_bits(),
            0.962_f64.to_bits(),
            "the final-height sample must receive only the final block's decay"
        );
        assert_eq!(
            jumped.buckets[bucket_index].windows[0][3]
                .resolved
                .to_bits(),
            0.962_f64.to_bits(),
            "the final-height denominator must receive only the final block's decay"
        );
    }

    #[test]
    fn a_burst_of_fresh_arrivals_does_not_erase_a_good_estimate() {
        let mut est = FeeEstimator::new();
        for n in 0..10_u8 {
            est.tx_entered(test_txid(n), 10_000, 100);
        }
        let confirmed: Vec<Txid> = (0..10_u8).map(test_txid).collect();
        est.block_connected(&confirmed, 101);
        let before = est.estimate(1);
        assert!(
            before.is_some(),
            "ten one-block confirmations must estimate"
        );

        for n in 100..200_u32 {
            est.tx_entered(wide_txid(n), 10_000, 101);
        }
        assert_eq!(
            est.estimate(1),
            before,
            "transactions that have not yet had a block cannot be failures"
        );
    }

    #[test]
    fn a_repeated_admission_keeps_the_original_entry_height() {
        let mut est = FeeEstimator::new();
        let txid = test_txid(1);
        est.tx_entered(txid, 10_000, 100);
        est.tx_entered(txid, 10_000, 105);

        let Some(entry) = est.pending.get(&txid) else {
            panic!("the transaction must still be tracked");
        };
        assert_eq!(
            entry.entry_height, 100,
            "the second admission must not reset the clock"
        );
    }

    #[test]
    fn a_departure_frees_capacity_for_new_transactions() {
        let mut est = FeeEstimator::new();
        for n in 0..u32::try_from(MAX_PENDING_ENTRIES).unwrap_or(u32::MAX) {
            est.tx_entered(wide_txid(n), 10_000, 100);
        }
        assert_eq!(
            est.pending.len(),
            MAX_PENDING_ENTRIES,
            "the map must be full"
        );

        let fresh = wide_txid(999_999);
        est.tx_entered(fresh, 10_000, 100);
        assert!(
            !est.pending.contains_key(&fresh),
            "a full map must refuse, or this test proves nothing"
        );

        est.tx_left(&wide_txid(0));
        est.tx_entered(fresh, 10_000, 100);
        assert!(
            est.pending.contains_key(&fresh),
            "a departure must free the slot it occupied"
        );
    }

    #[test]
    fn a_confirmation_after_skipped_heights_records_the_targets_it_missed() {
        let mut est = FeeEstimator::new();
        let txid = test_txid(5);
        est.tx_entered(txid, 10_000, 100);
        est.block_connected(&[txid], 105);

        let bucket_index = est.bucket_index_for_rate(10_000);
        for (target_idx, sample) in est.buckets[bucket_index].windows[0][..4].iter().enumerate() {
            assert!(
                sample.resolved > 0.5,
                "target {} was missed and must be sampled as resolved",
                target_idx + 1
            );
            assert!(
                sample.confirmed < 1e-9,
                "target {} must not count as a success",
                target_idx + 1
            );
        }
        assert!(
            est.buckets[bucket_index].windows[0][4].confirmed > 0.5,
            "the five-block target is the first this confirmation satisfies"
        );
    }

    #[test]
    fn a_repeated_height_notification_decays_the_history_once() {
        let mut once = FeeEstimator::new();
        let mut twice = FeeEstimator::new();
        for est in [&mut once, &mut twice] {
            for n in 0..10_u8 {
                est.tx_entered(test_txid(n), 10_000, 100);
            }
            let confirmed: Vec<Txid> = (0..10_u8).map(test_txid).collect();
            est.block_connected(&confirmed, 101);
        }
        for _ in 0..4 {
            twice.block_connected(&[], 101);
        }

        let bucket_index = once.bucket_index_for_rate(10_000);
        assert!(
            (twice.buckets[bucket_index].windows[0][0].confirmed
                - once.buckets[bucket_index].windows[0][0].confirmed)
                .abs()
                < 1e-9,
            "repeating a height must not age the history: {} against {}",
            twice.buckets[bucket_index].windows[0][0].confirmed,
            once.buckets[bucket_index].windows[0][0].confirmed
        );
    }

    #[test]
    fn a_target_resolves_once_when_a_height_is_processed_twice() {
        let bucket_index = {
            let est = FeeEstimator::new();
            est.bucket_index_for_rate(10_000)
        };

        let mut once = FeeEstimator::new();
        let txid = test_txid(3);
        once.tx_entered(txid, 10_000, 100);
        once.block_connected(&[], 101);
        once.block_connected(&[txid], 102);

        let mut twice = FeeEstimator::new();
        twice.tx_entered(txid, 10_000, 100);
        twice.block_connected(&[], 101);
        twice.block_connected(&[], 102);
        twice.block_connected(&[txid], 102);

        let target_idx = 1;
        assert!(
            twice.buckets[bucket_index].windows[0][target_idx].resolved
                <= once.buckets[bucket_index].windows[0][target_idx].resolved + 1e-9,
            "one transaction must resolve the two-block target once, not twice: \
             {} against {}",
            twice.buckets[bucket_index].windows[0][target_idx].resolved,
            once.buckets[bucket_index].windows[0][target_idx].resolved
        );
    }

    #[test]
    fn smart_targets_distinguish_deadlines_until_the_last_block() {
        for delay in [12, 13, 25, 26, 48, 49, 144, 504, 1008] {
            let mut est = FeeEstimator::new();
            let mined = [test_txid(1), test_txid(2)];
            for txid in mined {
                est.tx_entered(txid, 500, 100);
            }
            est.block_connected(&mined, 100 + delay);
            assert_eq!(est.estimate(delay - 1), None, "early at {delay}");
            let rate = est.estimate(delay).expect("confirmed by the deadline");
            assert!((475..=500).contains(&rate.as_sat_per_kvb()));
            assert_eq!(est.estimate(0), None);
            assert_eq!(est.estimate(1009), None);
        }
    }

    #[test]
    fn mode_and_raw_threshold_select_only_observed_buckets() {
        let mut est = FeeEstimator::new();
        let txids: Vec<_> = (0..10).map(test_txid).collect();
        for txid in &txids {
            est.tx_entered(*txid, 100, 10);
        }
        est.block_connected(&txids[..9], 12);
        let rate = Some(FeeRate(100));
        assert_eq!(est.estimate_smart_fee(2, false), rate);
        assert_eq!(est.estimate_smart_fee(2, true), None);
        assert_eq!(est.estimate_raw_fee(2, 0.85), [rate; 3]);
        assert_eq!(est.estimate_raw_fee(2, 0.95), [None, None, rate]);
        assert_eq!(est.estimate_raw_fee(13, 0.95), [None, rate, rate]);
        assert_eq!(est.estimate_raw_fee(49, 0.95), [None, None, rate]);
        for threshold in [-1.0, 1.01, f64::NAN] {
            assert_eq!(est.estimate_raw_fee(2, threshold), [None; 3]);
        }
        assert_eq!(est.estimate_raw_fee(0, 0.85), [None; 3]);
        assert_eq!(est.estimate_raw_fee(1009, 0.85), [None; 3]);
    }

    #[test]
    fn raw_horizons_age_independently_without_extrapolating_to_empty_buckets() {
        let mut est = FeeEstimator::new();
        let txids = [test_txid(1), test_txid(2)];
        for txid in txids {
            est.tx_entered(txid, 1_000, 100);
        }
        est.block_connected(&txids, 101);
        let rate = Some(FeeRate(1_000));
        assert_eq!(est.estimate_raw_fee(2, 1.0), [rate; 3]);
        est.block_connected(&[], 121);
        assert_eq!(est.estimate_raw_fee(2, 1.0), [None, rate, rate]);
        est.block_connected(&[], 251);
        assert_eq!(est.estimate_raw_fee(2, 1.0), [None, None, rate]);
        est.block_connected(&[], 1110);
        assert_eq!(est.estimate_raw_fee(2, 1.0), [None; 3]);
    }

    #[test]
    fn higher_fees_supply_the_minimum_weight_only_for_still_observed_lower_rates() {
        let cheap = Some(FeeRate(100));
        let expensive = Some(FeeRate(1_000));
        for (gap, short) in [(20, cheap), (20_000, expensive)] {
            let mut est = FeeEstimator::new();
            let low = [test_txid(1), test_txid(2)];
            let high = [test_txid(3), test_txid(4)];
            for txid in low {
                est.tx_entered(txid, 100, 100);
            }
            est.block_connected(&low, 101);
            est.block_connected(&[], 100 + gap);
            assert_eq!(est.estimate(2), None);
            for txid in high {
                est.tx_entered(txid, 1_000, 100 + gap);
            }
            est.block_connected(&high, 101 + gap);
            assert_eq!(est.estimate_raw_fee(2, 0.95), [short, cheap, cheap]);
            assert_eq!(est.estimate(2), short);
            assert_eq!(est.estimate(20), cheap);
        }
    }

    #[test]
    fn a_lower_bucket_with_only_misses_qualifies_at_the_combined_success_rate() {
        let mut est = FeeEstimator::new();
        let high: Vec<_> = (1..=9).map(test_txid).collect();
        for txid in &high {
            est.tx_entered(*txid, 1_000, 100);
        }
        est.tx_entered(test_txid(10), 100, 100);
        est.block_connected(&high, 101);

        let cheap = Some(FeeRate(100));
        let expensive = Some(FeeRate(1_000));
        assert_eq!(est.estimate_smart_fee(1, false), cheap);
        assert_eq!(est.estimate_smart_fee(1, true), expensive);
        assert_eq!(est.estimate_raw_fee(1, 0.85), [cheap, expensive, expensive]);
    }

    #[test]
    fn a_zero_threshold_accepts_resolved_misses_but_not_unobserved_targets() {
        let mut est = FeeEstimator::new();
        for txid in [test_txid(1), test_txid(2)] {
            est.tx_entered(txid, 1_000, 100);
        }
        est.block_connected(&[], 101);
        let rate = Some(FeeRate(1_000));
        assert_eq!(est.estimate_raw_fee(1, 0.0), [rate, None, None]);
        assert_eq!(est.estimate_raw_fee(1, 0.01), [None; 3]);
    }

    #[test]
    fn expiry_frees_slots_at_the_long_deadline_even_across_an_extreme_gap() {
        let mut est = FeeEstimator::new();
        est.block_connected(&[], 100);
        est.tx_entered(test_txid(1), 1_000, 100);
        est.block_connected(&[], 1107);
        assert!(est.pending.contains_key(&test_txid(1)));
        est.block_connected(&[], 1108);
        assert!(est.pending.is_empty());
        est.tx_entered(test_txid(2), 1_000, 1108);
        est.block_connected(&[], u32::MAX);
        assert!(est.pending.is_empty());
        assert_eq!(est.estimate_raw_fee(1008, 0.0), [None; 3]);
    }

    #[test]
    fn no_data_yields_none() {
        let est = FeeEstimator::new();
        assert!(est.estimate(1).is_none());
        assert!(est.estimate(6).is_none());
        assert!(est.estimate(25).is_none());
    }

    #[test]
    fn low_fee_confirms_quickly_yields_low_estimate() {
        let mut est = FeeEstimator::new();
        for i in 0..10 {
            est.tx_entered(test_txid(i), 2_000, 100);
        }
        for i in 10..20 {
            est.tx_entered(test_txid(i), 100_000, 100);
        }
        let confirmed: Vec<Txid> = (0..20).map(test_txid).collect();
        est.block_connected(&confirmed, 101);
        let result = est.estimate(1).expect("should have an estimate");
        assert!(
            result.as_sat_per_kvb() <= 3_000,
            "estimate should be low, got {} sat/kvB",
            result.as_sat_per_kvb()
        );
    }

    #[test]
    fn never_confirms_yields_none() {
        let mut est = FeeEstimator::new();
        for i in 0..10 {
            est.tx_entered(test_txid(i), 5_000, 100);
        }
        assert!(est.estimate(1).is_none());
    }

    #[test]
    fn decay_reduces_influence_of_old_data() {
        let mut est = FeeEstimator::new();
        for i in 0..10 {
            est.tx_entered(test_txid(i), 5_000, 100);
        }
        let confirmed: Vec<Txid> = (0..10).map(test_txid).collect();
        est.block_connected(&confirmed, 101);
        assert!(
            est.estimate(1).is_some(),
            "should have estimate before decay"
        );
        for height in 102..6_102 {
            est.block_connected(&[], height);
        }
        assert!(
            est.estimate(1).is_none(),
            "estimate should be None after heavy decay"
        );
    }

    fn total_confirmations(est: &FeeEstimator) -> f64 {
        est.buckets
            .iter()
            .flat_map(|bucket| bucket.windows.iter().flatten())
            .map(|sample| sample.confirmed)
            .sum()
    }

    #[test]
    #[allow(
        clippy::float_cmp,
        reason = "confirmation counts are small integers, exact in f64; exact accounting is the assertion"
    )]
    fn reconnect_of_the_same_block_does_not_double_count_a_confirmation() {
        let mut est = FeeEstimator::new();
        est.tx_entered(test_txid(1), 2_000, 100);
        est.block_connected(&[test_txid(1)], 105);
        let after_first_connect = total_confirmations(&est);
        assert!(after_first_connect > 0.0, "the confirmation must record");

        est.tx_entered(test_txid(1), 2_000, 104);
        est.block_connected(&[test_txid(1)], 105);

        assert_eq!(
            total_confirmations(&est),
            after_first_connect,
            "a re-connected block must untrack its txids without a second success"
        );
        assert!(
            !est.pending.contains_key(&test_txid(1)),
            "the re-confirmed transaction must still leave the pending set"
        );
    }

    #[test]
    #[allow(
        clippy::float_cmp,
        reason = "confirmation counts are small integers, exact in f64; exact accounting is the assertion"
    )]
    fn confirmation_at_a_new_height_after_a_disconnect_records_exactly_once() {
        let mut est = FeeEstimator::new();
        est.tx_entered(test_txid(1), 2_000, 100);
        est.block_connected(&[test_txid(1)], 101);

        est.tx_entered(test_txid(1), 2_000, 100);
        est.block_connected(&[test_txid(1)], 103);

        let mut twin = FeeEstimator::new();
        twin.tx_entered(test_txid(1), 2_000, 100);
        twin.block_connected(&[test_txid(1)], 101);
        twin.tx_entered(test_txid(2), 2_000, 100);
        twin.block_connected(&[test_txid(2)], 103);
        assert_eq!(
            total_confirmations(&est),
            total_confirmations(&twin),
            "the reorged re-confirmation must weigh exactly one fresh observation"
        );
    }

    #[test]
    fn non_advancing_height_confirmation_records_without_decay() {
        for (case, tag, height) in [
            ("duplicate height", 210, 105_u32),
            ("backward height", 211, 104),
        ] {
            let txid = test_txid(tag);
            let mut actual = estimator_at_height_105_with_pending(txid);
            let mut expected = estimator_at_height_105_with_pending(txid);

            let Some(entry) = expected.pending.remove(&txid) else {
                panic!("{case} confirmation must start pending");
            };
            expected.buckets[entry.bucket_index].record_confirmation(
                entry.resolved_through,
                height.saturating_sub(entry.entry_height).max(1),
            );
            actual.block_connected(&[txid], height);

            assert_estimator_state_eq(&actual, &expected);
            assert_eq!(actual.last_decayed_height, Some(105), "{case}");
        }
    }

    #[test]
    fn a_full_reconnect_window_never_counts_an_unmarked_confirmation() {
        let mut est = FeeEstimator::new();
        let first = test_txid(1);
        let overflow = test_txid(2);
        est.block_connected(&[], 101);
        for order in [[first, overflow], [overflow, first]] {
            for txid in order {
                est.tx_entered(txid, 1_000, 100);
            }
            est.record_confirmations(&order, 101, 1);
            assert_eq!(est.estimate(1), None);
            assert!(est.pending.is_empty());
        }

        est.block_connected(&[], 127);
        est.tx_entered(overflow, 1_000, 126);
        est.record_confirmations(&[overflow], 127, 1);
        assert_eq!(est.estimate(1), Some(FeeRate(1_000)));
    }

    #[test]
    fn confirmation_records_expire_with_the_reconnect_window() {
        let mut est = FeeEstimator::new();
        est.tx_entered(test_txid(1), 2_000, 100);
        est.block_connected(&[test_txid(1)], 105);
        assert!(!est.confirmed_at.is_empty());

        for height in 106..=105 + 26 {
            est.block_connected(&[], height);
        }
        assert!(
            est.confirmed_at.is_empty(),
            "stale confirmation records must prune as heights advance"
        );
    }

    #[test]
    fn history_round_trip_preserves_state_and_estimates() {
        let mut est = estimator_at_height_105_with_pending(test_txid(200));
        est.tx_entered(test_txid(201), 700_000, 105);
        let confirmed: Vec<Txid> = (0..3).map(wide_txid).collect();
        est.block_connected(&confirmed, 110);

        let bytes = est.to_history_bytes();
        let restored =
            FeeEstimator::from_history_bytes(&bytes).expect("the encoder's own bytes must decode");
        assert_estimator_state_eq(&est, &restored);
        assert_eq!(est.confirmed_at, restored.confirmed_at);
        assert_eq!(restored.to_history_bytes(), bytes);
        for target in 1..=FeeEstimator::MAX_TARGET {
            assert_eq!(est.estimate(target), restored.estimate(target));
            assert_eq!(
                est.estimate_raw_fee(target, 0.95),
                restored.estimate_raw_fee(target, 0.95)
            );
        }
    }

    #[test]
    fn reorg_confirmations_restore_only_the_decayed_miss_weight() {
        for (index, target) in [(0, 12), (1, 48)] {
            let mut est = FeeEstimator::new();
            let mined = test_txid(1);
            let pending = test_txid(2);
            for txid in [mined, pending] {
                est.tx_entered(txid, 100, 100);
            }
            est.block_connected(&[], 100 + target);
            est.block_connected(&[], 101 + target);
            est.block_connected(&[mined], 100 + target);

            let bytes = est.to_history_bytes();
            let mut restored = FeeEstimator::from_history_bytes(&bytes).expect("first correction");
            assert_eq!(restored.to_history_bytes(), bytes);
            assert_eq!(restored.estimate_raw_fee(target, 0.501)[index], None);
            assert_eq!(
                restored.estimate_raw_fee(target, 0.499)[index],
                Some(FeeRate(100))
            );
            restored.block_connected(&[pending], 100 + target);
            let bytes = restored.to_history_bytes();
            let restored = FeeEstimator::from_history_bytes(&bytes).expect("both corrections");
            assert_eq!(restored.to_history_bytes(), bytes);
            assert_eq!(
                restored.estimate_raw_fee(target, 1.0)[index],
                Some(FeeRate(100))
            );
        }
    }

    #[test]
    fn history_bounds_resolutions_and_confirmations_by_the_highest_connected_block() {
        let mut est = FeeEstimator::new();
        let txid = test_txid(1);
        est.tx_entered(txid, 100, 100);
        let mut bytes = est.to_history_bytes();
        let restored = FeeEstimator::from_history_bytes(&bytes).expect("before the first block");
        assert_eq!(restored.to_history_bytes(), bytes);
        let through = bytes.len() - 8;
        bytes[through..through + 4].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            FeeEstimator::from_history_bytes(&bytes).err(),
            Some(HistoryReject::Corrupt)
        );

        est.block_connected(&[], 101);
        let mut bytes = est.to_history_bytes();
        let through = bytes.len() - 8;
        bytes[through..through + 4].copy_from_slice(&2_u32.to_le_bytes());
        assert_eq!(
            FeeEstimator::from_history_bytes(&bytes).err(),
            Some(HistoryReject::Corrupt)
        );

        est.block_connected(&[txid], 70);
        est.tx_entered(txid, 100, 69);
        est.tx_entered(test_txid(2), 100, 102);
        let mut bytes = est.to_history_bytes();
        let restored = FeeEstimator::from_history_bytes(&bytes).expect("backward reconnect");
        assert_eq!(restored.to_history_bytes(), bytes);
        let height = bytes.len() - 4;
        bytes[height..].copy_from_slice(&102_u32.to_le_bytes());
        assert_eq!(
            FeeEstimator::from_history_bytes(&bytes).err(),
            Some(HistoryReject::Corrupt)
        );

        bytes[height..].fill(0);
        let marker = HISTORY_MAGIC.len() + 4;
        bytes[marker] = 0;
        bytes.drain(marker + 1..marker + 5);
        assert_eq!(
            FeeEstimator::from_history_bytes(&bytes).err(),
            Some(HistoryReject::Corrupt)
        );
    }

    #[test]
    fn history_rejects_every_corrupt_payload_shape() {
        let mut est = FeeEstimator::new();
        est.tx_entered(test_txid(1), 100, 0);
        est.block_connected(&[test_txid(1)], 1);
        let base = est.to_history_bytes();
        let patch = |offset: usize, bytes: &[u8]| {
            let mut out = base.clone();
            out[offset..offset + bytes.len()].copy_from_slice(bytes);
            out
        };
        let first_bound = HISTORY_MAGIC.len() + 4 + 1 + 4 + 4;
        let pending_offset = base.len() - 8 - 36;
        let mut truncated = base.clone();
        truncated.pop();
        let mut trailing = base.clone();
        trailing.push(0);

        for (case, bytes, expected) in [
            ("bad magic", patch(0, b"X"), HistoryReject::BadMagic),
            (
                "unknown version",
                patch(HISTORY_MAGIC.len(), &[99]),
                HistoryReject::UnknownVersion(99),
            ),
            ("truncated", truncated, HistoryReject::Corrupt),
            ("trailing byte", trailing, HistoryReject::Corrupt),
            (
                "non-finite confirmed count",
                patch(first_bound + 9, &f64::NAN.to_le_bytes()),
                HistoryReject::Corrupt,
            ),
            (
                "drifted bucket bound",
                patch(first_bound, &7_u64.to_le_bytes()),
                HistoryReject::Corrupt,
            ),
            (
                "impossible pending count",
                patch(pending_offset, &u32::MAX.to_le_bytes()),
                HistoryReject::Corrupt,
            ),
        ] {
            assert_eq!(
                FeeEstimator::from_history_bytes(&bytes).err(),
                Some(expected),
                "{case}"
            );
        }
    }
}
