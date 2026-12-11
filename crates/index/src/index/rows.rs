use super::error::IndexError;
use bitcoin_rs_storage::{BufferedWriteBatch, ColumnFamily};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum LiveOp {
    Insert {
        row: crate::types::ScriptLiveRow,
        coin: crate::types::ScriptLiveCoin,
    },
    /// Carries the stored pre-image so the inverse orientation can restore
    /// the full payload (PRJ-11 rows are self-contained).
    Delete {
        row: crate::types::ScriptLiveRow,
        coin: crate::types::ScriptLiveCoin,
    },
}

impl LiveOp {
    pub(super) const fn row(&self) -> &crate::types::ScriptLiveRow {
        match self {
            LiveOp::Insert { row, .. } | LiveOp::Delete { row, .. } => row,
        }
    }

    const fn coin(&self) -> crate::types::ScriptLiveCoin {
        match self {
            LiveOp::Insert { coin, .. } | LiveOp::Delete { coin, .. } => *coin,
        }
    }
}

/// Planned bytes per family. `tx_lookup`, `script_history`, `filters`, and
/// `tail_log` are the segment-tail bytes one block appends, the undo-log row
/// included; `script_live` and `headers` are the writer's own rows.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct IndexRowBytes {
    pub(crate) tx_lookup: usize,
    pub(crate) script_history: usize,
    pub(crate) script_live: usize,
    pub(crate) headers: usize,
    pub(crate) filters: usize,
    pub(crate) tail_log: usize,
}

impl IndexRowBytes {
    pub(crate) const ZERO: Self = Self {
        tx_lookup: 0,
        script_history: 0,
        script_live: 0,
        headers: 0,
        filters: 0,
        tail_log: 0,
    };

    pub(crate) fn total(&self) -> Result<usize, IndexError> {
        self.tx_lookup
            .checked_add(self.script_history)
            .and_then(|s| s.checked_add(self.script_live))
            .and_then(|s| s.checked_add(self.headers))
            .and_then(|s| s.checked_add(self.filters))
            .and_then(|s| s.checked_add(self.tail_log))
            .ok_or(IndexError::MutationSizeOverflow)
    }

    pub(crate) fn checked_add(&self, other: &Self) -> Result<Self, IndexError> {
        Ok(Self {
            tx_lookup: self
                .tx_lookup
                .checked_add(other.tx_lookup)
                .ok_or(IndexError::MutationSizeOverflow)?,
            script_history: self
                .script_history
                .checked_add(other.script_history)
                .ok_or(IndexError::MutationSizeOverflow)?,
            script_live: self
                .script_live
                .checked_add(other.script_live)
                .ok_or(IndexError::MutationSizeOverflow)?,
            headers: self
                .headers
                .checked_add(other.headers)
                .ok_or(IndexError::MutationSizeOverflow)?,
            filters: self
                .filters
                .checked_add(other.filters)
                .ok_or(IndexError::MutationSizeOverflow)?,
            tail_log: self
                .tail_log
                .checked_add(other.tail_log)
                .ok_or(IndexError::MutationSizeOverflow)?,
        })
    }
}

/// Rows one block contributes to the writer's own families: headers and
/// ScriptLive. Transaction, script-history, and compact-filter data go to the
/// segment tail and are counted in `IndexRowBytes` by `segment::tail`.
#[derive(Default)]
pub(super) struct PendingRows {
    pub(super) header_rows: Vec<[u8; crate::types::HEADER_ROW_SIZE]>,
    pub(super) live_ops: Vec<LiveOp>,
}

impl PendingRows {
    pub(super) fn sort(&mut self) {
        self.header_rows.sort_unstable();
    }

    pub(super) fn append(&mut self, other: Self) {
        self.header_rows.extend(other.header_rows);
        self.live_ops.extend(other.live_ops);
    }

    pub(super) fn total(&self) -> usize {
        self.header_rows.len() + self.live_ops.len()
    }

    pub(super) fn encoded_bytes_by_family(&self) -> Result<IndexRowBytes, IndexError> {
        let headers = self
            .header_rows
            .len()
            .checked_mul(crate::types::HEADER_ROW_SIZE)
            .ok_or(IndexError::MutationSizeOverflow)?;
        let script_live = self.live_ops.iter().try_fold(0_usize, |total, op| {
            let size = match op {
                LiveOp::Insert { coin, .. } => coin
                    .encoded_value_len()
                    .and_then(|len| crate::types::SCRIPT_LIVE_ROW_SIZE.checked_add(len))
                    .ok_or(IndexError::MutationSizeOverflow)?,
                LiveOp::Delete { .. } => crate::types::SCRIPT_LIVE_ROW_SIZE,
            };
            total
                .checked_add(size)
                .ok_or(IndexError::MutationSizeOverflow)
        })?;
        Ok(IndexRowBytes {
            headers,
            script_live,
            ..IndexRowBytes::ZERO
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveOpsOrientation {
    Forward,
    Inverse,
}

pub(super) fn apply_live_ops(
    batch: &mut BufferedWriteBatch,
    ops: &[LiveOp],
) -> Result<(), IndexError> {
    apply_live_ops_oriented(batch, ops, LiveOpsOrientation::Forward)
}

pub(super) fn invert_live_ops(
    batch: &mut BufferedWriteBatch,
    ops: &[LiveOp],
) -> Result<(), IndexError> {
    apply_live_ops_oriented(batch, ops, LiveOpsOrientation::Inverse)
}

fn apply_live_ops_oriented(
    batch: &mut BufferedWriteBatch,
    ops: &[LiveOp],
    orientation: LiveOpsOrientation,
) -> Result<(), IndexError> {
    enum PendingWrite {
        Put(crate::types::ScriptLiveCoin),
        Remove,
    }
    let mut last: hashbrown::HashMap<[u8; crate::types::SCRIPT_LIVE_ROW_SIZE], PendingWrite> =
        hashbrown::HashMap::new();
    let invert = matches!(orientation, LiveOpsOrientation::Inverse);
    let mut stage = |op: &LiveOp| {
        let put = matches!(op, LiveOp::Insert { .. }) != invert;
        let write = if put {
            PendingWrite::Put(op.coin())
        } else {
            PendingWrite::Remove
        };
        last.insert(*op.row().as_bytes(), write);
    };
    match orientation {
        LiveOpsOrientation::Forward => ops.iter().for_each(&mut stage),
        LiveOpsOrientation::Inverse => ops.iter().rev().for_each(&mut stage),
    }
    for (key, write) in last {
        match write {
            PendingWrite::Put(coin) => {
                let value = coin.encode_value()?;
                batch.put(ColumnFamily::ScriptLive, &key, &value);
            }
            PendingWrite::Remove => {
                batch.delete(ColumnFamily::ScriptLive, &key);
            }
        }
    }
    Ok(())
}

pub(super) fn put_rows(
    batch: &mut BufferedWriteBatch,
    rows: &PendingRows,
) -> Result<(), IndexError> {
    for row in &rows.header_rows {
        batch.put(ColumnFamily::BlockHeaders, row, &[]);
    }
    apply_live_ops(batch, &rows.live_ops)
}

pub(super) fn delete_rows(
    batch: &mut BufferedWriteBatch,
    rows: &PendingRows,
) -> Result<(), IndexError> {
    invert_live_ops(batch, &rows.live_ops)
}

pub(super) fn delete_rows_with_headers(
    batch: &mut BufferedWriteBatch,
    rows: &PendingRows,
) -> Result<(), IndexError> {
    delete_rows(batch, rows)?;
    for row in &rows.header_rows {
        batch.delete(ColumnFamily::BlockHeaders, row);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, Txid};
    use bitcoin_rs_storage::{BatchOp, BufferedWriteBatch, ColumnFamily};

    use super::super::block::pending_rows_for_facts;
    use super::*;
    use crate::MAX_LIVE_SCRIPT_SIZE;
    use crate::segment::tail::{PreparedTail, SCRIPT_HASH_BUILDS};
    use crate::types::SCRIPT_HASH_BUILDS as LIVE_SCRIPT_HASH_BUILDS;
    use crate::types::{ScriptHash, ScriptLiveRow};
    use bitcoin_rs_storage::FactsScript;
    use bitcoin_rs_storage::committed_facts::{
        CommittedBlock, CreatedOutput, SpentPrevout, TxFacts,
    };
    use sha2::{Digest as _, Sha256};

    #[test]
    fn header_and_live_bytes_are_counted_from_pending_rows() -> Result<(), IndexError> {
        let mut rows = PendingRows::default();
        rows.header_rows.push([7; crate::types::HEADER_ROW_SIZE]);
        let bytes = rows.encoded_bytes_by_family()?;
        assert_eq!(bytes.headers, crate::types::HEADER_ROW_SIZE);
        assert_eq!(bytes.script_live, 0);
        assert_eq!(rows.total(), 1);
        Ok(())
    }

    #[test]
    fn live_coalescing_matches_first_and_last_operations_for_all_small_sequences()
    -> Result<(), IndexError> {
        let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&[0; 32])), 0);
        let keys = [
            ScriptLiveRow::new(ScriptHash::from_byte_array([0; 32]), &outpoint),
            ScriptLiveRow::new(ScriptHash::from_byte_array([1; 32]), &outpoint),
        ];
        let coin = |hash: [u8; 32]| {
            crate::types::ScriptLiveCoin::new(ScriptHash::from_byte_array(hash), 1, 1, false)
        };
        let choices = [
            LiveOp::Insert {
                row: keys[0],
                coin: coin([0; 32]),
            },
            LiveOp::Delete {
                row: keys[0],
                coin: coin([0; 32]),
            },
            LiveOp::Insert {
                row: keys[1],
                coin: coin([1; 32]),
            },
            LiveOp::Delete {
                row: keys[1],
                coin: coin([1; 32]),
            },
        ];
        for len in 0..=5_u32 {
            for mut pattern in 0..4_usize.pow(len) {
                let mut ops = Vec::new();
                for _ in 0..len {
                    ops.push(choices[pattern % 4]);
                    pattern /= 4;
                }
                for invert in [false, true] {
                    let mut batch = BufferedWriteBatch::default();
                    if invert {
                        invert_live_ops(&mut batch, &ops)?;
                    } else {
                        apply_live_ops(&mut batch, &ops)?;
                    }
                    let mut expected = BTreeMap::new();
                    for (key_index, key) in keys.iter().enumerate() {
                        let matches_key = |op: &&LiveOp| *op.row() == *key;
                        let decisive = if invert {
                            ops.iter().find(matches_key)
                        } else {
                            ops.iter().rfind(matches_key)
                        };
                        if let Some(op) = decisive {
                            let insert = matches!(op, LiveOp::Insert { .. }) != invert;
                            let byte = u8::try_from(key_index).unwrap_or(0);
                            let coin = crate::types::ScriptLiveCoin::new(
                                ScriptHash::from_byte_array([byte; 32]),
                                1,
                                1,
                                false,
                            );
                            let value = coin.encode_value()?;
                            expected.insert(key.as_bytes().to_vec(), insert.then_some(value));
                        }
                    }
                    let mutations: Vec<(Vec<u8>, Option<Vec<u8>>)> = batch
                        .into_ops()
                        .into_iter()
                        .map(|op| match op {
                            BatchOp::Put { cf, key, value } => {
                                assert_eq!(cf, ColumnFamily::ScriptLive);
                                (key, Some(value.into()))
                            }
                            BatchOp::Delete { cf, key } => {
                                assert_eq!(cf, ColumnFamily::ScriptLive);
                                (key, None)
                            }
                            BatchOp::DeleteRange { .. } => {
                                panic!("live ops never emit range deletes")
                            }
                        })
                        .collect();
                    let actual: BTreeMap<_, _> = mutations
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect();
                    assert_eq!(
                        actual.len(),
                        mutations.len(),
                        "each live key is emitted once"
                    );
                    assert_eq!(actual, expected, "invert={invert}, ops={ops:?}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn family_byte_histograms_recording() {
        let family = IndexRowBytes {
            tx_lookup: 42,
            script_history: 84,
            script_live: 86,
            headers: 80,
            filters: 101,
            tail_log: 7,
        };
        let recorder = RecordedHistograms::default();
        metrics::with_local_recorder(&recorder, || {
            super::super::write::record_family_byte_histograms(&family);
        });
        let recorded = recorder.samples.lock().clone();
        let expected = [
            ("tx_lookup", 42.0),
            ("script_history", 84.0),
            ("script_live", 86.0),
            ("headers", 80.0),
            ("filters", 101.0),
            ("tail_log", 7.0),
        ];
        for (label, bytes) in expected {
            assert_eq!(
                recorded.get(&format!(
                    "index.family_planned_write_bytes{{family=\"{label}\"}}"
                )),
                Some(&vec![bytes]),
                "family {label} records its planned bytes once"
            );
        }
        assert_eq!(recorded.len(), expected.len());

        let partial_family = IndexRowBytes {
            tx_lookup: 100,
            ..IndexRowBytes::ZERO
        };
        let partial_recorder = RecordedHistograms::default();
        metrics::with_local_recorder(&partial_recorder, || {
            super::super::write::record_family_byte_histograms(&partial_family);
        });
        let partial_recorded = partial_recorder.samples.lock().clone();
        assert_eq!(
            partial_recorded.get("index.family_planned_write_bytes{family=\"tx_lookup\"}"),
            Some(&vec![100.0])
        );
        assert_eq!(partial_recorded.len(), 1, "a zero family records nothing");
    }

    #[derive(Clone, Debug, Default)]
    struct RecordedHistograms {
        samples: std::sync::Arc<parking_lot::Mutex<std::collections::HashMap<String, Vec<f64>>>>,
    }

    impl metrics::Recorder for RecordedHistograms {
        fn describe_counter(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }
        fn describe_gauge(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }
        fn describe_histogram(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }
        fn register_counter(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            metrics::Counter::noop()
        }
        fn register_gauge(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Gauge {
            metrics::Gauge::noop()
        }
        fn register_histogram(
            &self,
            key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            let labels = key
                .labels()
                .map(|l| format!("{}=\"{}\"", l.key(), l.value()))
                .collect::<Vec<_>>()
                .join(",");
            let metric_name = if labels.is_empty() {
                key.name().to_owned()
            } else {
                format!("{}{{{labels}}}", key.name())
            };
            metrics::Histogram::from_arc(std::sync::Arc::new(RecordedHistogramHandle {
                samples: std::sync::Arc::clone(&self.samples),
                name: metric_name,
            }))
        }
    }

    struct RecordedHistogramHandle {
        samples: std::sync::Arc<parking_lot::Mutex<std::collections::HashMap<String, Vec<f64>>>>,
        name: String,
    }

    impl metrics::HistogramFn for RecordedHistogramHandle {
        fn record(&self, value: f64) {
            self.samples
                .lock()
                .entry(self.name.clone())
                .or_default()
                .push(value);
        }
    }

    fn op_cf(op: &BatchOp) -> ColumnFamily {
        match op {
            BatchOp::Put { cf, .. }
            | BatchOp::Delete { cf, .. }
            | BatchOp::DeleteRange { cf, .. } => *cf,
        }
    }

    fn op_len(op: &BatchOp) -> usize {
        match op {
            BatchOp::Put { key, value, .. } => key.len() + value.len(),
            BatchOp::Delete { key, .. } => key.len(),
            BatchOp::DeleteRange { start, end, .. } => start.len() + end.len(),
        }
    }

    fn emitted_bytes(ops: &[BatchOp], cf: ColumnFamily) -> usize {
        ops.iter().filter(|op| op_cf(op) == cf).map(op_len).sum()
    }

    #[test]
    fn family_bytes_accounting() -> Result<(), IndexError> {
        let outpoint1 = OutPoint::new(Txid(Hash256::from_le_bytes(&[1; 32])), 0);
        let outpoint2 = OutPoint::new(Txid(Hash256::from_le_bytes(&[2; 32])), 1);
        let live_row1 = ScriptLiveRow::new(ScriptHash::from_byte_array([10; 32]), &outpoint1);
        let live_row2 = ScriptLiveRow::new(ScriptHash::from_byte_array([20; 32]), &outpoint2);
        let live_coin1 =
            crate::types::ScriptLiveCoin::new(ScriptHash::from_byte_array([10; 32]), 100, 7, false);
        let live_coin2 =
            crate::types::ScriptLiveCoin::new(ScriptHash::from_byte_array([20; 32]), 200, 8, false);
        let rows = PendingRows {
            header_rows: vec![
                [0x42; crate::types::HEADER_ROW_SIZE],
                [0x43; crate::types::HEADER_ROW_SIZE],
            ],
            live_ops: vec![
                LiveOp::Insert {
                    row: live_row1,
                    coin: live_coin1,
                },
                LiveOp::Delete {
                    row: live_row2,
                    coin: live_coin2,
                },
            ],
        };
        let family = rows.encoded_bytes_by_family()?;
        let mut batch = BufferedWriteBatch::default();
        put_rows(&mut batch, &rows)?;
        let emitted = batch.into_ops();

        assert_eq!(
            family.headers,
            2 * crate::types::HEADER_ROW_SIZE,
            "each header row is one fixed-width key"
        );
        assert_eq!(
            family.headers,
            emitted_bytes(&emitted, ColumnFamily::BlockHeaders)
        );
        assert_eq!(
            family.script_live,
            emitted_bytes(&emitted, ColumnFamily::ScriptLive),
            "a live insert plans its key and value, a live delete its key"
        );
        assert_eq!(
            family.tx_lookup + family.script_history + family.filters + family.tail_log,
            0,
            "block rows plan only the header and live families"
        );
        assert_eq!(
            family.total()?,
            emitted.iter().map(op_len).sum::<usize>(),
            "the planned total equals the emitted key and value bytes"
        );
        Ok(())
    }

    fn family_mut(bytes: &mut IndexRowBytes, index: usize) -> &mut usize {
        match index {
            0 => &mut bytes.tx_lookup,
            1 => &mut bytes.script_history,
            2 => &mut bytes.script_live,
            3 => &mut bytes.headers,
            4 => &mut bytes.filters,
            _ => &mut bytes.tail_log,
        }
    }

    #[test]
    fn family_bytes_overflow_detection() {
        let overflow_total = IndexRowBytes {
            tx_lookup: usize::MAX,
            script_history: 1,
            ..IndexRowBytes::ZERO
        };
        assert!(matches!(
            overflow_total.total(),
            Err(IndexError::MutationSizeOverflow)
        ));

        for index in 0..6 {
            let mut at_max = IndexRowBytes::ZERO;
            *family_mut(&mut at_max, index) = usize::MAX;
            let mut one = IndexRowBytes::ZERO;
            *family_mut(&mut one, index) = 1;
            assert!(
                matches!(
                    at_max.checked_add(&one),
                    Err(IndexError::MutationSizeOverflow)
                ),
                "family {index} overflows on checked add"
            );
        }
    }

    #[test]
    fn family_bytes_sum_matches_every_family() -> Result<(), IndexError> {
        let addend = IndexRowBytes {
            tx_lookup: 1,
            script_history: 2,
            script_live: 3,
            headers: 4,
            filters: 5,
            tail_log: 6,
        };
        let doubled = addend.checked_add(&addend)?;
        assert_eq!(
            doubled,
            IndexRowBytes {
                tx_lookup: 2,
                script_history: 4,
                script_live: 6,
                headers: 8,
                filters: 10,
                tail_log: 12,
            }
        );
        assert_eq!(addend.total()?, 21);
        Ok(())
    }

    fn assert_same_ops(actual: &[BatchOp], expected: &[BatchOp]) {
        assert_eq!(actual.len(), expected.len(), "operation count");
        for op in expected {
            assert!(actual.contains(op), "missing {op:?}");
        }
    }

    #[test]
    fn row_deletes_mirror_inserts_and_shared_headers_are_deleted_only_on_request()
    -> Result<(), IndexError> {
        let outpoint1 = OutPoint::new(Txid(Hash256::from_le_bytes(&[1; 32])), 0);
        let outpoint2 = OutPoint::new(Txid(Hash256::from_le_bytes(&[2; 32])), 1);
        let rows = PendingRows {
            header_rows: vec![
                [1; crate::types::HEADER_ROW_SIZE],
                [2; crate::types::HEADER_ROW_SIZE],
            ],
            live_ops: vec![
                LiveOp::Insert {
                    row: ScriptLiveRow::new(ScriptHash::from_byte_array([10; 32]), &outpoint1),
                    coin: crate::types::ScriptLiveCoin::new(
                        ScriptHash::from_byte_array([10; 32]),
                        100,
                        7,
                        false,
                    ),
                },
                LiveOp::Insert {
                    row: ScriptLiveRow::new(ScriptHash::from_byte_array([20; 32]), &outpoint2),
                    coin: crate::types::ScriptLiveCoin::new(
                        ScriptHash::from_byte_array([20; 32]),
                        200,
                        8,
                        false,
                    ),
                },
            ],
        };
        let mut puts = BufferedWriteBatch::default();
        put_rows(&mut puts, &rows)?;
        let puts = puts.into_ops();
        assert!(
            puts.iter().all(|op| matches!(op, BatchOp::Put { .. })),
            "put_rows emits only puts"
        );
        let mut live_key1 = [0u8; crate::types::SCRIPT_LIVE_ROW_SIZE];
        live_key1[0..8].copy_from_slice(&[10u8; 8]);
        live_key1[8..40].copy_from_slice(&[1u8; 32]);
        let mut live_key2 = [0u8; crate::types::SCRIPT_LIVE_ROW_SIZE];
        live_key2[0..8].copy_from_slice(&[20u8; 8]);
        live_key2[8..40].copy_from_slice(&[2u8; 32]);
        live_key2[40..43].copy_from_slice(&[1u8, 0u8, 0u8]);
        let live_deletes = vec![
            BatchOp::Delete {
                cf: ColumnFamily::ScriptLive,
                key: live_key1.to_vec(),
            },
            BatchOp::Delete {
                cf: ColumnFamily::ScriptLive,
                key: live_key2.to_vec(),
            },
        ];
        let all_deletes = vec![
            BatchOp::Delete {
                cf: ColumnFamily::BlockHeaders,
                key: vec![1u8; crate::types::HEADER_ROW_SIZE],
            },
            BatchOp::Delete {
                cf: ColumnFamily::BlockHeaders,
                key: vec![2u8; crate::types::HEADER_ROW_SIZE],
            },
            BatchOp::Delete {
                cf: ColumnFamily::ScriptLive,
                key: live_key1.to_vec(),
            },
            BatchOp::Delete {
                cf: ColumnFamily::ScriptLive,
                key: live_key2.to_vec(),
            },
        ];
        assert_eq!(live_deletes.len(), 2);
        assert_eq!(all_deletes.len(), 4);

        let mut plain = BufferedWriteBatch::default();
        delete_rows(&mut plain, &rows)?;
        let plain = plain.into_ops();
        assert_same_ops(&plain, &live_deletes);

        let mut with_headers = BufferedWriteBatch::default();
        delete_rows_with_headers(&mut with_headers, &rows)?;
        let with_headers = with_headers.into_ops();
        assert_same_ops(&with_headers, &all_deletes);
        assert!(
            plain
                .iter()
                .chain(with_headers.iter())
                .all(|op| !matches!(op, BatchOp::DeleteRange { .. })),
            "row deletes never emit range deletes"
        );
        Ok(())
    }

    fn opt2_marker(height: u32) -> SpentPrevout {
        SpentPrevout {
            txid: [0u8; 32],
            vout: u32::MAX,
            value: 0,
            script: FactsScript::copy_from_slice(&[]),
            height,
            coinbase: true,
        }
    }

    fn opt2_edge_blocks() -> Vec<CommittedBlock> {
        let script_a = [
            0x76, 0xa9, 0x14, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x88, 0xac,
        ];
        let script_b = [
            0x76, 0xa9, 0x14, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
            0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x88, 0xac,
        ];
        let script_c = [
            0x76, 0xa9, 0x14, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
            0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x88, 0xac,
        ];
        let script_d = [
            0x76, 0xa9, 0x14, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
            0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x88, 0xac,
        ];
        let op_return = [0x6au8, 0x01, 0x02];
        let oversize = vec![0x51u8; MAX_LIVE_SCRIPT_SIZE + 1];
        let coinbase_txid = [0xC0u8; 32];
        let first = CommittedBlock {
            height: 1,
            hash: [1u8; 32],
            parent_hash: [0u8; 32],
            header: [0u8; 80],
            txs: vec![
                TxFacts {
                    txid: coinbase_txid,
                    offset: 0,
                    len: 100,
                    inputs: vec![opt2_marker(1)],
                    outputs: vec![
                        CreatedOutput {
                            vout: 0,
                            value: 50,
                            script: FactsScript::copy_from_slice(&script_a),
                        },
                        CreatedOutput {
                            vout: 1,
                            value: 0,
                            script: FactsScript::copy_from_slice(&op_return),
                        },
                    ],
                },
                TxFacts {
                    txid: [0x11u8; 32],
                    offset: 100,
                    len: 100,
                    inputs: vec![SpentPrevout {
                        txid: coinbase_txid,
                        vout: 0,
                        value: 50,
                        script: FactsScript::copy_from_slice(&script_a),
                        height: 1,
                        coinbase: true,
                    }],
                    outputs: vec![
                        CreatedOutput {
                            vout: 0,
                            value: 40,
                            script: FactsScript::copy_from_slice(&script_b),
                        },
                        CreatedOutput {
                            vout: 1,
                            value: 5,
                            script: FactsScript::copy_from_slice(&oversize),
                        },
                        CreatedOutput {
                            vout: 2,
                            value: 1,
                            script: FactsScript::copy_from_slice(&[]),
                        },
                    ],
                },
                TxFacts {
                    txid: [0x22u8; 32],
                    offset: 200,
                    len: 100,
                    inputs: vec![
                        SpentPrevout {
                            txid: [0x11u8; 32],
                            vout: 0,
                            value: 40,
                            script: FactsScript::copy_from_slice(&script_b),
                            height: 1,
                            coinbase: false,
                        },
                        SpentPrevout {
                            txid: [0xEEu8; 32],
                            vout: 5,
                            value: 33,
                            script: FactsScript::copy_from_slice(&script_c),
                            height: 0,
                            coinbase: false,
                        },
                    ],
                    outputs: vec![CreatedOutput {
                        vout: 0,
                        value: 30,
                        script: FactsScript::copy_from_slice(&script_d),
                    }],
                },
                TxFacts {
                    txid: [0x22u8; 32],
                    offset: 300,
                    len: 100,
                    inputs: vec![SpentPrevout {
                        txid: [0xEEu8; 32],
                        vout: 5,
                        value: 33,
                        script: FactsScript::copy_from_slice(&script_c),
                        height: 0,
                        coinbase: false,
                    }],
                    outputs: vec![CreatedOutput {
                        vout: 0,
                        value: 7,
                        script: FactsScript::copy_from_slice(&[0x51]),
                    }],
                },
                TxFacts {
                    txid: [0x44u8; 32],
                    offset: 400,
                    len: 100,
                    inputs: vec![SpentPrevout {
                        txid: [0x11u8; 32],
                        vout: 1,
                        value: 5,
                        script: FactsScript::copy_from_slice(&oversize),
                        height: 1,
                        coinbase: false,
                    }],
                    outputs: vec![CreatedOutput {
                        vout: 0,
                        value: 2,
                        script: FactsScript::copy_from_slice(&script_a),
                    }],
                },
            ],
        };
        let second = CommittedBlock {
            height: 0,
            hash: [0u8; 32],
            parent_hash: [0u8; 32],
            header: [0u8; 80],
            txs: vec![
                TxFacts {
                    txid: coinbase_txid,
                    offset: 0,
                    len: 100,
                    inputs: vec![opt2_marker(0)],
                    outputs: vec![CreatedOutput {
                        vout: 0,
                        value: 50,
                        script: FactsScript::copy_from_slice(&script_a),
                    }],
                },
                TxFacts {
                    txid: [0x55u8; 32],
                    offset: 100,
                    len: 100,
                    inputs: vec![SpentPrevout {
                        txid: coinbase_txid,
                        vout: 0,
                        value: 50,
                        script: FactsScript::copy_from_slice(&script_a),
                        height: 0,
                        coinbase: true,
                    }],
                    outputs: vec![CreatedOutput {
                        vout: 0,
                        value: 40,
                        script: FactsScript::copy_from_slice(&script_b),
                    }],
                },
            ],
        };
        vec![first, second]
    }

    fn opt2_row_bytes(hash: [u8; 32], txid: [u8; 32], vout: u32) -> Vec<u8> {
        ScriptLiveRow::new(
            ScriptHash::from_byte_array(hash),
            &OutPoint::new(Txid(Hash256::from_le_bytes(&txid)), vout),
        )
        .as_bytes()
        .to_vec()
    }

    type Opt2LiveOp = (bool, Vec<u8>, [u8; 32], u64, u32, bool);

    fn opt2_oracle(block: &CommittedBlock) -> Vec<Opt2LiveOp> {
        let mut created = Vec::new();
        let live = crate::types::encode_height(block.height) != [0u8; crate::types::HEIGHT_SIZE];
        for tx in &block.txs {
            if !live {
                break;
            }
            let coinbase = tx
                .inputs
                .iter()
                .all(|input| input.vout == u32::MAX && input.txid == [0u8; 32]);
            for output in &tx.outputs {
                let script: &[u8] = &output.script;
                let admitted =
                    script.first() != Some(&0x6a) && script.len() <= MAX_LIVE_SCRIPT_SIZE;
                let hash = admitted.then(|| Sha256::digest(script).into());
                created.push(((tx.txid, output.vout), (hash, output.value, coinbase)));
            }
        }
        let created_keys: std::collections::HashSet<([u8; 32], u32)> =
            created.iter().map(|entry| entry.0).collect();
        let mut cancelled = std::collections::HashSet::new();
        let mut deletes = Vec::new();
        for tx in &block.txs {
            for input in &tx.inputs {
                if input.vout == u32::MAX && input.txid == [0u8; 32] {
                    continue;
                }
                let key = (input.txid, input.vout);
                if created_keys.contains(&key) {
                    cancelled.insert(key);
                    continue;
                }
                let hash: [u8; 32] = Sha256::digest(&input.script).into();
                deletes.push((
                    false,
                    opt2_row_bytes(hash, key.0, key.1),
                    hash,
                    input.value,
                    input.height,
                    input.coinbase,
                ));
            }
        }
        let mut ops = Vec::new();
        for (key, admitted) in &created {
            if cancelled.contains(key) {
                continue;
            }
            let (hash, value, coinbase) = admitted;
            let Some(hash) = hash else {
                continue;
            };
            ops.push((
                true,
                opt2_row_bytes(*hash, key.0, key.1),
                *hash,
                *value,
                block.height,
                *coinbase,
            ));
        }
        ops.extend(deletes);
        ops
    }

    fn opt2_actual(rows: &PendingRows) -> Vec<Opt2LiveOp> {
        rows.live_ops
            .iter()
            .map(|op| {
                let insert = matches!(op, LiveOp::Insert { .. });
                let (row, coin) = match op {
                    LiveOp::Insert { row, coin } | LiveOp::Delete { row, coin } => (row, coin),
                };
                (
                    insert,
                    row.as_bytes().to_vec(),
                    coin.scripthash.to_byte_array(),
                    coin.value,
                    coin.height,
                    coin.coinbase,
                )
            })
            .collect()
    }

    fn opt2_expected_builds(block: &CommittedBlock, history: bool) -> (usize, usize) {
        let live_height =
            crate::types::encode_height(block.height) != [0u8; crate::types::HEIGHT_SIZE];
        let mut created_keys = std::collections::HashSet::new();
        if live_height {
            for tx in &block.txs {
                for output in &tx.outputs {
                    created_keys.insert((tx.txid, output.vout));
                }
            }
        }
        let mut tail_builds = 0usize;
        let mut live_builds = 0usize;
        for tx in &block.txs {
            for input in &tx.inputs {
                if input.vout == u32::MAX && input.txid == [0u8; 32] {
                    continue;
                }
                if history {
                    tail_builds += 1;
                } else if !created_keys.contains(&(input.txid, input.vout)) {
                    live_builds += 1;
                }
            }
            for output in &tx.outputs {
                let script: &[u8] = &output.script;
                if script.first() == Some(&0x6a) {
                    continue;
                }
                if history {
                    tail_builds += 1;
                } else if live_height && script.len() <= MAX_LIVE_SCRIPT_SIZE {
                    live_builds += 1;
                }
            }
        }
        (tail_builds, live_builds)
    }

    #[test]
    fn opt2_live_rows_match_oracle() -> Result<(), IndexError> {
        for block in opt2_edge_blocks() {
            for capabilities in [
                crate::IndexCapabilities::TX_AND_SCRIPTS,
                crate::IndexCapabilities::SCRIPT_LIVE,
            ] {
                let history = capabilities.contains(crate::IndexCapability::ScriptHistory);
                SCRIPT_HASH_BUILDS.with(|builds| builds.set(0));
                LIVE_SCRIPT_HASH_BUILDS.with(|builds| builds.set(0));
                let tail = PreparedTail::for_capabilities(&block, capabilities);
                let rows = pending_rows_for_facts(&block, capabilities, &tail)?;
                assert_eq!(
                    opt2_actual(&rows),
                    opt2_oracle(&block),
                    "live rows must match the oracle"
                );
                let (tail_builds, live_builds) = opt2_expected_builds(&block, history);
                assert_eq!(
                    SCRIPT_HASH_BUILDS.with(|builds| builds.get()),
                    tail_builds,
                    "tail hashes every non-marker input and non-OP_RETURN output once"
                );
                assert_eq!(
                    LIVE_SCRIPT_HASH_BUILDS.with(|builds| builds.get()),
                    live_builds,
                    "the live path hashes only what the tail does not cover"
                );
            }
            for capabilities in [
                crate::IndexCapabilities::SCRIPT_HISTORY,
                crate::IndexCapabilities::NONE,
            ] {
                let tail = PreparedTail::for_capabilities(&block, capabilities);
                let rows = pending_rows_for_facts(&block, capabilities, &tail)?;
                assert!(
                    rows.live_ops.is_empty(),
                    "live rows stay empty without ScriptLive"
                );
            }
        }
        Ok(())
    }
}
