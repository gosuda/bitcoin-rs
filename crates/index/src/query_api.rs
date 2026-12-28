use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, Tx, Txid};
use compact_str::CompactString;

use crate::{IndexCapability, ScriptHash};

pub trait CompactFilterQuery: Send + Sync {
    fn block_filter(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<crate::BasicFilter>, TxQueryError>;
    fn block_filter_with_cancel(
        &self,
        hash: Hash256,
        cancel: &bitcoin_rs_consensus::latch::LatchReader,
    ) -> Result<Option<crate::BasicFilter>, TxQueryError> {
        if cancel.is_triggered() {
            return Err(TxQueryError::Unavailable(TxUnavailableCause::WorkerStopped));
        }
        self.block_filter(hash)
    }
    fn for_each_filter(
        &self,
        start: u32,
        stop: bitcoin_rs_consensus::primitives::Hash256,
        step: u32,
        emit: &mut dyn FnMut(bitcoin_rs_consensus::primitives::Hash256, crate::BasicFilter) -> bool,
    ) -> Result<Option<[u8; 32]>, TxQueryError>;
    fn filter_index_info(&self) -> Result<DerivedIndexInfo, TxQueryError>;
}

// PRJ-13
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DerivedIndexInfo {
    pub synced: bool,
    pub best_block_height: u32,
    pub applied_height: u32,
    pub historical_height: u32,
    pub verified_height: u32,
    pub coverage_height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RetryReason {
    #[error("index tip moved during query; retry")]
    TipMoved {
        expected_revision: u64,
        current_revision: u64,
    },
    #[error("applied tip is missing; retry")]
    MissingAppliedTip,
    #[error("{} has not reached the applied tip; retry", .0.name())]
    PendingCapabilityCoverage(IndexCapability),
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum TxQueryError {
    #[error("{0}")]
    Retry(RetryReason),
    #[error("transaction index unavailable: {0}")]
    Unavailable(TxUnavailableCause),
    #[error("serving view expired due to generation retirement")]
    ExpiredView,
    #[error("transaction index storage error: {0}")]
    Storage(CompactString),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxUnavailableCause {
    ScriptHashLimitExceeded { limit: usize },
    RowBudgetExhausted,
    NodeBudgetExhausted,
    RowBudgetExceeded,
    PrefixScanTruncated,
    LivePrefixScanTruncated,
    BodyReadBudgetExhausted,
    BodyBudgetExceeded,
    PrunedPrefixUnproven { family: &'static str, floor: u32 },
    HistoryUnproven { floor: u32 },
    OutsideCoverage { declared_floor_or_tip: u32 },
    CapabilityDisabled(IndexCapability),
    CapabilityUnpublished(IndexCapability),
    WorkerFailed(CompactString),
    WorkerStopped,
    CompactFilterFailed(CompactString),
    ScriptLiveUnavailable(CompactString),
    ScriptHistoryUnavailable(CompactString),
    MissingAuthority(&'static str),
    BlockBodyMissing { height: u32 },
    FilterDataMissing,
    Other(CompactString),
}

impl core::fmt::Display for TxUnavailableCause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ScriptHashLimitExceeded { limit } => {
                write!(f, "scripthash limit exceeded ({limit} entries)")
            }
            Self::RowBudgetExhausted => f.write_str("txindex query work budget exhausted"),
            Self::NodeBudgetExhausted => f.write_str("txindex node budget exhausted"),
            Self::RowBudgetExceeded => f.write_str("txindex query work budget exceeded"),
            Self::PrefixScanTruncated => f.write_str("txindex prefix scan truncated"),
            Self::LivePrefixScanTruncated => f.write_str("txindex live prefix scan truncated"),
            Self::BodyReadBudgetExhausted => f.write_str("txindex query body budget exhausted"),
            Self::BodyBudgetExceeded => f.write_str("txindex query body budget exceeded"),
            Self::PrunedPrefixUnproven { family, floor } => write!(
                f,
                "{family} coverage starts at height {floor}; the pruned prefix is unproven"
            ),
            Self::HistoryUnproven { floor } => write!(
                f,
                "script history coverage starts at height {floor}; history cannot be proven complete"
            ),
            Self::OutsideCoverage {
                declared_floor_or_tip,
            } => write!(
                f,
                "requested data is outside declared coverage (declared boundary height {declared_floor_or_tip})"
            ),
            Self::CapabilityDisabled(capability) => f.write_str(capability.disabled_message()),
            Self::CapabilityUnpublished(capability) => write!(
                f,
                "{} index has no published generation yet",
                capability.name()
            ),
            Self::WorkerFailed(message)
            | Self::CompactFilterFailed(message)
            | Self::ScriptLiveUnavailable(message)
            | Self::ScriptHistoryUnavailable(message)
            | Self::Other(message) => f.write_str(message),
            Self::WorkerStopped => f.write_str("txindex worker stopped"),
            Self::MissingAuthority(detail) => f.write_str(detail),
            Self::BlockBodyMissing { height } => {
                write!(f, "block body missing for txindex query at height {height}")
            }
            Self::FilterDataMissing => f.write_str("compact filter data is missing"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoveredPrefix {
    pub floor: u32,
    pub height: u32,
    pub hash: Hash256,
}

/// Chain identity of one applied epoch, captured once per read (`QRY-01`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppliedEpoch {
    pub hash: Hash256,
    pub height: u32,
    pub runtime_revision: u64,
}

/// Declared, complete coverage of one index capability (`QRY-05`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityCoverage {
    pub floor: u32,
    pub last_height: u32,
    pub last_hash: Hash256,
}

/// Provenance of the chain history an answer was built from (`QRY-04`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationState {
    ChainVerified,
}

/// Why a request cannot produce a value (`QRY-05`, `QRY-06`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryMiss {
    Absent,
    Unavailable {
        capability: IndexCapability,
        declared_floor_or_tip: u32,
    },
    ExpiredView,
}

impl QueryMiss {
    /// Maps a miss to a scoped result: `Absent` inside coverage produces `Ok(None)`,
    /// while `Unavailable` and `ExpiredView` produce the corresponding errors (`QRY-05`, `QRY-06`).
    pub const fn into_scoped<T>(self) -> Result<Option<T>, TxQueryError> {
        match self {
            Self::Absent => Ok(None),
            Self::Unavailable {
                declared_floor_or_tip,
                ..
            } => Err(TxQueryError::Unavailable(
                TxUnavailableCause::OutsideCoverage {
                    declared_floor_or_tip,
                },
            )),
            Self::ExpiredView => Err(TxQueryError::ExpiredView),
        }
    }
}

impl<T> From<QueryMiss> for Result<Option<T>, TxQueryError> {
    fn from(miss: QueryMiss) -> Self {
        miss.into_scoped()
    }
}

impl TryFrom<QueryMiss> for TxQueryError {
    type Error = ();

    fn try_from(miss: QueryMiss) -> Result<Self, Self::Error> {
        match miss {
            QueryMiss::Absent => Err(()),
            QueryMiss::Unavailable {
                declared_floor_or_tip,
                ..
            } => Ok(Self::Unavailable(TxUnavailableCause::OutsideCoverage {
                declared_floor_or_tip,
            })),
            QueryMiss::ExpiredView => Ok(Self::ExpiredView),
        }
    }
}

/// A query result with its serving-view provenance (`QRY-04`). The external
/// JSON-RPC, REST, and Esplora adapters strip every field except `value`;
/// the embed API returns it whole.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer<T> {
    pub value: T,
    pub block_hash: Hash256,
    pub height: u32,
    pub coverage: CoveredPrefix,
    pub verification_state: VerificationState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionBlock {
    pub height: u32,
    pub hash: Hash256,
}

/// The index admits transaction reads and decoding against its query budget.
/// `transaction` and `transaction_block` transfer the decoded transaction to
/// the caller. The query budget does not account for caller-held results.
pub trait DerivedIndexQuery: Send + Sync {
    fn transaction(&self, txid: &Txid) -> Result<Option<Tx>, TxQueryError>;
    fn outpoint_value(&self, outpoint: &OutPoint) -> Result<Option<u64>, TxQueryError>;

    /// Verbose `getrawtransaction` calls this first to get the transaction and
    /// its block identity in one lookup. The default returns `Ok(None)` for
    /// adapters without location data, so the caller falls back to [`Self::transaction`].
    /// On indexes where both methods use the same lookup, a verbose miss costs
    /// two lookups.
    fn transaction_block(
        &self,
        txid: &Txid,
    ) -> Result<Option<(Tx, TransactionBlock)>, TxQueryError> {
        let _ = txid;
        Ok(None)
    }

    #[cfg(feature = "silent-payments")]
    fn block_tweaks(
        &self,
        _expected: crate::IndexWatermark,
        tip: crate::IndexWatermark,
        _taproot_active: bool,
    ) -> Result<crate::silent_payments::BlockTweaks, crate::TweakIndexError> {
        Err(crate::TweakIndexError::NotReady {
            expected: tip,
            actual: None,
        })
    }

    fn index_info(&self) -> Result<DerivedIndexInfo, TxQueryError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptIndexRecord {
    pub txid: Txid,
    pub height: u32,
    pub value: u64,
    pub vout: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptHistoryRecord {
    pub txid: Txid,
    pub height: u32,
}

pub const SCRIPT_HISTORY_PAGE_MAX: usize = 100;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScriptHistoryPage {
    pub records: Vec<ScriptHistoryRecord>,
    pub cursor_found: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpendingRecord {
    pub txid: Txid,
    pub height: u32,
    pub vin: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScriptIndexSnapshot {
    pub history: Vec<ScriptHistoryRecord>,
    pub funding: Vec<ScriptIndexRecord>,
}

pub trait RollbackWarningSource: Send + Sync {
    fn rollback_warnings(&self) -> Vec<String>;
}

pub trait ScriptIndexQuery: Send + Sync {
    /// Newest first, exclusive txid cursor. An unknown cursor starts at the tip.
    fn history_page(
        &self,
        script_hash: ScriptHash,
        last: Option<Txid>,
        limit: usize,
    ) -> Result<Vec<ScriptHistoryRecord>, TxQueryError> {
        Ok(self
            .confirmed_history_page(script_hash, last, limit)?
            .records)
    }
    fn unspent_outputs(
        &self,
        script_hash: ScriptHash,
    ) -> Result<Vec<ScriptIndexRecord>, TxQueryError>;
    fn history_snapshot(
        &self,
        script_hash: ScriptHash,
    ) -> Result<ScriptIndexSnapshot, TxQueryError>;
    fn confirmed_history(
        &self,
        script_hash: ScriptHash,
    ) -> Result<Vec<ScriptHistoryRecord>, TxQueryError> {
        Ok(self.history_snapshot(script_hash)?.history)
    }
    fn confirmed_history_page(
        &self,
        script_hash: ScriptHash,
        cursor: Option<Txid>,
        limit: usize,
    ) -> Result<ScriptHistoryPage, TxQueryError> {
        let mut history = self.confirmed_history(script_hash)?;
        history.sort_by(|left, right| {
            right
                .height
                .cmp(&left.height)
                .then_with(|| right.txid.cmp(&left.txid))
        });
        let mut listed: Vec<ScriptHistoryRecord> = Vec::with_capacity(history.len());
        let mut seen = std::collections::BTreeSet::<Txid>::new();
        for record in history {
            if !seen.insert(record.txid) {
                continue;
            }
            listed.push(record);
        }
        let start = cursor.and_then(|txid| listed.iter().position(|record| record.txid == txid));
        let cursor_found = cursor.is_none() || start.is_some();
        Ok(ScriptHistoryPage {
            records: listed
                .into_iter()
                .skip(start.map_or(0, |index| index + 1))
                .take(limit.min(SCRIPT_HISTORY_PAGE_MAX))
                .collect(),
            cursor_found,
        })
    }
    fn spender(&self, outpoint: OutPoint) -> Result<Option<SpendingRecord>, TxQueryError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    mod script_live_outage_engine_tests {
        use super::{DerivedIndexQuery, ScriptIndexQuery, TxQueryError, TxUnavailableCause};
        use crate::runtime::{
            DEFAULT_BATCH_LIMITS, DerivedIndexQueryEngine, DerivedIndexRuntime,
            DerivedIndexWorkerError, QueryEngineLive,
        };
        use crate::{
            ConsumerCursorUpdate, IndexCapabilities, IndexReader, IndexWatermark, IndexWriter,
            NoSpentScripts, PreparedBatch, ScriptHash,
        };
        use arc_swap::ArcSwapOption;
        use bitcoin::consensus::encode::serialize;
        use bitcoin::hashes::Hash as _;
        use bitcoin::{
            Amount, Block, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Witness,
            block::{Header as BlockHeader, Version as BlockVersion},
            pow::CompactTarget,
            script::Builder,
        };
        use bitcoin_rs_chain::chain::{
            BlockTree, BlockTreeReader, ChainTxCount, NodeStatus, TipReader, TipSnapshot,
        };
        use bitcoin_rs_consensus::primitives::{BlockHash, Hash256, Header, Txid, deserialize};
        use bitcoin_rs_storage::RocksDbStore;
        use bitcoin_rs_storage::block_body::{BlockBodyReadError, BlockBodySource};
        use parking_lot::RwLock;
        use sha2::{Digest, Sha256};
        use std::sync::Arc;

        type TestResult<T = ()> = Result<T, crate::portable::TestError>;

        fn coinbase_tx(height: u32, extra: i64) -> Transaction {
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: Builder::new()
                        .push_int(i64::from(height))
                        .push_int(extra)
                        .into_script(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
                }],
            }
        }

        fn genesis_block() -> (Block, Hash256, Vec<u8>) {
            let mut block = Block {
                header: BlockHeader {
                    version: BlockVersion::ONE,
                    prev_blockhash: bitcoin::BlockHash::all_zeros(),
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txdata: vec![coinbase_tx(0, 0)],
            };
            block.header.merkle_root = block
                .compute_merkle_root()
                .unwrap_or_else(TxMerkleNode::all_zeros);
            let body = serialize(&block);
            let hash = Hash256::from_le_bytes(block.block_hash().as_byte_array());
            (block, hash, body)
        }

        fn primitives_header(block: &Block) -> TestResult<Header> {
            Ok(deserialize::<Header>(&serialize(&block.header))?)
        }

        fn expected_txid(block: &Block) -> Txid {
            let bytes = serialize(&block.txdata[0]);
            let digest = Sha256::digest(Sha256::digest(bytes).as_slice());
            Txid::from(Hash256::from_le_bytes(&digest.into()))
        }

        struct SingleBody {
            height: u32,
            hash: BlockHash,
            body: Vec<u8>,
        }

        impl BlockBodySource for SingleBody {
            fn block_body(
                &self,
                height: u32,
                hash: BlockHash,
            ) -> Result<Option<Vec<u8>>, BlockBodyReadError> {
                if height == self.height && hash == self.hash {
                    Ok(Some(self.body.clone()))
                } else {
                    Ok(None)
                }
            }
        }

        #[test]
        fn script_live_unavailable_query_shape() -> TestResult {
            let dir = tempfile::tempdir()?;
            let (block, hash, body) = genesis_block();
            let header = primitives_header(&block)?;

            let tree = Arc::new(RwLock::new(BlockTree::new()));
            let tip_id = tree
                .write()
                .insert_header(header, NodeStatus::HeaderValid)?;
            let chainwork = tree.read().node(tip_id)?.chainwork;
            let tip = Arc::new(TipSnapshot {
                tip_id,
                height: 0,
                chainwork,
                hash,
                chain_tx_count: ChainTxCount::established(1),
            });

            let store = Arc::new(RocksDbStore::open(dir.path())?);
            let mut index = IndexWriter::open(store, 1)?;
            let prepared = index.prepare_block_with_spent_scripts(
                IndexCapabilities::HISTORICAL,
                0,
                hash.to_le_bytes(),
                &body,
                &NoSpentScripts,
            )?;
            let (fence, _) = index.fenced_watermarks()?;
            let mut batch = PreparedBatch::new(DEFAULT_BATCH_LIMITS);
            batch
                .try_push(prepared)
                .map_err(|_| "batch rejected the prepared genesis block")?;
            let watermark =
                index.commit_forward_with_cursor(fence, batch, ConsumerCursorUpdate::Keep)?;
            let covered = IndexWatermark {
                height: 0,
                hash: hash.to_le_bytes(),
            };
            assert_eq!(watermark, covered);
            let marks = index.fenced_watermarks()?.1;
            assert_eq!(marks.tx_lookup, Some(covered));
            assert_eq!(marks.script_history, Some(covered));
            assert_eq!(marks.script_live, None);
            let reader: Arc<dyn IndexReader> = Arc::new(index);

            let applied_tip = Arc::new(ArcSwapOption::empty());
            let tip_reader = TipReader::new(Arc::clone(&applied_tip));
            tip_reader.store(Some(Arc::clone(&tip)));

            let (wake_tx, _wake_rx) = crossbeam_channel::bounded::<()>(16);
            let runtime = DerivedIndexRuntime::new(wake_tx);
            let outage = DerivedIndexWorkerError::ScriptLiveHistoryPruned;
            runtime.fail_script_live(&outage);
            assert!(runtime.script_live_failure().is_some());

            let engine = DerivedIndexQueryEngine::new(
                Arc::clone(&runtime),
                reader,
                BlockTreeReader::new(tree),
                tip_reader,
                Some(Arc::new(SingleBody {
                    height: 0,
                    hash: BlockHash::from(hash),
                    body,
                })),
                QueryEngineLive {
                    enabled: IndexCapabilities::TX_AND_SCRIPTS,
                    generation: std::sync::Arc::new(crate::runtime::Generation::new(1)),
                    chain_transition: None,
                },
            );

            let script_hash = ScriptHash::from_script_bytes(&[0x51]);
            let expected_reason = outage.to_string();
            assert_eq!(
                engine.unspent_outputs(script_hash),
                Err(TxQueryError::Unavailable(
                    TxUnavailableCause::ScriptLiveUnavailable(expected_reason.as_str().into())
                ))
            );

            let txid = expected_txid(&block);
            let expected_tx =
                deserialize::<bitcoin_rs_consensus::primitives::Tx>(&serialize(&block.txdata[0]))?;
            assert_eq!(expected_tx.txid(), txid);
            assert_eq!(
                engine.transaction_block(&txid)?,
                Some((expected_tx, super::TransactionBlock { height: 0, hash }))
            );
            let history = engine.confirmed_history(script_hash)?;
            assert_eq!(history.len(), 1);
            assert_eq!(history[0].txid, txid);
            assert_eq!(history[0].height, 0);

            assert!(runtime.failure_message().is_none());
            Ok(())
        }
    }

    struct CompleteHistory(Vec<ScriptHistoryRecord>);

    impl ScriptIndexQuery for CompleteHistory {
        fn unspent_outputs(
            &self,
            _script: ScriptHash,
        ) -> Result<Vec<ScriptIndexRecord>, TxQueryError> {
            Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                "unexpected live query".into(),
            )))
        }

        fn history_snapshot(
            &self,
            _script: ScriptHash,
        ) -> Result<ScriptIndexSnapshot, TxQueryError> {
            Ok(ScriptIndexSnapshot {
                history: self.0.clone(),
                funding: Vec::new(),
            })
        }

        fn spender(&self, _outpoint: OutPoint) -> Result<Option<SpendingRecord>, TxQueryError> {
            Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                "unexpected spender query".into(),
            )))
        }
    }

    // IDX-02
    #[test]
    fn default_history_page_skips_the_cursor_and_restarts_when_unknown()
    -> Result<(), crate::portable::TestError> {
        let record = |id: u8, height| ScriptHistoryRecord {
            txid: Txid(Hash256::from_le_bytes(&[id; 32])),
            height,
        };
        let source = CompleteHistory(vec![
            record(1, 7),
            record(2, 6),
            record(3, 4),
            record(4, 3),
            record(5, 1),
        ]);
        let script = ScriptHash::from_byte_array([0; 32]);

        let first = source.confirmed_history_page(script, None, 3)?;
        assert!(first.cursor_found);
        assert_eq!(
            first.records,
            vec![record(1, 7), record(2, 6), record(3, 4)]
        );

        let second = source.confirmed_history_page(script, Some(record(2, 6).txid), 3)?;
        assert!(second.cursor_found);
        assert_eq!(
            second.records,
            vec![record(3, 4), record(4, 3), record(5, 1)]
        );

        let unknown = source.confirmed_history_page(script, Some(record(9, 0).txid), 3)?;
        assert!(!unknown.cursor_found, "an absent transaction is reported");
        assert_eq!(unknown.records, first.records);

        let empty = source.confirmed_history_page(script, Some(record(2, 6).txid), 0)?;
        assert!(empty.cursor_found);
        assert_eq!(empty.records, Vec::new());
        Ok(())
    }

    // IDX-02
    #[test]
    fn default_history_page_lists_a_duplicated_txid_at_its_newest_occurrence()
    -> Result<(), crate::portable::TestError> {
        let record = |id: u8, height| ScriptHistoryRecord {
            txid: Txid(Hash256::from_le_bytes(&[id; 32])),
            height,
        };
        let source = CompleteHistory(vec![record(1, 7), record(2, 6), record(2, 3), record(3, 1)]);
        let script = ScriptHash::from_byte_array([0; 32]);

        assert_eq!(
            source.history_page(script, None, usize::MAX)?,
            vec![record(1, 7), record(2, 6), record(3, 1)],
            "a duplicated txid lists once, at its newest occurrence"
        );
        assert_eq!(
            source.history_page(script, Some(record(2, 6).txid), usize::MAX)?,
            vec![record(3, 1)],
            "an exclusive cursor continues strictly below the newest occurrence"
        );
        assert_eq!(
            source.history_page(script, Some(record(2, 3).txid), usize::MAX)?,
            vec![record(3, 1)],
            "the older occurrence resolves to the newest and never repeats"
        );
        Ok(())
    }

    // IDX-02
    #[test]
    fn default_history_pages_are_bounded_by_the_page_max() -> Result<(), crate::portable::TestError>
    {
        let count = SCRIPT_HISTORY_PAGE_MAX * 2;
        let records = (0..count)
            .map(|index| {
                let mut bytes = [0_u8; 32];
                bytes[..8].copy_from_slice(&u64::try_from(index)?.to_le_bytes());
                Ok(ScriptHistoryRecord {
                    txid: Txid(Hash256::from_le_bytes(&bytes)),
                    height: u32::try_from(index)?,
                })
            })
            .collect::<Result<Vec<_>, std::num::TryFromIntError>>()?;
        let source = CompleteHistory(records);
        let script = ScriptHash::from_byte_array([0; 32]);

        assert_eq!(
            source
                .confirmed_history_page(script, None, usize::MAX)?
                .records
                .len(),
            SCRIPT_HISTORY_PAGE_MAX,
            "a page never exceeds the script-history page maximum"
        );
        assert_eq!(
            source.history_page(script, None, usize::MAX)?.len(),
            SCRIPT_HISTORY_PAGE_MAX,
            "a legacy page never exceeds the script-history page maximum"
        );
        Ok(())
    }

    // QRY-05
    #[test]
    fn query_miss_absent_maps_to_scoped_none() {
        let absent = QueryMiss::Absent;
        let scoped: Result<Option<u32>, TxQueryError> = absent.into_scoped();
        assert_eq!(scoped, Ok(None));

        let from_result: Result<Option<String>, TxQueryError> = QueryMiss::Absent.into();
        assert_eq!(from_result, Ok(None));

        let try_err = TxQueryError::try_from(QueryMiss::Absent);
        assert_eq!(try_err, Err(()), "Absent inside coverage is not an error");

        let unavailable = QueryMiss::Unavailable {
            capability: IndexCapability::TxLookup,
            declared_floor_or_tip: 42,
        };
        let unavail_scoped: Result<Option<u32>, TxQueryError> = unavailable.into_scoped();
        assert_eq!(
            unavail_scoped,
            Err(TxQueryError::Unavailable(
                TxUnavailableCause::OutsideCoverage {
                    declared_floor_or_tip: 42,
                }
            ))
        );

        let expired = QueryMiss::ExpiredView;
        let expired_scoped: Result<Option<u32>, TxQueryError> = expired.into_scoped();
        assert_eq!(expired_scoped, Err(TxQueryError::ExpiredView));
    }
}
