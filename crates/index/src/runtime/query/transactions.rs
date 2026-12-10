use super::{
    Arc, BlockTree, ChargedTx, DerivedIndexQueryEngine, Hash256, MAX_SERIALIZED_BLOCK_BYTES,
    MemoBlock, OutPoint, QueryBudget, ReadPrefix, TxIndexScanRow, TxIndexSnapshot, TxPosition,
    TxPositionValue, TxQueryError, TxUnavailableCause, Txid,
};
use crate::index::BuildCredit;
use crate::types::positions_are_valid;
use bitcoin_rs_consensus::{
    MAX_BLOCK_SERIALIZED_SIZE,
    primitives::{
        BlockHash,
        layout::{ParsedBlock, ParsedTransaction},
    },
};

impl DerivedIndexQueryEngine {
    pub(super) fn resolve_hash_at_height(
        &self,
        height: u32,
        prefix: &ReadPrefix,
    ) -> Result<Hash256, TxQueryError> {
        let tree = self.block_tree.read();
        Self::hash_at_height(&tree, prefix.anchor_id, height).ok_or(TxQueryError::Unavailable(
            TxUnavailableCause::BlockBodyMissing { height },
        ))
    }

    pub(super) fn hash_at_height(
        tree: &BlockTree,
        tip_id: bitcoin_rs_chain::chain::NodeId,
        height: u32,
    ) -> Option<Hash256> {
        let node_id = tree.node_at_height_from(tip_id, height)?;
        tree.node(node_id).ok().map(|n| n.hash)
    }

    pub(super) fn resolve_block(
        &self,
        budget: &mut QueryBudget,
        height: u32,
        hash: Hash256,
    ) -> Result<Arc<MemoBlock>, TxQueryError> {
        if let Some(hit) = budget.memoized_block(height, hash) {
            return Ok(hit);
        }
        budget.reserve_body_read(MAX_SERIALIZED_BLOCK_BYTES)?;
        let max_body = usize::try_from(MAX_BLOCK_SERIALIZED_SIZE).unwrap_or(usize::MAX);
        let mut charge = budget.reserve_heap(max_body)?;
        let bytes = self.resolve_block_body_bytes(height, BlockHash::from(hash))?;
        budget.charge_body_bytes(bytes.len())?;
        if bytes.capacity() > max_body {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::BodyBudgetExceeded,
            ));
        }
        let malformed = |_| {
            TxQueryError::Storage(format!("corrupt serialized block at height {height}").into())
        };
        let scratch = ParsedBlock::parse_heap_bound(&bytes).map_err(malformed)?;
        reserve_decode(&mut charge, bytes.capacity().saturating_add(scratch))?;
        let parsed = ParsedBlock::parse_exact(&bytes).map_err(malformed)?;
        reserve_decode(
            &mut charge,
            bytes
                .capacity()
                .saturating_add(parsed.scratch_heap_bytes())
                .saturating_add(parsed.materialized_heap_bound()),
        )?;
        let block = parsed.materialize();
        drop(parsed);
        drop(bytes);
        if block.block_hash().0 != hash {
            return Err(TxQueryError::Storage(
                format!("block identity mismatch at height {height}").into(),
            ));
        }
        let retained = block
            .retained_heap_bytes()
            .saturating_add(std::mem::size_of::<MemoBlock>());
        reserve_decode(&mut charge, retained)?;
        Ok(budget.memoize_block(
            height,
            hash,
            Arc::new(MemoBlock {
                block,
                _charge: charge,
            }),
        ))
    }

    fn resolve_block_body_bytes(
        &self,
        height: u32,
        hash: BlockHash,
    ) -> Result<Vec<u8>, TxQueryError> {
        let Some(body_source) = self.body_source.as_ref() else {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::BlockBodyMissing { height },
            ));
        };
        match body_source.block_body(height, hash) {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(TxQueryError::Unavailable(
                TxUnavailableCause::BlockBodyMissing { height },
            )),
            Err(error) => Err(TxQueryError::Storage(
                format!("block body read failed at height {height}: {error}").into(),
            )),
        }
    }

    pub(super) fn validated_positions(value: &[u8]) -> Result<Option<&[TxPosition]>, TxQueryError> {
        if value.is_empty() {
            return Err(TxQueryError::Storage(
                "empty transaction position row; rebuild the derived index".into(),
            ));
        }
        Ok(TxPositionValue::decode(value).filter(|positions| positions_are_valid(positions)))
    }

    pub(super) fn resolve_positioned_transaction(
        &self,
        budget: &mut QueryBudget,
        height: u32,
        hash: Hash256,
        position: TxPosition,
    ) -> Result<Option<ChargedTx>, TxQueryError> {
        let Some(body_source) = self.body_source.as_ref() else {
            return Ok(None);
        };
        let byte_len = usize::try_from(position.byte_len())
            .map_err(|_| TxQueryError::Storage("transaction position length overflow".into()))?;
        budget.reserve_body_read(byte_len)?;
        let mut charge = budget.reserve_heap(byte_len)?;
        let Some(bytes) = body_source.block_body_range(
            height,
            BlockHash::from(hash),
            position.offset(),
            position.byte_len(),
        ) else {
            return Ok(None);
        };
        budget.charge_body_bytes(bytes.len())?;
        if bytes.len() != byte_len {
            return Ok(None);
        }
        reserve_decode(
            &mut charge,
            bytes
                .capacity()
                .saturating_add(ParsedTransaction::parse_heap_bound(bytes.len())),
        )?;
        let Ok(parsed) = ParsedTransaction::parse_exact(&bytes) else {
            return Ok(None);
        };
        reserve_decode(
            &mut charge,
            bytes
                .capacity()
                .saturating_add(parsed.scratch_heap_bytes())
                .saturating_add(parsed.materialized_heap_bound()),
        )?;
        let transaction = parsed.materialize();
        drop(parsed);
        drop(bytes);
        reserve_decode(&mut charge, transaction.retained_heap_bytes())?;
        Ok(Some((transaction, charge)))
    }

    fn transaction_from_full_block(
        &self,
        budget: &mut QueryBudget,
        height: u32,
        hash: Hash256,
        txid: &Txid,
    ) -> Result<Option<ChargedTx>, TxQueryError> {
        let block = self.resolve_block(budget, height, hash)?;
        let Some(transaction) = block.txs.iter().find(|tx| tx.txid() == *txid) else {
            return Ok(None);
        };
        let charge = budget.reserve_heap(transaction.retained_heap_bytes())?;
        Ok(Some((transaction.clone(), charge)))
    }

    pub(super) fn locate_transaction_for(
        &self,
        snapshot: &dyn TxIndexSnapshot,
        prefix: &ReadPrefix,
        budget: &mut QueryBudget,
        txid: &Txid,
    ) -> Result<Option<(u32, ChargedTx)>, TxQueryError> {
        let limit = budget.next_scan_limit()?;
        let scan = snapshot
            .transaction_rows(txid, limit)
            .map_err(|error| TxQueryError::Storage(error.to_string().into()))?;
        let rows = budget.accept_scan(scan)?;
        if rows.is_empty() {
            return Self::scoped_absence(prefix, "transaction index");
        }

        let mut below_floor = false;
        for row in rows {
            let height = row.row.height();
            if !prefix.covers(height) {
                if height < prefix.floor {
                    below_floor = true;
                }
                continue;
            }
            if let Some(transaction) =
                self.resolve_transaction_occurrence(prefix, budget, txid, &row)?
            {
                return Ok(Some((height, transaction)));
            }
        }
        if below_floor {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::OutsideCoverage {
                    declared_floor_or_tip: prefix.floor,
                },
            ));
        }
        Self::scoped_absence(prefix, "transaction index")
    }

    fn resolve_transaction_occurrence(
        &self,
        prefix: &ReadPrefix,
        budget: &mut QueryBudget,
        txid: &Txid,
        row: &TxIndexScanRow,
    ) -> Result<Option<ChargedTx>, TxQueryError> {
        let height = row.row.height();
        let positions = Self::validated_positions(&row.value)?;
        let hash = self.resolve_hash_at_height(height, prefix)?;
        if let Some(positions) = positions {
            let mut needs_full_block = false;
            for &position in positions {
                let Some(charged) =
                    self.resolve_positioned_transaction(budget, height, hash, position)?
                else {
                    needs_full_block = true;
                    continue;
                };
                let candidate_txid = charged.0.txid();
                if candidate_txid == *txid {
                    return Ok(Some(charged));
                }
                needs_full_block =
                    needs_full_block || !candidate_txid.as_bytes().starts_with(&row.row.prefix);
            }
            if !needs_full_block {
                return Ok(None);
            }
        }
        self.transaction_from_full_block(budget, height, hash, txid)
    }

    pub(super) fn none_below_floor<T>(
        floor: u32,
        family: &'static str,
    ) -> Result<Option<T>, TxQueryError> {
        if floor > 0 {
            Err(TxQueryError::Unavailable(
                TxUnavailableCause::PrunedPrefixUnproven { family, floor },
            ))
        } else {
            Ok(None)
        }
    }

    pub(super) fn scoped_absence<T>(
        prefix: &ReadPrefix,
        family: &'static str,
    ) -> Result<Option<T>, TxQueryError> {
        if prefix.is_historical {
            Ok(None)
        } else {
            Self::none_below_floor(prefix.floor, family)
        }
    }

    pub(super) fn outpoint_value_for(
        &self,
        snapshot: &dyn TxIndexSnapshot,
        prefix: &ReadPrefix,
        budget: &mut QueryBudget,
        outpoint: &OutPoint,
    ) -> Result<Option<u64>, TxQueryError> {
        let Some((_, charged)) =
            self.locate_transaction_for(snapshot, prefix, budget, &outpoint.txid)?
        else {
            return Ok(None);
        };
        let vout = usize::try_from(outpoint.vout)
            .map_err(|_| TxQueryError::Storage("outpoint vout overflow".into()))?;
        Ok(charged.0.outputs.get(vout).map(|o| o.value.to_sat()))
    }
}

fn reserve_decode(credit: &mut BuildCredit, bytes: usize) -> Result<(), TxQueryError> {
    if credit.resize(u64::try_from(bytes).unwrap_or(u64::MAX)) {
        Ok(())
    } else {
        Err(TxQueryError::Unavailable(
            TxUnavailableCause::NodeBudgetExhausted,
        ))
    }
}
